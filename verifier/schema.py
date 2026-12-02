"""A small JSON Schema evaluator for the published PAP schemas.

The evaluator implements every assertion keyword used by the supplied manifest,
policy, claim, check-record, and verification-report schemas.  It is intentionally
not advertised as a general Draft 2020-12 implementation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .jsonutil import JsonError, jcs, parse_json, parse_timestamp

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_ROOT = PROJECT_ROOT / "pap" / "schemas"


@dataclass(frozen=True)
class SchemaError:
    path: str
    message: str

    def render(self) -> str:
        return f"{self.path}: {self.message}"


def _type_matches(value: Any, type_name: str) -> bool:
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    raise ValueError(f"unsupported schema type {type_name!r}")


def _resolve_pointer(document: Any, pointer: str) -> Any:
    if pointer == "#":
        return document
    if not pointer.startswith("#/"):
        raise ValueError(f"unsupported JSON reference {pointer!r}")
    current = document
    for encoded in pointer[2:].split("/"):
        token = encoded.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or token not in current:
            raise ValueError(f"unresolvable JSON reference {pointer!r}")
        current = current[token]
    return current


class SchemaValidator:
    def __init__(self) -> None:
        self.documents: dict[str, Any] = {}
        for path in sorted(SCHEMA_ROOT.glob("*.json")):
            document = parse_json(path.read_bytes())
            identifier = document.get("$id")
            if isinstance(identifier, str):
                self.documents[identifier] = document

    def validate(self, schema_id: str, value: Any) -> list[SchemaError]:
        if schema_id not in self.documents:
            raise ValueError(f"unknown schema {schema_id}")
        root = self.documents[schema_id]
        return self._validate(root, root, value, "$", set())

    def assert_valid(self, schema_id: str, value: Any) -> None:
        errors = self.validate(schema_id, value)
        if errors:
            raise JsonError("; ".join(error.render() for error in errors[:8]))

    def _validate(
        self, schema: Any, root: Any, value: Any, path: str, active_refs: set[tuple[int, int]]
    ) -> list[SchemaError]:
        if schema is True:
            return []
        if schema is False:
            return [SchemaError(path, "value is forbidden")]
        if not isinstance(schema, dict):
            raise ValueError("schema must be an object or boolean")

        errors: list[SchemaError] = []
        if "$ref" in schema:
            reference = schema["$ref"]
            if reference.startswith("#"):
                target_root = root
                target = _resolve_pointer(root, reference)
            else:
                if reference not in self.documents:
                    raise ValueError(f"unknown external schema reference {reference!r}")
                target_root = self.documents[reference]
                target = target_root
            marker = (id(target), id(value))
            if marker not in active_refs:
                errors.extend(self._validate(target, target_root, value, path, active_refs | {marker}))
            # Draft 2020-12 applies $ref siblings as independent assertions.

        if "allOf" in schema:
            for child in schema["allOf"]:
                errors.extend(self._validate(child, root, value, path, active_refs))
        if "anyOf" in schema:
            alternatives = [
                self._validate(child, root, value, path, active_refs) for child in schema["anyOf"]
            ]
            if not any(not item for item in alternatives):
                errors.append(SchemaError(path, "does not match anyOf"))
        if "oneOf" in schema:
            alternatives = [
                self._validate(child, root, value, path, active_refs) for child in schema["oneOf"]
            ]
            if sum(not item for item in alternatives) != 1:
                errors.append(SchemaError(path, "does not match exactly one oneOf branch"))
        if "not" in schema:
            if not self._validate(schema["not"], root, value, path, active_refs):
                errors.append(SchemaError(path, "matches a forbidden schema"))
        if "if" in schema:
            condition = not self._validate(schema["if"], root, value, path, active_refs)
            branch = schema.get("then") if condition else schema.get("else")
            if branch is not None:
                errors.extend(self._validate(branch, root, value, path, active_refs))

        if "type" in schema:
            declaration = schema["type"]
            alternatives = declaration if isinstance(declaration, list) else [declaration]
            if not any(_type_matches(value, item) for item in alternatives):
                errors.append(SchemaError(path, f"expected type {declaration}"))
                return errors
        if "enum" in schema and not any(self._equal(value, item) for item in schema["enum"]):
            errors.append(SchemaError(path, "value is outside enum"))
        if "const" in schema and not self._equal(value, schema["const"]):
            errors.append(SchemaError(path, "value does not equal const"))

        if isinstance(value, dict):
            required = schema.get("required", [])
            for name in required:
                if name not in value:
                    errors.append(SchemaError(path, f"missing required member {name!r}"))
            properties = schema.get("properties", {})
            for name, child in properties.items():
                if name in value:
                    errors.extend(self._validate(child, root, value[name], path + "." + name, active_refs))
            additional = schema.get("additionalProperties", True)
            for name, child_value in value.items():
                if name in properties:
                    continue
                if additional is False:
                    errors.append(SchemaError(path, f"unknown member {name!r}"))
                elif additional is not True:
                    errors.extend(self._validate(additional, root, child_value, path + "." + name, active_refs))
            if "propertyNames" in schema:
                for name in value:
                    errors.extend(self._validate(schema["propertyNames"], root, name, path + ".<member>", active_refs))
            if "minProperties" in schema and len(value) < schema["minProperties"]:
                errors.append(SchemaError(path, "too few object members"))
            if "maxProperties" in schema and len(value) > schema["maxProperties"]:
                errors.append(SchemaError(path, "too many object members"))

        if isinstance(value, list):
            if "items" in schema:
                for index, item in enumerate(value):
                    errors.extend(self._validate(schema["items"], root, item, f"{path}[{index}]", active_refs))
            if "minItems" in schema and len(value) < schema["minItems"]:
                errors.append(SchemaError(path, "too few array entries"))
            if "maxItems" in schema and len(value) > schema["maxItems"]:
                errors.append(SchemaError(path, "too many array entries"))
            if schema.get("uniqueItems") is True:
                encoded = [jcs(item) for item in value]
                if len(set(encoded)) != len(encoded):
                    errors.append(SchemaError(path, "array entries are not unique"))

        if isinstance(value, str):
            if "minLength" in schema and len(value) < schema["minLength"]:
                errors.append(SchemaError(path, "string is too short"))
            if "maxLength" in schema and len(value) > schema["maxLength"]:
                errors.append(SchemaError(path, "string is too long"))
            if "pattern" in schema and re.search(schema["pattern"], value) is None:
                errors.append(SchemaError(path, "string does not match pattern"))
            if schema.get("format") == "date-time":
                try:
                    parse_timestamp(value)
                except (ValueError, OverflowError):
                    errors.append(SchemaError(path, "invalid PAP date-time"))

        if isinstance(value, int) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                errors.append(SchemaError(path, "integer is below minimum"))
            if "maximum" in schema and value > schema["maximum"]:
                errors.append(SchemaError(path, "integer is above maximum"))

        return errors

    @staticmethod
    def _equal(left: Any, right: Any) -> bool:
        # JSON Schema equality does not equate true with 1, unlike Python.
        if isinstance(left, bool) != isinstance(right, bool):
            return False
        try:
            return jcs(left) == jcs(right)
        except JsonError:
            return False


def validate_document(schema_id: str, value: Any) -> list[SchemaError]:
    return SchemaValidator().validate(schema_id, value)
