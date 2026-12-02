"""Strict I-JSON, RFC 8785 canonicalization, PAP framing, and time handling.

Only integers in the PAP safe range are accepted.  The canonicalizer deliberately
sorts object names by their UTF-16 code units rather than Python code points.
"""

from __future__ import annotations

import codecs
import copy
import datetime as _datetime
import hashlib
import json
import re
import struct
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Sequence

MAX_SAFE_INTEGER = 2**53 - 1
MAX_JSON_DEPTH = 64
MAX_JSON_STRING_BYTES = 16 * 1024 * 1024
ZERO_DIGEST = "sha256:" + "0" * 64


class JsonError(ValueError):
    """Input is not in the PAP I-JSON subset."""


class DuplicateKeyError(JsonError):
    """A JSON object contains a duplicate member name."""


def _reject_constant(token: str) -> Any:
    raise JsonError(f"non-finite number {token!r} is not allowed")


def _parse_int(token: str) -> int:
    if not re.fullmatch(r"-?(0|[1-9][0-9]*)", token):
        raise JsonError(f"invalid integer token {token!r}")
    if token == "-0":
        raise JsonError("negative zero is not allowed")
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        raise JsonError("integer is outside the PAP safe range")
    return value


def _parse_float(token: str) -> Any:
    raise JsonError(f"fraction/exponent number {token!r} is not allowed")


def _object_from_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate object member {key!r}")
        result[key] = value
    return result


def _validate_json_value(value: Any) -> None:
    """Validate Unicode and resource properties without recursive descent."""

    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise JsonError("JSON nesting depth exceeds 64")
        if isinstance(item, str):
            if any(0xD800 <= ord(char) <= 0xDFFF for char in item):
                raise JsonError("lone UTF-16 surrogate in JSON string")
            if len(item.encode("utf-8")) > MAX_JSON_STRING_BYTES:
                raise JsonError("JSON string exceeds the byte limit")
        elif isinstance(item, dict):
            for key, child in item.items():
                if any(0xD800 <= ord(char) <= 0xDFFF for char in key):
                    raise JsonError("lone UTF-16 surrogate in object member name")
                if len(key.encode("utf-8")) > MAX_JSON_STRING_BYTES:
                    raise JsonError("JSON member name exceeds the byte limit")
                stack.append((child, depth + 1))
        elif isinstance(item, list):
            for child in item:
                stack.append((child, depth + 1))
        elif isinstance(item, int) and not isinstance(item, bool):
            if abs(item) > MAX_SAFE_INTEGER:
                raise JsonError("integer is outside the PAP safe range")
        elif item is None or isinstance(item, bool):
            pass
        else:
            raise JsonError(f"unsupported JSON value {type(item).__name__}")


def parse_json(data: bytes) -> Any:
    """Parse one UTF-8 JSON document under the PAP restrictions."""

    if data.startswith(codecs.BOM_UTF8):
        raise JsonError("UTF-8 byte-order mark is not allowed")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise JsonError("document is not valid UTF-8") from exc
    try:
        value = json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_parse_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_object_from_pairs,
        )
    except DuplicateKeyError:
        raise
    except JsonError:
        raise
    except RecursionError as exc:
        raise JsonError("JSON nesting exceeds parser capacity") from exc
    except (json.JSONDecodeError, UnicodeError, ValueError) as exc:
        raise JsonError(f"malformed JSON: {exc}") from exc
    _validate_json_value(value)
    return value


def _utf16_sort_key(value: str) -> bytes:
    return value.encode("utf-16-be", "strict")


def _quote_string(value: str) -> str:
    # CPython's ensure_ascii=False encoder implements the JCS escaping profile
    # for valid scalar strings: minimal control escapes and literal Unicode.
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _canonical_text(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > MAX_SAFE_INTEGER:
            raise JsonError("integer is outside the PAP safe range")
        return str(value)
    if isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            raise JsonError("lone UTF-16 surrogate in string")
        return _quote_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_canonical_text(item) for item in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=_utf16_sort_key)
        return "{" + ",".join(
            _quote_string(name) + ":" + _canonical_text(value[name]) for name in names
        ) + "}"
    raise JsonError(f"value {type(value).__name__} is not canonicalizable")


def jcs(value: Any) -> bytes:
    """Serialize a validated value to RFC 8785/PAP canonical bytes."""

    _validate_json_value(value)
    return _canonical_text(value).encode("utf-8", "strict")


def h(domain: str, octets: bytes) -> str:
    """PAP domain-separated SHA-256."""

    if not domain.isascii() or "\x00" in domain:
        raise ValueError("PAP digest domains must be non-NUL ASCII")
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii"))
    digest.update(b"\x00")
    digest.update(octets)
    return "sha256:" + digest.hexdigest()


def new_domain_hasher(domain: str) -> Any:
    if not domain.isascii() or "\x00" in domain:
        raise ValueError("PAP digest domains must be non-NUL ASCII")
    digest = hashlib.sha256()
    digest.update(domain.encode("ascii") + b"\x00")
    return digest


def encoded_digest(hasher: Any) -> str:
    return "sha256:" + hasher.hexdigest()


def _part_bytes(part: bytes | str) -> bytes:
    return part.encode("utf-8") if isinstance(part, str) else bytes(part)


def frame_record(tag: str | bytes, parts: Sequence[bytes | str]) -> bytes:
    """Encode one PAP length-prefixed record."""

    tag_bytes = _part_bytes(tag)
    output = bytearray(struct.pack(">I", len(tag_bytes)))
    output.extend(tag_bytes)
    output.extend(struct.pack(">I", len(parts)))
    for part in parts:
        encoded = _part_bytes(part)
        output.extend(struct.pack(">I", len(encoded)))
        output.extend(encoded)
    return bytes(output)


def frame_record_prefix(tag: str | bytes, part_lengths: Sequence[int], first_parts: Sequence[bytes | str] = ()) -> bytes:
    """Encode framing through the final part's length, but not its content.

    This is used for streaming the final (potentially large) part.  ``first_parts``
    contains every complete part before that final part.
    """

    if len(first_parts) + 1 != len(part_lengths):
        raise ValueError("prefix requires all but the final part")
    tag_bytes = _part_bytes(tag)
    output = bytearray(struct.pack(">I", len(tag_bytes)))
    output.extend(tag_bytes)
    output.extend(struct.pack(">I", len(part_lengths)))
    for part, declared_length in zip(first_parts, part_lengths):
        encoded = _part_bytes(part)
        if len(encoded) != declared_length:
            raise ValueError("part length mismatch")
        output.extend(struct.pack(">I", declared_length))
        output.extend(encoded)
    output.extend(struct.pack(">I", part_lengths[-1]))
    return bytes(output)


def normalize_input_bytes(data: bytes, normalization: str) -> bytes:
    """Normalize one input under RFC §5.6 (used by vectors and small tests)."""

    if normalization == "none":
        return data
    if normalization != "lf":
        raise ValueError("unknown input normalization")
    if b"\x00" in data:
        return data
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return data
    return text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")


def input_file_digest(path: str, data: bytes, normalization: str) -> str:
    normalized = normalize_input_bytes(data, normalization)
    return h("pap.input.file.v1", frame_record("input", [path, normalized]))


def input_set_digest(inputs: Iterable[tuple[str, bytes, str]]) -> str:
    records = []
    for path, data, normalization in sorted(inputs, key=lambda item: item[0].encode("utf-8")):
        records.append(frame_record("input", [path, normalize_input_bytes(data, normalization)]))
    return h("pap.input.set.v1", b"".join(records))


def extension_closure_digest(
    *, kind: str, identifier: str, version: str,
    files: Iterable[tuple[str, bytes]],
    dependencies: Iterable[tuple[str, str, str]] = (),
) -> str:
    records = [frame_record("extension", [kind, identifier, version])]
    for path, data in sorted(files, key=lambda item: item[0].encode("utf-8")):
        records.append(frame_record("file", [path, normalize_input_bytes(data, "lf")]))
    for name, dep_version, integrity in sorted(
        dependencies, key=lambda item: (item[0].encode("utf-8"), item[1].encode("utf-8"))
    ):
        records.append(frame_record("dependency", [name, dep_version, integrity]))
    return h("pap.extension.closure.v1", b"".join(records))


def checker_identity(identifier: str, version: str, implementation_digest: str) -> str:
    return h(
        "pap.checker.identity.v1",
        jcs({"id": identifier, "version": version, "implementationDigest": implementation_digest}),
    )


_TIMESTAMP_RE = re.compile(
    r"(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"T(?P<hour>[0-9]{2}):(?P<minute>[0-9]{2}):(?P<second>[0-9]{2})"
    r"(?:\.(?P<fraction>[0-9]{1,9}))?"
    r"(?P<zone>Z|(?P<sign>[+-])(?P<offset_hour>[0-9]{2}):(?P<offset_minute>[0-9]{2}))"
)


@dataclass(frozen=True)
class Timestamp:
    """A PAP timestamp with nanosecond precision and a canonical rendering."""

    utc_second: _datetime.datetime
    nanosecond: int
    fraction_text: str

    @property
    def comparison_key(self) -> tuple[_datetime.datetime, int]:
        return self.utc_second, self.nanosecond

    def render(self) -> str:
        base = (
            f"{self.utc_second.year:04d}-{self.utc_second.month:02d}-{self.utc_second.day:02d}"
            f"T{self.utc_second.hour:02d}:{self.utc_second.minute:02d}:{self.utc_second.second:02d}"
        )
        return base + ("." + self.fraction_text if self.fraction_text else "") + "Z"


def parse_timestamp(value: str) -> Timestamp:
    match = _TIMESTAMP_RE.fullmatch(value)
    if not match:
        raise ValueError("timestamp does not match the PAP RFC3339 profile")
    if int(match.group("second")) == 60:
        raise ValueError("leap seconds are not accepted")
    offset_hour = int(match.group("offset_hour") or 0)
    offset_minute = int(match.group("offset_minute") or 0)
    if offset_hour > 23 or offset_minute > 59:
        raise ValueError("invalid UTC offset")
    try:
        base = _datetime.datetime(
            int(match.group("year")), int(match.group("month")), int(match.group("day")),
            int(match.group("hour")), int(match.group("minute")), int(match.group("second")),
        )
    except ValueError as exc:
        raise ValueError("invalid calendar timestamp") from exc
    if match.group("zone") == "Z":
        offset = _datetime.timezone.utc
    else:
        minutes = offset_hour * 60 + offset_minute
        if match.group("sign") == "-":
            minutes = -minutes
        offset = _datetime.timezone(_datetime.timedelta(minutes=minutes))
    utc_second = base.replace(tzinfo=offset).astimezone(_datetime.timezone.utc).replace(tzinfo=None)
    fraction = match.group("fraction") or ""
    fraction_text = fraction.rstrip("0")
    nanosecond = int(fraction.ljust(9, "0")) if fraction else 0
    return Timestamp(utc_second, nanosecond, fraction_text)


def system_now() -> Timestamp:
    now = _datetime.datetime.now(_datetime.timezone.utc)
    fraction = f"{now.microsecond:06d}".rstrip("0")
    naive = now.replace(tzinfo=None, microsecond=0)
    return Timestamp(naive, now.microsecond * 1000, fraction)


def deep_copy(value: Any) -> Any:
    return copy.deepcopy(value)
