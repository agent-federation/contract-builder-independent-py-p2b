"""Hostile-input PAP directory loading and bounded payload processing."""

from __future__ import annotations

import codecs
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .jsonutil import (
    JsonError,
    encoded_digest,
    frame_record_prefix,
    h,
    jcs,
    new_domain_hasher,
    parse_json,
)
from .schema import SchemaValidator

DEFAULT_LIMITS = {
    "manifestBytes": 1_048_576,
    "payloadFiles": 4_096,
    "fileBytes": 268_435_456,
    "totalPayloadBytes": 1_073_741_824,
    "pathSegments": 16,
    "pathBytes": 255,
    "segmentBytes": 255,
    "jsonNesting": 64,
    "jsonStringBytes": 16_777_216,
    "claimsFiles": 16,
    "provenanceBindings": 100_000,
    "relationEntities": 100_000,
    "relationEdges": 1_000_000,
    "signatureEnvelopes": 32,
}
READ_CHUNK = 1024 * 1024
SCAN_ENTRY_BUDGET = 100_000
SCAN_DEPTH_BUDGET = 64
PATH_SEGMENT_RE = re.compile(r"[A-Za-z0-9._-]+")
CLAIM_SCHEMAS = {
    "provenance": "urn:pap:0.1:claims-provenance",
    "relations": "urn:pap:0.1:claims-relations",
    "producerReport": "urn:pap:0.1:producer-report",
    "reviews": "urn:pap:0.1:claims-reviews",
}


@dataclass(frozen=True)
class Event:
    code: str
    severity: str
    message: str
    scope: str = "package"

    def as_check_diagnostic(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}

    def as_report_diagnostic(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "scope": self.scope,
            "message": self.message,
        }


@dataclass
class Payload:
    kind: str
    identifier: str
    path: str | None
    declared: str
    declaration: dict[str, Any]
    fd: int | None = None
    size: int = 0
    computed: str | None = None
    error: str | None = None
    normalization: str | None = None
    normalized_size: int = 0
    binary_fallback: bool = False
    parsed: Any = None
    parse_state: str = "not-attempted"

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            finally:
                self.fd = None


@dataclass
class Package:
    root: Path
    root_fd: int
    manifest: dict[str, Any] | None = None
    manifest_bytes: bytes = b""
    package_identity: str | None = None
    manifest_valid: bool = False
    manifest_parseable: bool = False
    artifacts: list[Payload] = field(default_factory=list)
    sources: list[Payload] = field(default_factory=list)
    inputs: list[Payload] = field(default_factory=list)
    claims: dict[str, Payload] = field(default_factory=dict)
    normalized_input_digest: str | None = None
    events: list[Event] = field(default_factory=list)
    claim_invalid: set[str] = field(default_factory=set)
    claim_unsupported: set[str] = field(default_factory=set)
    scan_complete: bool = True
    limit_hit: bool = False
    effective_limits: dict[str, int] = field(default_factory=dict)

    @property
    def check_specs(self) -> list[dict[str, Any]]:
        if not isinstance(self.manifest, dict):
            return []
        specs = self.manifest.get("checkSpecs")
        return specs if isinstance(specs, list) else []

    def claim(self, kind: str) -> Payload | None:
        return self.claims.get(kind)

    def close(self) -> None:
        for payload in [*self.artifacts, *self.sources, *self.inputs, *self.claims.values()]:
            payload.close()
        if self.root_fd >= 0:
            try:
                os.close(self.root_fd)
            finally:
                self.root_fd = -1

    def __enter__(self) -> "Package":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()


def validate_declared_path(path: Any, expected_root: str, limits: dict[str, int]) -> str | None:
    if not isinstance(path, str) or not path.isascii():
        return "path is not an ASCII string"
    try:
        path_bytes = path.encode("ascii")
    except UnicodeEncodeError:
        return "path is not ASCII"
    if len(path_bytes) > limits["pathBytes"] or not path or path.startswith("/") or path.endswith("/"):
        return "path length or outer separator is invalid"
    segments = path.split("/")
    if len(segments) < 2 or len(segments) > limits["pathSegments"]:
        return "path segment count is invalid"
    for segment in segments:
        if segment in ("", ".", "..") or PATH_SEGMENT_RE.fullmatch(segment) is None:
            return "path contains an invalid segment"
        if len(segment.encode("ascii")) > limits["segmentBytes"]:
            return "path segment is too long"
    if not path.startswith(expected_root + "/"):
        return f"path is outside {expected_root}/"
    if path == "assurance-package.json":
        return "manifest cannot declare itself"
    return None


def _open_at_root(root_fd: int, path: str) -> int:
    """Open one validated path without following any symlink below the root."""

    segments = path.split("/")
    parent_fd = os.dup(root_fd)
    try:
        for segment in segments[:-1]:
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            next_fd = os.open(segment, flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = next_fd
            if not stat.S_ISDIR(os.fstat(parent_fd).st_mode):
                raise NotADirectoryError(path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        result = os.open(segments[-1], flags, dir_fd=parent_fd)
        if not stat.S_ISREG(os.fstat(result).st_mode):
            os.close(result)
            raise OSError("declared path is not a regular file")
        return result
    finally:
        os.close(parent_fd)


def _read_capped(fd: int, limit: int) -> bytes:
    os.lseek(fd, 0, os.SEEK_SET)
    output = bytearray()
    while len(output) <= limit:
        chunk = os.read(fd, min(READ_CHUNK, limit + 1 - len(output)))
        if not chunk:
            break
        output.extend(chunk)
    if len(output) > limit:
        raise OverflowError("file exceeds byte limit")
    return bytes(output)


def _hash_fd(fd: int, domain: str, limit: int) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    hasher = new_domain_hasher(domain)
    total = 0
    while True:
        chunk = os.read(fd, READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise OverflowError("file exceeds byte limit")
        hasher.update(chunk)
    return encoded_digest(hasher), total


def _analyze_input(fd: int, normalization: str, limit: int) -> tuple[int, int, bool]:
    """Return raw size, normalized size, and binary-fallback state."""

    os.lseek(fd, 0, os.SEEK_SET)
    decoder = codecs.getincrementaldecoder("utf-8")("strict") if normalization == "lf" else None
    size = 0
    crlf_count = 0
    pending_cr = False
    nul_seen = False
    utf8_valid = True
    while True:
        chunk = os.read(fd, READ_CHUNK)
        if not chunk:
            break
        size += len(chunk)
        if size > limit:
            raise OverflowError("input exceeds byte limit")
        if normalization == "lf":
            if b"\x00" in chunk:
                nul_seen = True
            if utf8_valid:
                try:
                    decoder.decode(chunk, final=False)  # type: ignore[union-attr]
                except UnicodeDecodeError:
                    utf8_valid = False
            scan = (b"\r" if pending_cr else b"") + chunk
            crlf_count += scan.count(b"\r\n")
            pending_cr = chunk.endswith(b"\r")
    if decoder is not None and utf8_valid:
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError:
            utf8_valid = False
    binary = normalization == "lf" and (nul_seen or not utf8_valid)
    normalized_size = size if normalization == "none" or binary else size - crlf_count
    return size, normalized_size, binary


def _normalized_chunks(fd: int, normalization: str, binary_fallback: bool) -> Iterator[bytes]:
    os.lseek(fd, 0, os.SEEK_SET)
    if normalization == "none" or binary_fallback:
        while True:
            chunk = os.read(fd, READ_CHUNK)
            if not chunk:
                return
            yield chunk
    pending_cr = False
    while True:
        chunk = os.read(fd, READ_CHUNK)
        if not chunk:
            break
        data = (b"\r" if pending_cr else b"") + chunk
        pending_cr = data.endswith(b"\r")
        if pending_cr:
            data = data[:-1]
        if data:
            yield data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if pending_cr:
        yield b"\n"


def _hash_normalized_record(payload: Payload) -> str:
    if payload.fd is None or payload.path is None:
        raise OSError("input is not open")
    hasher = new_domain_hasher("pap.input.file.v1")
    path_bytes = payload.path.encode("utf-8")
    hasher.update(frame_record_prefix("input", [len(path_bytes), payload.normalized_size], [path_bytes]))
    for chunk in _normalized_chunks(payload.fd, payload.normalization or "none", payload.binary_fallback):
        hasher.update(chunk)
    return encoded_digest(hasher)


def _payload(
    kind: str, identifier: str, declaration: dict[str, Any], path: str | None = None
) -> Payload:
    return Payload(
        kind=kind,
        identifier=identifier,
        path=path if path is not None else declaration.get("path"),
        declared=declaration.get("digest", "sha256:" + "0" * 64),
        declaration=declaration,
        normalization=declaration.get("normalization"),
    )


def _open_payload(package: Package, payload: Payload, limits: dict[str, int]) -> bool:
    if payload.path is None:
        return False
    try:
        payload.fd = _open_at_root(package.root_fd, payload.path)
        payload.size = os.fstat(payload.fd).st_size
        if payload.size > limits["fileBytes"]:
            raise OverflowError("declared file exceeds fileBytes")
        return True
    except OverflowError as exc:
        payload.error = "pap.package.limit-exceeded"
        package.limit_hit = True
        package.events.append(Event(payload.error, "error", str(exc), payload.path))
        payload.close()
    except FileNotFoundError:
        payload.error = "pap.package.declared-file-missing"
        package.events.append(Event(payload.error, "error", "declared file is missing", payload.path))
    except OSError as exc:
        payload.error = "pap.package.io"
        package.events.append(Event(payload.error, "error", f"declared file cannot be read: {exc}", payload.path))
    return False


def _build_manifest_payloads(package: Package) -> None:
    assert package.manifest is not None
    for entry in package.manifest.get("artifacts", []):
        package.artifacts.append(_payload("artifact", entry["id"], entry))
    for entry in package.manifest.get("sources", []):
        package.sources.append(_payload("source", entry["id"], entry))
    for entry in package.manifest.get("inputs", []):
        package.inputs.append(_payload("input", entry["id"], entry))
    for kind, entry in package.manifest.get("claims", {}).items():
        package.claims[kind] = _payload("claim", kind, entry)


def _cross_field_manifest_errors(package: Package, limits: dict[str, int]) -> list[Event]:
    assert package.manifest is not None
    manifest = package.manifest
    errors: list[Event] = []
    seen_ids: set[tuple[str, str]] = set()
    for class_name, entries in (
        ("artifact", manifest.get("artifacts", [])),
        ("source", manifest.get("sources", [])),
        ("input", manifest.get("inputs", [])),
    ):
        for entry in entries:
            marker = (class_name, entry.get("id"))
            if marker in seen_ids:
                errors.append(Event("pap.package.duplicate-id", "error", f"duplicate {class_name} id {entry.get('id')!r}"))
            seen_ids.add(marker)
    seen_specs: set[tuple[str, str]] = set()
    for spec in manifest.get("checkSpecs", []):
        marker = (spec.get("id"), spec.get("version"))
        if marker in seen_specs:
            errors.append(Event("pap.package.duplicate-id", "error", f"duplicate check specification {marker[0]}"))
        seen_specs.add(marker)
        if isinstance(spec.get("id"), str) and spec.get("version") != spec["id"].rsplit("/", 1)[-1]:
            errors.append(Event("pap.package.schema", "error", "checkVersion does not match checkId suffix"))
    seen_paths: dict[str, str] = {}
    declarations: list[tuple[str, str, Any]] = []
    declarations.extend(("artifacts", entry.get("id"), entry.get("path")) for entry in manifest.get("artifacts", []))
    declarations.extend(("inputs", entry.get("id"), entry.get("path")) for entry in manifest.get("inputs", []))
    declarations.extend(("sources", entry.get("id"), entry.get("path")) for entry in manifest.get("sources", []) if "path" in entry)
    declarations.extend(("claims", kind, entry.get("path")) for kind, entry in manifest.get("claims", {}).items())
    for root, identifier, path in declarations:
        problem = validate_declared_path(path, root, limits)
        if problem:
            errors.append(Event("pap.package.path-invalid", "error", f"{problem}: {path!r}", str(path)))
            continue
        folded = path.casefold()
        if folded in seen_paths:
            errors.append(Event("pap.package.path-duplicate", "error", f"duplicate/case-colliding path {path!r}", path))
        seen_paths[folded] = path
    return errors


def _parse_claim(package: Package, payload: Payload, validator: SchemaValidator) -> None:
    if payload.computed is None:
        return
    if payload.computed != payload.declared:
        payload.parse_state = "digest-mismatch"
        return
    if payload.fd is None:
        return
    try:
        raw = _read_capped(payload.fd, DEFAULT_LIMITS["fileBytes"])
        value = parse_json(raw)
    except (OSError, OverflowError, JsonError) as exc:
        payload.parse_state = "invalid"
        package.claim_invalid.add(payload.identifier)
        package.events.append(Event("pap.package.claim-invalid", "error", f"claim JSON cannot be parsed: {exc}", payload.path or payload.identifier))
        return
    if isinstance(value, dict) and isinstance(value.get("papClaimsVersion"), str) and value["papClaimsVersion"] != "0.1":
        payload.parse_state = "unsupported"
        package.claim_unsupported.add(payload.identifier)
        package.events.append(Event("pap.claim.unsupported-version", "warning", "claim version is unsupported", payload.path or payload.identifier))
        return
    errors = validator.validate(CLAIM_SCHEMAS[payload.identifier], value)
    if errors:
        payload.parse_state = "invalid"
        package.claim_invalid.add(payload.identifier)
        package.events.append(Event("pap.package.claim-invalid", "error", errors[0].render(), payload.path or payload.identifier))
        return
    if payload.identifier == "provenance" and package.manifest is not None:
        source_ids = {entry.get("id") for entry in package.manifest.get("sources", [])}
        unknown = [binding["sourceId"] for binding in value["bindings"] if binding["sourceId"] not in source_ids]
        if unknown:
            payload.parse_state = "invalid"
            package.claim_invalid.add(payload.identifier)
            package.events.append(Event("pap.package.claim-invalid", "error", f"binding names undeclared source {unknown[0]!r}", payload.path or payload.identifier))
            return
    if payload.identifier == "producerReport":
        mismatch = next(
            (claim for claim in value["claims"] if claim["checkVersion"] != claim["checkId"].rsplit("/", 1)[-1]),
            None,
        )
        if mismatch is not None:
            payload.parse_state = "invalid"
            package.claim_invalid.add(payload.identifier)
            package.events.append(Event("pap.package.claim-invalid", "error", "producer checkVersion does not match checkId", payload.path or payload.identifier))
            return
    payload.parsed = value
    payload.parse_state = "valid"


def _scan_undeclared(package: Package) -> None:
    declared = {p.path for p in [*package.artifacts, *package.sources, *package.inputs, *package.claims.values()] if p.path}
    declared.add("assurance-package.json")
    stack: list[tuple[Path, str, int]] = [(package.root, "", 0)]
    visited = 0
    try:
        while stack:
            directory, prefix, depth = stack.pop()
            if depth > SCAN_DEPTH_BUDGET:
                raise OverflowError("undeclared scan depth budget reached")
            with os.scandir(directory) as entries:
                for entry in entries:
                    visited += 1
                    if visited > SCAN_ENTRY_BUDGET:
                        raise OverflowError("undeclared scan entry budget reached")
                    relative = prefix + entry.name
                    if entry.is_dir(follow_symlinks=False):
                        stack.append((Path(entry.path), relative + "/", depth + 1))
                        continue
                    if relative not in declared:
                        package.events.append(Event("pap.package.undeclared-file", "warning", "undeclared directory entry was not read", relative))
                    if entry.name == "assurance-package.json" and relative != "assurance-package.json":
                        package.manifest_valid = False
                        package.events.append(Event("pap.package.schema", "error", "nested package manifest is forbidden", relative))
    except (OSError, OverflowError) as exc:
        package.scan_complete = False
        package.events.append(Event("pap.package.undeclared-scan-incomplete", "warning", str(exc), "package"))


def load_package(root: Path, lowered_limits: dict[str, int] | None = None) -> Package:
    limits = dict(DEFAULT_LIMITS)
    if lowered_limits:
        limits.update(lowered_limits)
    resolved = root.resolve(strict=True)
    root_fd = os.open(resolved, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    package = Package(resolved, root_fd, effective_limits=dict(lowered_limits or {}))
    validator = SchemaValidator()
    try:
        manifest_fd = _open_at_root(root_fd, "assurance-package.json")
        try:
            raw = _read_capped(manifest_fd, limits["manifestBytes"])
        finally:
            os.close(manifest_fd)
        package.manifest_bytes = raw
        value = parse_json(raw)
        package.manifest_parseable = True
        if not isinstance(value, dict):
            raise JsonError("manifest root is not an object")
        package.manifest = value
        package.package_identity = h("pap.package.v1", jcs(value))
        schema_errors = validator.validate("urn:pap:0.1:assurance-package", value)
        for error in schema_errors:
            code = "pap.package.unknown-field" if "unknown member" in error.message else "pap.package.schema"
            package.events.append(Event(code, "error", error.render()))
        cross_errors = _cross_field_manifest_errors(package, limits) if not schema_errors else []
        package.events.extend(cross_errors)
        package.manifest_valid = not schema_errors and not cross_errors
    except (OSError, JsonError, OverflowError) as exc:
        code = "pap.package.limit-exceeded" if isinstance(exc, OverflowError) else "pap.package.manifest-json"
        if isinstance(exc, OSError):
            code = "pap.package.io"
        package.events.append(Event(code, "error", f"manifest cannot be loaded: {exc}"))
        if isinstance(exc, OverflowError):
            package.limit_hit = True
        package.manifest_valid = False
        return package

    if not package.manifest_valid:
        return package
    _build_manifest_payloads(package)
    payloads = [*package.artifacts, *package.sources, *package.inputs, *package.claims.values()]
    if len(payloads) > limits["payloadFiles"] or len(package.claims) > limits["claimsFiles"]:
        package.limit_hit = True
        package.events.append(Event("pap.package.limit-exceeded", "error", "payload declaration count exceeds limit"))
        return package

    total_bytes = 0
    # RFC §4.3.4 read order: artifacts, sources, inputs, claims; manifest order within each.
    for payload in package.artifacts:
        if not _open_payload(package, payload, limits):
            continue
        assert payload.fd is not None
        if total_bytes + payload.size > limits["totalPayloadBytes"]:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            package.events.append(Event(payload.error, "error", "total payload byte limit exceeded", payload.path or payload.identifier))
            payload.close()
            continue
        try:
            payload.computed, payload.size = _hash_fd(payload.fd, "pap.artifact.v1", limits["fileBytes"])
            total_bytes += payload.size
        except OverflowError:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
        finally:
            payload.close()

    for payload in package.sources:
        if payload.path is None:
            continue
        if not _open_payload(package, payload, limits):
            continue
        assert payload.fd is not None
        if total_bytes + payload.size > limits["totalPayloadBytes"]:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            payload.close()
            continue
        try:
            payload.computed, payload.size = _hash_fd(payload.fd, "pap.source.raw.v1", limits["fileBytes"])
            total_bytes += payload.size
        except OverflowError:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            payload.close()

    for payload in package.inputs:
        if not _open_payload(package, payload, limits):
            continue
        assert payload.fd is not None
        if total_bytes + payload.size > limits["totalPayloadBytes"]:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            payload.close()
            continue
        try:
            payload.size, payload.normalized_size, payload.binary_fallback = _analyze_input(
                payload.fd, payload.normalization or "none", limits["fileBytes"]
            )
            payload.computed = _hash_normalized_record(payload)
            total_bytes += payload.size
        except OverflowError:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            payload.close()

    readable_inputs = [p for p in package.inputs if p.fd is not None and p.computed is not None]
    if len(readable_inputs) == len(package.inputs) and package.inputs:
        set_hasher = new_domain_hasher("pap.input.set.v1")
        for payload in sorted(readable_inputs, key=lambda item: (item.path or "").encode("utf-8")):
            assert payload.path is not None and payload.fd is not None
            path_bytes = payload.path.encode("utf-8")
            set_hasher.update(frame_record_prefix("input", [len(path_bytes), payload.normalized_size], [path_bytes]))
            for chunk in _normalized_chunks(payload.fd, payload.normalization or "none", payload.binary_fallback):
                set_hasher.update(chunk)
        package.normalized_input_digest = encoded_digest(set_hasher)
    for payload in package.inputs:
        payload.close()

    for payload in package.claims.values():
        if not _open_payload(package, payload, limits):
            continue
        assert payload.fd is not None
        if total_bytes + payload.size > limits["totalPayloadBytes"]:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
            payload.close()
            continue
        try:
            payload.computed, payload.size = _hash_fd(payload.fd, "pap.claims.v1", limits["fileBytes"])
            total_bytes += payload.size
            _parse_claim(package, payload, validator)
        except OverflowError:
            payload.error = "pap.package.limit-exceeded"
            package.limit_hit = True
        finally:
            payload.close()

    _scan_undeclared(package)
    return package


def load_policy(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        raw = stream.read(DEFAULT_LIMITS["manifestBytes"] + 1)
    if len(raw) > DEFAULT_LIMITS["manifestBytes"]:
        raise JsonError("policy exceeds read bound")
    value = parse_json(raw)
    errors = SchemaValidator().validate("urn:pap:0.1:trust-policy", value)
    if errors:
        raise JsonError("; ".join(error.render() for error in errors[:8]))
    key_ids = [entry["keyId"] for entry in value["keys"]]
    if len(set(key_ids)) != len(key_ids):
        raise JsonError("duplicate policy keyId")
    known_keys = set(key_ids)
    for signer in value["signers"]:
        if any(key not in known_keys for key in signer["keyIds"]):
            raise JsonError("signer references an unknown keyId")
    signature = value["signature"]
    if signature["mode"] == "required":
        minimum = signature.get("minimumValidSigners", 1)
        if minimum > len(value["signers"]):
            raise JsonError("required signer quorum exceeds configured signers")
    if "limits" in value:
        for name, limit in value["limits"].items():
            if limit > DEFAULT_LIMITS[name]:
                raise JsonError(f"policy raises limit {name}")
    return value
