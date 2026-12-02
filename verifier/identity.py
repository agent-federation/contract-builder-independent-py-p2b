"""Verifier-side checker and verification-record identities."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from . import VERIFIER_ID, VERIFIER_VERSION
from .jsonutil import ZERO_DIGEST, checker_identity, deep_copy, extension_closure_digest, h, jcs

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@lru_cache(maxsize=1)
def implementation_digest() -> str:
    """Compute this build's checker closure over its native Python sources."""

    source_root = PROJECT_ROOT / "verifier"
    paths = [PROJECT_ROOT / "pap-verifier", *source_root.glob("*.py")]
    files = []
    for path in paths:
        relative = path.relative_to(PROJECT_ROOT).as_posix()
        files.append((relative, path.read_bytes()))
    return extension_closure_digest(
        kind="checker",
        identifier=VERIFIER_ID,
        version=VERIFIER_VERSION,
        files=files,
        dependencies=(),
    )


@lru_cache(maxsize=1)
def own_checker_identity() -> str:
    return checker_identity(VERIFIER_ID, VERIFIER_VERSION, implementation_digest())


def checker() -> dict[str, str]:
    return {
        "id": VERIFIER_ID,
        "version": VERIFIER_VERSION,
        "implementationDigest": implementation_digest(),
    }


def report_identity_form(report: dict[str, Any]) -> dict[str, Any]:
    """Apply exactly the RFC §5.9 identity-form exclusions."""

    form = deep_copy(report)
    form.pop("evaluatedAt", None)
    form.pop("durationMs", None)
    form.pop("producerClaims", None)
    if isinstance(form.get("package"), dict):
        form["package"].pop("path", None)
    if isinstance(form.get("policy"), dict):
        form["policy"].pop("path", None)
    form["identities"]["verificationRecordIdentity"] = ZERO_DIGEST
    for diagnostic in form.get("diagnostics", []):
        diagnostic.pop("message", None)
    for record in form.get("checks", []):
        for diagnostic in record.get("diagnostics", []):
            diagnostic.pop("message", None)
        for witness in record.get("witnesses", []):
            witness.pop("quoteBase64", None)
    return form


def verification_record_identity(report: dict[str, Any]) -> str:
    return h("pap.report.v1", jcs(report_identity_form(report)))
