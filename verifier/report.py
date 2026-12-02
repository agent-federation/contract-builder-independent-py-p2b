"""Appendix C report assembly, dimensions, coverage, and verdict precedence."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import (
    DIGEST_CHECK,
    PAP_VERSION,
    QUOTE_CHECK,
    RELATION_CHECK,
    REPORT_VERSION,
    VERIFIER_ID,
    VERIFIER_VERSION,
)
from .checks import CHECK_FUNCTIONS, CheckResult
from .identity import checker, own_checker_identity, verification_record_identity
from .jsonutil import Timestamp, h, jcs
from .package import DEFAULT_LIMITS, Event, Package, load_package
from .schema import SchemaValidator

DIMENSION_ORDER = [
    "integrity",
    "integrity.package",
    "integrity.artifacts",
    "sources",
    "sources.integrity",
    "sources.availability",
    "signature",
    "signature.validity",
    "trust",
    "trust.signerIdentity",
    "trust.policyDecision",
    "trust.checkerRecognition",
    "trust.profileRecognition",
    "checks",
    "humanReview",
]
IMPLIED_DIMENSIONS = {
    DIGEST_CHECK: {"integrity", "checks"},
    QUOTE_CHECK: {"sources", "checks"},
    RELATION_CHECK: {"checks"},
}
SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}
EXIT_CODES = {
    "PASS": 0,
    "FAIL": 1,
    "INCOMPLETE": 2,
    "NOT_EVALUATED": 2,
    "UNTRUSTED": 3,
    "UNSUPPORTED": 4,
}


def _policy_required_checks(policy: dict[str, Any] | None) -> set[str]:
    return set(policy.get("requiredChecks", [])) if policy else set()


def _recognition(policy: dict[str, Any] | None, kind: str, package: Package) -> str:
    if policy is None:
        return "NOT_EVALUATED"
    if kind == "checker":
        pins = policy["checkers"]
        if not pins:
            return "NOT_APPLICABLE"
        actual = checker()
        matching = [pin for pin in pins if pin["id"] == actual["id"] and pin["version"] == actual["version"]]
        if not matching:
            return "UNSUPPORTED"
        return "PASS" if any(pin["implementationDigest"] == actual["implementationDigest"] for pin in matching) else "UNTRUSTED"
    declared = package.manifest.get("profile") if package.manifest else None
    pins = policy["profiles"]
    if not pins or not declared:
        return "NOT_APPLICABLE"
    matching = [pin for pin in pins if pin["id"] == declared["id"] and pin["version"] == declared["version"]]
    if not matching:
        return "UNSUPPORTED"
    for pin in matching:
        if "closureDigest" not in pin or pin["closureDigest"] == declared.get("closureDigest"):
            return "PASS"
    return "UNTRUSTED"


def _used_source_ids(package: Package) -> list[str]:
    claim = package.claim("provenance")
    if claim is None or claim.parse_state != "valid":
        return []
    result: list[str] = []
    for binding in claim.parsed["bindings"]:
        if binding["sourceId"] not in result:
            result.append(binding["sourceId"])
    return result


def _dimensions(package: Package, results: list[CheckResult], specs: list[dict[str, Any]], policy: dict[str, Any] | None, policy_state: str) -> dict[str, Any]:
    if not package.manifest_parseable:
        integrity_package = "FAIL"
        artifacts_status = "NOT_EVALUATED"
        source_integrity = "NOT_EVALUATED"
    elif not package.manifest_valid:
        integrity_package = "FAIL"
        artifacts_status = "NOT_EVALUATED"
        source_integrity = "NOT_EVALUATED"
    else:
        nonlimit_errors = [
            item for item in [*package.artifacts, *package.sources, *package.inputs, *package.claims.values()]
            if item.error and item.error != "pap.package.limit-exceeded"
        ]
        input_mismatch = any(item.computed is not None and item.computed != item.declared for item in package.inputs)
        claim_mismatch = any(item.computed is not None and item.computed != item.declared for item in package.claims.values())
        declared_set = package.manifest.get("build", {}).get("normalizedInputDigest") if package.manifest else None
        set_mismatch = bool(package.inputs and declared_set is not None and package.normalized_input_digest != declared_set)
        package_limit = any(item.error == "pap.package.limit-exceeded" for item in package.inputs)
        if nonlimit_errors or input_mismatch or claim_mismatch or set_mismatch or package.claim_invalid:
            integrity_package = "FAIL"
        elif package_limit:
            integrity_package = "NOT_EVALUATED"
        else:
            integrity_package = "PASS"

        artifact_mismatch = any(
            item.computed is not None and (item.computed != item.declared or item.size != item.declaration["bytes"])
            for item in package.artifacts
        )
        artifact_error = any(item.error and item.error != "pap.package.limit-exceeded" for item in package.artifacts)
        artifact_limit = any(item.error == "pap.package.limit-exceeded" for item in package.artifacts)
        artifacts_status = "FAIL" if artifact_mismatch or artifact_error else "NOT_EVALUATED" if artifact_limit else "PASS"

        source_mismatch = any(item.computed is not None and item.computed != item.declared for item in package.sources)
        source_error = any(item.error and item.error != "pap.package.limit-exceeded" for item in package.sources)
        source_limit = any(item.error == "pap.package.limit-exceeded" for item in package.sources)
        used = set(_used_source_ids(package))
        unavailable_used = any(item.identifier in used and (item.path is None or item.computed is None) for item in package.sources)
        embedded = [item for item in package.sources if item.path is not None]
        if source_mismatch or source_error:
            source_integrity = "FAIL"
        elif source_limit:
            source_integrity = "NOT_EVALUATED"
        elif unavailable_used:
            source_integrity = "UNAVAILABLE"
        elif not embedded:
            source_integrity = "NOT_EVALUATED"
        else:
            source_integrity = "PASS"

    quote_required = any(spec["id"] == QUOTE_CHECK and spec["required"] for spec in specs)
    if not quote_required:
        source_availability = "NOT_APPLICABLE"
    else:
        used = set(_used_source_ids(package))
        source_availability = "UNAVAILABLE" if any(
            item.identifier in used and (item.path is None or item.computed is None) for item in package.sources
        ) else "PASS"

    signature_mode = policy["signature"]["mode"] if policy else "disabled"
    signature_validity = "NOT_APPLICABLE"  # Phase 2b: no envelope evaluation; fixtures disable signatures.
    if policy is None:
        signer_identity = "NOT_APPLICABLE"
        policy_decision = "NOT_EVALUATED"
    else:
        signer_identity = "NOT_APPLICABLE"
        policy_decision = "STALE" if policy_state == "STALE" else "NOT_EVALUATED"

    human_required = bool(policy and policy["humanReview"]["required"])
    dimensions = {
        "integrity": {"package": integrity_package, "artifacts": artifacts_status},
        "sources": {"integrity": source_integrity, "availability": source_availability},
        "signature": {"validity": signature_validity},
        "trust": {
            "signerIdentity": signer_identity,
            "policyDecision": policy_decision,
            "checkerRecognition": _recognition(policy, "checker", package),
            "profileRecognition": _recognition(policy, "profile", package),
        },
        "checks": {
            "results": [
                {"checkId": result.check_id, "outcome": result.outcome, "required": spec["required"]}
                for result, spec in zip(results, specs)
            ]
        },
        "humanReview": {"status": "INCOMPLETE" if human_required else "NOT_APPLICABLE"},
        "semanticTruth": "NOT_EVALUATED",
        "legalEnforceability": "NOT_EVALUATED",
    }
    # Avoid an unused local being mistaken for an implemented signature mode decision.
    _ = signature_mode
    return dimensions


def _required_dimensions(specs: list[dict[str, Any]], policy: dict[str, Any] | None) -> list[str]:
    required: set[str] = set(policy.get("requiredDimensions", [])) if policy else set()
    for spec in specs:
        if spec["required"]:
            required.update(IMPLIED_DIMENSIONS.get(spec["id"], {"checks"}))
    if policy and policy["signature"]["mode"] == "required":
        required.update({"signature", "trust"})
    if policy and policy["humanReview"]["required"]:
        required.add("humanReview")
    return [name for name in DIMENSION_ORDER if name in required]


def _status_at(dimensions: dict[str, Any], name: str) -> Any:
    current: Any = dimensions
    for segment in name.split("."):
        if not isinstance(current, dict) or segment not in current:
            return None
        current = current[segment]
    return current


def _dimension_decided(dimensions: dict[str, Any], name: str, specs: list[dict[str, Any]]) -> bool:
    if name == "integrity":
        return all(dimensions["integrity"][key] in {"PASS", "FAIL"} for key in ("package", "artifacts"))
    if name == "sources":
        integrity_decided = dimensions["sources"]["integrity"] in {"PASS", "FAIL"}
        availability_decided = dimensions["sources"]["availability"] in {"PASS", "UNAVAILABLE", "NOT_APPLICABLE"}
        # UNAVAILABLE is explicitly not a decided/evaluated coverage state.
        availability_decided = dimensions["sources"]["availability"] in {"PASS", "NOT_APPLICABLE"}
        return integrity_decided and availability_decided
    if name == "checks":
        required = [result for result, spec in zip(dimensions["checks"]["results"], specs) if spec["required"]]
        return bool(required) and all(result["outcome"] in {"PASS", "FAIL"} for result in required)
    if name == "trust":
        trust = dimensions["trust"]
        return (
            trust["signerIdentity"] in {"TRUSTED", "UNTRUSTED", "NOT_APPLICABLE"}
            and trust["policyDecision"] in {"ACCEPTED", "REJECTED", "STALE"}
            and trust["checkerRecognition"] in {"PASS", "UNTRUSTED", "NOT_APPLICABLE"}
            and trust["profileRecognition"] in {"PASS", "UNTRUSTED", "NOT_APPLICABLE"}
        )
    if name == "signature":
        return dimensions["signature"]["validity"] in {"VALID", "INVALID", "NOT_APPLICABLE"}
    if name == "humanReview":
        return dimensions["humanReview"]["status"] in {"PASS", "NOT_APPLICABLE"}
    status = _status_at(dimensions, name)
    return status in {
        "PASS", "FAIL", "VALID", "INVALID", "TRUSTED", "UNTRUSTED", "ACCEPTED", "REJECTED",
        "STALE", "NOT_APPLICABLE",
    }


def _positive_dimension(dimensions: dict[str, Any], name: str, specs: list[dict[str, Any]]) -> bool:
    if name == "integrity":
        return all(dimensions["integrity"][key] == "PASS" for key in ("package", "artifacts"))
    if name == "sources":
        return dimensions["sources"]["integrity"] == "PASS" and dimensions["sources"]["availability"] in {"PASS", "NOT_APPLICABLE"}
    if name == "checks":
        required = [result for result, spec in zip(dimensions["checks"]["results"], specs) if spec["required"]]
        return bool(required) and all(result["outcome"] == "PASS" for result in required)
    if name == "trust":
        trust = dimensions["trust"]
        return (
            trust["signerIdentity"] in {"TRUSTED", "NOT_APPLICABLE"}
            and trust["policyDecision"] == "ACCEPTED"
            and trust["checkerRecognition"] in {"PASS", "NOT_APPLICABLE"}
            and trust["profileRecognition"] in {"PASS", "NOT_APPLICABLE"}
        )
    if name == "signature":
        return dimensions["signature"]["validity"] in {"VALID", "NOT_APPLICABLE"}
    if name == "humanReview":
        return dimensions["humanReview"]["status"] == "PASS"
    status = _status_at(dimensions, name)
    return status in {"PASS", "VALID", "TRUSTED", "ACCEPTED", "NOT_APPLICABLE"}


def _verdict(
    dimensions: dict[str, Any], specs: list[dict[str, Any]], required_dimensions: list[str],
    full: bool, policy: dict[str, Any] | None, policy_state: str,
) -> str:
    required_results = [result for result, spec in zip(dimensions["checks"]["results"], specs) if spec["required"]]
    if (
        any(result["outcome"] == "FAIL" for result in required_results)
        or dimensions["integrity"]["package"] == "FAIL"
        or dimensions["integrity"]["artifacts"] == "FAIL"
        or dimensions["sources"]["integrity"] == "FAIL"
    ):
        return "FAIL"
    trust = dimensions["trust"]
    if (
        trust["signerIdentity"] == "UNTRUSTED"
        or trust["policyDecision"] == "REJECTED"
        or (policy and "trust.checkerRecognition" in required_dimensions and trust["checkerRecognition"] == "UNTRUSTED")
        or (policy and "trust.profileRecognition" in required_dimensions and trust["profileRecognition"] == "UNTRUSTED")
        or (policy and "trust" in required_dimensions and "UNTRUSTED" in trust.values())
    ):
        return "UNTRUSTED"
    if (
        any(result["outcome"] == "UNSUPPORTED" for result in required_results)
        or (policy and "trust.checkerRecognition" in required_dimensions and trust["checkerRecognition"] == "UNSUPPORTED")
        or (policy and "trust.profileRecognition" in required_dimensions and trust["profileRecognition"] == "UNSUPPORTED")
        or (policy and "trust" in required_dimensions and "UNSUPPORTED" in trust.values())
    ):
        return "UNSUPPORTED"
    if (
        any(result["outcome"] == "NOT_EVALUATED" for result in required_results)
        or not full
        or policy_state == "STALE"
        or any(not _positive_dimension(dimensions, name, specs) for name in required_dimensions)
        or (not required_results and not required_dimensions)
    ):
        return "INCOMPLETE"
    if required_results and not any(result["outcome"] in {"PASS", "FAIL"} for result in required_results):
        return "NOT_EVALUATED"
    return "PASS"


def _sorted_diagnostics(events: list[Event]) -> list[dict[str, str]]:
    unique: dict[tuple[str, str, str, str], Event] = {}
    for event in events:
        key = (event.code, event.severity, event.scope, event.message)
        unique[key] = event
    ordered = sorted(unique.values(), key=lambda event: (SEVERITY_RANK[event.severity], event.code, event.scope, event.message))
    return [event.as_report_diagnostic() for event in ordered]


def _limitations(
    package: Package, specs: list[dict[str, Any]], results: list[CheckResult],
    policy: dict[str, Any] | None, policy_state: str,
) -> list[dict[str, str]]:
    items: dict[tuple[str, str], dict[str, str]] = {}

    def add(code: str, detail: str) -> None:
        items[(code, detail)] = {"code": code, "detail": detail}

    for spec, result in zip(specs, results):
        if not spec["required"]:
            continue
        if result.outcome == "NOT_EVALUATED":
            add("pap.check.not-evaluated", result.check_id)
            if any(event.code == "pap.check.partial" for event in result.events):
                add("pap.check.partial", result.check_id)
        elif result.outcome == "UNSUPPORTED":
            add("pap.check.unsupported", result.check_id)
    if not package.scan_complete:
        add("pap.package.undeclared-scan-incomplete", "undeclared-file scan did not complete")
    if package.limit_hit:
        add("pap.package.limit-exceeded", "a declared payload or check exceeded an effective limit")
    if package.effective_limits:
        add("pap.limit.lowered", "one or more operator limits are below the v0.1 defaults")
    if policy is None:
        add("pap.trust.policy-absent", "no trust policy was supplied")
    elif policy_state == "STALE":
        add("pap.trust.policy-stale", "the supplied policy is outside its validity window")
    if specs and not any(spec["required"] for spec in specs) and not (policy and policy["requiredDimensions"]):
        add("pap.package.empty-check-specs", "the required check set is empty")
    return [items[key] for key in sorted(items)]


def _producer_events(package: Package, results: list[CheckResult]) -> list[Event]:
    claim = package.claim("producerReport")
    if claim is None or claim.parse_state != "valid":
        return []
    outcomes = {result.check_id: result.outcome for result in results}
    events: list[Event] = []
    for producer_claim in claim.parsed["claims"]:
        check_id = producer_claim["checkId"]
        independent = outcomes.get(check_id)
        if independent is not None and producer_claim["claimedOutcome"] != independent:
            events.append(Event(
                "pap.claims.producer-mismatch", "warning",
                f"producer claimed {producer_claim['claimedOutcome']} but independent outcome is {independent}",
                check_id,
            ))
    return events


def build_report(package: Package, policy: dict[str, Any] | None, policy_path: Path | None, policy_state: str, now: Timestamp) -> dict[str, Any]:
    specs: list[dict[str, Any]] = []
    policy_required = _policy_required_checks(policy)
    if package.package_identity is not None:
        for declaration in package.check_specs:
            if not isinstance(declaration, dict) or not isinstance(declaration.get("id"), str):
                continue
            specs.append({
                "id": declaration["id"],
                "version": declaration.get("version", declaration["id"].rsplit("/", 1)[-1]),
                "required": bool(declaration.get("required", True)) or declaration["id"] in policy_required,
            })
        declared_ids = {spec["id"] for spec in specs}
        for check_id in sorted(policy_required - declared_ids):
            specs.append({"id": check_id, "version": check_id.rsplit("/", 1)[-1], "required": True})

    results: list[CheckResult] = []
    records: list[dict[str, Any]] = []
    for spec in specs:
        function = CHECK_FUNCTIONS.get(spec["id"]) if spec["version"] == "1" else None
        if not package.manifest_valid:
            result = CheckResult(
                spec["id"], spec["version"], "NOT_EVALUATED",
                {"package": package.package_identity}, {}, [],
                [Event("pap.check.not-evaluated", "warning", "manifest is not valid", spec["id"])],
            )
        elif function is None:
            result = CheckResult(spec["id"], spec["version"], "UNSUPPORTED", {"package": package.package_identity}, {}, [])
        else:
            result = function(package, spec["version"])
        results.append(result)
        if result.outcome != "UNSUPPORTED":
            records.append(result.record(checker()))

    dimensions = _dimensions(package, results, specs, policy, policy_state)
    required_dimensions = _required_dimensions(specs, policy)
    required_pairs = [(result, spec) for result, spec in zip(results, specs) if spec["required"]]
    passed = sum(result.outcome == "PASS" for result, _ in required_pairs)
    failed = sum(result.outcome == "FAIL" for result, _ in required_pairs)
    unsupported = sum(result.outcome == "UNSUPPORTED" for result, _ in required_pairs)
    not_evaluated = sum(result.outcome == "NOT_EVALUATED" for result, _ in required_pairs)
    dimensions_evaluated = sum(_dimension_decided(dimensions, name, specs) for name in required_dimensions)
    full = (
        bool(required_pairs or required_dimensions)
        and unsupported == 0
        and not_evaluated == 0
        and dimensions_evaluated == len(required_dimensions)
        and package.scan_complete
        and not package.limit_hit
    )
    verdict = _verdict(dimensions, specs, required_dimensions, full, policy, policy_state)

    events = list(package.events)
    for spec, result in zip(specs, results):
        events.extend(result.events)
        if spec["required"] and result.outcome == "FAIL":
            events.append(Event("pap.check.failed", "error", "required check failed", result.check_id))
    events.extend(_producer_events(package, results))
    if policy_state == "STALE":
        events.append(Event("pap.trust.policy-stale", "warning", "policy is outside its validity window", "policy"))

    policy_digest = h("pap.trust-policy.v1", jcs(policy)) if policy is not None else None
    report: dict[str, Any] = {
        "reportVersion": REPORT_VERSION,
        "verifier": {
            "id": VERIFIER_ID,
            "version": VERIFIER_VERSION,
            "implementationDigest": checker()["implementationDigest"],
            "checkerIdentities": [own_checker_identity()],
        },
        "package": {
            "identity": package.package_identity,
            "papVersion": package.manifest.get("papVersion") if package.manifest else None,
            "path": str(package.root),
        },
        "policy": {
            "id": policy.get("id") if policy else None,
            "digest": policy_digest,
            "state": policy_state,
            "path": str(policy_path.resolve()) if policy_path else None,
        },
        "evaluatedAt": now.render(),
        "identities": {
            "packageIdentity": package.package_identity,
            "artifacts": [
                {"id": item.identifier, "declared": item.declared, "computed": item.computed}
                for item in package.artifacts
            ],
            "sources": [
                {"id": item.identifier, "declared": item.declared, "computed": item.computed}
                for item in package.sources
            ],
            "normalizedInputDigest": package.normalized_input_digest,
            "extensionClosureDigest": package.manifest.get("profile", {}).get("closureDigest") if package.manifest else None,
            "checkerIdentity": own_checker_identity(),
            "verificationRecordIdentity": "sha256:" + "0" * 64,
        },
        "dimensions": dimensions,
        "checks": records,
        "coverage": {
            "requiredChecks": [result.check_id for result, _ in required_pairs],
            "checksEvaluated": passed + failed,
            "checksPassed": passed,
            "checksFailed": failed,
            "checksUnsupported": unsupported,
            "checksNotEvaluated": not_evaluated,
            "requiredDimensions": required_dimensions,
            "dimensionsEvaluated": dimensions_evaluated,
            "full": full,
        },
        "limitations": _limitations(package, specs, results, policy, policy_state),
        "verdict": verdict,
        "diagnostics": _sorted_diagnostics(events),
    }
    if package.effective_limits:
        report["effectiveLimits"] = dict(sorted(package.effective_limits.items()))
    if package.claim("producerReport") is not None:
        # RFC §7.6 makes comparison optional.  Omitting that array also avoids the
        # published-schema DISAGREES/DISAGREESREES conflict; see AMBIGUITIES.md.
        report["producerClaims"] = {"present": True, "trusted": False}
    report["identities"]["verificationRecordIdentity"] = verification_record_identity(report)
    SchemaValidator().assert_valid("urn:pap:0.1:verification-report", report)
    return report


def verify(root: Path, policy: dict[str, Any] | None, policy_path: Path | None, policy_state: str, now: Timestamp) -> dict[str, Any]:
    lowered = policy.get("limits", {}) if policy else {}
    with load_package(root, lowered) as package:
        return build_report(package, policy, policy_path, policy_state, now)
