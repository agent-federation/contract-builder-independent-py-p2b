"""The three PAP v0.1 Phase 2b mechanical checks."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from . import DIGEST_CHECK, QUOTE_CHECK, RELATION_CHECK
from .jsonutil import encoded_digest, new_domain_hasher
from .package import Event, Package, Payload, READ_CHUNK


@dataclass
class CheckResult:
    check_id: str
    version: str
    outcome: str
    subject_digests: dict[str, Any]
    scope: dict[str, Any]
    witnesses: list[dict[str, Any]]
    events: list[Event] = field(default_factory=list)

    def record(self, checker: dict[str, str]) -> dict[str, Any]:
        diagnostics = [event.as_check_diagnostic() for event in self.events]
        diagnostics.sort(key=lambda item: (item["code"], item["severity"], item["message"]))
        return {
            "checkId": self.check_id,
            "checkVersion": self.version,
            "subjectDigests": self.subject_digests,
            "scope": self.scope,
            "checker": dict(checker),
            "outcome": self.outcome,
            "witnesses": self.witnesses,
            "diagnostics": diagnostics,
        }


def _subject(entry: Payload) -> dict[str, str]:
    return {"id": entry.identifier, "digest": entry.declared}


def _claim_subject(entry: Payload) -> dict[str, str]:
    return {"kind": entry.identifier, "digest": entry.declared}


def _digest_witness(entry: Payload) -> dict[str, Any]:
    return {
        "type": "recomputed-digest",
        "subject": {"kind": entry.kind, "id": entry.identifier},
        "algorithm": "sha256",
        "declared": entry.declared,
        "computed": entry.computed,
    }


def _event(code: str, message: str, scope: str, severity: str = "error") -> Event:
    return Event(code, severity, message, scope)


def check_digest_integrity(package: Package, version: str = "1") -> CheckResult:
    if package.package_identity is None or package.manifest is None:
        raise ValueError("digest check requires a computable package identity")
    subject_digests: dict[str, Any] = {
        "package": package.package_identity,
        "artifacts": [_subject(item) for item in package.artifacts],
        "sources": [_subject(item) for item in package.sources],
        "inputs": [_subject(item) for item in package.inputs],
        "claims": [_claim_subject(item) for item in package.claims.values()],
    }
    scope = {
        "artifacts": [item.identifier for item in package.artifacts],
        "sources": [item.identifier for item in package.sources if item.path is not None],
    }
    witnesses: list[dict[str, Any]] = []
    events: list[Event] = []
    failed = False
    missing = False

    for item in package.artifacts:
        if item.computed is not None:
            witnesses.append(_digest_witness(item))
            if item.computed != item.declared or item.size != item.declaration["bytes"]:
                failed = True
                events.append(_event(
                    "pap.integrity.artifact-mismatch",
                    f"artifact {item.identifier!r} digest or byte count differs from its declaration",
                    item.identifier,
                ))
        else:
            missing = True
            if item.error and item.error != "pap.package.limit-exceeded":
                events.append(_event("pap.package.declared-file-missing", f"artifact {item.identifier!r} is unavailable", item.identifier))

    for item in package.sources:
        if item.path is None:
            missing = True
            continue
        if item.computed is not None:
            witnesses.append(_digest_witness(item))
            if item.computed != item.declared:
                failed = True
                events.append(_event(
                    "pap.integrity.source-mismatch",
                    f"source {item.identifier!r} raw digest differs from its declaration",
                    item.identifier,
                ))
        else:
            missing = True
            if item.error and item.error != "pap.package.limit-exceeded":
                events.append(_event("pap.package.declared-file-missing", f"source {item.identifier!r} is unavailable", item.identifier))

    for item in package.inputs:
        if item.computed is not None:
            witnesses.append(_digest_witness(item))
            if item.computed != item.declared:
                failed = True
                events.append(_event(
                    "pap.integrity.input-mismatch",
                    f"input {item.identifier!r} normalized digest differs from its declaration",
                    item.identifier,
                ))
        else:
            missing = True
            if item.error and item.error != "pap.package.limit-exceeded":
                events.append(_event("pap.package.declared-file-missing", f"input {item.identifier!r} is unavailable", item.identifier))

    declared_set = package.manifest.get("build", {}).get("normalizedInputDigest")
    if declared_set is not None and package.inputs:
        if package.normalized_input_digest is None:
            missing = True
        elif package.normalized_input_digest != declared_set:
            failed = True
            events.append(_event(
                "pap.integrity.input-mismatch",
                "build.normalizedInputDigest differs from the recomputed input-set digest",
                "build.normalizedInputDigest",
            ))

    for item in package.claims.values():
        if item.computed is not None:
            witnesses.append(_digest_witness(item))
            if item.computed != item.declared:
                failed = True
                events.append(_event(
                    "pap.integrity.claim-mismatch",
                    f"claim {item.identifier!r} raw digest differs from its declaration",
                    item.identifier,
                ))
        else:
            missing = True
            if item.error and item.error != "pap.package.limit-exceeded":
                events.append(_event("pap.package.declared-file-missing", f"claim {item.identifier!r} is unavailable", item.identifier))

    outcome = "FAIL" if failed else "NOT_EVALUATED" if missing else "PASS"
    if outcome == "NOT_EVALUATED":
        events.append(_event("pap.check.not-evaluated", "one or more digest subjects could not be read", DIGEST_CHECK, "warning"))
    return CheckResult(DIGEST_CHECK, version, outcome, subject_digests, scope, witnesses, events)


def _span_digest(payload: Payload, start: int, end: int) -> str:
    if payload.fd is None:
        raise OSError("source descriptor is unavailable")
    hasher = new_domain_hasher("pap.quote.v1")
    position = start
    while position < end:
        chunk = os.pread(payload.fd, min(READ_CHUNK, end - position), position)
        if not chunk:
            raise OSError("source span could not be read completely")
        hasher.update(chunk)
        position += len(chunk)
    return encoded_digest(hasher)


def check_source_quote(package: Package, version: str = "1") -> CheckResult:
    if package.package_identity is None or package.manifest is None:
        raise ValueError("source-quote check requires a computable package identity")
    claim = package.claim("provenance")
    if claim is None:
        return CheckResult(
            QUOTE_CHECK, version, "NOT_EVALUATED",
            {"package": package.package_identity, "sources": [], "claims": []},
            {"sources": [], "bindings": 0, "evaluated": 0, "unavailable": 0}, [],
            [_event("pap.check.not-evaluated", "claims/provenance.json is absent", QUOTE_CHECK, "warning")],
        )
    base_subjects = {"package": package.package_identity, "claims": [_claim_subject(claim)]}
    if claim.parse_state != "valid":
        reason = "provenance claim is unusable"
        if claim.parse_state == "digest-mismatch":
            reason = "provenance claim digest does not match"
        return CheckResult(
            QUOTE_CHECK, version, "NOT_EVALUATED",
            {**base_subjects, "sources": []},
            {"sources": [], "bindings": 0, "evaluated": 0, "unavailable": 0}, [],
            [_event("pap.check.not-evaluated", reason, QUOTE_CHECK, "warning")],
        )

    bindings = claim.parsed["bindings"]
    sources_by_id = {source.identifier: source for source in package.sources}
    used_ids: list[str] = []
    for binding in bindings:
        if binding["sourceId"] not in used_ids:
            used_ids.append(binding["sourceId"])
    used_sources = [sources_by_id[identifier] for identifier in used_ids]
    subject_digests = {**base_subjects, "sources": [_subject(item) for item in used_sources]}
    scope = {"sources": used_ids, "bindings": len(bindings), "evaluated": 0, "unavailable": 0}
    witnesses: list[dict[str, Any]] = []
    events: list[Event] = []
    failed = False
    seen_ids: set[str] = set()
    seen_tuples: set[tuple[str, str, int, int]] = set()

    for index, binding in enumerate(bindings):
        locator = binding["locator"]
        tuple_key = (binding["entityId"], binding["sourceId"], locator["start"], locator["end"])
        if binding["id"] in seen_ids or tuple_key in seen_tuples:
            failed = True
            events.append(_event(
                "pap.claim.binding-duplicate",
                f"duplicate provenance binding at index {index}: {binding['id']}",
                binding["id"],
            ))
        seen_ids.add(binding["id"])
        seen_tuples.add(tuple_key)

        source = sources_by_id[binding["sourceId"]]
        if source.path is None or source.fd is None or source.computed is None:
            scope["unavailable"] += 1
            events.append(_event(
                "pap.source.unavailable",
                f"embedded source snapshot is unavailable for binding {binding['id']}",
                binding["id"], "warning",
            ))
            continue
        start, end = locator["start"], locator["end"]
        if not (0 <= start <= end <= source.size):
            failed = True
            events.append(_event(
                "pap.check.span-out-of-range",
                f"binding {binding['id']} range [{start},{end}) exceeds source length {source.size}",
                binding["id"],
            ))
            continue
        try:
            extracted = _span_digest(source, start, end)
        except OSError as exc:
            scope["unavailable"] += 1
            events.append(_event("pap.source.unavailable", str(exc), binding["id"], "warning"))
            continue
        scope["evaluated"] += 1
        declared_quote = binding["quote"]["digest"]
        witnesses.append({
            "type": "source-span",
            "sourceId": source.identifier,
            "sourceDigest": source.declared,
            "range": {"start": start, "end": end},
            "quoteDigest": declared_quote,
            "extractedDigest": extracted,
        })
        if extracted != declared_quote:
            failed = True
            events.append(_event(
                "pap.check.quote-mismatch",
                f"binding {binding['id']} quote digest does not match the extracted span",
                binding["id"],
            ))

    if failed:
        outcome = "FAIL"
    elif not bindings or scope["unavailable"]:
        outcome = "NOT_EVALUATED"
        if scope["evaluated"]:
            events.append(_event("pap.check.partial", "only part of the provenance scope was evaluated", QUOTE_CHECK, "warning"))
        elif not scope["unavailable"]:
            events.append(_event("pap.check.not-evaluated", "provenance claim contains no bindings", QUOTE_CHECK, "warning"))
    else:
        outcome = "PASS"
    if outcome == "NOT_EVALUATED" and not any(event.code == "pap.check.not-evaluated" for event in events):
        events.append(_event("pap.check.not-evaluated", "source-quote scope was not completely evaluated", QUOTE_CHECK, "warning"))
    return CheckResult(QUOTE_CHECK, version, outcome, subject_digests, scope, witnesses, events)


def _edge_subject(index: int, edge: dict[str, Any]) -> str:
    return f"edge[{index}]:{edge['relation']}:{edge['from']}->{edge['to']}"


def check_relation_consistency(package: Package, version: str = "1") -> CheckResult:
    if package.package_identity is None or package.manifest is None:
        raise ValueError("relation check requires a computable package identity")
    claim = package.claim("relations")
    if claim is None:
        return CheckResult(
            RELATION_CHECK, version, "NOT_EVALUATED",
            {"package": package.package_identity, "claims": []},
            {"entities": 0, "edges": 0},
            [{"type": "relation-violation-list", "violations": []}],
            [_event("pap.check.not-evaluated", "claims/relations.json is absent", RELATION_CHECK, "warning")],
        )
    subjects = {"package": package.package_identity, "claims": [_claim_subject(claim)]}
    if claim.parse_state != "valid":
        return CheckResult(
            RELATION_CHECK, version, "NOT_EVALUATED", subjects,
            {"entities": 0, "edges": 0},
            [{"type": "relation-violation-list", "violations": []}],
            [_event("pap.check.not-evaluated", "relations claim is unusable", RELATION_CHECK, "warning")],
        )

    entities = claim.parsed["entities"]
    relations = claim.parsed["relations"]
    edges = claim.parsed["edges"]
    violations: list[dict[str, str]] = []

    def violate(code: str, subject: str, detail: str) -> None:
        violations.append({"code": code, "subject": subject, "detail": detail})

    entities_by_id: dict[str, dict[str, Any]] = {}
    for index, entity in enumerate(entities):
        if entity["id"] in entities_by_id:
            violate("pap.claim.duplicate-entity", entity["id"], f"entity id repeats at index {index}")
        else:
            entities_by_id[entity["id"]] = entity

    relations_by_name: dict[str, dict[str, Any]] = {}
    for index, relation in enumerate(relations):
        if relation["name"] in relations_by_name:
            violate("pap.claim.relation-duplicate", relation["name"], f"relation name repeats at index {index}")
        else:
            relations_by_name[relation["name"]] = relation

    for index, edge in enumerate(edges):
        subject = _edge_subject(index, edge)
        relation = relations_by_name.get(edge["relation"])
        if relation is None:
            violate("pap.claim.relation-unknown", subject, f"relation {edge['relation']!r} is not declared")
        from_entity = entities_by_id.get(edge["from"])
        to_entity = entities_by_id.get(edge["to"])
        if from_entity is None:
            violate("pap.claim.edge-unknown-entity", subject, f"from entity {edge['from']!r} is not declared")
        if to_entity is None:
            violate("pap.claim.edge-unknown-entity", subject, f"to entity {edge['to']!r} is not declared")
        if relation is not None:
            if from_entity is not None and from_entity["kind"] != relation["from"]:
                violate(
                    "pap.claim.relation-kind-mismatch", subject,
                    f"from kind {from_entity['kind']!r} does not match declared {relation['from']!r}",
                )
            if to_entity is not None and to_entity["kind"] != relation["to"]:
                violate(
                    "pap.claim.relation-kind-mismatch", subject,
                    f"to kind {to_entity['kind']!r} does not match declared {relation['to']!r}",
                )

    for relation in relations:
        inverse_name = relation.get("inverse")
        if inverse_name is None:
            continue
        inverse = relations_by_name.get(inverse_name)
        if inverse is None:
            violate("pap.claim.inverse-missing", relation["name"], f"inverse {inverse_name!r} is not declared")
            continue
        if inverse.get("inverse") != relation["name"]:
            violate(
                "pap.claim.inverse-not-reciprocal", relation["name"],
                f"inverse {inverse_name!r} does not point back to {relation['name']!r}",
            )
        if inverse["from"] != relation["to"]:
            violate(
                "pap.claim.inverse-kind-mismatch", relation["name"],
                f"inverse from kind {inverse['from']!r} does not equal forward to kind {relation['to']!r}",
            )
        if inverse["to"] != relation["from"]:
            violate(
                "pap.claim.inverse-kind-mismatch", relation["name"],
                f"inverse to kind {inverse['to']!r} does not equal forward from kind {relation['from']!r}",
            )

    edge_tuples = {(edge["relation"], edge["from"], edge["to"]) for edge in edges}
    for index, edge in enumerate(edges):
        relation = relations_by_name.get(edge["relation"])
        if relation is None or "inverse" not in relation:
            continue
        inverse_name = relation["inverse"]
        if inverse_name not in relations_by_name:
            continue
        reciprocal = (inverse_name, edge["to"], edge["from"])
        if reciprocal not in edge_tuples:
            violate(
                "pap.claim.inverse-missing", _edge_subject(index, edge),
                f"reciprocal edge {reciprocal!r} is missing",
            )

    violations.sort(key=lambda item: (item["code"], item["subject"], item["detail"]))
    events = [_event(item["code"], item["detail"], item["subject"]) for item in violations]
    outcome = "FAIL" if violations else "PASS"
    if not entities and not edges:
        outcome = "NOT_EVALUATED"
        events.append(_event("pap.check.not-evaluated", "relation claim has an empty entity/edge scope", RELATION_CHECK, "warning"))
    return CheckResult(
        RELATION_CHECK, version, outcome, subjects,
        {"entities": len(entities), "edges": len(edges)},
        [{"type": "relation-violation-list", "violations": violations}], events,
    )


CHECK_FUNCTIONS = {
    DIGEST_CHECK: check_digest_integrity,
    QUOTE_CHECK: check_source_quote,
    RELATION_CHECK: check_relation_consistency,
}
