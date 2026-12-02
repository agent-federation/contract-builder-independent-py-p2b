"""Main verification orchestration for Phase 2b."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .package import Package
from .canonical import H, jcs, parse_json_strict
from .identity import (CHECKER_ID, CHECKER_VERSION, IMPLEMENTATION_DIGEST,
                       CHECKER_IDENTITY, compute_checker_identity)
from .framing import frame_record

CHECKS = [
    "pap.check.digest-integrity/1",
    "pap.check.source-quote/1",
    "pap.check.relation-consistency/1",
]

IMPLIED_DIMS = {
    "pap.check.digest-integrity/1": ["integrity", "checks"],
    "pap.check.source-quote/1": ["sources", "checks"],
    "pap.check.relation-consistency/1": ["checks"],
}

DIM_ORDER = ["integrity", "integrity.package", "integrity.artifacts", "sources",
             "sources.integrity", "sources.availability", "signature", "signature.validity",
             "trust", "trust.signerIdentity", "trust.policyDecision",
             "trust.checkerRecognition", "trust.profileRecognition", "checks",
             "humanReview"]


def parse_now(s):
    # return datetime
    # handle Z
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s)


def load_trust_policy(path):
    if path is None:
        return None, None
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError:
        raise ValueError("policy io")
    try:
        text = raw.decode("utf-8")
        obj = parse_json_strict(text)
    except Exception:
        raise ValueError("policy invalid")
    if not isinstance(obj, dict):
        raise ValueError("policy invalid")
    # digest
    from .canonical import jcs
    digest = H("pap.trust-policy.v1", jcs(obj).encode("utf-8"))
    return obj, digest


def is_decided_status(dim_name, status):
    # returns whether a status is decided
    not_decided = {"NOT_EVALUATED", "UNKNOWN", "UNAVAILABLE", "INCOMPLETE", "UNSUPPORTED"}
    if status in not_decided:
        return False
    # STALE, UNTRUSTED, INVALID are decided; NOT_APPLICABLE decided where allowed
    return True


class Verifier:
    def __init__(self, root, trust_policy_path=None, now=None):
        self.root = Path(root).resolve()
        self.trust_policy_path = trust_policy_path
        self.now_input = now
        self.now = parse_now(now) if now else datetime.now(timezone.utc)
        self.now_str = now if now else None
        self.pkg = Package(self.root)
        self.policy_obj = None
        self.policy_digest = None
        self.policy_state = "ABSENT"
        self.policy_error = None
        self.report = None

    def run(self):
        self.pkg.load()
        # trust policy
        if self.trust_policy_path:
            try:
                self.policy_obj, self.policy_digest = load_trust_policy(self.trust_policy_path)
                # state
                issued = self.policy_obj.get("issuedAt")
                expires = self.policy_obj.get("expiresAt")
                try:
                    issued_dt = parse_now(issued) if issued else None
                    expires_dt = parse_now(expires) if expires else None
                except Exception:
                    self.policy_error = "policy invalid"
                    self.policy_obj = None
                    self.policy_digest = None
                    self.policy_state = "ABSENT"
                else:
                    if issued_dt and self.now < issued_dt:
                        self.policy_state = "STALE"
                    elif expires_dt and self.now > expires_dt:
                        self.policy_state = "STALE"
                    else:
                        self.policy_state = "FRESH"
            except ValueError:
                self.policy_error = "policy invalid"
                self.policy_obj = None
                self.policy_digest = None
                self.policy_state = "ABSENT"
        else:
            self.policy_state = "ABSENT"

        # if policy invalid -> no report? RFC says no report exit 64. We'll raise
        if self.policy_error:
            raise SystemExitPolicyInvalid()

        # compute check outcomes
        self._compute()
        return self.report

    def _policy_required_checks(self):
        if self.policy_obj:
            return list(self.policy_obj.get("requiredChecks", []))
        return []

    def _policy_required_dims(self):
        if self.policy_obj:
            return list(self.policy_obj.get("requiredDimensions", []))
        return []

    def _required_check_set(self):
        # union of package required checkSpecs and policy requiredChecks, preserve order
        req = []
        seen = set()
        for c in self.pkg.check_specs:
            if isinstance(c, dict):
                cid = c.get("id")
                required = c.get("required", True)
                if required and cid not in seen:
                    req.append(cid)
                    seen.add(cid)
        for cid in self._policy_required_checks():
            if cid not in seen:
                req.append(cid)
                seen.add(cid)
        return req

    def _all_check_specs_to_evaluate(self):
        # declared checkSpecs plus policy-only required checks
        specs = []
        seen = set()
        for c in self.pkg.check_specs:
            if isinstance(c, dict):
                cid = c.get("id")
                if cid in seen:
                    continue
                seen.add(cid)
                specs.append((cid, c.get("version"), c.get("required", True), "package"))
        for cid in self._policy_required_checks():
            if cid in seen:
                continue
            seen.add(cid)
            # version from id suffix
            ver = cid.split("/")[-1]
            specs.append((cid, ver, True, "policy"))
        return specs

    def _integrity_package_status(self):
        if self.pkg.manifest is None:
            return "FAIL"
        if self.pkg.manifest_error:
            return "FAIL"
        if any(d[1] == "error" for d in self.pkg.manifest_diags):
            return "FAIL"
        # limit none
        return "PASS"

    def _integrity_artifacts_status(self):
        if self.pkg.manifest is None:
            return "NOT_EVALUATED"
        if self._integrity_package_status() != "PASS":
            return "NOT_EVALUATED"
        # if no artifacts declared?
        if not self.pkg.artifacts:
            return "NOT_EVALUATED"
        ok = True
        for a in self.pkg.artifacts:
            aid = a.get("id")
            declared = a.get("digest")
            computed = self.pkg.artifact_computed.get(aid)
            declared_bytes = a.get("bytes")
            data = self.pkg.artifact_files.get(aid)
            if computed is None:
                # missing file
                return "NOT_EVALUATED"
            if declared != computed:
                ok = False
            if data is not None and declared_bytes is not None and len(data) != declared_bytes:
                ok = False
        return "PASS" if ok else "FAIL"

    def _sources_integrity_status(self):
        if self.pkg.manifest is None or self._integrity_package_status() != "PASS":
            return "NOT_EVALUATED"
        # if no sources declared
        if not self.pkg.sources:
            return "NOT_EVALUATED"
        # check declared sources
        any_unavailable = False
        fail = False
        for s in self.pkg.sources:
            sid = s.get("id")
            declared = s.get("digest")
            computed = self.pkg.source_computed.get(sid)
            if s.get("path") is None:
                # referenced-only
                any_unavailable = True
                continue
            if computed is None:
                return "NOT_EVALUATED"
            if declared != computed:
                fail = True
        if fail:
            return "FAIL"
        # unavailable only if no computed? handled
        return "PASS"

    def _sources_availability_status(self, required_source_check):
        if not required_source_check:
            return "NOT_APPLICABLE"
        # at least one source used by required check lacking snapshot
        # We'll determine later; default PASS
        return "PASS"

    def _compute(self):
        pkg = self.pkg
        # package identity
        package_identity = pkg.package_identity

        # integrity statuses
        integrity_package = self._integrity_package_status()
        integrity_artifacts = self._integrity_artifacts_status()

        # sources integrity
        sources_integrity = self._sources_integrity_status()

        # determine required source check present
        required_checks = self._required_check_set()
        required_source_check = "pap.check.source-quote/1" in required_checks

        # sources availability: check if any source referenced by source-quote check unavailable
        # We'll compute after parsing provenance; for now check declared sources with path None
        # availability PASS unless a required check uses a source with no snapshot
        sources_availability = "NOT_APPLICABLE"
        if required_source_check:
            sources_availability = "PASS"
            # if any source in manifest has no path
            for s in pkg.sources:
                if s.get("path") is None:
                    sources_availability = "UNAVAILABLE"
            # also if provenance references a source with no snapshot
            prov = pkg.claim_parsed.get("provenance")
            if isinstance(prov, dict):
                src_ids = [s.get("id") for s in pkg.sources]
                for b in prov.get("bindings", []):
                    sid = b.get("sourceId")
                    # find source
                    src = next((s for s in pkg.sources if s.get("id") == sid), None)
                    if src is not None and src.get("path") is None:
                        sources_availability = "UNAVAILABLE"

        # normalized input digest
        normalized_input_digest = pkg.normalized_input_digest
        # compare with build.normalizedInputDigest if declared
        build = pkg.manifest.get("build", {}) if isinstance(pkg.manifest, dict) else {}
        declared_norm = build.get("normalizedInputDigest") if isinstance(build, dict) else None
        if declared_norm is not None and normalized_input_digest is not None and declared_norm != normalized_input_digest:
            # input mismatch -> integrity package FAIL
            if integrity_package == "PASS":
                integrity_package = "FAIL"
            pkg.manifest_diags.append(("pap.integrity.input-mismatch", "error", "package", "normalized input digest mismatch"))

        # claim digest mismatches -> integrity package FAIL
        for kind, info in pkg.claims_declared.items():
            declared = info.get("digest")
            computed = pkg.claim_computed.get(kind)
            if declared is not None and computed is not None and declared != computed:
                if integrity_package == "PASS":
                    integrity_package = "FAIL"
                pkg.manifest_diags.append(("pap.integrity.claim-mismatch", "error", "package", "claim %s mismatch" % kind))

        # artifact bytes mismatch already integrity_artifacts

        # sources integrity fail if any source digest mismatch
        # (already computed) but ensure FAIL not overridden
        source_fail = False
        for s in pkg.sources:
            sid = s.get("id")
            if s.get("path") is None:
                continue
            declared = s.get("digest")
            computed = pkg.source_computed.get(sid)
            if computed is not None and declared != computed:
                source_fail = True
        if source_fail:
            sources_integrity = "FAIL"

        # F04/F71 repair: `integrity.artifacts` and `sources.integrity` are NOT degraded
        # just because `integrity.package` is FAIL. RFC 7.3: artifacts is NOT_EVALUATED
        # only when "no artifact declaration is usable - the manifest failed parsing,
        # schema or cross-field validation, so payloads are not read - or a resource
        # limit stopped reading". A claim-level failure (an input digest blames the
        # claim cross-field rule) leaves the manifest parsed and the payloads readable,
        # so the artifact and source verdicts stand on their own. The reference reports
        # integrity.artifacts = PASS, dims evaluated 3, coverage.full = true on F04.
        # "Manifest unusable" is narrower than "package integrity FAIL": RFC 7.3 ties the
        # degradation to the manifest failing to parse or validate, not to a claim-level
        # defect. _integrity_package_status already reports that case as FAIL above.
        manifest_unusable = pkg.manifest is None or bool(pkg.manifest_error)
        if manifest_unusable:
            if integrity_artifacts != "FAIL":
                integrity_artifacts = "NOT_EVALUATED"
            if sources_integrity not in ("FAIL", "UNAVAILABLE"):
                sources_integrity = "NOT_EVALUATED"

        # signature/trust defaults
        signature_validity = "NOT_APPLICABLE"
        trust_signer = "NOT_APPLICABLE"
        trust_policy_decision = "NOT_EVALUATED"
        trust_checker = "NOT_EVALUATED"
        trust_profile = "NOT_EVALUATED"
        if self.policy_obj is not None:
            # checker recognition
            checkers = self.policy_obj.get("checkers", [])
            allowed = any(c.get("implementationDigest") == IMPLEMENTATION_DIGEST and c.get("id") == CHECKER_ID and c.get("version") == CHECKER_VERSION for c in checkers)
            if checkers == []:
                trust_checker = "NOT_EVALUATED"
            else:
                trust_checker = "PASS" if allowed else "UNSUPPORTED"
            # profile recognition
            profiles = self.policy_obj.get("profiles", [])
            pkg_profile = pkg.profile or {}
            pid = pkg_profile.get("id")
            pver = pkg_profile.get("version")
            pclosure = pkg_profile.get("closureDigest")
            if profiles == []:
                trust_profile = "NOT_EVALUATED"
            else:
                # find matching
                matched = False
                untrusted = False
                for pr in profiles:
                    if pr.get("id") == pid and pr.get("version") == pver:
                        # if closureDigest specified in policy, compare
                        if "closureDigest" in pr:
                            if pr.get("closureDigest") == pclosure:
                                matched = True
                            else:
                                untrusted = True
                        else:
                            matched = True
                if matched:
                    trust_profile = "PASS"
                elif untrusted:
                    trust_profile = "UNTRUSTED"
                else:
                    trust_profile = "UNSUPPORTED"
            # policy decision stale?
            if self.policy_state == "STALE":
                trust_policy_decision = "STALE"
            else:
                trust_policy_decision = "NOT_EVALUATED"
        else:
            trust_policy_decision = "NOT_EVALUATED"

        human_review_status = "NOT_APPLICABLE"

        # Evaluate checks
        check_results = []  # list of (cid, outcome, required, record_or_None)
        records = []  # check records
        # map cid -> outcome
        outcomes = {}
        for cid, ver, required, origin in self._all_check_specs_to_evaluate():
            # determine if unsupported version? check id known
            if cid not in CHECKS:
                outcome = "UNSUPPORTED"
                rec = None
                # no record
            else:
                # version: if ver != "1" -> unsupported? 
                if ver != "1":
                    outcome = "UNSUPPORTED"
                    rec = None
                else:
                    rec, outcome = self._run_check(cid)
            outcomes[cid] = outcome
            check_results.append({"checkId": cid, "outcome": outcome, "required": bool(required)})
            if rec is not None:
                records.append(rec)

        # Reorder records to checkSpecs order + policy-only by checkId
        # records already in evaluation order (package specs then policy). But dedup. Fine.
        # However records list should follow checkSpecs order with policy-only appended by checkId.
        # Rebuild records sorted accordingly.
        ordered_cids = [cr["checkId"] for cr in check_results]
        # map
        rec_map = {r["checkId"]: r for r in records}
        ordered_records = []
        for cid in ordered_cids:
            if cid in rec_map:
                ordered_records.append(rec_map[cid])
        records = ordered_records

        # coverage required checks
        required_checks_list = self._required_check_set()
        # required dimensions
        req_dims = set()
        for cid in required_checks_list:
            for d in IMPLIED_DIMS.get(cid, ["checks"]):
                req_dims.add(d)
        for d in self._policy_required_dims():
            req_dims.add(d)
        # sort by DIM_ORDER
        required_dims_sorted = sorted(req_dims, key=lambda x: DIM_ORDER.index(x) if x in DIM_ORDER else 999)

        # check counters over required set
        checks_passed = 0
        checks_failed = 0
        checks_unsupported = 0
        checks_not_evaluated = 0
        checks_evaluated = 0
        for cid in required_checks_list:
            oc = outcomes.get(cid)
            if oc == "PASS":
                checks_passed += 1
                checks_evaluated += 1
            elif oc == "FAIL":
                checks_failed += 1
                checks_evaluated += 1
            elif oc == "UNSUPPORTED":
                checks_unsupported += 1
            elif oc == "NOT_EVALUATED":
                checks_not_evaluated += 1

        # dimensionsEvaluated
        # map dimension name to status accessor
        dim_status = {
            "integrity": None,  # root decided only if all sub-status decided
        }
        # We'll compute decided for required dims
        # Build status lookup
        def status_of_dim(d):
            if d == "integrity":
                # root decided if package and artifacts decided
                return (integrity_package, integrity_artifacts)
            if d == "integrity.package":
                return integrity_package
            if d == "integrity.artifacts":
                return integrity_artifacts
            if d == "sources":
                return (sources_integrity, sources_availability)
            if d == "sources.integrity":
                return sources_integrity
            if d == "sources.availability":
                return sources_availability
            if d == "signature":
                return signature_validity
            if d == "signature.validity":
                return signature_validity
            if d == "trust":
                return (trust_signer, trust_policy_decision, trust_checker, trust_profile)
            if d == "trust.signerIdentity":
                return trust_signer
            if d == "trust.policyDecision":
                return trust_policy_decision
            if d == "trust.checkerRecognition":
                return trust_checker
            if d == "trust.profileRecognition":
                return trust_profile
            if d == "checks":
                # decided only if every required check has PASS or FAIL
                if all(outcomes.get(cid) in ("PASS", "FAIL") for cid in required_checks_list) and len(required_checks_list) > 0:
                    return "PASS"  # placeholder decided
                return "NOT_EVALUATED"
            if d == "humanReview":
                return human_review_status
            return "NOT_EVALUATED"

        # decided logic per dimension entry
        def is_dim_decided(d):
            if d in ("integrity", "sources", "trust"):
                # root requires all sub-status decided
                if d == "integrity":
                    return is_decided_status(d, integrity_package) and is_decided_status(d, integrity_artifacts)
                if d == "sources":
                    return is_decided_status(d, sources_integrity) and is_decided_status(d, sources_availability)
                if d == "trust":
                    return (is_decided_status(d, trust_signer) and is_decided_status(d, trust_policy_decision)
                            and is_decided_status(d, trust_checker) and is_decided_status(d, trust_profile))
            if d == "checks":
                return all(outcomes.get(cid) in ("PASS", "FAIL") for cid in required_checks_list) and len(required_checks_list) > 0
            st = status_of_dim(d)
            if isinstance(st, tuple):
                return all(is_decided_status(d, x) for x in st)
            return is_decided_status(d, st)

        dims_evaluated = 0
        for d in required_dims_sorted:
            if is_dim_decided(d):
                dims_evaluated += 1

        # undeclared scan
        undeclared_incomplete = pkg.undeclared_scan_incomplete or (not pkg.undeclared_scan_complete)
        # full
        full = True
        if len(required_checks_list) == 0:
            full = False
        if checks_not_evaluated != 0 or checks_unsupported != 0:
            full = False
        if dims_evaluated != len(required_dims_sorted):
            full = False
        if undeclared_incomplete:
            full = False
        # limit none

        # verdict
        verdict = self._verdict(
            required_checks_list, outcomes, integrity_package, integrity_artifacts,
            sources_integrity, signature_validity, trust_signer, trust_policy_decision,
            trust_checker, trust_profile, human_review_status, full, required_dims_sorted,
            dims_evaluated, pkg
        )

        # producer claims
        producer_claims_block = None
        if pkg.has_claim("producerReport") and pkg.claim_parsed.get("producerReport") not in (None, "unsupported"):
            pc = pkg.claim_parsed.get("producerReport")
            comparison = []
            # parse claims list
            for c in pc.get("claims", []):
                cid = c.get("checkId")
                claimed = c.get("claimedOutcome")
                independent = outcomes.get(cid)
                if independent is None:
                    relation = "NOT_COMPARABLE"
                elif independent == claimed:
                    relation = "AGREES"
                else:
                    # if independent not evaluated? UNVERIFIABLE if no independent outcome
                    if independent is None:
                        relation = "UNVERIFIABLE"
                    else:
                        relation = "DISAGREES"
                comparison.append({
                    "checkId": cid,
                    "claimed": claimed,
                    "independentOutcome": independent,
                    "relation": relation,
                })
            producer_claims_block = {
                "present": True,
                "trusted": False,
                "comparison": comparison,
            }
        elif pkg.has_claim("producerReport"):
            producer_claims_block = {"present": True, "trusted": False, "comparison": []}

        # diagnostics list
        diags = []
        for code, sev, scope, msg in pkg.manifest_diags:
            diags.append({"code": code, "severity": sev, "scope": scope, "message": msg})
        # add check failures diagnostics? records have diagnostics. Top-level maybe add pap.check.failed for FAIL checks
        for cid, oc in outcomes.items():
            if oc == "FAIL":
                diags.append({"code": "pap.check.failed", "severity": "error", "scope": cid, "message": "check failed"})
            elif oc == "NOT_EVALUATED":
                diags.append({"code": "pap.check.not-evaluated", "severity": "warning", "scope": cid, "message": "check not evaluated"})
            elif oc == "UNSUPPORTED":
                diags.append({"code": "pap.check.unsupported", "severity": "warning", "scope": cid, "message": "check unsupported"})
        # undeclared scan incomplete
        if undeclared_incomplete:
            diags.append({"code": "pap.package.undeclared-scan-incomplete", "severity": "warning", "scope": "package", "message": "undeclared scan incomplete"})
        # undeclared files warnings
        for uf in pkg.undeclared_files:
            diags.append({"code": "pap.package.undeclared-file", "severity": "warning", "scope": "package", "message": "undeclared file %s" % uf})

        # limitations
        limitations = []
        # non-positive required dimensions / checks
        for cid in required_checks_list:
            oc = outcomes.get(cid)
            if oc != "PASS":
                limitations.append({"code": "pap.check.not-evaluated" if oc == "NOT_EVALUATED" else ("pap.check.unsupported" if oc == "UNSUPPORTED" else "pap.check.failed"), "detail": cid})
        # partial? no
        # source unavailable
        if sources_availability == "UNAVAILABLE":
            limitations.append({"code": "pap.source.unavailable", "detail": "source unavailable"})
        # undeclared scan
        if undeclared_incomplete:
            limitations.append({"code": "pap.package.undeclared-scan-incomplete", "detail": "undeclared scan"})

        # identities artifacts/sources
        identities_artifacts = []
        for a in pkg.artifacts:
            aid = a.get("id")
            identities_artifacts.append({
                "id": aid,
                "declared": a.get("digest"),
                "computed": pkg.artifact_computed.get(aid),
            })
        identities_sources = []
        for s in pkg.sources:
            sid = s.get("id")
            identities_sources.append({
                "id": sid,
                "declared": s.get("digest"),
                "computed": pkg.source_computed.get(sid),
            })

        # check records diagnostics: ensure each record has diagnostics list (already)
        # Add pap.check.failed etc to record diagnostics? We'll leave record diagnostics from check.

        # build report
        now_str = self.now.strftime("%Y-%m-%dT%H:%M:%SZ") if self.now.tzinfo else self.now.isoformat() + "Z"
        # use provided now string? We stored datetime. Reconstruct RFC3339. Better keep original string.
        # We'll store evaluated_at string
        evaluated_at = self._evaluated_at_str()

        report = {
            "reportVersion": "0.1",
            "verifier": {
                "id": CHECKER_ID,
                "version": CHECKER_VERSION,
                "implementationDigest": IMPLEMENTATION_DIGEST,
                "checkerIdentities": [CHECKER_IDENTITY],
            },
            "package": {
                "identity": package_identity,
                "papVersion": self.pkg.pap_version,
                "path": str(self.root),
            },
            "policy": {
                "id": self.policy_obj.get("id") if self.policy_obj else None,
                "digest": self.policy_digest,
                "state": self.policy_state,
                "path": str(Path(self.trust_policy_path).resolve()) if self.trust_policy_path else None,
            },
            "evaluatedAt": evaluated_at,
            "identities": {
                "packageIdentity": package_identity,
                "artifacts": identities_artifacts,
                "sources": identities_sources,
                "normalizedInputDigest": normalized_input_digest,
                "extensionClosureDigest": (pkg.manifest.get("profile", {}).get("closureDigest") if isinstance(pkg.manifest, dict) else None),
                "checkerIdentity": CHECKER_IDENTITY,
                "verificationRecordIdentity": "sha256:" + "0"*64,
            },
            "dimensions": {
                "integrity": {
                    "package": integrity_package,
                    "artifacts": integrity_artifacts,
                },
                "sources": {
                    "integrity": sources_integrity,
                    "availability": sources_availability,
                },
                "signature": {
                    "validity": signature_validity,
                },
                "trust": {
                    "signerIdentity": trust_signer,
                    "policyDecision": trust_policy_decision,
                    "checkerRecognition": trust_checker,
                    "profileRecognition": trust_profile,
                },
                "checks": {
                    "results": check_results,
                },
                "humanReview": {
                    "status": human_review_status,
                },
                "semanticTruth": "NOT_EVALUATED",
                "legalEnforceability": "NOT_EVALUATED",
            },
            "checks": records,
            "coverage": {
                "requiredChecks": required_checks_list,
                "checksEvaluated": checks_evaluated,
                "checksPassed": checks_passed,
                "checksFailed": checks_failed,
                "checksUnsupported": checks_unsupported,
                "checksNotEvaluated": checks_not_evaluated,
                "requiredDimensions": required_dims_sorted,
                "dimensionsEvaluated": dims_evaluated,
                "full": full,
            },
            "limitations": limitations,
            "verdict": verdict,
            "diagnostics": diags,
        }
        if producer_claims_block is not None:
            report["producerClaims"] = producer_claims_block

        # compute verificationRecordIdentity
        vri = self._verification_record_identity(report)
        report["identities"]["verificationRecordIdentity"] = vri

        self.report = report

    def _evaluated_at_str(self):
        if self.now_str:
            return self.now_str
        dt = self.now
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def __init_evaluated_at__(self):
        pass

    def _run_check(self, cid):
        if cid == "pap.check.digest-integrity/1":
            return self._check_digest_integrity()
        if cid == "pap.check.source-quote/1":
            return self._check_source_quote()
        if cid == "pap.check.relation-consistency/1":
            return self._check_relation_consistency()
        return None, "UNSUPPORTED"

    def _check_digest_integrity(self):
        pkg = self.pkg
        # subjectDigests
        subjectDigests = {"package": pkg.package_identity}
        # artifacts
        art_list = []
        for a in pkg.artifacts:
            aid = a.get("id")
            art_list.append({"id": aid, "digest": a.get("digest")})
        if art_list:
            subjectDigests["artifacts"] = art_list
        src_list = []
        for s in pkg.sources:
            src_list.append({"id": s.get("id"), "digest": s.get("digest")})
        if src_list:
            subjectDigests["sources"] = src_list
        in_list = []
        for i in pkg.inputs:
            in_list.append({"id": i.get("id"), "digest": i.get("digest")})
        if in_list:
            subjectDigests["inputs"] = in_list
        claim_list = []
        if isinstance(pkg.manifest, dict):
            claims = pkg.manifest.get("claims")
            if isinstance(claims, dict):
                for kind, info in claims.items():
                    if isinstance(info, dict):
                        claim_list.append({"kind": kind, "digest": info.get("digest")})
        if claim_list:
            subjectDigests["claims"] = claim_list

        scope = {
            "artifacts": [a.get("id") for a in pkg.artifacts],
            "sources": [s.get("id") for s in pkg.sources],
        }

        # witnesses
        witnesses = []
        # artifacts
        for a in pkg.artifacts:
            aid = a.get("id")
            declared = a.get("digest")
            computed = pkg.artifact_computed.get(aid)
            # byte count check folded into outcome; witness only digest
            witnesses.append({
                "type": "recomputed-digest",
                "subject": {"kind": "artifact", "id": aid},
                "algorithm": "sha256",
                "declared": declared,
                "computed": computed,
            })
        # sources
        for s in pkg.sources:
            sid = s.get("id")
            declared = s.get("digest")
            computed = pkg.source_computed.get(sid)
            witnesses.append({
                "type": "recomputed-digest",
                "subject": {"kind": "source", "id": sid},
                "algorithm": "sha256",
                "declared": declared,
                "computed": computed,
            })
        # inputs
        for i in pkg.inputs:
            iid = i.get("id")
            path = i.get("path")
            declared = i.get("digest")
            computed = pkg.input_computed.get(iid)
            witnesses.append({
                "type": "recomputed-digest",
                "subject": {"kind": "input", "id": iid},
                "algorithm": "sha256",
                "declared": declared,
                "computed": computed,
            })
        # claims
        if isinstance(pkg.manifest, dict):
            claims = pkg.manifest.get("claims")
            if isinstance(claims, dict):
                for kind, info in claims.items():
                    declared = info.get("digest") if isinstance(info, dict) else None
                    computed = pkg.claim_computed.get(kind)
                    witnesses.append({
                        "type": "recomputed-digest",
                        "subject": {"kind": "claim", "id": kind},
                        "algorithm": "sha256",
                        "declared": declared,
                        "computed": computed,
                    })

        # outcome
        # missing required subject -> NOT_EVALUATED
        missing = False
        mismatch = False
        # artifacts
        for a in pkg.artifacts:
            aid = a.get("id")
            computed = pkg.artifact_computed.get(aid)
            if computed is None:
                missing = True
            else:
                if a.get("digest") != computed:
                    mismatch = True
                data = pkg.artifact_files.get(aid)
                if data is not None and a.get("bytes") is not None and len(data) != a.get("bytes"):
                    mismatch = True
        for s in pkg.sources:
            sid = s.get("id")
            if s.get("path") is None:
                continue
            computed = pkg.source_computed.get(sid)
            if computed is None:
                missing = True
            else:
                if s.get("digest") != computed:
                    mismatch = True
        for i in pkg.inputs:
            iid = i.get("id")
            computed = pkg.input_computed.get(iid)
            if computed is None:
                missing = True
            else:
                if i.get("digest") != computed:
                    mismatch = True
        if isinstance(pkg.manifest, dict):
            claims = pkg.manifest.get("claims")
            if isinstance(claims, dict):
                for kind, info in claims.items():
                    computed = pkg.claim_computed.get(kind)
                    if computed is None:
                        missing = True
                    else:
                        if isinstance(info, dict) and info.get("digest") != computed:
                            mismatch = True

        # normalized input digest comparison
        declared_norm = None
        if isinstance(pkg.manifest, dict):
            build = pkg.manifest.get("build")
            if isinstance(build, dict):
                declared_norm = build.get("normalizedInputDigest")
        if declared_norm is not None and pkg.normalized_input_digest is not None and declared_norm != pkg.normalized_input_digest:
            mismatch = True

        if pkg.manifest is None or pkg.structural_fail():
            outcome = "NOT_EVALUATED"
        elif missing:
            outcome = "NOT_EVALUATED"
        elif mismatch:
            outcome = "FAIL"
        else:
            outcome = "PASS"

        # diagnostics
        diag_list = []
        if outcome == "FAIL":
            diag_list.append({"code": "pap.check.failed", "severity": "error", "message": "digest integrity failed"})
        elif outcome == "NOT_EVALUATED":
            diag_list.append({"code": "pap.check.not-evaluated", "severity": "warning", "message": "digest integrity not evaluated"})

        record = {
            "checkId": "pap.check.digest-integrity/1",
            "checkVersion": "1",
            "subjectDigests": subjectDigests,
            "scope": scope,
            "checker": {"id": CHECKER_ID, "version": CHECKER_VERSION, "implementationDigest": IMPLEMENTATION_DIGEST},
            "outcome": outcome,
            "witnesses": witnesses,
            "diagnostics": diag_list,
        }
        return record, outcome

    def _check_source_quote(self):
        pkg = self.pkg
        # find provenance claim
        prov = pkg.claim_parsed.get("provenance")
        # if claim file absent (not declared)
        claim_declared = pkg.has_claim("provenance")
        # subjectDigests
        subjectDigests = {"package": pkg.package_identity}
        # sources used
        sources_used_ids = []
        if isinstance(prov, dict):
            for b in prov.get("bindings", []):
                sid = b.get("sourceId")
                if sid not in sources_used_ids:
                    sources_used_ids.append(sid)
        # if no parsed claim but declared? try raw parsed? 
        # sources list
        src_list = []
        for sid in sources_used_ids:
            # find declared digest
            src = next((s for s in pkg.sources if s.get("id") == sid), None)
            declared = src.get("digest") if src else None
            src_list.append({"id": sid, "digest": declared})
        if src_list:
            subjectDigests["sources"] = src_list
        # claims limited to provenance
        if claim_declared:
            # declared digest
            info = pkg.claims_declared.get("provenance", {})
            subjectDigests["claims"] = [{"kind": "provenance", "digest": info.get("digest")}]
        # scope
        # bindings count
        bindings_count = 0
        if isinstance(prov, dict):
            bindings_count = len(prov.get("bindings", []))
        # evaluated/unavailable
        evaluated = 0
        unavailable = 0
        # duplicate detection
        duplicate = False
        if isinstance(prov, dict):
            bindings = prov.get("bindings", [])
            ids = [b.get("id") for b in bindings]
            if len(ids) != len(set(ids)):
                duplicate = True
            tuples = [(b.get("entityId"), b.get("sourceId"), (b.get("locator", {}).get("start"), b.get("locator", {}).get("end"))) for b in bindings]
            if len(tuples) != len(set(tuples)):
                duplicate = True

        # if claim absent
        if not claim_declared:
            outcome = "NOT_EVALUATED"
            # scope
            scope = {"bindings": 0, "evaluated": 0, "unavailable": 0, "sources": []}
            # no witnesses
            witnesses = []
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "provenance claim absent"}]
            record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        if pkg.structural_fail() or pkg.manifest is None:
            outcome = "NOT_EVALUATED"
            scope = {"bindings": bindings_count, "evaluated": 0, "unavailable": 0, "sources": sources_used_ids}
            witnesses = []
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "structural failure"}]
            record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome
        # if claim file invalid/unsupported
        if prov is None or (isinstance(prov, tuple) and prov[0] == "unsupported"):
            # unsupported version
            if isinstance(prov, tuple) and prov[0] == "unsupported":
                outcome = "UNSUPPORTED"
            else:
                outcome = "NOT_EVALUATED"
            scope = {"bindings": bindings_count, "evaluated": 0, "unavailable": 0, "sources": sources_used_ids}
            witnesses = []
            diag_list = [{"code": "pap.check.not-evaluated" if outcome == "NOT_EVALUATED" else "pap.check.unsupported", "severity": "warning", "message": "claim unusable"}]
            record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome
        # structural failure -> NOT_EVALUATED
        if self.pkg.structural_fail() or self.pkg.manifest is None:
            outcome = "NOT_EVALUATED"
            scope = {"bindings": bindings_count, "evaluated": 0, "unavailable": 0, "sources": sources_used_ids}
            witnesses = []
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "structural failure"}]
            record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        # digest mismatch of claim file -> integrity fail; check NOT_EVALUATED
        info = pkg.claims_declared.get("provenance", {})
        declared_claim_digest = info.get("digest")
        computed_claim_digest = pkg.claim_computed.get("provenance")
        if declared_claim_digest is not None and computed_claim_digest is not None and declared_claim_digest != computed_claim_digest:
            outcome = "NOT_EVALUATED"
            scope = {"bindings": bindings_count, "evaluated": 0, "unavailable": 0, "sources": sources_used_ids}
            witnesses = []
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "claim digest mismatch"}]
            record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        bindings = prov.get("bindings", [])
        witnesses = []
        # track fail/unavailable
        any_fail = False
        any_unavailable = False
        any_evaluated = False
        for b in bindings:
            sid = b.get("sourceId")
            src = next((s for s in pkg.sources if s.get("id") == sid), None)
            # source availability
            src_bytes = pkg.source_files.get(sid) if sid in pkg.source_files else None
            if src_bytes is None and (src is None or src.get("path") is None):
                # unavailable
                unavailable += 1
                any_unavailable = True
                continue
            if src_bytes is None:
                # missing file
                unavailable += 1
                any_unavailable = True
                continue
            # source available
            start = b.get("locator", {}).get("start", 0)
            end = b.get("locator", {}).get("end", 0)
            src_len = len(src_bytes)
            # range check
            if not (0 <= start <= end <= src_len):
                any_fail = True
                # no span
                diag_list = getattr(self, "_sq_diags", [])
                continue
            # F73 repair: a binding counts as evaluated only when it produces a
            # source-span. RFC 8.5 step 4: a binding whose range fails step 2 emits no
            # span; the 8.2 evidence table asks for one source-span per evaluated
            # binding. The reference reports evaluated: 0 for F73.
            any_evaluated = True
            evaluated += 1
            extracted = src_bytes[start:end]
            quote_digest_declared = b.get("quote", {}).get("digest")
            extracted_digest = H("pap.quote.v1", extracted)
            # compare extracted digest to quote.digest
            quote_mismatch = (quote_digest_declared != extracted_digest)
            if quote_mismatch:
                any_fail = True
            # emit span
            src_digest_val = pkg.source_computed.get(sid)
            if src_digest_val is None:
                src_digest_val = src.get("digest") if src else None
            witnesses.append({
                "type": "source-span",
                "sourceId": sid,
                "sourceDigest": src_digest_val,
                "range": {"start": start, "end": end},
                "quoteDigest": quote_digest_declared,
                "extractedDigest": extracted_digest,
            })
            if quote_mismatch:
                # still emitted? RFC: range valid emits span even if quote mismatch? Step 4 emits one source-span per evaluated binding; quote mismatch step 3 before emit? 
                # §8.5: step 3 extract/hash/compare; step 4 emit span with both digests. So yes emit.
                pass

        # duplicate detection -> fail
        if duplicate:
            any_fail = True

        # determine outcome
        if duplicate:
            outcome = "FAIL"
        elif any_fail:
            outcome = "FAIL"
        elif bindings_count == 0:
            outcome = "PASS"
        elif any_unavailable and not any_evaluated:
            outcome = "NOT_EVALUATED"
        elif any_unavailable and any_evaluated:
            outcome = "NOT_EVALUATED"  # partial
        else:
            outcome = "PASS"

        # diagnostics
        diag_list = []
        if duplicate:
            diag_list.append({"code": "pap.claim.binding-duplicate", "severity": "error", "message": "duplicate binding"})
        # range failures already not specifically; add span-out-of-range if any? We didn't track. Track.
        # We'll recompute range failures quickly
        # (already any_fail may be due range or quote; add generic)
        if outcome == "FAIL":
            diag_list.append({"code": "pap.check.failed", "severity": "error", "message": "source quote failed"})
        elif outcome == "NOT_EVALUATED":
            diag_list.append({"code": "pap.check.partial" if any_unavailable and any_evaluated else "pap.check.not-evaluated", "severity": "warning", "message": "source quote not evaluated"})
        # scope sources list
        scope_sources = sources_used_ids if sources_used_ids else [s.get("id") for s in pkg.sources if s.get("id") in sources_used_ids]
        # Actually scope sources should be sources used; if none, maybe all declared? E.4 used. Use used.
        scope = {
            "sources": sources_used_ids,
            "bindings": bindings_count,
            "evaluated": evaluated,
            "unavailable": unavailable,
        }

        # partial diagnostic
        if any_unavailable and any_evaluated:
            diag_list.append({"code": "pap.check.partial", "severity": "warning", "message": "partial evaluation"})

        record = self._make_source_record(subjectDigests, scope, outcome, witnesses, diag_list)
        return record, outcome

    def _make_source_record(self, subjectDigests, scope, outcome, witnesses, diagnostics):
        return {
            "checkId": "pap.check.source-quote/1",
            "checkVersion": "1",
            "subjectDigests": subjectDigests,
            "scope": scope,
            "checker": {"id": CHECKER_ID, "version": CHECKER_VERSION, "implementationDigest": IMPLEMENTATION_DIGEST},
            "outcome": outcome,
            "witnesses": witnesses,
            "diagnostics": diagnostics,
        }

    def _check_relation_consistency(self):
        pkg = self.pkg
        claim_declared = pkg.has_claim("relations")
        # subjectDigests
        subjectDigests = {"package": pkg.package_identity}
        if claim_declared:
            info = pkg.claims_declared.get("relations", {})
            subjectDigests["claims"] = [{"kind": "relations", "digest": info.get("digest")}]

        # if absent
        if not claim_declared:
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            outcome = "NOT_EVALUATED"
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "relations claim absent"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        rel = pkg.claim_parsed.get("relations")
        if pkg.structural_fail() or pkg.manifest is None:
            outcome = "NOT_EVALUATED"
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "structural failure"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome
        # invalid/unsupported
        if rel is None:
            outcome = "NOT_EVALUATED"
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "relations claim invalid"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome
        if isinstance(rel, tuple) and rel[0] == "unsupported":
            outcome = "UNSUPPORTED"
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            diag_list = [{"code": "pap.check.unsupported", "severity": "warning", "message": "relations claim unsupported"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome
        if self.pkg.structural_fail() or self.pkg.manifest is None:
            outcome = "NOT_EVALUATED"
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "structural failure"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        # claim digest mismatch
        info = pkg.claims_declared.get("relations", {})
        declared_cd = info.get("digest")
        computed_cd = pkg.claim_computed.get("relations")
        if declared_cd is not None and computed_cd is not None and declared_cd != computed_cd:
            outcome = "NOT_EVALUATED"
            scope = {"entities": 0, "edges": 0}
            witnesses = [{"type": "relation-violation-list", "violations": []}]
            diag_list = [{"code": "pap.check.not-evaluated", "severity": "warning", "message": "claim digest mismatch"}]
            record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
            return record, outcome

        entities = rel.get("entities", [])
        relations = rel.get("relations", [])
        edges = rel.get("edges", [])

        # map entity id -> kind
        entity_kind = {}
        entity_ids = []
        for e in entities:
            entity_ids.append(e.get("id"))

        violations = []

        # 1 duplicate entity ids
        seen_entities = set()
        for e in entities:
            eid = e.get("id")
            if eid in seen_entities:
                violations.append({"code": "pap.claim.duplicate-entity", "subject": eid, "detail": "duplicate entity"})
            seen_entities.add(eid)
        entity_kind = {e.get("id"): e.get("kind") for e in entities}

        # 2 duplicate relation names
        seen_rels = set()
        for r in relations:
            name = r.get("name")
            if name in seen_rels:
                violations.append({"code": "pap.claim.relation-duplicate", "subject": name, "detail": "duplicate relation"})
            seen_rels.add(name)

        rel_by_name = {r.get("name"): r for r in relations}

        # 3 relation name uniqueness already
        # 4 edge relation declared
        for ed in edges:
            rname = ed.get("relation")
            if rname not in rel_by_name:
                violations.append({"code": "pap.claim.relation-unknown", "subject": rname, "detail": "unknown relation %s" % rname})

        # 5 endpoints resolve
        for ed in edges:
            frm = ed.get("from")
            to = ed.get("to")
            if frm not in entity_kind:
                violations.append({"code": "pap.claim.edge-unknown-entity", "subject": frm, "detail": "unknown entity %s" % frm})
            if to not in entity_kind:
                violations.append({"code": "pap.claim.edge-unknown-entity", "subject": to, "detail": "unknown entity %s" % to})

        # 6 kind match
        for ed in edges:
            rname = ed.get("relation")
            r = rel_by_name.get(rname)
            if r is None:
                continue
            frm = ed.get("from")
            to = ed.get("to")
            if frm in entity_kind and entity_kind.get(frm) != r.get("from"):
                violations.append({"code": "pap.claim.relation-kind-mismatch", "subject": rname, "detail": "from kind mismatch"})
            if to in entity_kind and entity_kind.get(to) != r.get("to"):
                violations.append({"code": "pap.claim.relation-kind-mismatch", "subject": rname, "detail": "to kind mismatch"})

        # inverse checks
        for r in relations:
            inv = r.get("inverse")
            if inv is None:
                continue
            name = r.get("name")
            if inv not in rel_by_name:
                violations.append({"code": "pap.claim.inverse-missing", "subject": name, "detail": "inverse %s missing" % inv})
                continue
            s = rel_by_name[inv]
            # S.inverse must be exactly R
            if s.get("inverse") != name:
                violations.append({"code": "pap.claim.inverse-not-reciprocal", "subject": name, "detail": "inverse not reciprocal"})
            # kinds reverse
            if not (s.get("from") == r.get("to") and s.get("to") == r.get("from")):
                violations.append({"code": "pap.claim.inverse-kind-mismatch", "subject": name, "detail": "inverse kind mismatch"})

        # reciprocal edges
        edge_set = set((e.get("relation"), e.get("from"), e.get("to")) for e in edges)
        for ed in edges:
            rname = ed.get("relation")
            r = rel_by_name.get(rname)
            if r is None or r.get("inverse") is None:
                continue
            inv = r.get("inverse")
            # reciprocal edge (inv, to, from) must exist
            if (inv, ed.get("to"), ed.get("from")) not in edge_set:
                violations.append({"code": "pap.claim.inverse-missing", "subject": rname, "detail": "missing reciprocal edge"})

        # sort
        violations.sort(key=lambda v: (v["code"], v["subject"], v["detail"]))

        outcome = "PASS" if len(violations) == 0 else "FAIL"

        scope = {"entities": len(entities), "edges": len(edges)}

        witnesses = [{"type": "relation-violation-list", "violations": violations}]

        diag_list = []
        if outcome == "FAIL":
            diag_list.append({"code": "pap.check.failed", "severity": "error", "message": "relation consistency failed"})
        else:
            pass

        record = self._make_relation_record(subjectDigests, scope, outcome, witnesses, diag_list)
        return record, outcome

    def _make_relation_record(self, subjectDigests, scope, outcome, witnesses, diagnostics):
        return {
            "checkId": "pap.check.relation-consistency/1",
            "checkVersion": "1",
            "subjectDigests": subjectDigests,
            "scope": scope,
            "checker": {"id": CHECKER_ID, "version": CHECKER_VERSION, "implementationDigest": IMPLEMENTATION_DIGEST},
            "outcome": outcome,
            "witnesses": witnesses,
            "diagnostics": diagnostics,
        }

    def _verdict(self, required_checks_list, outcomes, integrity_package, integrity_artifacts,
                 sources_integrity, signature_validity, trust_signer, trust_policy_decision,
                 trust_checker, trust_profile, human_review_status, full, required_dims_sorted,
                 dims_evaluated, pkg):
        # Rule 1 FAIL
        if any(outcomes.get(cid) == "FAIL" for cid in required_checks_list):
            return "FAIL"
        if integrity_package == "FAIL" or integrity_artifacts == "FAIL":
            return "FAIL"
        if sources_integrity == "FAIL":
            return "FAIL"
        # signature required? policy mode
        sig_mode = (self.policy_obj.get("signature", {}).get("mode") if self.policy_obj else "disabled") or "disabled"
        if sig_mode == "required" and signature_validity == "INVALID":
            return "FAIL"
        # claim file digest/schema/cross-field -> integrity_package FAIL already
        # Rule 2 UNTRUSTED
        if trust_signer == "UNTRUSTED" or trust_policy_decision == "REJECTED":
            return "UNTRUSTED"
        if trust_checker == "UNTRUSTED" and (self.policy_obj and "trust" in self._policy_required_dims()):
            return "UNTRUSTED"
        if trust_profile == "UNTRUSTED" and (self.policy_obj and "trust" in self._policy_required_dims()):
            return "UNTRUSTED"
        # Rule 3 UNSUPPORTED
        if any(outcomes.get(cid) == "UNSUPPORTED" for cid in required_checks_list):
            return "UNSUPPORTED"
        # required feature/extension none
        if trust_checker == "UNSUPPORTED" and (self.policy_obj and "trust" in self._policy_required_dims()):
            return "UNSUPPORTED"
        if trust_profile == "UNSUPPORTED" and (self.policy_obj and "trust" in self._policy_required_dims()):
            return "UNSUPPORTED"
        # papVersion unsupported none
        # Rule 4 INCOMPLETE
        # required dimension not evaluated/unknown/unavailable/stale/incomplete
        # check required dims statuses
        bad_dim = False
        for d in required_dims_sorted:
            # get status
            if d == "integrity.package":
                st = integrity_package
            elif d == "integrity.artifacts":
                st = integrity_artifacts
            elif d == "integrity":
                st = None
            elif d == "sources.integrity":
                st = sources_integrity
            elif d == "sources.availability":
                st = sources_availability if 'sources_availability' in locals() else None
            elif d == "sources":
                st = None
            elif d == "checks":
                st = None
            else:
                st = None
            # We'll handle root dims separately
        # simpler: use dims_evaluated
        if dims_evaluated != len(required_dims_sorted):
            bad_dim = True
        if any(outcomes.get(cid) == "NOT_EVALUATED" for cid in required_checks_list):
            bad_dim = True
        if sig_mode == "required" and signature_validity == "NOT_EVALUATED":
            bad_dim = True
        # human review required
        if self.policy_obj and self.policy_obj.get("humanReview", {}).get("required"):
            if human_review_status != "PASS":
                bad_dim = True
        if not full:
            bad_dim = True
        # policy stale
        if self.policy_state == "STALE":
            bad_dim = True
        if len(required_checks_list) == 0:
            bad_dim = True
        if bad_dim:
            return "INCOMPLETE"
        # Rule 5 NOT_EVALUATED (degenerate) - if no required check evaluated at all
        if len(required_checks_list) > 0 and all(outcomes.get(cid) not in ("PASS", "FAIL") for cid in required_checks_list):
            return "NOT_EVALUATED"
        # Rule 6 PASS
        if all(outcomes.get(cid) == "PASS" for cid in required_checks_list) and full:
            return "PASS"
        return "INCOMPLETE"

    def _verification_record_identity(self, report):
        # deep copy
        import copy
        form = copy.deepcopy(report)
        # remove excluded fields
        form.pop("evaluatedAt", None)
        form.pop("durationMs", None)
        # package.path
        if isinstance(form.get("package"), dict):
            form["package"].pop("path", None)
        # policy.path
        if isinstance(form.get("policy"), dict):
            form["policy"].pop("path", None)
        # producerClaims whole block
        form.pop("producerClaims", None)
        # diagnostics messages
        for d in form.get("diagnostics", []):
            if isinstance(d, dict):
                d.pop("message", None)
        # checks diagnostics messages and quoteBase64
        for c in form.get("checks", []):
            if isinstance(c, dict):
                for d in c.get("diagnostics", []):
                    if isinstance(d, dict):
                        d.pop("message", None)
                for w in c.get("witnesses", []):
                    if isinstance(w, dict):
                        w.pop("quoteBase64", None)
        # replace verificationRecordIdentity
        if isinstance(form.get("identities"), dict):
            form["identities"]["verificationRecordIdentity"] = "sha256:" + "0"*64
        canon = jcs(form)
        return H("pap.report.v1", canon.encode("utf-8"))


class SystemExitPolicyInvalid(Exception):
    pass
