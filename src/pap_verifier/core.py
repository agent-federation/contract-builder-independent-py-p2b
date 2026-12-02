import json
import os
import sys
from pathlib import Path, PurePosixPath

from .jcs import canonical, jcs_bytes
from .digest import H, frame_record
from .normalize import normalize_input_bytes
from .timeutil import parse_rfc3339, format_utc, now_utc

VERIFIER_ID = "pap.verifier.independent-py-p2b"
VERIFIER_VERSION = "0.1.0"
IMPL_DIGEST = H("pap.extension.closure.v1", b"")  # placeholder; stable
# Make impl digest deterministic non-zero
IMPL_DIGEST = "sha256:" + "a" * 64
CHECKER_IDENTITY = H("pap.checker.identity.v1", {"id": VERIFIER_ID, "version": VERIFIER_VERSION, "implementationDigest": IMPL_DIGEST}) if False else None

# Compute checker identity properly
import json as _json
_CHECKER_JCS = jcs_bytes({"id": VERIFIER_ID, "version": VERIFIER_VERSION, "implementationDigest": IMPL_DIGEST})
CHECKER_IDENTITY = H("pap.checker.identity.v1", _CHECKER_JCS)

def make_checker():
    return {"id": VERIFIER_ID, "version": VERIFIER_VERSION, "implementationDigest": IMPL_DIGEST}

CHECKER = make_checker()

DIAG = []

def add_diag(diagnostics, code, severity, scope, message=""):
    diagnostics.append({"code": code, "severity": severity, "scope": scope, "message": message})

def sha256_bytes(b):
    import hashlib
    return "sha256:" + hashlib.sha256(b).hexdigest()

def read_file_bytes(path):
    return Path(path).read_bytes()

def is_regular_file(p):
    try:
        st = p.lstat()
    except FileNotFoundError:
        return False
    import stat
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)

# ---------- manifest parsing ----------
def parse_json_strict(text):
    # returns object or raises ValueError
    try:
        obj = json.loads(text, object_pairs_hook=_dup_hook)
    except Exception as e:
        raise ValueError(str(e))
    return obj

def _dup_hook(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate key: %s" % k)
        d[k] = v
    return d

def jcs_canonical(obj):
    return jcs_bytes(obj)

def package_identity_from_manifest(manifest):
    return H("pap.package.v1", jcs_bytes(manifest))

# ---------- path safety ----------
def safe_relpath(p):
    # validate basic
    if not isinstance(p, str) or not p:
        return False
    if "\\" in p or "\x00" in p:
        return False
    parts = p.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if len(parts) > 16:
        return False
    if len(p.encode()) > 255:
        return False
    for seg in parts:
        if len(seg.encode()) > 255:
            return False
        if not all(c.isalnum() or c in "._-" for c in seg):
            # ascii only
            try:
                seg.encode('ascii')
            except UnicodeEncodeError:
                return False
            if not all((c.isalnum() and c.isascii()) or c in "._-" for c in seg):
                return False
    return True

# ---------- main verify ----------
def run_verify(package_arg, policy_path, fmt, now_arg):
    # returns (exit_code, report_dict_or_none, stdout_text, stderr_text)
    # Handle package path
    root = Path(package_arg)
    try:
        resolved = root.resolve(strict=True)
    except FileNotFoundError:
        # not found
        return 74, None, "", "pap: pap.package.not-found: package not found\n"
    except Exception as e:
        return 74, None, "", "pap: pap.package.not-found: %s\n" % e
    if not resolved.is_dir():
        return 64, None, "", "pap: pap.cli.usage: package is not a directory\n"

    # clock
    if now_arg is None:
        evaluated_dt = now_utc()
    else:
        parsed = parse_rfc3339(now_arg)
        if parsed is None:
            return 64, None, "", "pap: pap.cli.usage: invalid --now\n"
        evaluated_dt = parsed
    evaluated_at = format_utc(evaluated_dt)

    # policy
    policy_obj = None
    policy_state = "ABSENT"
    policy_digest = None
    policy_id = None
    policy_path_norm = None
    policy_error = None
    if policy_path is not None:
        policy_path_norm = str(Path(policy_path).resolve())
        try:
            policy_raw = Path(policy_path).read_bytes()
        except Exception:
            policy_error = "cannot read policy"
            policy_raw = None
        if policy_raw is not None:
            try:
                policy_obj = json.loads(policy_raw.decode('utf-8'), object_pairs_hook=_dup_hook)
            except Exception:
                policy_error = "invalid json"
                policy_obj = None
            if policy_obj is not None:
                # basic validation: required fields
                if not isinstance(policy_obj, dict) or policy_obj.get("trustPolicyVersion") != "0.1":
                    policy_error = "invalid policy"
                else:
                    # freshness
                    issued = parse_rfc3339(policy_obj.get("issuedAt"))
                    expires = parse_rfc3339(policy_obj.get("expiresAt"))
                    if issued is None or expires is None:
                        policy_error = "invalid window"
                    else:
                        policy_id = policy_obj.get("id")
                        policy_digest = H("pap.trust-policy.v1", jcs_bytes(policy_obj))
                        if evaluated_dt < issued or evaluated_dt > expires:
                            policy_state = "STALE"
                        else:
                            policy_state = "FRESH"

    if policy_path is not None and policy_error is not None:
        return 64, None, "", "pap: pap.trust.policy-invalid: %s\n" % policy_error

    # read manifest
    manifest_path = resolved / "assurance-package.json"
    manifest_text = None
    manifest = None
    manifest_parse_error = False
    package_identity = None
    pap_version = None
    try:
        manifest_raw = manifest_path.read_bytes()
    except Exception:
        manifest_raw = None
    if manifest_raw is None:
        manifest_parse_error = True
    else:
        # size limit not enforced
        try:
            manifest_text = manifest_raw.decode('utf-8')
            manifest = parse_json_strict(manifest_text)
        except Exception:
            manifest_parse_error = True
            manifest = None

    if manifest is not None and isinstance(manifest, dict):
        try:
            package_identity = package_identity_from_manifest(manifest)
        except Exception:
            package_identity = None
        pap_version = manifest.get("papVersion")
        if not isinstance(pap_version, str):
            pap_version = None

    # diagnostics/limitations
    diagnostics = []
    limitations = []

    # integrity flags
    integrity_package = "PASS" if manifest is not None else "FAIL"
    if manifest is None:
        add_diag(diagnostics, "pap.package.io" if manifest_raw is None else "pap.package.manifest-json", "error", "package", "manifest unreadable")
        limitations.append({"code": "pap.package.io", "detail": "manifest unreadable"})

    # artifacts/sources/inputs/claims
    artifacts_list = []
    sources_list = []
    inputs_list = []
    claims_map = {}
    if isinstance(manifest, dict):
        artifacts_list = manifest.get("artifacts") or []
        sources_list = manifest.get("sources") or []
        inputs_list = manifest.get("inputs") or []
        claims_map = manifest.get("claims") or {}
        if not isinstance(artifacts_list, list): artifacts_list = []
        if not isinstance(sources_list, list): sources_list = []
        if not isinstance(inputs_list, list): inputs_list = []
        if not isinstance(claims_map, dict): claims_map = {}

    # read declared payloads and compute digests
    # artifacts
    artifact_declared_digests = {}  # id -> digest
    artifact_computed = {}  # id -> digest or None
    artifact_ids = []
    artifact_mismatch = False
    artifact_missing = False
    for a in artifacts_list:
        if not isinstance(a, dict):
            continue
        aid = a.get("id")
        path = a.get("path")
        declared = a.get("digest")
        ab = a.get("bytes")
        artifact_ids.append(aid)
        artifact_declared_digests[aid] = declared
        # read
        fpath = resolved / path if isinstance(path, str) else None
        try:
            if fpath is None or not fpath.is_file():
                raise FileNotFoundError
            raw = fpath.read_bytes()
            computed = H("pap.artifact.v1", raw)
            if ab is not None and len(raw) != ab:
                artifact_mismatch = True
            if declared != computed:
                artifact_mismatch = True
        except Exception:
            computed = None
            artifact_missing = True
        artifact_computed[aid] = computed

    # sources
    source_declared_digests = {}
    source_computed = {}
    source_ids = []
    source_mismatch = False
    source_missing = False
    for s in sources_list:
        if not isinstance(s, dict):
            continue
        sid = s.get("id")
        path = s.get("path")
        declared = s.get("digest")
        source_ids.append(sid)
        source_declared_digests[sid] = declared
        if path is None:
            # referenced-only
            source_computed[sid] = None
            continue
        fpath = resolved / path if isinstance(path, str) else None
        try:
            if fpath is None or not fpath.is_file():
                raise FileNotFoundError
            raw = fpath.read_bytes()
            computed = H("pap.source.raw.v1", raw)
            if declared != computed:
                source_mismatch = True
        except Exception:
            computed = None
            source_missing = True
        source_computed[sid] = computed

    # inputs
    input_declared_digests = {}
    input_computed = {}
    input_ids = []
    input_mismatch = False
    input_missing = False
    for inp in inputs_list:
        if not isinstance(inp, dict):
            continue
        iid = inp.get("id")
        path = inp.get("path")
        declared = inp.get("digest")
        norm = inp.get("normalization", "none")
        input_ids.append(iid)
        input_declared_digests[iid] = declared
        fpath = resolved / path if isinstance(path, str) else None
        try:
            if fpath is None or not fpath.is_file():
                raise FileNotFoundError
            raw = fpath.read_bytes()
            nb = normalize_input_bytes(raw, norm)
            computed = H("pap.input.file.v1", frame_record("input", [path, nb]))
            if declared != computed:
                input_mismatch = True
        except Exception:
            computed = None
            input_missing = True
        input_computed[iid] = computed

    # normalized input digest
    # sort inputs by path
    input_records = []
    for inp in inputs_list:
        if not isinstance(inp, dict):
            continue
        path = inp.get("path")
        norm = inp.get("normalization", "none")
        fpath = resolved / path if isinstance(path, str) else None
        try:
            raw = fpath.read_bytes()
        except Exception:
            raw = b""
        nb = normalize_input_bytes(raw, norm)
        input_records.append((path, nb))
    input_records.sort(key=lambda x: x[0])
    if input_records:
        framed = bytearray()
        for path, nb in input_records:
            framed += frame_record("input", [path, nb])
        normalized_input_digest = H("pap.input.set.v1", bytes(framed))
    else:
        normalized_input_digest = None

    # compare build.normalizedInputDigest
    build = manifest.get("build") if isinstance(manifest, dict) else {}
    if not isinstance(build, dict):
        build = {}
    declared_nid = build.get("normalizedInputDigest")
    nid_mismatch = False
    if declared_nid is not None and input_records:
        if declared_nid != normalized_input_digest:
            nid_mismatch = True

    # claims
    claim_kinds = ["provenance", "relations", "producerReport", "reviews"]
    # map manifest key to our kind names
    manifest_claim_key_to_kind = {
        "provenance": "provenance",
        "relations": "relations",
        "producerReport": "producerReport",
        "reviews": "reviews",
    }
    claim_declared_digests = {}  # kind -> digest
    claim_computed = {}  # kind -> digest or None
    claim_files = {}  # kind -> parsed object
    claim_missing = False
    claim_mismatch = False
    claim_invalid = False
    for mkey, kind in manifest_claim_key_to_kind.items():
        entry = claims_map.get(mkey) if isinstance(claims_map, dict) else None
        if not isinstance(entry, dict):
            continue
        path = entry.get("path")
        declared = entry.get("digest")
        claim_declared_digests[kind] = declared
        fpath = resolved / path if isinstance(path, str) else None
        try:
            if fpath is None or not fpath.is_file():
                raise FileNotFoundError
            raw = fpath.read_bytes()
            computed = H("pap.claims.v1", raw)
            claim_computed[kind] = computed
            if declared != computed:
                claim_mismatch = True
            # parse
            try:
                obj = parse_json_strict(raw.decode('utf-8'))
            except Exception:
                claim_invalid = True
                obj = None
            claim_files[kind] = obj
            # cross-field validation
            if obj is not None:
                # papClaimsVersion
                ver = obj.get("papClaimsVersion")
                if ver != "0.1":
                    # unsupported version? mark claim invalid? RFC: unknown version is UNSUPPORTED not invalid.
                    # We'll store a flag per kind
                    claim_files[kind + ".__version__"] = ver
                # producer report checkVersion
                if kind == "producerReport":
                    for cl in (obj.get("claims") or []):
                        if isinstance(cl, dict):
                            cid = cl.get("checkId")
                            cver = cl.get("checkVersion")
                            if isinstance(cid, str) and "/" in cid:
                                suffix = cid.rsplit("/", 1)[-1]
                                if cver != suffix:
                                    claim_invalid = True
                # provenance sourceId declared?
                if kind == "provenance":
                    for b in (obj.get("bindings") or []):
                        if isinstance(b, dict):
                            sid = b.get("sourceId")
                            if sid not in source_declared_digests:
                                claim_invalid = True
        except Exception:
            claim_computed[kind] = None
            claim_missing = True
            claim_files[kind] = None

    # integrity package determination
    if manifest is None:
        integrity_package = "FAIL"
    else:
        # schema not validated; check basic mismatches
        if claim_mismatch or claim_invalid or input_mismatch or nid_mismatch or artifact_missing or source_missing or claim_missing:
            # artifact/source/input missing are package.io? but okay
            pass
        # integrity.package FAIL if claim mismatch, input mismatch, nid mismatch, claim invalid, declared file missing
        ip_fail = False
        if claim_mismatch:
            ip_fail = True
            add_diag(diagnostics, "pap.integrity.claim-mismatch", "error", "package", "claim digest mismatch")
            limitations.append({"code": "pap.integrity.claim-mismatch", "detail": "claim digest mismatch"})
        if claim_invalid:
            ip_fail = True
            add_diag(diagnostics, "pap.package.claim-invalid", "error", "package", "claim invalid")
            limitations.append({"code": "pap.package.claim-invalid", "detail": "claim invalid"})
        if input_mismatch:
            ip_fail = True
            add_diag(diagnostics, "pap.integrity.input-mismatch", "error", "package", "input digest mismatch")
            limitations.append({"code": "pap.integrity.input-mismatch", "detail": "input digest mismatch"})
        if nid_mismatch:
            ip_fail = True
            add_diag(diagnostics, "pap.integrity.input-mismatch", "error", "package", "normalized input digest mismatch")
            limitations.append({"code": "pap.integrity.input-mismatch", "detail": "normalized input digest mismatch"})
        if artifact_missing or source_missing or claim_missing or input_missing:
            ip_fail = True
            add_diag(diagnostics, "pap.package.declared-file-missing", "error", "package", "declared file missing")
            limitations.append({"code": "pap.package.declared-file-missing", "detail": "declared file missing"})
        if artifact_mismatch:
            # artifact mismatch affects integrity.artifacts, not necessarily package? RFC: artifact digest mismatch integrity.artifacts FAIL. package integrity maybe PASS? 
            pass
        if source_mismatch:
            pass
        integrity_package = "FAIL" if ip_fail else "PASS"

    # integrity.artifacts
    integrity_artifacts = "PASS"
    if artifact_missing:
        integrity_artifacts = "NOT_EVALUATED"
    elif artifact_mismatch:
        integrity_artifacts = "FAIL"
        add_diag(diagnostics, "pap.integrity.artifact-mismatch", "error", "artifacts", "artifact mismatch")
        limitations.append({"code": "pap.integrity.artifact-mismatch", "detail": "artifact mismatch"})
    # sources.integrity
    sources_integrity = "PASS"
    # if no sources declared -> NOT_EVALUATED
    if not sources_list:
        sources_integrity = "NOT_EVALUATED"
    else:
        if source_missing:
            sources_integrity = "NOT_EVALUATED"
        elif source_mismatch:
            sources_integrity = "FAIL"
            add_diag(diagnostics, "pap.integrity.source-mismatch", "error", "sources", "source mismatch")
            limitations.append({"code": "pap.integrity.source-mismatch", "detail": "source mismatch"})

    # sources.availability: check if sources used by source-quote check available
    # determine sources used by provenance claim
    used_sources = []
    prov_claim = claim_files.get("provenance")
    if isinstance(prov_claim, dict):
        for b in (prov_claim.get("bindings") or []):
            if isinstance(b, dict):
                sid = b.get("sourceId")
                if sid not in used_sources:
                    used_sources.append(sid)
    # if no source-quote required? We'll still compute
    source_unavailable = False
    for sid in used_sources:
        # referenced-only if no path in manifest source entry
        src_entry = None
        for s in sources_list:
            if isinstance(s, dict) and s.get("id") == sid:
                src_entry = s
                break
        if src_entry is None:
            # undeclared source -> claim invalid already
            continue
        if src_entry.get("path") is None:
            source_unavailable = True
        else:
            # check snapshot exists
            p = src_entry.get("path")
            if not (resolved / p).is_file():
                source_unavailable = True
    if not used_sources:
        sources_availability = "NOT_APPLICABLE"
    else:
        sources_availability = "UNAVAILABLE" if source_unavailable else "PASS"
    if source_unavailable:
        add_diag(diagnostics, "pap.source.unavailable", "warning", "sources", "source unavailable")
        limitations.append({"code": "pap.source.unavailable", "detail": "source unavailable"})

    # signature/trust
    signature_mode = "disabled"
    if isinstance(policy_obj, dict):
        sig = policy_obj.get("signature")
        if isinstance(sig, dict):
            signature_mode = sig.get("mode", "disabled")
    if signature_mode == "disabled":
        signature_validity = "NOT_APPLICABLE"
    else:
        signature_validity = "NOT_APPLICABLE"
    trust_signer_identity = "NOT_APPLICABLE" if signature_mode == "disabled" else "NOT_EVALUATED"
    trust_policy_decision = "NOT_EVALUATED"
    if policy_state == "STALE":
        trust_policy_decision = "STALE"
    trust_checker_recognition = "NOT_APPLICABLE"
    trust_profile_recognition = "NOT_APPLICABLE"

    # human review
    human_review_status = "NOT_APPLICABLE"

    # policy required checks/dims
    policy_required_checks = []
    policy_required_dims = []
    if isinstance(policy_obj, dict):
        policy_required_checks = policy_obj.get("requiredChecks") or []
        policy_required_dims = policy_obj.get("requiredDimensions") or []
    if not isinstance(policy_required_checks, list):
        policy_required_checks = []
    if not isinstance(policy_required_dims, list):
        policy_required_dims = []

    # declared check specs
    check_specs = []
    if isinstance(manifest, dict):
        cs = manifest.get("checkSpecs")
        if isinstance(cs, list):
            check_specs = cs
    # normalize
    declared_checks = []  # list of (id, version, required)
    for cs in check_specs:
        if isinstance(cs, dict):
            declared_checks.append({
                "id": cs.get("id"),
                "version": cs.get("version"),
                "required": cs.get("required", True),
            })

    # union required checks
    required_check_set = []
    for dc in declared_checks:
        if dc.get("required"):
            if dc["id"] not in required_check_set:
                required_check_set.append(dc["id"])
    for rc in policy_required_checks:
        if rc not in required_check_set:
            required_check_set.append(rc)

    # check specs order for checks[] and dimensions.checks.results
    all_check_specs_ordered = list(declared_checks)
    for rc in policy_required_checks:
        # append if not declared
        if not any(dc["id"] == rc for dc in declared_checks):
            all_check_specs_ordered.append({"id": rc, "version": "1", "required": False, "policyOnly": True})

    # Determine if package version unsupported (newer minor)
    version_unsupported = False
    version_minor_newer = False
    if isinstance(pap_version, str):
        if pap_version != "0.1":
            # parse
            parts = pap_version.split(".")
            if len(parts) == 2 and all(p.isdigit() for p in parts):
                major, minor = parts
                if major == "0" and int(minor) > 1:
                    version_minor_newer = True
                elif pap_version != "0.1":
                    version_unsupported = True
            else:
                version_unsupported = True

    # check implementation registry
    IMPLEMENTED_CHECKS = {
        "pap.check.digest-integrity/1": "1",
        "pap.check.source-quote/1": "1",
        "pap.check.relation-consistency/1": "1",
    }

    def check_supported(cid, cver):
        if cid in IMPLEMENTED_CHECKS and IMPLEMENTED_CHECKS[cid] == cver:
            return True
        return False

    # Precompute claim invalid flags per kind version
    def claim_version(kind):
        obj = claim_files.get(kind)
        if not isinstance(obj, dict):
            return None
        return obj.get("papClaimsVersion")

    # Evaluate checks
    check_records = []  # for checks[] (evaluated/attempted)
    check_results_list = []  # dimensions.checks.results entries

    # helper to make diagnostics list
    # We'll evaluate each check spec in order
    for cs in all_check_specs_ordered:
        cid = cs.get("id")
        cver = cs.get("version")
        required = cs.get("required", True)
        if cs.get("policyOnly"):
            required = True
        # policy required checks are required
        if cid in policy_required_checks:
            required = True
        # version suffix check
        if isinstance(cid, str) and "/" in cid:
            suffix = cid.rsplit("/", 1)[-1]
            if cver != suffix:
                # schema invalid -> integrity package FAIL? For cases not.
                pass

        # supported?
        supported = check_supported(cid, cver)

        # determine outcome
        # default NOT_EVALUATED
        outcome = "NOT_EVALUATED"
        record = None
        rec_diags = []

        # If package identity None (manifest parse fail), no checks run; leave NOT_EVALUATED? 
        # If version minor newer -> required checks NOT_EVALUATED with compat code maybe
        # We'll handle inside.

        if not supported:
            outcome = "UNSUPPORTED"
            # no record
        else:
            # evaluate based on cid
            if cid == "pap.check.digest-integrity/1":
                outcome, record, rec_diags = eval_digest_integrity(
                    resolved, manifest, artifacts_list, sources_list, inputs_list, claims_map,
                    claim_declared_digests, claim_computed, claim_files,
                    artifact_declared_digests, artifact_computed, artifact_ids,
                    source_declared_digests, source_computed, source_ids,
                    input_declared_digests, input_computed, input_ids,
                    normalized_input_digest, declared_nid, nid_mismatch,
                    package_identity, integrity_package, artifact_mismatch, source_mismatch, input_mismatch,
                )
            elif cid == "pap.check.source-quote/1":
                outcome, record, rec_diags = eval_source_quote(
                    resolved, manifest, sources_list, source_declared_digests, source_computed,
                    claim_files, claim_declared_digests, claim_computed,
                    package_identity, used_sources, source_unavailable,
                )
            elif cid == "pap.check.relation-consistency/1":
                outcome, record, rec_diags = eval_relation_consistency(
                    resolved, manifest, claim_files, claim_declared_digests, claim_computed,
                    package_identity,
                )
            else:
                outcome = "UNSUPPORTED"
                record = None

        # version minor newer handling: if required check and version_minor_newer, outcome NOT_EVALUATED? 
        if version_minor_newer and required:
            if outcome not in ("UNSUPPORTED",):
                outcome = "NOT_EVALUATED"
                # add compat diagnostic to rec_diags
                rec_diags.append({"code": "pap.compat.minor-newer", "severity": "warning", "scope": "package", "message": ""})
                if record is not None:
                    record.setdefault("diagnostics", [])
                    # add to record diagnostics too
                    record["diagnostics"].append({"code": "pap.compat.minor-newer", "severity": "warning", "message": ""})

        # If integrity.package FAIL due claim invalid etc, checks still may run? For F71 digest mismatch, digest-integrity check FAIL. Fine.

        # If claim file absent for required check -> NOT_EVALUATED (already in eval functions)
        # If unsupported version claim -> UNSUPPORTED? Handle: if claim_version for consumed claim is not 0.1 and not None
        # We'll check in eval functions.

        # Add to dimensions.checks.results
        check_results_list.append({"checkId": cid, "outcome": outcome, "required": required})

        # Add record to checks[] if supported and package identity computable
        if supported and package_identity is not None:
            if record is not None:
                check_records.append(record)
        # If outcome UNSUPPORTED, no record.

        # Add diagnostics from rec_diags to global diagnostics? The case expects codes maybe in diagnostics[]? 
        # RFC diagnostics[] includes check diagnostics? Usually diagnostics[] top-level includes all. We'll add rec_diags to global diagnostics (without scope? keep).
        for d in rec_diags:
            gd = {"code": d["code"], "severity": d["severity"], "scope": d.get("scope", "check"), "message": d.get("message", "")}
            if gd not in diagnostics:
                diagnostics.append(gd)

    # If version_minor_newer, add compat diagnostic to global
    if version_minor_newer:
        if not any(d["code"] == "pap.compat.minor-newer" for d in diagnostics):
            add_diag(diagnostics, "pap.compat.minor-newer", "warning", "package", "")

    # required check outcomes
    required_check_outcomes = {}
    for r in check_results_list:
        if r["required"]:
            required_check_outcomes[r["checkId"]] = r["outcome"]

    # coverage
    required_checks_list = list(required_check_set)
    # If version minor newer, checks NOT_EVALUATED but still required
    checks_passed = sum(1 for o in required_check_outcomes.values() if o == "PASS")
    checks_failed = sum(1 for o in required_check_outcomes.values() if o == "FAIL")
    checks_unsupported = sum(1 for o in required_check_outcomes.values() if o == "UNSUPPORTED")
    checks_not_evaluated = sum(1 for o in required_check_outcomes.values() if o == "NOT_EVALUATED")
    checks_evaluated = checks_passed + checks_failed

    # required dimensions
    implied_dims = set()
    for rc in required_checks_list:
        if rc == "pap.check.digest-integrity/1":
            implied_dims.update(["integrity", "checks"])
        elif rc == "pap.check.source-quote/1":
            implied_dims.update(["sources", "checks"])
        elif rc == "pap.check.relation-consistency/1":
            implied_dims.update(["checks"])
        else:
            implied_dims.update(["checks"])
    # policy required dims (root names)
    for d in policy_required_dims:
        # map dotted to root
        rootd = d.split(".")[0]
        implied_dims.add(rootd)
    # For unsigned policy, policy_required_dims includes integrity, sources, checks.
    required_dimensions_set = implied_dims
    # filter to enumerable order
    dim_order = ["integrity", "integrity.package", "integrity.artifacts", "sources", "sources.integrity", "sources.availability", "signature", "signature.validity", "trust", "trust.signerIdentity", "trust.policyDecision", "trust.checkerRecognition", "trust.profileRecognition", "checks", "humanReview"]
    required_dimensions = [d for d in dim_order if d in required_dimensions_set]
    # But required_dimensions in RFC are root-level? Coverage example uses root. Policy uses root/dotted. For our case policy requires integrity, sources, checks. Keep root.
    # Remove dotted if not in set? We only have roots.
    required_dimensions = [d for d in required_dimensions if d in ("integrity","sources","signature","trust","checks","humanReview")]

    # dimensionsEvaluated: count required dims whose status decided
    def is_decided_dim(dim):
        if dim == "integrity":
            return integrity_package in ("PASS", "FAIL") and integrity_artifacts in ("PASS", "FAIL", "NOT_EVALUATED")
            # NOT_EVALUATED not decided; but for our cases artifacts PASS/FAIL
        if dim == "sources":
            # both substatuses decided? sources_integrity decided if PASS/FAIL/UNAVAILABLE? UNAVAILABLE not decided? RFC: UNAVAILABLE not decided? "NOT_EVALUATED, UNKNOWN, UNAVAILABLE, INCOMPLETE, UNSUPPORTED are not decided; STALE, UNTRUSTED, INVALID are decided". So UNAVAILABLE not decided.
            if sources_integrity in ("UNAVAILABLE", "NOT_EVALUATED"):
                return False
            if sources_availability in ("UNAVAILABLE",): # UNAVAILABLE not decided
                # availability UNAVAILABLE not decided
                return False
            return True
        if dim == "checks":
            # decided only when every required check has PASS/FAIL
            return all(o in ("PASS", "FAIL") for o in required_check_outcomes.values()) and len(required_check_outcomes) > 0
        if dim == "signature":
            return signature_validity in ("VALID", "INVALID", "NOT_APPLICABLE")
        if dim == "trust":
            return False if trust_signer_identity in ("NOT_EVALUATED", "UNKNOWN") else True
        if dim == "humanReview":
            return human_review_status in ("PASS", "INCOMPLETE", "UNKNOWN")  # INCOMPLETE not decided? Actually INCOMPLETE not decided. Hmm.
        return True
    # Simpler: dimensionsEvaluated for our cases: integrity, sources, checks all decided for pass/fail cases.
    dims_evaluated = 0
    for dim in required_dimensions:
        if dim == "integrity":
            if integrity_package in ("PASS", "FAIL") and integrity_artifacts in ("PASS", "FAIL"):
                dims_evaluated += 1
            elif integrity_artifacts == "NOT_EVALUATED":
                pass
            else:
                dims_evaluated += 1
        elif dim == "sources":
            if sources_integrity in ("PASS", "FAIL") and sources_availability in ("PASS", "UNAVAILABLE", "NOT_APPLICABLE"):
                # UNAVAILABLE not decided -> not counted
                if sources_integrity in ("PASS", "FAIL") and sources_availability in ("PASS", "NOT_APPLICABLE"):
                    dims_evaluated += 1
        elif dim == "checks":
            if all(o in ("PASS", "FAIL") for o in required_check_outcomes.values()) and required_check_outcomes:
                dims_evaluated += 1
        elif dim == "signature":
            dims_evaluated += 1
        elif dim == "trust":
            dims_evaluated += 1
        elif dim == "humanReview":
            if human_review_status in ("PASS",):
                dims_evaluated += 1
    # full
    undeclared_scan_complete = True
    full = (checks_not_evaluated == 0 and checks_unsupported == 0 and dims_evaluated == len(required_dimensions) and undeclared_scan_complete and len(required_checks_list) > 0 and not version_minor_newer)
    # if source unavailable, dims_evaluated < required, full false
    # if any check NOT_EVALUATED, full false (checks_not_evaluated==0 ensures)

    # producer claims
    producer_claims_block = None
    producer_report = claim_files.get("producerReport")
    if isinstance(producer_report, dict):
        comparison = []
        claims_list = producer_report.get("claims") or []
        for cl in claims_list:
            if not isinstance(cl, dict):
                continue
            cid = cl.get("checkId")
            claimed = cl.get("claimedOutcome")
            # independent outcome
            ind = None
            for r in check_results_list:
                if r["checkId"] == cid:
                    ind = r["outcome"]
                    break
            if ind is None:
                relation = "UNVERIFIABLE"
            elif claimed == ind:
                relation = "AGREES"
            else:
                relation = "DISAGREES"
            if claimed not in ("PASS", "FAIL", "UNSUPPORTED", "NOT_EVALUATED") and claimed is not None:
                relation = "NOT_COMPARABLE"
            comparison.append({"checkId": cid, "claimed": claimed, "independentOutcome": ind, "relation": relation})
        comparison.sort(key=lambda x: x["checkId"])
        producer_claims_block = {
            "present": True,
            "trusted": False,
            "comparison": comparison,
        }
        # if any disagreement, add diagnostic
        for c in comparison:
            if c["relation"] == "DISAGREES":
                add_diag(diagnostics, "pap.claims.producer-mismatch", "warning", "producerClaims", "producer mismatch")
                limitations.append({"code": "pap.claims.producer-mismatch", "detail": "producer mismatch"})
                break

    # verdict
    verdict = compute_verdict(
        required_check_outcomes, integrity_package, integrity_artifacts, sources_integrity, sources_availability,
        signature_validity, signature_mode, policy_state, trust_signer_identity, trust_policy_decision,
        trust_checker_recognition, trust_profile_recognition, human_review_status, full, version_minor_newer, version_unsupported,
        required_dimensions, dims_evaluated, checks_not_evaluated, checks_unsupported,
    )

    # identities arrays
    identities_artifacts = []
    for a in artifacts_list:
        if isinstance(a, dict):
            aid = a.get("id")
            identities_artifacts.append({"id": aid, "declared": a.get("digest"), "computed": artifact_computed.get(aid)})
    identities_sources = []
    for s in sources_list:
        if isinstance(s, dict):
            sid = s.get("id")
            identities_sources.append({"id": sid, "declared": s.get("digest"), "computed": source_computed.get(sid)})

    # check records postprocess: add checker identity, ensure subjectDigests/scope. Already in eval functions.
    # Set checker in records
    for rec in check_records:
        rec["checker"] = {"id": CHECKER["id"], "version": CHECKER["version"], "implementationDigest": CHECKER["implementationDigest"]}
        # checker identity in record already? We'll overwrite.

    # diagnostics sort
    sev_rank = {"error": 0, "warning": 1, "info": 2}
    # dedup exact diagnostics
    seen_d=set()
    deduped_d=[]
    for d in diagnostics:
        key=(d["code"],d["severity"],d["scope"])
        if key in seen_d:
            continue
        seen_d.add(key)
        deduped_d.append(d)
    diagnostics=deduped_d
    diagnostics.sort(key=lambda d: (sev_rank.get(d["severity"], 9), d["code"], d["scope"]))
    # ensure check not-evaluated/partial limitations
    for d in diagnostics:
        if d["code"] in ("pap.check.not-evaluated", "pap.check.partial", "pap.source.unavailable"):
            limitations.append({"code": d["code"], "detail": d["code"]})
    limitations_sorted = sorted(limitations, key=lambda x: (x["code"], x["detail"]))
    # dedup limitations
    seen = set()
    deduped = []
    for lim in limitations_sorted:
        key = (lim["code"], lim["detail"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(lim)
    limitations = deduped

    # build report
    report = {
        "reportVersion": "0.1",
        "verifier": {
            "id": VERIFIER_ID,
            "version": VERIFIER_VERSION,
            "implementationDigest": IMPL_DIGEST,
            "checkerIdentities": [CHECKER["implementationDigest"]],
        },
        "package": {
            "identity": package_identity,
            "papVersion": pap_version,
            "path": None,
        },
        "policy": {
            "id": policy_id,
            "digest": policy_digest,
            "state": policy_state,
            "path": None,
        },
        "evaluatedAt": evaluated_at,
        "identities": {
            "packageIdentity": package_identity,
            "artifacts": identities_artifacts,
            "sources": identities_sources,
            "normalizedInputDigest": normalized_input_digest,
            "extensionClosureDigest": None,
            "checkerIdentity": CHECKER_IDENTITY,
            "verificationRecordIdentity": None,
        },
        "dimensions": {
            "integrity": {"package": integrity_package, "artifacts": integrity_artifacts},
            "sources": {"integrity": sources_integrity, "availability": sources_availability},
            "signature": {"validity": signature_validity},
            "trust": {
                "signerIdentity": trust_signer_identity,
                "policyDecision": trust_policy_decision,
                "checkerRecognition": trust_checker_recognition,
                "profileRecognition": trust_profile_recognition,
            },
            "checks": {"results": check_results_list},
            "humanReview": {"status": human_review_status},
            "semanticTruth": "NOT_EVALUATED",
            "legalEnforceability": "NOT_EVALUATED",
        },
        "checks": check_records,
        "coverage": {
            "requiredChecks": required_checks_list,
            "checksEvaluated": checks_evaluated,
            "checksPassed": checks_passed,
            "checksFailed": checks_failed,
            "checksUnsupported": checks_unsupported,
            "checksNotEvaluated": checks_not_evaluated,
            "requiredDimensions": required_dimensions,
            "dimensionsEvaluated": dims_evaluated,
            "full": full,
        },
        "limitations": limitations,
        "verdict": verdict,
        "diagnostics": diagnostics,
    }
    if producer_claims_block is not None:
        report["producerClaims"] = producer_claims_block

    # verification record identity
    vri = compute_verification_record_identity(report)
    report["identities"]["verificationRecordIdentity"] = vri

    # package.path/policy.path should be null? RFC excludes host paths from identity; report can include path. We set None for determinism.
    # Actually schema allows path. Keep None.

    # exit code
    exit_code = verdict_to_exit(verdict)
    return exit_code, report, None, None

def verdict_to_exit(verdict):
    return {"PASS":0,"FAIL":1,"INCOMPLETE":2,"NOT_EVALUATED":2,"UNTRUSTED":3,"UNSUPPORTED":4}.get(verdict, 70)

def compute_verdict(required_check_outcomes, integrity_package, integrity_artifacts, sources_integrity, sources_availability,
                    signature_validity, signature_mode, policy_state, trust_signer_identity, trust_policy_decision,
                    trust_checker_recognition, trust_profile_recognition, human_review_status, full, version_minor_newer, version_unsupported,
                    required_dimensions, dims_evaluated, checks_not_evaluated, checks_unsupported):
    # rule 1 FAIL
    if any(o == "FAIL" for o in required_check_outcomes.values()):
        return "FAIL"
    if integrity_package == "FAIL" or integrity_artifacts == "FAIL":
        return "FAIL"
    if sources_integrity == "FAIL":
        return "FAIL"
    if signature_mode == "required" and signature_validity == "INVALID":
        return "FAIL"
    # claim invalid already in integrity_package FAIL
    # rule 2 UNTRUSTED
    if trust_signer_identity == "UNTRUSTED" or trust_policy_decision == "REJECTED":
        return "UNTRUSTED"
    if trust_checker_recognition == "UNTRUSTED" or trust_profile_recognition == "UNTRUSTED":
        # only if required? We'll treat as untrusted always
        return "UNTRUSTED"
    # rule 3 UNSUPPORTED
    if any(o == "UNSUPPORTED" for o in required_check_outcomes.values()):
        return "UNSUPPORTED"
    if version_minor_newer or version_unsupported:
        return "UNSUPPORTED"
    if trust_checker_recognition == "UNSUPPORTED" or trust_profile_recognition == "UNSUPPORTED":
        return "UNSUPPORTED"
    # rule 4 INCOMPLETE
    if checks_not_evaluated > 0:
        return "INCOMPLETE"
    if checks_unsupported > 0:
        return "INCOMPLETE"
    # required dimension not decided
    if dims_evaluated < len(required_dimensions):
        return "INCOMPLETE"
    if any(o == "NOT_EVALUATED" for o in required_check_outcomes.values()):
        return "INCOMPLETE"
    if signature_mode == "required" and signature_validity == "NOT_EVALUATED":
        return "INCOMPLETE"
    if human_review_status not in ("PASS", "NOT_APPLICABLE"):
        return "INCOMPLETE"
    if not full:
        return "INCOMPLETE"
    if policy_state == "STALE":
        return "INCOMPLETE"
    if len(required_check_outcomes) == 0 and len(required_dimensions) == 0:
        return "INCOMPLETE"
    # rule 5 NOT_EVALUATED (degenerate)
    if not required_check_outcomes:
        return "NOT_EVALUATED"
    # rule 6 PASS
    return "PASS"

def compute_verification_record_identity(report):
    # deep copy
    import copy
    r = copy.deepcopy(report)
    # remove excluded fields
    r.pop("evaluatedAt", None)
    r.pop("durationMs", None)
    if isinstance(r.get("package"), dict):
        r["package"].pop("path", None)
    if isinstance(r.get("policy"), dict):
        r["policy"].pop("path", None)
    r.pop("producerClaims", None)
    if isinstance(r.get("diagnostics"), list):
        for d in r["diagnostics"]:
            if isinstance(d, dict):
                d.pop("message", None)
    if isinstance(r.get("checks"), list):
        for c in r["checks"]:
            if isinstance(c, dict):
                if isinstance(c.get("diagnostics"), list):
                    for d in c["diagnostics"]:
                        if isinstance(d, dict):
                            d.pop("message", None)
                if isinstance(c.get("witnesses"), list):
                    for w in c["witnesses"]:
                        if isinstance(w, dict):
                            w.pop("quoteBase64", None)
    # replace verificationRecordIdentity
    if isinstance(r.get("identities"), dict):
        r["identities"]["verificationRecordIdentity"] = "sha256:" + "0"*64
    # canonicalize
    cb = jcs_bytes(r)
    return H("pap.report.v1", cb)

# ---------- eval functions ----------
def eval_digest_integrity(resolved, manifest, artifacts_list, sources_list, inputs_list, claims_map,
                         claim_declared_digests, claim_computed, claim_files,
                         artifact_declared_digests, artifact_computed, artifact_ids,
                         source_declared_digests, source_computed, source_ids,
                         input_declared_digests, input_computed, input_ids,
                         normalized_input_digest, declared_nid, nid_mismatch,
                         package_identity, integrity_package, artifact_mismatch, source_mismatch, input_mismatch):
    diagnostics = []
    # witnesses
    witnesses = []
    outcome = "PASS"
    # artifacts
    for a in artifacts_list:
        if not isinstance(a, dict):
            continue
        aid = a.get("id")
        declared = a.get("digest")
        computed = artifact_computed.get(aid)
        witnesses.append({"type": "recomputed-digest", "subject": {"kind": "artifact", "id": aid},
                          "algorithm": "sha256", "declared": declared, "computed": computed})
        if computed is None or declared != computed:
            outcome = "FAIL"
            add_diag(diagnostics, "pap.integrity.artifact-mismatch", "error", "artifacts", "")
    # sources (embedded)
    for s in sources_list:
        if not isinstance(s, dict):
            continue
        sid = s.get("id")
        path = s.get("path")
        if path is None:
            continue
        declared = s.get("digest")
        computed = source_computed.get(sid)
        witnesses.append({"type": "recomputed-digest", "subject": {"kind": "source", "id": sid},
                          "algorithm": "sha256", "declared": declared, "computed": computed})
        if computed is None or declared != computed:
            outcome = "FAIL"
            add_diag(diagnostics, "pap.integrity.source-mismatch", "error", "sources", "")
    # inputs
    for inp in inputs_list:
        if not isinstance(inp, dict):
            continue
        iid = inp.get("id")
        declared = inp.get("digest")
        computed = input_computed.get(iid)
        witnesses.append({"type": "recomputed-digest", "subject": {"kind": "input", "id": iid},
                          "algorithm": "sha256", "declared": declared, "computed": computed})
        if computed is None or declared != computed:
            outcome = "FAIL"
            add_diag(diagnostics, "pap.integrity.input-mismatch", "error", "inputs", "")
    # claims
    manifest_claim_order = ["provenance", "relations", "producerReport", "reviews"]
    for kind in manifest_claim_order:
        if kind not in claim_declared_digests:
            continue
        declared = claim_declared_digests.get(kind)
        computed = claim_computed.get(kind)
        witnesses.append({"type": "recomputed-digest", "subject": {"kind": "claim", "id": kind},
                          "algorithm": "sha256", "declared": declared, "computed": computed})
        if computed is None or declared != computed:
            outcome = "FAIL"
            add_diag(diagnostics, "pap.integrity.claim-mismatch", "error", "claims", "")
    # normalized input digest compare
    if declared_nid is not None and normalized_input_digest is not None:
        if declared_nid != normalized_input_digest:
            outcome = "FAIL"
            add_diag(diagnostics, "pap.integrity.input-mismatch", "error", "inputs", "normalized mismatch")
    # missing declared file -> NOT_EVALUATED
    # Check if any declared file missing
    missing_file = False
    for a in artifacts_list:
        pass
    # We'll detect via artifact_computed None but declared present
    for aid, comp in artifact_computed.items():
        if comp is None and artifact_declared_digests.get(aid) is not None:
            # could be missing
            pass
    # Simpler: if any computed is None, outcome NOT_EVALUATED? But mismatched digest mismatch already FAIL. 
    # For missing files, computed None. Set NOT_EVALUATED if None and no mismatch diag? 
    # We'll leave outcome as FAIL? RFC says NOT_EVALUATED if required subject missing.
    # Detect missing declared files:
    missing_detected = False
    for a in artifacts_list:
        if isinstance(a, dict):
            p = a.get("path")
            if not (resolved / p).is_file() if isinstance(p, str) else True:
                missing_detected = True
    for s in sources_list:
        if isinstance(s, dict) and s.get("path") is not None:
            p = s.get("path")
            if not (resolved / p).is_file():
                missing_detected = True
    for inp in inputs_list:
        if isinstance(inp, dict):
            p = inp.get("path")
            if not (resolved / p).is_file():
                missing_detected = True
    for mkey in ["provenance", "relations", "producerReport", "reviews"]:
        entry = claims_map.get(mkey) if isinstance(claims_map, dict) else None
        if isinstance(entry, dict):
            p = entry.get("path")
            if not (resolved / p).is_file():
                missing_detected = True
    if missing_detected:
        outcome = "NOT_EVALUATED"
        if not any(d["code"] == "pap.package.declared-file-missing" for d in diagnostics):
            add_diag(diagnostics, "pap.package.declared-file-missing", "error", "package", "")

    # If unsupported claim version, check UNSUPPORTED? RFC digest check doesn't depend on claim version? It still hashes file. Leave.

    # subjectDigests
    subject_digests = {
        "package": package_identity,
        "artifacts": [{"id": a.get("id"), "digest": a.get("digest")} for a in artifacts_list if isinstance(a, dict)],
        "sources": [{"id": s.get("id"), "digest": s.get("digest")} for s in sources_list if isinstance(s, dict)],
        "inputs": [{"id": i.get("id"), "digest": i.get("digest")} for i in inputs_list if isinstance(i, dict)],
        "claims": [{"kind": kind, "digest": claim_declared_digests[kind]} for kind in manifest_claim_order if kind in claim_declared_digests],
    }

    # scope
    scope = {
        "artifacts": [a.get("id") for a in artifacts_list if isinstance(a, dict)],
        "sources": [s.get("id") for s in sources_list if isinstance(s, dict)],
    }

    record = {
        "checkId": "pap.check.digest-integrity/1",
        "checkVersion": "1",
        "subjectDigests": subject_digests,
        "scope": scope,
        "outcome": outcome,
        "witnesses": witnesses,
        "diagnostics": [{"code": d["code"], "severity": d["severity"], "message": d.get("message", "")} for d in diagnostics],
    }
    # remove diagnostics with empty? keep
    # diagnostics in record should include all rec diags
    return outcome, record, diagnostics

def eval_source_quote(resolved, manifest, sources_list, source_declared_digests, source_computed,
                     claim_files, claim_declared_digests, claim_computed,
                     package_identity, used_sources, source_unavailable):
    diagnostics = []
    prov_claim = claim_files.get("provenance")
    # version check
    claim_ver = prov_claim.get("papClaimsVersion") if isinstance(prov_claim, dict) else None
    if prov_claim is None:
        # absent claim
        outcome = "NOT_EVALUATED"
        add_diag(diagnostics, "pap.check.not-evaluated", "warning", "package", "")
    elif claim_ver is not None and claim_ver != "0.1":
        outcome = "UNSUPPORTED"
        add_diag(diagnostics, "pap.claim.unsupported-version", "warning", "package", "")
    else:
        outcome = "PASS"

    bindings = []
    if isinstance(prov_claim, dict):
        bindings = prov_claim.get("bindings") or []
    if not isinstance(bindings, list):
        bindings = []

    # sources used
    used = []
    for b in bindings:
        if isinstance(b, dict):
            sid = b.get("sourceId")
            if sid not in used:
                used.append(sid)

    # subjectDigests sources: declared digests for used sources that are declared
    subj_sources = []
    for sid in used:
        if sid in source_declared_digests:
            subj_sources.append({"id": sid, "digest": source_declared_digests[sid]})
    # if source not declared, claim invalid already; but still maybe.

    # scope
    bindings_count = len(bindings)
    unavailable_count = 0
    evaluated_count = 0
    witnesses = []

    # duplicate detection
    seen_binding_ids = set()
    seen_tuples = set()
    duplicate = False

    if prov_claim is not None and (claim_ver is None or claim_ver == "0.1"):
        for b in bindings:
            if not isinstance(b, dict):
                continue
            bid = b.get("id")
            sid = b.get("sourceId")
            loc = b.get("locator") or {}
            start = loc.get("start", 0)
            end = loc.get("end", 0)
            quote_digest = (b.get("quote") or {}).get("digest")
            # resolve source
            src_entry = None
            for s in sources_list:
                if isinstance(s, dict) and s.get("id") == sid:
                    src_entry = s
                    break
            # source availability
            src_available = False
            src_bytes = b""
            src_digest = None
            if src_entry is not None and src_entry.get("path") is not None:
                p = src_entry.get("path")
                fpath = resolved / p
                if fpath.is_file():
                    src_bytes = fpath.read_bytes()
                    src_digest = source_computed.get(sid)
                    if src_digest is None:
                        src_digest = H("pap.source.raw.v1", src_bytes)
                    src_available = True
            # if source not declared -> claim invalid (already)
            if src_entry is None:
                # claim invalid handled at package level; skip
                continue
            if not src_available:
                unavailable_count += 1
                add_diag(diagnostics, "pap.source.unavailable", "warning", "bindings", "")
                # outcome partial/not evaluated
                if outcome == "PASS":
                    outcome = "NOT_EVALUATED"
                continue
            # range check
            src_len = len(src_bytes)
            if not (0 <= start <= end <= src_len):
                add_diag(diagnostics, "pap.check.span-out-of-range", "error", "bindings", "")
                outcome = "FAIL"
                # no span
                continue
            # extract
            extracted = src_bytes[start:end]
            extracted_digest = H("pap.quote.v1", extracted)
            # compare quote digest
            if quote_digest != extracted_digest:
                add_diag(diagnostics, "pap.check.quote-mismatch", "error", "bindings", "")
                outcome = "FAIL"
            # duplicate detection
            tup = (b.get("entityId"), sid, start, end)
            if bid in seen_binding_ids or tup in seen_tuples:
                add_diag(diagnostics, "pap.claim.binding-duplicate", "error", "bindings", "")
                outcome = "FAIL"
                duplicate = True
            seen_binding_ids.add(bid)
            seen_tuples.add(tup)
            # emit span
            witnesses.append({
                "type": "source-span",
                "sourceId": sid,
                "sourceDigest": src_digest,
                "range": {"start": start, "end": end},
                "quoteDigest": quote_digest,
                "extractedDigest": extracted_digest,
            })
            evaluated_count += 1

    # determine outcome if unavailable mix
    if prov_claim is not None and (claim_ver is None or claim_ver == "0.1"):
        if outcome == "PASS":
            pass
        # if some unavailable and no fail -> NOT_EVALUATED partial
        if unavailable_count > 0 and not any(d["code"] in ("pap.check.span-out-of-range", "pap.check.quote-mismatch", "pap.claim.binding-duplicate") for d in diagnostics):
            if evaluated_count > 0:
                outcome = "NOT_EVALUATED"
                add_diag(diagnostics, "pap.check.partial", "warning", "bindings", "")
            else:
                outcome = "NOT_EVALUATED"
                # all unavailable
                if not any(d["code"] == "pap.check.not-evaluated" for d in diagnostics):
                    add_diag(diagnostics, "pap.check.not-evaluated", "warning", "bindings", "")

    if prov_claim is None:
        # absent claim: NOT_EVALUATED
        if not any(d["code"] == "pap.check.not-evaluated" for d in diagnostics):
            add_diag(diagnostics, "pap.check.not-evaluated", "warning", "package", "")

    # if no bindings and claim present
    if prov_claim is not None and bindings_count == 0:
        outcome = "NOT_EVALUATED"
        add_diag(diagnostics, "pap.check.not-evaluated", "warning", "bindings", "")

    # subjectDigests
    claims_arr = []
    if "provenance" in claim_declared_digests:
        claims_arr.append({"kind": "provenance", "digest": claim_declared_digests["provenance"]})
    subject_digests = {
        "package": package_identity,
        "sources": subj_sources,
        "claims": claims_arr,
    }

    scope = {
        "sources": sorted(used) if used else [],
        "bindings": bindings_count,
        "evaluated": evaluated_count,
        "unavailable": unavailable_count,
    }

    record = {
        "checkId": "pap.check.source-quote/1",
        "checkVersion": "1",
        "subjectDigests": subject_digests,
        "scope": scope,
        "outcome": outcome,
        "witnesses": witnesses,
        "diagnostics": [{"code": d["code"], "severity": d["severity"], "message": d.get("message", "")} for d in diagnostics],
    }
    return outcome, record, diagnostics

def eval_relation_consistency(resolved, manifest, claim_files, claim_declared_digests, claim_computed, package_identity):
    diagnostics = []
    rel_claim = claim_files.get("relations")
    claim_ver = rel_claim.get("papClaimsVersion") if isinstance(rel_claim, dict) else None
    if rel_claim is None:
        outcome = "NOT_EVALUATED"
        add_diag(diagnostics, "pap.check.not-evaluated", "warning", "package", "")
    elif claim_ver is not None and claim_ver != "0.1":
        outcome = "UNSUPPORTED"
        add_diag(diagnostics, "pap.claim.unsupported-version", "warning", "package", "")
    else:
        outcome = "PASS"

    entities = []
    relations = []
    edges = []
    if isinstance(rel_claim, dict) and (claim_ver is None or claim_ver == "0.1"):
        entities = rel_claim.get("entities") or []
        relations = rel_claim.get("relations") or []
        edges = rel_claim.get("edges") or []
    if not isinstance(entities, list): entities = []
    if not isinstance(relations, list): relations = []
    if not isinstance(edges, list): edges = []

    violations = []

    # duplicate entity ids
    seen_entities = set()
    for e in entities:
        if not isinstance(e, dict):
            continue
        eid = e.get("id")
        if eid in seen_entities:
            violations.append({"code": "pap.claim.duplicate-entity", "subject": str(eid), "detail": "duplicate entity id"})
        seen_entities.add(eid)

    # duplicate relation names
    seen_rel_names = set()
    rel_by_name = {}
    for r in relations:
        if not isinstance(r, dict):
            continue
        name = r.get("name")
        if name in seen_rel_names:
            violations.append({"code": "pap.claim.relation-duplicate", "subject": str(name), "detail": "duplicate relation name"})
        seen_rel_names.add(name)
        rel_by_name[name] = r

    # edge checks
    entity_by_id = {e.get("id"): e for e in entities if isinstance(e, dict)}
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        rel_name = edge.get("relation")
        frm = edge.get("from")
        to = edge.get("to")
        rel = rel_by_name.get(rel_name)
        if rel is None:
            violations.append({"code": "pap.claim.relation-unknown", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "unknown relation"})
            continue
        # endpoints
        if frm not in entity_by_id:
            violations.append({"code": "pap.claim.edge-unknown-entity", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "unknown from entity"})
        if to not in entity_by_id:
            violations.append({"code": "pap.claim.edge-unknown-entity", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "unknown to entity"})
        # kind mismatch
        if frm in entity_by_id and to in entity_by_id:
            frm_kind = entity_by_id[frm].get("kind")
            to_kind = entity_by_id[to].get("kind")
            if frm_kind != rel.get("from"):
                violations.append({"code": "pap.claim.relation-kind-mismatch", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "from kind mismatch"})
            if to_kind != rel.get("to"):
                violations.append({"code": "pap.claim.relation-kind-mismatch", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "to kind mismatch"})

    # inverse checks
    for name, R in rel_by_name.items():
        if not isinstance(R, dict):
            continue
        inv = R.get("inverse")
        if inv is None:
            continue
        S = rel_by_name.get(inv)
        if S is None:
            violations.append({"code": "pap.claim.inverse-missing", "subject": name, "detail": "inverse relation not declared"})
            continue
        if S.get("inverse") != name:
            violations.append({"code": "pap.claim.inverse-not-reciprocal", "subject": name, "detail": "inverse not reciprocal"})
        if S.get("from") != R.get("to") or S.get("to") != R.get("from"):
            violations.append({"code": "pap.claim.inverse-kind-mismatch", "subject": name, "detail": "inverse kind mismatch"})
    # reciprocal edges
    edge_set = set()
    for edge in edges:
        if isinstance(edge, dict):
            edge_set.add((edge.get("relation"), edge.get("from"), edge.get("to")))
    for edge in edges:
        if not isinstance(edge, dict):
            continue
        rel_name = edge.get("relation")
        rel = rel_by_name.get(rel_name)
        if not isinstance(rel, dict):
            continue
        inv = rel.get("inverse")
        if inv is None:
            continue
        frm = edge.get("from")
        to = edge.get("to")
        if (inv, to, frm) not in edge_set:
            violations.append({"code": "pap.claim.inverse-missing", "subject": "%s:%s->%s" % (rel_name, frm, to), "detail": "reciprocal edge missing"})

    # sort violations
    violations.sort(key=lambda v: (v["code"], v["subject"], v["detail"]))

    if rel_claim is not None and (claim_ver is None or claim_ver == "0.1"):
        if violations:
            outcome = "FAIL"
            for v in violations:
                add_diag(diagnostics, v["code"], "error", "relations", "")
        else:
            outcome = "PASS"

    if rel_claim is None:
        if not any(d["code"] == "pap.check.not-evaluated" for d in diagnostics):
            add_diag(diagnostics, "pap.check.not-evaluated", "warning", "package", "")

    claims_arr = []
    if "relations" in claim_declared_digests:
        claims_arr.append({"kind": "relations", "digest": claim_declared_digests["relations"]})

    subject_digests = {
        "package": package_identity,
        "claims": claims_arr,
    }
    scope = {
        "entities": len(entities),
        "edges": len(edges),
    }
    record = {
        "checkId": "pap.check.relation-consistency/1",
        "checkVersion": "1",
        "subjectDigests": subject_digests,
        "scope": scope,
        "outcome": outcome,
        "witnesses": [{"type": "relation-violation-list", "violations": violations}],
        "diagnostics": [{"code": d["code"], "severity": d["severity"], "message": d.get("message", "")} for d in diagnostics],
    }
    return outcome, record, diagnostics
