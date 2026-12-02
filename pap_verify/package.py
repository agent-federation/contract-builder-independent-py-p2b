"""Package parsing and file reading for PAP v0.1 (pragmatic Phase 2b subset)."""

import os
import re
from pathlib import Path

from .canonical import H, parse_json_strict

PATH_RE = re.compile(r"^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$")


def validate_path(p):
    if not isinstance(p, str):
        return False
    if p.startswith("/") or p.endswith("/"):
        return False
    if "//" in p:
        return False
    if not PATH_RE.match(p):
        return False
    segs = p.split("/")
    if len(segs) > 16:
        return False
    if len(p.encode()) > 255:
        return False
    for s in segs:
        if len(s.encode()) > 255:
            return False
        if s in (".", "..") or s == "":
            return False
    # ascii only
    try:
        p.encode("ascii")
    except UnicodeEncodeError:
        return False
    return True


def class_root(path, cls):
    return path.startswith(cls + "/")


def is_regular_file_nosymlink(full):
    # Returns (ok, reason)
    try:
        st = os.lstat(full)
    except OSError:
        return False, "missing"
    import stat
    if stat.S_ISLNK(st.st_mode):
        return False, "symlink"
    if not stat.S_ISREG(st.st_mode):
        return False, "non-regular"
    return True, "ok"


class Package:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.manifest_bytes = None
        self.manifest = None
        self.manifest_error = None
        self.manifest_diags = []
        self.package_identity = None
        # declared entries
        self.artifacts = []  # list dict
        self.inputs = []
        self.sources = []
        self.claims_declared = {}  # kind -> {path,digest}
        self.check_specs = []
        self.pap_version = None
        self.profile = None
        self.raw_manifest = None
        # read results
        self.artifact_files = {}  # id -> bytes or None
        self.source_files = {}
        self.input_files = {}
        self.claim_files = {}  # kind -> bytes or None
        self.claim_parsed = {}  # kind -> parsed obj or None
        self.claim_digest_computed = {}
        self.undeclared_files = []
        self.undeclared_scan_complete = True
        self.undeclared_scan_incomplete = False
        # digests computed
        self.artifact_computed = {}  # id -> digest or None
        self.source_computed = {}
        self.input_computed = {}  # id -> digest
        self.input_normalized_bytes = {}  # id -> bytes
        self.normalized_input_digest = None
        self.claim_computed = {}  # kind -> digest

    def load(self):
        manifest_path = self.root / "assurance-package.json"
        try:
            self.manifest_bytes = manifest_path.read_bytes()
        except OSError:
            self.manifest_error = "io"
            self.manifest_diags.append(("pap.package.io", "error", "package", "manifest cannot be read"))
            return
        # parse json
        try:
            text = self.manifest_bytes.decode("utf-8")
        except UnicodeDecodeError:
            self.manifest_error = "json"
            self.manifest_diags.append(("pap.package.manifest-json", "error", "package", "manifest not utf-8"))
            return
        if text.startswith("\ufeff"):
            self.manifest_error = "json"
            self.manifest_diags.append(("pap.package.manifest-json", "error", "package", "BOM not allowed"))
            return
        try:
            obj = parse_json_strict(text)
        except Exception as e:
            self.manifest_error = "json"
            self.manifest_diags.append(("pap.package.manifest-json", "error", "package", str(e)))
            return
        if not isinstance(obj, dict):
            self.manifest_error = "schema"
            self.manifest_diags.append(("pap.package.schema", "error", "package", "manifest not object"))
            return
        self.manifest = obj
        self.raw_manifest = obj
        self.pap_version = obj.get("papVersion")
        # compute identity
        try:
            canon = __import__("json").dumps  # placeholder
        except Exception:
            pass
        from .canonical import jcs
        try:
            self.package_identity = H("pap.package.v1", jcs(obj).encode("utf-8"))
        except Exception as e:
            self.manifest_diags.append(("pap.package.manifest-json", "error", "package", str(e)))
            self.package_identity = None

        # basic extraction with validation
        self._extract_manifest()
        # read files
        self._read_declared_files()
        # undeclared scan
        self._scan_undeclared()
        # compute input normalized digest
        self._compute_normalized_input_digest()
        # claim parsing
        self._parse_claims()

    def _add_diag(self, code, severity, scope, message):
        self.manifest_diags.append((code, severity, scope, message))

    def _extract_manifest(self):
        m = self.manifest
        if not isinstance(m, dict):
            return
        # required fields
        for rf in ("papVersion", "package", "artifacts", "checkSpecs"):
            if rf not in m:
                self._add_diag("pap.package.schema", "error", "package", "missing %s" % rf)
        # artifacts
        arts = m.get("artifacts")
        if isinstance(arts, list):
            for a in arts:
                if not isinstance(a, dict):
                    self._add_diag("pap.package.schema", "error", "package", "artifact not object")
                    continue
                self.artifacts.append(a)
        # inputs
        ins = m.get("inputs")
        if isinstance(ins, list):
            for i in ins:
                self.inputs.append(i)
        # sources
        srcs = m.get("sources")
        if isinstance(srcs, list):
            for s in srcs:
                self.sources.append(s)
        # claims
        cl = m.get("claims")
        if isinstance(cl, dict):
            for k, v in cl.items():
                if isinstance(v, dict):
                    self.claims_declared[k] = v
        # checkSpecs
        cs = m.get("checkSpecs")
        if isinstance(cs, list):
            for c in cs:
                self.check_specs.append(c)
        self.profile = m.get("profile")

        # path/duplicate validation
        all_paths = []
        for a in self.artifacts:
            p = a.get("path")
            if not isinstance(p, str) or not validate_path(p):
                self._add_diag("pap.package.path-invalid", "error", "package", "bad artifact path %r" % p)
            elif not class_root(p, "artifacts"):
                self._add_diag("pap.package.path-invalid", "error", "package", "artifact path root")
            all_paths.append(p)
        for i in self.inputs:
            p = i.get("path")
            if not isinstance(p, str) or not validate_path(p):
                self._add_diag("pap.package.path-invalid", "error", "package", "bad input path %r" % p)
            elif not class_root(p, "inputs"):
                self._add_diag("pap.package.path-invalid", "error", "package", "input path root")
            all_paths.append(p)
        for s in self.sources:
            p = s.get("path")
            if p is not None:
                if not isinstance(p, str) or not validate_path(p):
                    self._add_diag("pap.package.path-invalid", "error", "package", "bad source path %r" % p)
                elif not class_root(p, "sources"):
                    self._add_diag("pap.package.path-invalid", "error", "package", "source path root")
                all_paths.append(p)
        for k, v in self.claims_declared.items():
            p = v.get("path")
            if not isinstance(p, str) or not validate_path(p):
                self._add_diag("pap.package.path-invalid", "error", "package", "bad claim path %r" % p)
            elif not class_root(p, "claims"):
                self._add_diag("pap.package.path-invalid", "error", "package", "claim path root")
            all_paths.append(p)
        # duplicate case-insensitive
        lowered = [str(p).lower() for p in all_paths if isinstance(p, str)]
        if len(lowered) != len(set(lowered)):
            self._add_diag("pap.package.path-duplicate", "error", "package", "duplicate path")
        # duplicate ids
        art_ids = [a.get("id") for a in self.artifacts if isinstance(a, dict)]
        if len(art_ids) != len(set(art_ids)):
            self._add_diag("pap.package.duplicate-id", "error", "package", "duplicate artifact id")
        src_ids = [s.get("id") for s in self.sources if isinstance(s, dict)]
        if len(src_ids) != len(set(src_ids)):
            self._add_diag("pap.package.duplicate-id", "error", "package", "duplicate source id")
        in_ids = [i.get("id") for i in self.inputs if isinstance(i, dict)]
        if len(in_ids) != len(set(in_ids)):
            self._add_diag("pap.package.duplicate-id", "error", "package", "duplicate input id")
        # checkSpecs duplicate id?
        cs_ids = []
        for c in self.check_specs:
            if isinstance(c, dict):
                cs_ids.append(c.get("id"))
        if len(cs_ids) != len(set(cs_ids)):
            self._add_diag("pap.package.duplicate-id", "error", "package", "duplicate check spec")

    def _safe_fullpath(self, rel):
        if not isinstance(rel, str):
            return None
        full = (self.root / rel).resolve()
        try:
            full.relative_to(self.root)
        except ValueError:
            return None
        return full

    def _read_one(self, rel):
        # returns (bytes or None, error_code or None)
        full = self._safe_fullpath(rel)
        if full is None:
            return None, "path-escape"
        ok, reason = is_regular_file_nosymlink(full)
        if not ok:
            if reason == "missing":
                return None, "declared-file-missing"
            if reason == "symlink":
                return None, "symlink"
            return None, "non-regular"
        try:
            data = full.read_bytes()
        except OSError:
            return None, "io"
        return data, None

    def _read_declared_files(self):
        for a in self.artifacts:
            aid = a.get("id")
            rel = a.get("path")
            data, err = self._read_one(rel)
            if err:
                self._add_diag("pap.package." + ("declared-file-missing" if err == "declared-file-missing" else err), "error", "package", "artifact %s" % aid)
                self.artifact_files[aid] = None
                self.artifact_computed[aid] = None
            else:
                self.artifact_files[aid] = data
                self.artifact_computed[aid] = H("pap.artifact.v1", data)
        for s in self.sources:
            sid = s.get("id")
            rel = s.get("path")
            if rel is None:
                # referenced-only
                self.source_files[sid] = None
                self.source_computed[sid] = None
                continue
            data, err = self._read_one(rel)
            if err:
                self._add_diag("pap.package." + ("declared-file-missing" if err == "declared-file-missing" else err), "error", "package", "source %s" % sid)
                self.source_files[sid] = None
                self.source_computed[sid] = None
            else:
                self.source_files[sid] = data
                self.source_computed[sid] = H("pap.source.raw.v1", data)
        for i in self.inputs:
            iid = i.get("id")
            rel = i.get("path")
            data, err = self._read_one(rel)
            if err:
                self._add_diag("pap.package." + ("declared-file-missing" if err == "declared-file-missing" else err), "error", "package", "input %s" % iid)
                self.input_files[iid] = None
                self.input_computed[iid] = None
                self.input_normalized_bytes[iid] = None
            else:
                self.input_files[iid] = data
                # normalized bytes
                norm_mode = i.get("normalization", "none")
                if norm_mode == "lf":
                    if b"\x00" in data:
                        norm = data
                    else:
                        try:
                            text = data.decode("utf-8")
                            text = text.replace("\r\n", "\n").replace("\r", "\n")
                            norm = text.encode("utf-8")
                        except UnicodeDecodeError:
                            norm = data
                else:
                    norm = data
                self.input_normalized_bytes[iid] = norm
                from .framing import frame_record
                per = frame_record("input", [i.get("path"), norm])
                self.input_computed[iid] = H("pap.input.file.v1", per)
        for kind, info in self.claims_declared.items():
            rel = info.get("path")
            data, err = self._read_one(rel)
            if err:
                self._add_diag("pap.package." + ("declared-file-missing" if err == "declared-file-missing" else err), "error", "package", "claim %s" % kind)
                self.claim_files[kind] = None
                self.claim_computed[kind] = None
            else:
                self.claim_files[kind] = data
                self.claim_computed[kind] = H("pap.claims.v1", data)

    def _scan_undeclared(self):
        declared_rels = set()
        for a in self.artifacts:
            declared_rels.add(a.get("path"))
        for i in self.inputs:
            declared_rels.add(i.get("path"))
        for s in self.sources:
            p = s.get("path")
            if p is not None:
                declared_rels.add(p)
        for info in self.claims_declared.values():
            declared_rels.add(info.get("path"))
        # walk
        try:
            for dirpath, dirnames, filenames in os.walk(self.root):
                # do not follow symlink dirs
                dirnames[:] = [d for d in dirnames if not (Path(dirpath)/d).is_symlink()]
                for fn in filenames:
                    full = Path(dirpath) / fn
                    if full.is_symlink():
                        continue
                    rel = full.relative_to(self.root).as_posix()
                    if rel == "assurance-package.json":
                        continue
                    if rel in declared_rels:
                        continue
                    # only under known roots? any file
                    self.undeclared_files.append(rel)
        except OSError:
            self.undeclared_scan_complete = False
            self.undeclared_scan_incomplete = True

    def _compute_normalized_input_digest(self):
        # sorted by path ascending utf-8
        items = []
        for i in self.inputs:
            iid = i.get("id")
            path = i.get("path")
            norm = self.input_normalized_bytes.get(iid)
            if norm is None and self.input_files.get(iid) is None:
                # missing; skip? 
                continue
            if norm is None:
                norm = self.input_files.get(iid) or b""
            items.append((path, norm))
        items.sort(key=lambda x: x[0].encode("utf-8"))
        from .framing import frame_record
        payload = b""
        for path, norm in items:
            payload += frame_record("input", [path, norm])
        if len(items) == 0:
            self.normalized_input_digest = None
        else:
            self.normalized_input_digest = H("pap.input.set.v1", payload)

    def _parse_claims(self):
        for kind, data in list(self.claim_files.items()):
            if data is None:
                self.claim_parsed[kind] = None
                continue
            # digest check
            info = self.claims_declared.get(kind, {})
            declared = info.get("digest")
            computed = self.claim_computed.get(kind)
            if declared is not None and computed is not None and declared != computed:
                # mismatch; mark parsed None? integrity handles. Still try parse
                pass
            # parse json
            try:
                text = data.decode("utf-8")
                obj = parse_json_strict(text)
            except Exception:
                self.claim_parsed[kind] = None
                self._add_diag("pap.package.claim-invalid", "error", "package", "claim %s invalid json" % kind)
                continue
            if not isinstance(obj, dict):
                self.claim_parsed[kind] = None
                self._add_diag("pap.package.claim-invalid", "error", "package", "claim %s not object" % kind)
                continue
            # version check
            ver = obj.get("papClaimsVersion")
            if ver != "0.1":
                # unsupported version
                self.claim_parsed[kind] = ("unsupported", obj)
                self._add_diag("pap.claim.unsupported-version", "warning", "package", "claim %s version" % kind)
                continue
            # schema validation minimal per kind
            ok, msg = self._validate_claim_schema(kind, obj)
            if not ok:
                self.claim_parsed[kind] = None
                self._add_diag("pap.package.claim-invalid", "error", "package", "claim %s: %s" % (kind, msg))
                continue
            # cross-field invariants for producer-report
            if kind == "producerReport":
                ok2, msg2 = self._validate_producer_report(obj)
                if not ok2:
                    self.claim_parsed[kind] = None
                    self._add_diag("pap.package.claim-invalid", "error", "package", msg2)
                    continue
            # provenance source resolution
            if kind == "provenance":
                bindings = obj.get("bindings", [])
                for b in bindings:
                    sid = b.get("sourceId")
                    if sid not in [s.get("id") for s in self.sources]:
                        self._add_diag("pap.package.claim-invalid", "error", "package", "provenance binding unknown source")
                        self.claim_parsed[kind] = None
                        break
                else:
                    self.claim_parsed[kind] = obj
                    continue
                # if broke
                continue
            self.claim_parsed[kind] = obj

    def _validate_claim_schema(self, kind, obj):
        if kind == "provenance":
            if obj.get("papClaimsVersion") != "0.1":
                return False, "version"
            if not isinstance(obj.get("bindings"), list):
                return False, "bindings"
            for b in obj["bindings"]:
                if not isinstance(b, dict):
                    return False, "binding"
                for rf in ("id", "entityId", "sourceId", "locator", "quote"):
                    if rf not in b:
                        return False, "missing %s" % rf
                loc = b.get("locator")
                if not (isinstance(loc, dict) and loc.get("kind") == "byte-range" and isinstance(loc.get("start"), int) and isinstance(loc.get("end"), int)):
                    return False, "locator"
                q = b.get("quote")
                if not (isinstance(q, dict) and q.get("normalization") == "none" and isinstance(q.get("digest"), str)):
                    return False, "quote"
            return True, ""
        if kind == "relations":
            if not isinstance(obj.get("entities"), list):
                return False, "entities"
            if not isinstance(obj.get("relations"), list):
                return False, "relations"
            if not isinstance(obj.get("edges"), list):
                return False, "edges"
            return True, ""
        if kind == "producerReport":
            if not isinstance(obj.get("producer"), dict):
                return False, "producer"
            if not isinstance(obj.get("claims"), list):
                return False, "claims"
            return True, ""
        if kind == "reviews":
            if not isinstance(obj.get("approvals"), list):
                return False, "approvals"
            return True, ""
        return True, ""

    def _validate_producer_report(self, obj):
        claims = obj.get("claims", [])
        seen = set()
        for c in claims:
            if not isinstance(c, dict):
                return False, "claim not object"
            cid = c.get("checkId")
            cver = c.get("checkVersion")
            if not isinstance(cid, str):
                return False, "checkId"
            # version suffix
            suffix = cid.split("/")[-1]
            if cver != suffix:
                return False, "checkVersion mismatch"
            if cid in seen:
                return False, "duplicate checkId"
            seen.add(cid)
        return True, ""

    def integrity_package_fail(self):
        return any(d[1] == "error" for d in self.manifest_diags)

    def structural_fail(self):
        if self.manifest is None or self.manifest_error:
            return True
        structural_codes = {
            "pap.package.manifest-json", "pap.package.duplicate-key", "pap.package.schema",
            "pap.package.unknown-field", "pap.package.path-invalid", "pap.package.path-duplicate",
            "pap.package.path-escape", "pap.package.symlink", "pap.package.non-regular",
            "pap.package.declared-file-missing", "pap.package.manifest-self-reference",
            "pap.package.duplicate-id", "pap.package.claim-invalid",
        }
        return any(d[0] in structural_codes for d in self.manifest_diags)

    def has_claim(self, kind):
        return kind in self.claims_declared
