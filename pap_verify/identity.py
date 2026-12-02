"""Checker identity and extension closure digest."""

import os
from pathlib import Path

from .canonical import H, jcs
from .framing import frame_record

CHECKER_ID = "pap.verifier.independent-py"
CHECKER_VERSION = "0.1.0"


def normalize_lf_bytes(raw):
    if b"\x00" in raw:
        return raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.encode("utf-8")


def extension_closure_digest(kind, cid, version, files, dependencies):
    """files: list of (path, raw_bytes). dependencies: list of (name, version, integrity)."""
    records = []
    records.append(("extension", [kind, cid, version]))
    # sort files by path
    sf = sorted(files, key=lambda x: x[0])
    for path, raw in sf:
        norm = normalize_lf_bytes(raw)
        records.append(("file", [path, norm]))
    sd = sorted(dependencies, key=lambda x: (x[0], x[1]))
    for name, ver, integrity in sd:
        records.append(("dependency", [name, ver, integrity]))
    payload = b""
    for tag, parts in records:
        payload += frame_record(tag, parts)
    return H("pap.extension.closure.v1", payload)


def checker_files(root):
    """Return list of (relative_path, bytes) for python files under root."""
    out = []
    for dirpath, _, files in os.walk(root):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            p = Path(dirpath) / fn
            rel = p.relative_to(root.parent).as_posix() if root.parent in p.parents else p.name
            # Use path relative to repository root if possible
            out.append((rel, p.read_bytes()))
    out.sort(key=lambda x: x[0])
    return out


def compute_checker_identity():
    # root is pap_verify package directory's parent (repo root)
    repo_root = Path(__file__).resolve().parent.parent
    files = []
    pkg_dir = repo_root / "pap_verify"
    for dirpath, _, fnames in os.walk(pkg_dir):
        for fn in fnames:
            if not fn.endswith(".py"):
                continue
            p = Path(dirpath) / fn
            rel = p.relative_to(repo_root).as_posix()
            files.append((rel, p.read_bytes()))
    files.sort(key=lambda x: x[0])
    impl = extension_closure_digest("checker", CHECKER_ID, CHECKER_VERSION, files, [])
    checker = H("pap.checker.identity.v1", jcs({"id": CHECKER_ID, "version": CHECKER_VERSION, "implementationDigest": impl}))
    return CHECKER_ID, CHECKER_VERSION, impl, checker
    # NOTE: dependencies empty


# Precompute at import
CHECKER_ID_VALUE, CHECKER_VERSION_VALUE, IMPLEMENTATION_DIGEST, CHECKER_IDENTITY = compute_checker_identity()
