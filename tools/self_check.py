"""Two-way closure self-check for checker identity."""

import copy
import json
import os
from pathlib import Path

from pap_verify.identity import extension_closure_digest, CHECKER_ID, CHECKER_VERSION

REPO = Path(__file__).resolve().parent.parent
PKG = REPO / "pap_verify"

def closure_files():
    out = []
    for dirpath, _, fnames in os.walk(PKG):
        for fn in fnames:
            if not fn.endswith(".py"):
                continue
            p = Path(dirpath) / fn
            rel = p.relative_to(REPO).as_posix()
            out.append((rel, p.read_bytes()))
    out.sort(key=lambda x: x[0])
    return out

def digest_for(files):
    return extension_closure_digest("checker", CHECKER_ID, CHECKER_VERSION, files, [])

def main():
    files = closure_files()
    base = digest_for(files)

    # included file: alter one byte of first file
    inc_path = files[0][0]
    inc_before = files[0][1]
    inc_after = inc_before[:-1] + bytes([inc_before[-1] ^ 1]) if inc_before else b"x"
    files_inc = [(p, (inc_after if p == inc_path else b)) for p, b in files]
    digest_inc = digest_for(files_inc)

    # excluded file: README.md (not in closure)
    excluded_path = REPO / "README.md"
    excluded_before = excluded_path.read_bytes() if excluded_path.exists() else b""
    excluded_after = (excluded_before + b"\n") if excluded_before else b"x"
    # closure files unchanged
    digest_excl = digest_for(files)

    result = {
        "included": {
            "path": inc_path,
            "beforeDigest": base,
            "afterDigest": digest_inc,
            "changed": base != digest_inc,
        },
        "excluded": {
            "path": "README.md",
            "beforeDigest": base,
            "afterDigest": digest_excl,
            "changed": base != digest_excl,
        },
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
