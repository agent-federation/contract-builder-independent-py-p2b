import argparse
import json
import sys
from pathlib import Path

from .core import run_verify, jcs_bytes

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("pap: pap.cli.usage: missing command", file=sys.stderr)
        return 64
    cmd = argv[0]
    if cmd == "--version":
        from .core import VERIFIER_ID, VERIFIER_VERSION, IMPL_DIGEST
        print("pap %s" % VERIFIER_VERSION)
        print("papVersion support: 0.1")
        print("reportVersion support: 0.1")
        print("implementationDigest: %s" % IMPL_DIGEST)
        return 0
    if cmd == "--help":
        print("pap verify PACKAGE [--trust-policy FILE] [--format text|json] [--now RFC3339]")
        return 0
    if cmd != "verify":
        print("pap: pap.cli.usage: unknown command", file=sys.stderr)
        return 64
    # parse
    ap = argparse.ArgumentParser(prog="pap verify", add_help=False)
    ap.add_argument("package")
    ap.add_argument("--trust-policy", dest="trust_policy", default=None)
    ap.add_argument("--format", dest="fmt", default="text")
    ap.add_argument("--now", dest="now", default=None)
    try:
        ns, extra = ap.parse_known_args(argv[1:])
    except SystemExit:
        return 64
    if extra:
        print("pap: pap.cli.usage: extra args", file=sys.stderr)
        return 64
    if ns.fmt not in ("text", "json"):
        print("pap: pap.cli.usage: bad format", file=sys.stderr)
        return 64
    exit_code, report, stdout, stderr = run_verify(ns.package, ns.trust_policy, ns.fmt, ns.now)
    if stderr:
        sys.stderr.write(stderr)
        return exit_code
    if report is None:
        return exit_code
    if ns.fmt == "json":
        # JCS one document + LF
        out = json.dumps(report, separators=(",", ":"), ensure_ascii=False)
        # Need canonical JCS ordering? report keys not sorted in our dict. 
        # We should output JCS canonical form for determinism.
        out = __import__("pap_verifier.jcs", fromlist=["canonical"]).canonical(report)
        sys.stdout.write(out + "\n")
    else:
        # minimal text
        sys.stdout.write("VERDICT: %s\n" % report["verdict"])
    return exit_code

if __name__ == "__main__":
    sys.exit(main())
