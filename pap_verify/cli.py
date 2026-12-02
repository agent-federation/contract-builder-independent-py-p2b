"""CLI for PAP verifier."""

import argparse
import json
import sys
from pathlib import Path

from .verifier import Verifier, SystemExitPolicyInvalid
from .identity import CHECKER_ID, CHECKER_VERSION, IMPLEMENTATION_DIGEST, CHECKER_IDENTITY


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # handle global flags
    if "--version" in argv:
        print(f"{CHECKER_ID} {CHECKER_VERSION} {IMPLEMENTATION_DIGEST}")
        return 0
    if "--print-identity" in argv:
        print(json.dumps({
            "id": CHECKER_ID,
            "version": CHECKER_VERSION,
            "implementationDigest": IMPLEMENTATION_DIGEST,
            "checkerIdentity": CHECKER_IDENTITY,
        }, indent=2))
        return 0

    parser = argparse.ArgumentParser(prog="pap-verify")
    sub = parser.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("package", help="package directory")
    v.add_argument("--trust-policy", dest="trust_policy", default=None)
    v.add_argument("--format", dest="fmt", default="json")
    v.add_argument("--now", dest="now", default=None)
    args = parser.parse_args(argv)

    if args.cmd != "verify":
        print("unknown command", file=sys.stderr)
        return 64

    root = Path(args.package)
    if not root.exists():
        print("pap.package.not-found", file=sys.stderr)
        return 74
    if not root.is_dir():
        print("pap.cli.usage", file=sys.stderr)
        return 64

    try:
        verifier = Verifier(str(root), trust_policy_path=args.trust_policy, now=args.now)
        report = verifier.run()
    except SystemExitPolicyInvalid:
        print("pap.trust.policy-invalid", file=sys.stderr)
        return 64
    except Exception as e:
        print(f"pap.internal.error: {e}", file=sys.stderr)
        return 70

    # output
    out = json.dumps(report, ensure_ascii=False, indent=2)
    print(out)
    # exit code from verdict
    verdict = report.get("verdict")
    code_map = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2, "UNTRUSTED": 3, "UNSUPPORTED": 4, "NOT_EVALUATED": 2}
    return code_map.get(verdict, 1)


if __name__ == "__main__":
    raise SystemExit(main())
