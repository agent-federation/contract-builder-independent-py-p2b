"""Command-line interface for the independent Phase 2b verifier."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from . import REPORT_VERSION, VERIFIER_VERSION
from .identity import implementation_digest
from .jsonutil import JsonError, jcs, parse_timestamp, system_now
from .package import load_policy
from .report import EXIT_CODES, verify

SYNOPSIS = "pap-verifier verify PACKAGE [--trust-policy FILE] [--format text|json] [--now RFC3339]"


def _stderr(code: str, message: str) -> None:
    sys.stderr.write(f"pap: {code}: {message}\n")


def _usage(message: str) -> int:
    _stderr("pap.cli.usage", message)
    return 64


def _parse_verify_args(arguments: list[str]) -> tuple[Path, Path | None, str, str | None]:
    positionals: list[str] = []
    values: dict[str, str] = {}
    option_names = {"--trust-policy", "--format", "--now"}
    index = 0
    options_done = False
    while index < len(arguments):
        argument = arguments[index]
        if not argument:
            raise ValueError("empty arguments are not accepted")
        if not options_done and argument == "--":
            options_done = True
            index += 1
            continue
        if not options_done and argument.startswith("--"):
            if "=" in argument:
                option, value = argument.split("=", 1)
                if option not in option_names:
                    raise ValueError(f"unknown option {option}")
                if not value:
                    raise ValueError(f"missing value for {option}")
            else:
                option = argument
                if option not in option_names:
                    raise ValueError(f"unknown option {option}")
                index += 1
                if index >= len(arguments) or not arguments[index]:
                    raise ValueError(f"missing value for {option}")
                value = arguments[index]
            if option in values:
                raise ValueError(f"repeated option {option}")
            values[option] = value
        else:
            positionals.append(argument)
        index += 1
    if len(positionals) != 1:
        raise ValueError("verify requires exactly one PACKAGE argument")
    output_format = values.get("--format", "text")
    if output_format not in {"json", "text"}:
        raise ValueError("--format must be text or json")
    policy = Path(values["--trust-policy"]) if "--trust-policy" in values else None
    return Path(positionals[0]), policy, output_format, values.get("--now")


def _policy_state(policy: dict[str, Any] | None, now_text: str) -> str:
    if policy is None:
        return "ABSENT"
    now = parse_timestamp(now_text)
    issued = parse_timestamp(policy["issuedAt"])
    expires = parse_timestamp(policy["expiresAt"])
    if issued.comparison_key > expires.comparison_key:
        raise JsonError("policy validity window is inverted")
    return "FRESH" if issued.comparison_key <= now.comparison_key <= expires.comparison_key else "STALE"


def _render_text(report: dict[str, Any]) -> bytes:
    lines = [f"VERDICT: {report['verdict']}"]
    if report["verdict"] != "PASS":
        lines.append("NOT A PASS")
    dimensions = report["dimensions"]
    rows = [
        ("integrity.package", dimensions["integrity"]["package"]),
        ("integrity.artifacts", dimensions["integrity"]["artifacts"]),
        ("sources.integrity", dimensions["sources"]["integrity"]),
        ("sources.availability", dimensions["sources"]["availability"]),
        ("signature.validity", dimensions["signature"]["validity"]),
        ("trust.signerIdentity", dimensions["trust"]["signerIdentity"]),
        ("trust.policyDecision", dimensions["trust"]["policyDecision"]),
        ("trust.checkerRecognition", dimensions["trust"]["checkerRecognition"]),
        ("trust.profileRecognition", dimensions["trust"]["profileRecognition"]),
        ("humanReview.status", dimensions["humanReview"]["status"]),
        ("semanticTruth", dimensions["semanticTruth"]),
        ("legalEnforceability", dimensions["legalEnforceability"]),
    ]
    lines.extend(f"{name}: {value}" for name, value in rows)
    lines.extend(
        f"check {item['checkId']}: {item['outcome']}" for item in dimensions["checks"]["results"]
    )
    coverage = report["coverage"]
    for name in ("checksEvaluated", "checksPassed", "checksFailed", "checksUnsupported", "checksNotEvaluated", "dimensionsEvaluated"):
        lines.append(f"coverage.{name}: {coverage[name]}")
    lines.append("coverage.requiredChecks: " + jcs(coverage["requiredChecks"]).decode("utf-8"))
    lines.append("coverage.requiredDimensions: " + jcs(coverage["requiredDimensions"]).decode("utf-8"))
    lines.append(f"coverage.full: {str(coverage['full']).lower()}")
    lines.append(f"package.identity: {report['package']['identity']}")
    lines.append(f"package.papVersion: {report['package']['papVersion']}")
    lines.append(f"verifier.version: {report['verifier']['version']}")
    lines.append(f"policy.id: {report['policy'].get('id')}")
    lines.append(f"policy.digest: {report['policy'].get('digest')}")
    lines.append(f"policy.state: {report['policy']['state']}")
    lines.append(f"evaluatedAt: {report['evaluatedAt']}")
    if report["limitations"]:
        lines.extend(f"limitation {item['code']}: {item['detail']}" for item in report["limitations"])
    else:
        lines.append("limitations: none")
    if "producerClaims" in report:
        lines.append("PRODUCER CLAIMS (UNTRUSTED — NOT VERIFICATION RESULTS)")
        lines.append("present: true; trusted: false")
    if dimensions["humanReview"]["status"] == "PASS":
        lines.append("humanReview.basis: unbound-claim — unverified producer claim, not authenticated approval")
    return ("\n".join(lines) + "\n").encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if not arguments:
        return _usage("a command is required")
    if arguments == ["--help"]:
        sys.stdout.write(SYNOPSIS + "\nexit codes: PASS=0 FAIL=1 INCOMPLETE=2 UNTRUSTED=3 UNSUPPORTED=4 usage=64 internal=70 io=74\n")
        return 0
    if arguments == ["--version"]:
        sys.stdout.write(
            f"pap {VERIFIER_VERSION}\n"
            "papVersion support: 0.1\n"
            f"reportVersion support: {REPORT_VERSION}\n"
            f"implementationDigest: {implementation_digest()}\n"
        )
        return 0
    command = arguments[0]
    if command != "verify":
        return _usage("only the Phase 2b verify command is implemented")
    if arguments[1:] == ["--help"]:
        sys.stdout.write(SYNOPSIS + "\n")
        return 0
    try:
        package_path, policy_path, output_format, now_option = _parse_verify_args(arguments[1:])
    except ValueError as exc:
        return _usage(str(exc))
    try:
        now = parse_timestamp(now_option) if now_option is not None else system_now()
    except (ValueError, OverflowError) as exc:
        return _usage(f"invalid --now: {exc}")
    try:
        resolved_package = package_path.resolve(strict=True)
    except (OSError, RuntimeError):
        _stderr("pap.package.not-found", "package directory does not resolve")
        return 74
    if not resolved_package.is_dir():
        return _usage("PACKAGE is not a directory")

    policy = None
    if policy_path is not None:
        try:
            policy = load_policy(policy_path)
        except (OSError, JsonError, ValueError) as exc:
            _stderr("pap.trust.policy-invalid", str(exc))
            return 64
    try:
        state = _policy_state(policy, now.render())
        report = verify(resolved_package, policy, policy_path, state, now)
        output = jcs(report) + b"\n" if output_format == "json" else _render_text(report)
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
        return EXIT_CODES[report["verdict"]]
    except BrokenPipeError:
        _stderr("pap.io.error", "stdout is not writable")
        return 74
    except Exception as exc:
        # Unexpected exceptions never become a partial or optimistic report.
        _stderr("pap.internal.error", f"{type(exc).__name__}: {exc}")
        return 70


if __name__ == "__main__":
    raise SystemExit(main())
