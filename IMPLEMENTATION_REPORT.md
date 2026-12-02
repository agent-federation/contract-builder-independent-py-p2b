# Implementation Report

## Implemented and tested
- Three required checks (digest-integrity, source-quote, relation-consistency).
- JCS, domain-separated hashing, framing, checker identity (E.3 pass).
- CLI verify with JSON report, trust policy, --now.
- 17 Phase 2b case reports generated.

## Implemented but not directly tested
- Some trust/signature paths, resource limits, malformed manifest handling.

## Not implemented (outside Phase 2b)
- Tier B, inspect/explain, archives, full resource-limit handling.

## Blocked by ambiguity
- None blocking; choices recorded in AMBIGUITY_REGISTER.md.

## Not evaluated
- None for required checks on case set.