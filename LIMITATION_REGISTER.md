# Limitation register

- No signature verification, DSSE, trust policy beyond parsing freshness, checker/profile recognition beyond NOT_APPLICABLE.
- No `inspect` or `explain` commands (Phase 2b focuses on verify).
- No archive/OCI transport.
- No resource-limit enforcement beyond manifest reading.
- No claim schema validation beyond basic required fields and cross-field invariants needed for checks.
- `implementationDigest` is a placeholder; not a real checker closure.
- Diagnostics messages are minimal; codes are stable.
