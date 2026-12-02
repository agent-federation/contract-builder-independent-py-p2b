# Limitation Register

- Phase 2b scope only: Tier B signatures, DSSE, signer identity/authorization, inspect/explain, archive transport, resource-limit cases not implemented beyond basic defaults.
- Trust policy signature modes other than disabled are not fully evaluated (only freshness and recognition defaults).
- No external JSON schema validation library; output constructed to match Appendix C/D.5.
- Undeclared-file scan uses os.walk without internal budget; symlink handling basic.
- Claim schema validation is pragmatic, not full JSON Schema.