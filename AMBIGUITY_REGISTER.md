# Ambiguity Register

Choices made where RFC text did not fully determine behavior (ODR-PAP-009 §3).

- A1 (witness/scope order): witnesses emitted in RFC §8.2 order (artifacts, sources, inputs, claims); subjectDigests/scope arrays follow manifest order; no additional sorting imposed.
- A2 (invalid range emits no span): a binding with out-of-range span emits no source-span witness (per §8.5 step 2).
- A3 (one edge may produce several violations): relation check emits one violation per failed rule (e.g. kind mismatch may yield multiple entries); violations sorted by (code, subject, detail).
- A4 (payload read order): artifacts, then sources, then inputs, then claims, each in manifest order; internal scan budgets not used.
- A5 (unknown check-record member): not applicable; verifier emits only known fields.
- A6 (limitations mirror diagnostics): check-level `NOT_EVALUATED`/partial outcomes recorded in both diagnostics and limitations; top-level limitations include check codes.
- A7 (input witness digest): `declared` is manifest digest (`pap.input.file.v1` declared value) and `computed` is recomputed `pap.input.file.v1` digest.

Additional choices:
- subjectDigests uses declared digests (manifest identities) rather than computed bytes.
- sourceDigest in source-span witness uses computed source digest when available, else declared.
- trust/policy recognition defaults to NOT_EVALUATED when policy allowlists are empty.