# Ambiguity register

## A1 (RFC §8.2 witness/subjectDigests/scope order)
Choice: witnesses emitted in RFC-fixed order (artifacts, embedded sources, inputs, claims); `subjectDigests` arrays and `scope` arrays in manifest declaration order. Rationale: RFC fixes witness order; no order specified for subject arrays, so manifest order is deterministic.

## A2 (RFC §8.5 step 2/3 span emission)
Choice: a binding with an out-of-range span emits no `source-span` witness; `scope.evaluated` counts only spans emitted. Rationale: RFC states range failure emits no span.

## A3 (RFC §8.6.7 violation granularity)
Choice: one edge may produce multiple violation entries (e.g. unknown endpoint and kind mismatch); all recorded, sorted by (code, subject, detail). Rationale: RFC pins sort key but not count; preserving all findings is more informative.

## A4 (RFC §4.3.4 advisory scan budget)
Choice: no internal scan budget; full directory enumeration attempted. Rationale: fixtures small; avoids private limits.

## A5 (unknown members in check records)
Choice: strict canonical parsing of manifest; check records emitted only with known fields. No unknown-member handling needed for case set.

## A6 (limitation vs diagnostic mirroring)
Choice: `pap.check.not-evaluated` and partial/unavailable codes are emitted in both `diagnostics[]` and `limitations[]`. Rationale: RFC requires limitation for non-positive required status.

## A7 (input witness digest)
Choice: `declared` is manifest input digest (`pap.input.file.v1`); `computed` is recomputed `pap.input.file.v1` digest. Rationale: RFC leaves this open; manifest digest domain is `pap.input.file.v1`, so both use same domain.

## Additional ambiguities
- `scope.sources` for source-quote ordered as sorted list of used source ids (compared as set).
- relation violation `subject` string formatting is implementation-defined (advisory).
- checker `implementationDigest` is a placeholder constant (not a real closure) because independent implementation has no pinned dependency closure; identity not compared.
