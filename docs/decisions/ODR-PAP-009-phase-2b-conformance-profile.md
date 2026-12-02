# ODR-PAP-009 — Owner Decision Record: Phase 2b conformance profile (ODR-PAP-007 T1)

**Status:** APPROVED for phase 2b scope — the maintainer asked for the blind-lab handoff package on
2026-12-02 from the project-owner conversation; [issue #333](https://github.com/agent-federation/contract-builder/issues/333)
tracks delivery.
**Date:** 2026-12-02 (UTC)
**Decision scope:** what a Phase 2b independent implementation must produce so that its run can be
compared with the reference verifier check by check for T1 of
[ODR-PAP-007](ODR-PAP-007-pap-verifier-packaging.md). It adds no normative PAP content: every value
below is already specified in the RFC; the decision fixes which parts are compared, at what
granularity, and how a comparison is recorded.
**Baseline:** `contract-builder` main `5765c76` (2026-12-02).
**Related:** [ODR-PAP-002](ODR-PAP-002-phase-2b-authorization.md) (the Phase 2b plan was authorized
in `agent-federation/contract-builder-independent`), [ODR-PAP-003](ODR-PAP-003-phase-2a-bundle-v2-and-rfc-ambiguities.md),
[ODR-PAP-005](ODR-PAP-005-gate-3-closure-phase-2a.md) (Phase 2a closure; this record does not reopen
it), [ODR-PAP-006](ODR-PAP-006-pap-verdict-model.md),
[`pipeline-evidence.md`](../architecture/pipeline-evidence.md) (C6, Phase 2a), the case set
[`cases-phase2b.json`](../../pap/fixtures/pap-v0.1/cases-phase2b.json).

## 1. Context

T1 of ODR-PAP-007 requires the Gate-3 independent set to **evaluate** the three required checks —
not only the Phase 2a package/integrity surface — against the same package shape, with a stable
caseload, before the verifier can be split out for release. Today the C6 batch records reference
`PASS` and rust/go/python `UNSUPPORTED` for all three checks (Phase 2a scope), so T1 has no
evidence.

The blind-lab implementations are built from this repository's normative material (RFC, schemas,
Appendix E vectors) and compared by the harness. Nothing in this record may be read from the
reference source: a check must be implementable from the normative text alone. Where this record
states a value that the RFC leaves to an implementation or leaves ambiguous, that value is
**reference-only**: it is compared as a *relation* or excluded, and the ambiguity is listed in §5
so the main RFC decisions can settle it later.

## 2. Decision

### 2.1 Comparison profile

A **conformance profile** names what is compared for one case. The Phase 2b set uses:

| Profile | Compared | Not compared |
|---|---|---|
| `checkOutcomes` | `exitCode`; `verdict`; `dimensions.checks.results[].outcome` for each required check (`PASS`/`FAIL`/`NOT_EVALUATED`/`UNSUPPORTED`); `coverage.full`; `coverage.checksPassed`, `checksFailed`, `checksNotEvaluated`, `checksUnsupported` | all witnesses, all digests, `identities.*`, `verifier.*`, `evaluatedAt`, the `diagnostics[]`/`limitations[]` arrays, both text renderings, report byte equality |
| `checkRecords` | everything in `checkOutcomes` **plus**, per check, `checks[].outcome`, `checks[].subjectDigests`, `checks[].scope`, the ordered list of `checks[].witnesses[].type`, and the witness payloads in the table of §2.3 | `checks[].checker` (§2.4), diagnostics `message` text, `quoteBase64`, witness ordering where §2.3 says it is a set |
| `digests` | everything in `checkOutcomes` plus `identities.packageIdentity` (exactly), `artifacts[].digest`, `sources[].digest`, `inputs[].digest`, `build.normalizedInputDigest`, and each declared claim-file digest — recomputed by the implementation, reported where its report carries them | ordering of the per-file identity arrays |

Why the case set records no expected diagnostic codes: a `diagnosticCodesExact` expectation compares
the whole emitted set, which includes codes outside the three checks (`pap.check.failed`,
`pap.claims.producer-mismatch`, `pap.package.claim-invalid`) and the `limitations[]` content that
§3 A6 leaves to Phase 2c. Comparing the check outcomes keeps T1 about the checks, not about the
diagnostic surface those checks share with the rest of the verifier.

`verificationRecordIdentity` is **never** compared across implementations: it includes
`checkerIdentity` (RFC §5.8, §5.9). It is compared only for the implementation's own two runs of the
same case.

### 2.2 The compared case set

[`cases-phase2b.json`](../../pap/fixtures/pap-v0.1/cases-phase2b.json) selects cases from the frozen
[`cases.json`](../../pap/fixtures/pap-v0.1/cases.json) corpus; it does not add, modify or renumber a
case. Its cases are the ones the **Phase 2b gate decides**, which is deliberately narrower than "a case that
has a check entry":

- a check outcome **decides** the case: the check is `FAIL` and the failing assertion is the one
  that makes the verdict `FAIL` (F02–F06, F20, F71, F73–F79);
- a check reports `NOT_EVALUATED` because its **claim file is absent** while the manifest declares
  the check required — the case the gate must get right for an incomplete package (F44, F45);
- the clean baseline F01, where all three checks must be `PASS`.

That is 17 cases: 14 with a deciding check, two `NOT_EVALUATED`-by-absent-claim, and F01:

- `digest-integrity`: F02, F03, F04, F20, F71;
- `source-quote`: F05, F73, F74, F44;
- `relation-consistency`: F06, F75, F76, F77, F78, F79, F45;
- clean baseline: F01.

Every expectation was re-observed from the reference verifier at the case-set commit and agrees with
`cases.json` on `exitCode`, `verdict`, `coverage.full` and each check outcome, and the family of each
case agrees with `cases.json`'s own `dimensions.checks`.

Deliberately **out**, beyond the Phase 2a surface already compared by C6 (F21, F22, F29, F30,
F50–F56, F60, F84) and the Tier B and limit cases (Phase 2c/2d):

- **F58** — the provenance claim is cross-field invalid, so `cases.json` decides it by
  `integrity.package: FAIL` with no check entry; the verdict never reaches the source-quote
  assertion. It is a §7.4 rule 1 case, not a check case, and it moves to the check-cross-field
  slice when the RFC distinguishes the two.
- **F70** — the package identity itself is invalid, so every check is `NOT_EVALUATED` for a reason
  outside the checks; like F58 it decides nothing about a check outcome.
- **`NOT_EVALUATED` for a reason outside the check** (a resource limit, an unsupported claim
  version) — Phase 2d and Phase 2c.

### 2.3 Check records: what an implementation must emit

The check record is Appendix D.5 and RFC §8.2. Its compared content is the pinned evidence table of
RFC §8.2, split by what the comparison can ask of three independent readings. Appendix D.5 requires
every witness field named below, so a missing field is a schema failure, not a comparison result.

| Check | Required comparisons | Advisory (recorded, not fatal) |
|---|---|---|
| `pap.check.digest-integrity/1` | `package` **exact**; `build.normalizedInputDigest` from the manifest against the recomputed set digest when the implementation reports both (RFC §8.4 step 5) — the report carries it in `identities.normalizedInputDigest`, so compare those two rather than a record field; `artifacts`, `sources`, `inputs`, `claims` in `subjectDigests` as sets of `(id, digest)`; `scope.artifacts` and `scope.sources` as sets; the multiset of `(subject.kind, subject.id)` over `recomputed-digest` witnesses — a witness per compared subject has no declared `id` for the package subject, so its `(kind, id)` is what is compared | the order of the witnesses (§3 A1); the `declared`/`computed` pair of an **input** witness, because RFC §8.2 does not say whether the witness value is the `pap.input.file.v1` digest or the raw bytes (§3 A7) |
| `pap.check.source-quote/1` | `package` **exact**; `sources` as a set of `(id, digest)`; `claims` limited to `provenance`; `scope.bindings`, `scope.evaluated`, `scope.unavailable` **exact**; `scope.sources` as a set; the set of `source-span` witnesses by `(sourceId, sourceDigest, range.start, range.end, quoteDigest, extractedDigest)` | witness order; whether a binding whose range is invalid emits a span at all (§3 A2 — the reference emits none for F73) |
| `pap.check.relation-consistency/1` | `package` **exact**; `claims` limited to `relations`; `scope.entities` and `scope.edges` **exact**; exactly one `relation-violation-list`, and both reports agree on whether it is empty | the `violations[]` entries when the list is non-empty: one edge may legitimately produce several entries, and the reference does so for F77/F79 (§3 A3) |

`checkVersion` is compared exactly (`"1"`). A check the implementation does not implement is
`UNSUPPORTED` and counts as **not evaluated** for T1 (§2.6), not as a pass.

### 2.4 Checker identity

`checks[].checker.id`, `.version` and `.implementationDigest` are the implementation's own identity
(RFC §5.8); they are recorded, and never compared across implementations. Every independent report
must name its own verifier id (`pap.verifier.<impl>`) in `verifier.id` and the same value in
`checks[].checker.id`.

### 2.5 Required versus advisory

- **Required for T1:** `checkOutcomes` on the full §2.2 set for all three implementations; the
  `checkRecords` fields of §2.3; `digests` where the implementation reports identities. A required
  disagreement is a **batch failure**: the implementations did not agree on what the case decides.
- **Advisory:** violation-entry granularity (§2.3, relation-consistency); any difference in
  diagnostics ordering; any difference in a message text; any difference in an identity field that
  §2.1 excludes. Advisory differences are recorded in the evidence and do not fail the batch.
- **Not a disagreement at all:** `UNSUPPORTED`, `NOT_EVALUATED` and `ABSENT` on one side, when the
  other side evaluated the check — the outcome was not evaluated on both sides (the Phase 2a
  disagreement rule, [`sdlc-pipeline.md`](../architecture/sdlc-pipeline.md) §5.1, #225). For T1 such
  a row is a **gap to close**, not a disagreement: an implementation that reports `UNSUPPORTED`
  leaves T1 unmet for that check.

### 2.6 Acceptance of a Phase 2b run

A Phase 2b batch is **accepted** when every independent implementation reports an evaluated outcome
(`PASS`, `FAIL` or `NOT_EVALUATED`) for **all three** required checks on **every** case of the set,
every required comparison agrees, and every advisory difference is recorded. `UNSUPPORTED` for any
required check anywhere fails acceptance until the implementation closes it — that is exactly the
state C6 records today for the Phase 2a set.

An accepted batch is evidence for T1; it does not close Gate 2, does not publish a verifier and
promotes no CORE-000 claim to `independently_verified`.

## 3. Ambiguities found while preparing the case set (reference-only today)

These are recorded for the RFC, not decided here. Each is either excluded from the compared set
(§2.1–§2.5) or compared as a relation, so no implementation has to guess a reference choice.

| # | Where | The ambiguity | How Phase 2b avoids depending on it |
|---|---|---|---|
| A1 | RFC §8.2 | the evidence table fixes the witness order («artifacts, embedded sources, inputs, declared claims») and says implementations MUST NOT reorder them, but the `subjectDigests` arrays and `scope` are not given an order, and D.5 lists the subjects in a different order (`artifacts, sources, inputs, claims`). Two conformant records can therefore differ in the order of `subjectDigests` keys. | witnesses compared as a multiset; `subjectDigests` compared as sets (§2.3) |
| A2 | RFC §8.5 step 3 vs Appendix D.5 | the paragraph after the witness table says §8.2 pins the record evidence; §8.5 step 3 emits one `source-span` per evaluated binding «in provenance-claim order» and step 2 says a range failure emits no span, so the number of witnesses can differ between implementations that agree on the outcome. | spans compared as a set; count advisory |
| A3 | RFC §8.6.7 | for a violation list the RFC pins the sort key `(code, subject, detail)` but not whether one edge may produce several entries (e.g. a kind mismatch on both endpoints). | emptiness and non-emptiness compared; entries advisory |
| A4 | RFC §4.3.4 | the payload read order *is* normative («artifacts, then embedded sources, then inputs, then claims, each in manifest order»), so the `computed` values on a total-byte stop agree across implementations. What is left open is only the **advisory** budget a verifier may apply to its own scan, which the RFC leaves implementation-defined. | the 2b set contains no limit case (Phase 2d), so no decision depends on it |
| A5 | RFC §4.9, §11.4 | the strict-JSON member set an implementation must reject is specified for the manifest; for a check record with an unknown member the outcome is `checks[]` schema failure, which implementations may report as `FAIL` or refuse to emit. | the 2b set contains no schema-invalid check records |
| A6 | RFC §6.9, §7.7 | a limitation is required for every non-positive required dimension. For a `NOT_EVALUATED` *check* the RFC names the diagnostic `pap.check.not-evaluated` and the reference emits it in both `diagnostics[]` and `limitations[]`, but the RFC does not say the limitation list must mirror the diagnostic; an implementation may put the reason in one place and not the other and still explain the status. | Phase 2b compares check outcomes, not the `diagnostics[]`/`limitations[]` arrays; the corpus's own `diagnosticCodes`/`limitationCodes` stay the normative statement |
| A7 | RFC §8.2 / §5.2 vs Appendix D.5 | `pap.artifact.v1`, `pap.source.raw.v1` and `pap.claims.v1` hash raw bytes, and `pap.quote.v1` hashes the extracted span, but neither §8.2 nor D.5 says which digest an **input** witness must show: the manifest value (`pap.input.file.v1`) or a recomputation over the same bytes. The reference reports manifest digest as `declared` and the `pap.input.file.v1` recomputation as `computed` (verified on F04). | input witnesses are compared on `(subject.kind, subject.id)` only; `declared`/`computed` are advisory (§2.3) |

## 4. Deliverables owned by #333

- the case set and this record (this change);
- a Phase 2b batch in the blind-lab set, and the pinned implementation archives;
- an `independent.ts` comparison mode for `checkRecords`/`checkOutcomes` (§2.1), reusing the existing
  disagreement rule;
- a refreshed [`pipeline-evidence.md`](../architecture/pipeline-evidence.md) with the Phase 2b matrix;
- the T1 row of ODR-PAP-007 and the `implementation-status.md` H2/H3 rows updated with that evidence.

## 5. Non-goals

- No change to the reference verifier, its schemas, diagnostics, verdict model or corpus.
- No RFC amendment: the seven ambiguities in §3 are recorded, not resolved.
- No Phase 2c/2d, Tier B, Gate 2 or RFC §9.1 conformance claim.

## 6. Owner approval

The maintainer asked for the Phase 2b handoff package on 2026-12-02 and will hand delivery to a
fresh blind-lab session; [issue #333](https://github.com/agent-federation/contract-builder/issues/333)
carries the acceptance checklist. This record is the comparison profile that checklist is measured
against.