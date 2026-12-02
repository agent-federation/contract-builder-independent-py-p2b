# Snapshot Provenance

## Source

Repository: agent-federation/contract-builder

Commit:
d04c21edccbc4da0b185e9e503269d63b9b3f9d3

PAP version: 0.1

Phase: 2b

## Purpose

This repository contains a frozen specification and conformance material snapshot for an
independent PAP v0.1 verifier implementation of the three required checks —
`pap.check.digest-integrity/1`, `pap.check.source-quote/1`, `pap.check.relation-consistency/1` —
for the Phase 2b interoperability experiment.

## Included materials

| Path | What it is | Why |
|---|---|---|
| `docs/architecture/portable-assurance-package-rfc.md` | PAP v0.1 RFC, in full | the normative contract; Phase 2b reads §8.1–§8.7 with §4.3.3, §5.2, §7.2/§7.4, Appendix C, D.1/D.2/D.5, J.2–J.3 |
| `docs/decisions/ODR-PAP-009-phase-2b-conformance-profile.md` | Phase 2b conformance profile | fixes what is compared and records the A1–A7 ambiguities the RFC leaves open |
| `pap/schemas/*.json` | Appendix A/B/C/D.5 schemas | report and check-record validation contracts |
| `pap/fixtures/pap-v0.1/base/` | the base package | reference shape the case fixtures mutate |
| `pap/fixtures/pap-v0.1/<case fixture>/` | 17 complete static packages | one per Phase 2b case |
| `pap/fixtures/pap-v0.1/trust-policy/` | trust policy files | the case commands pass them with `--trust-policy` |
| `pap/fixtures/pap-v0.1/cases.json` | the normative §12 corpus | fixture semantics |
| `pap/fixtures/pap-v0.1/cases-phase2b.json` | the 17 case inputs | **oracle removed** — see below |

See `manifest.json` for the exact file inventory and checksums.

## The case set carries no expected outcomes

`cases-phase2b.json` in the source repository records, per case, an `expect` block, plus
`comparedByCase`, `notCompared`, `checkFamily` and a `summary` that restate expected outcomes.
Those are the harness owner's oracle.

In this snapshot the oracle is removed: each case keeps only `caseId`, `profile`, `fixture` and
`command`, and the file declares `expectWithheld: true`. An implementation that reads expected
outcomes tunes to them instead of implementing the checks, which is exactly what this experiment
measures the absence of. The expected outcomes are compared by the harness owner after the reports
exist.

This withholding is the only difference between this file and its source. Every other file is a
byte-identical copy.

## Excluded materials

The snapshot intentionally excludes:

- the reference verifier implementation source (`pap/src/`, its `bin/`, CLI entry points);
- its tests, test helpers and internal utilities;
- implementation reports, audit findings and Gate reports;
- implementation PR discussions and review comments;
- other independent implementations (Go, Python, Rust) and their outputs;
- `pap/fixtures/pap-v0.1/cases-phase2a.json`, `archive.tar` and the Phase 2a fixture corpus
  (outside Phase 2b scope — the Phase 2b case fixtures are included individually);
- runtime and package-manager configuration.

These exclusions preserve implementation independence.

## Authority

The RFC is the normative specification. The schemas and the case fixtures are normative data.
ODR-PAP-009 fixes the comparison, not the behavior.

## Integrity

File-level SHA-256 checksums are provided in `SHA256SUMS`. Verify with
`python3 tools/verify_snapshot.py`.

## Target implementation

Language: python