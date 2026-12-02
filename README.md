# PAP v0.1 — Independent Verifier (Phase 2b)

An independent implementation of the three required **Portable Assurance Package (PAP) v0.1**
checks — `digest-integrity`, `source-quote`, `relation-consistency` — built from the frozen
normative snapshot in [`snapshot/`](snapshot), for the Phase 2b interoperability experiment.

**Read [`AGENT_BRIEF.md`](AGENT_BRIEF.md) first.** It is the task: what to implement, what to
produce, and what is forbidden.

## Layout

| Path | What it is |
|---|---|
| `AGENT_BRIEF.md` | The task brief for this implementation |
| `docs/architecture/portable-assurance-package-rfc.md` | PAP v0.1 RFC (normative) |
| `docs/decisions/ODR-PAP-009-phase-2b-conformance-profile.md` | Phase 2b comparison profile (what is compared, and the A1–A7 ambiguities the RFC leaves open) |
| `pap/schemas/` | Appendix A/B/C/D.5 JSON schemas (normative) |
| `pap/fixtures/pap-v0.1/` | Frozen conformance corpus: `base/`, the case fixtures, `trust-policy/`, `cases.json`, `cases-phase2b.json` |
| `snapshot/` | Bundle inventory: `manifest.json`, `SHA256SUMS`, provenance notices |
| `src/` | The implementation (this is what you write) |
| `tools/verify_snapshot.py` | Owner-side snapshot integrity verifier |

## Verify the input bundle

```bash
python3 tools/verify_snapshot.py
```

Everything under `docs/`, `pap/` and `snapshot/` is frozen normative input. Do not modify it. If a
checksum fails, stop and report it.

## Build and test

<!-- Replace with the real commands for this implementation. -->

The build and test commands, the verifier's entry point, and the toolchain version are decisions
of this implementation and must be recorded in the implementation report (`AGENT_BRIEF.md` §9–§10).

## Ground rules

- Implement from the RFC and the supplied schemas and fixtures alone.
- Do not read, fetch or search for any other implementation of PAP, including the reference one.
- The expected outcomes of the Phase 2b case set are **not** in this repository; they are compared
  by the experiment owner after the reports exist.
- Report what you could not implement as `UNSUPPORTED` or in the limitation register — that is a
  measurement, not a failure.