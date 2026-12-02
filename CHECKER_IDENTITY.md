# Checker Identity

`pap-py-p2b-005` — repair branch (independent baseline + audit-guided repairs).

- verifier.id: `pap.verifier.independent-py`
- verifier.version: `0.1.0`
- implementationDigest: `sha256:3c37bca4df23cd59c8d5b05eb0da922f71ca5d6e4128b9ddd68534cd8eccdece`
- checkerIdentity: `sha256:5caa93b64a6a4e5b0e677d77e30e2a9b1124aa4a2d9a7ae9078f73a3db806ccf`

Command that emits them:
```
./pap-verify --print-identity
```

Appendix E.3: PASS — both constants reproduced exactly
(`implementationDigest = sha256:73f738b7…`, `checkerIdentity = sha256:15a0b014…`),
asserted in `tests/test_identity.py`.

Recomputed after the F73 and F04/F71 repairs because `pap_verify/verifier.py` is inside the checker
closure. Previous value on `pap-py-p2b-003/004`: `sha256:b2292ccc…`.

The reports under `reports/` are regenerated with this code, so every `report.json` carries
`verifier.implementationDigest = sha256:3c37bca4df23cd59c…`.
