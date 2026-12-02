# Two-way closure self-check

Repair branch `pap-py-p2b-005`. Re-run against the current code; the previous version of this file
carried the pre-repair digest `sha256:b2292ccc…`.

Closure covers the 8 `pap_verify/*.py` files.

Included file (inside checker closure): `pap_verify/__init__.py`
- beforeDigest: `sha256:3c37bca4df23cd59c8d5b05eb0da922f71ca5d6e4128b9ddd68534cd8eccdece`
- afterDigest:  `sha256:cd320c9c6066916cc18f267b0fca97f50fba88e714a0b0a104d4137dedc218bd`
- changed: `true`
- command: append a comment line to `pap_verify/__init__.py`, run `./pap-verify --print-identity`

Excluded file (outside checker closure): `README.md`
- beforeDigest: `sha256:3c37bca4df23cd59c8d5b05eb0da922f71ca5d6e4128b9ddd68534cd8eccdece`
- afterDigest:  `sha256:3c37bca4df23cd59c8d5b05eb0da922f71ca5d6e4128b9ddd68534cd8eccdece`
- changed: `false`
- command: append a line to `README.md`, run `./pap-verify --print-identity`

Both directions hold. A constant placeholder cannot pass this.

## Appendix E.3

Reproduced exactly, asserted in `tests/test_identity.py`:

- `implementationDigest = sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0`
- `checkerIdentity      = sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f`
