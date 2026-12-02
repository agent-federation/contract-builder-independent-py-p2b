import sys, os, json, unittest, subprocess, hashlib
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from pap_verifier.jcs import canonical, jcs_bytes
from pap_verifier.digest import H, frame_record
from pap_verifier.normalize import normalize_input_bytes
from pap_verifier.timeutil import parse_rfc3339, format_utc

class TestVectors(unittest.TestCase):
    def test_package_identity(self):
        manifest = json.loads(open(ROOT/"pap/fixtures/pap-v0.1/base/assurance-package.json").read())
        # canonical must match Appendix E.1 expected identity
        import json as J
        # load canonical string from RFC? just compute
        ident = H("pap.package.v1", jcs_bytes(manifest))
        self.assertEqual(ident, "sha256:77a8d1d0882428efdfa5bfc38faa1ff7ba772aff9373b9e6135a8bb744119020")

    def test_H_domain(self):
        self.assertEqual(H("pap.artifact.v1", b"hello"), "sha256:49ade3eaed5c81a07ee5245b923abe3c629747f0eebe57a0052307d5965d5112")

    def test_framing_ambiguity(self):
        d1 = H("pap.test.v1", frame_record("x", ["ab","c"]))
        d2 = H("pap.test.v1", frame_record("x", ["a","bc"]))
        self.assertEqual(d1, "sha256:a4ff1eac1c490e25d4a23ef485f9219a4a51b2c370ba86ed20ba0d8e5c7334e5")
        self.assertEqual(d2, "sha256:19777dd70824683c8483961510324f7656c03378f3a4b64192e8bee7ff0ecff2")

    def test_input_normalization(self):
        raw = bytes.fromhex("613a20310d0a623a20320d0a")
        nb = normalize_input_bytes(raw, "lf")
        self.assertEqual(nb.hex(), "613a20310a623a20320a")
        per = H("pap.input.file.v1", frame_record("input", ["inputs/crlf.yml", nb]))
        self.assertEqual(per, "sha256:2633064c5d3066746beae7416e97e87816fe9b031c6f57af4c9b02ca1c00453b")
        sett = H("pap.input.set.v1", frame_record("input", ["inputs/crlf.yml", nb]))
        self.assertEqual(sett, "sha256:92e9ec329516a5672fc40fd0b4474f2a2fd7790d87817c37b772af3347df2021")

    def test_jcs_edge_utf16(self):
        obj = {"a":1,"😀":2,"\ufffd":3,"A":4,"b":5}
        c = canonical(obj)
        self.assertEqual(hashlib.sha256(c.encode()).hexdigest(), "9267454f732ed7ef9939b28dc1e451c88c2967ff4a6b1746bf638d313e72b508")

    def test_jcs_string_escape(self):
        s = "\u0001" + "\t" + "\n" + "\"" + "\\" + "é" + "😀"
        c = canonical({"s": s})
        self.assertEqual(len(c.encode()), 28)
        self.assertEqual(hashlib.sha256(c.encode()).hexdigest(), "9033f8f21bc1c3367ebcad55e2298bf113b63f9e5f21c20678de00e760c5ff5d")

    def test_jcs_rejects_invalid_numbers(self):
        with self.assertRaises(Exception):
            canonical(9007199254740992)
        # float invalid
        with self.assertRaises(Exception):
            jcs_bytes(1.0)

class TestChecks(unittest.TestCase):
    def test_f01_pass(self):
        d = json.loads(open(ROOT/"reports/F01-unchanged/report.json").read())
        self.assertEqual(d["verdict"], "PASS")
        outcomes = {c["checkId"]: c["outcome"] for c in d["checks"]}
        self.assertEqual(outcomes["pap.check.digest-integrity/1"], "PASS")
        self.assertEqual(outcomes["pap.check.source-quote/1"], "PASS")
        self.assertEqual(outcomes["pap.check.relation-consistency/1"], "PASS")

    def test_f44_not_evaluated(self):
        d = json.loads(open(ROOT/"reports/F44-no-provenance/report.json").read())
        outcomes = {c["checkId"]: c["outcome"] for c in d["checks"]}
        self.assertEqual(outcomes["pap.check.source-quote/1"], "NOT_EVALUATED")

    def test_f45_not_evaluated(self):
        d = json.loads(open(ROOT/"reports/F45-no-relations/report.json").read())
        outcomes = {c["checkId"]: c["outcome"] for c in d["checks"]}
        self.assertEqual(outcomes["pap.check.relation-consistency/1"], "NOT_EVALUATED")

    def test_determinism(self):
        work = ROOT/"pap/fixtures/pap-v0.1/F01-unchanged"
        pap = ROOT/"src/pap"
        r1 = subprocess.run([str(pap),"verify",".","--trust-policy","../trust-policy/unsigned-valid.json","--format","json","--now","2026-11-02T00:00:00Z"], cwd=str(work), capture_output=True, text=True)
        r2 = subprocess.run([str(pap),"verify",".","--trust-policy","../trust-policy/unsigned-valid.json","--format","json","--now","2026-11-02T00:00:00Z"], cwd=str(work), capture_output=True, text=True)
        self.assertEqual(r1.stdout, r2.stdout)

if __name__ == "__main__":
    unittest.main()
