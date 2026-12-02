import json, os, subprocess, unittest

BASE = __import__("os").environ.get("PAP_BASE", "/workspace/contract-builder-independent-py-p2b")
VERIFIER = os.path.join(BASE, "pap-verify")

def run_case(case_dir):
    cwd = os.path.join(BASE, case_dir)
    p = subprocess.run([VERIFIER, "verify", ".", "--trust-policy", "../trust-policy/unsigned-valid.json", "--format", "json", "--now", "2026-11-02T00:00:00Z"], cwd=cwd, capture_output=True, text=True)
    return p, json.loads(p.stdout)

class TestChecks(unittest.TestCase):
    def test_base_all_pass(self):
        p, d = run_case("pap/fixtures/pap-v0.1/F01-unchanged")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(d["verdict"], "PASS")
        for r in d["dimensions"]["checks"]["results"]:
            self.assertEqual(r["outcome"], "PASS")

    def test_source_quote_fail(self):
        p, d = run_case("pap/fixtures/pap-v0.1/F05-quote-span")
        self.assertEqual(p.returncode, 1)
        res = {r["checkId"]: r["outcome"] for r in d["dimensions"]["checks"]["results"]}
        self.assertEqual(res["pap.check.source-quote/1"], "FAIL")

    def test_absent_claim_not_evaluated(self):
        p, d = run_case("pap/fixtures/pap-v0.1/F44-no-provenance")
        res = {r["checkId"]: r["outcome"] for r in d["dimensions"]["checks"]["results"]}
        self.assertEqual(res["pap.check.source-quote/1"], "NOT_EVALUATED")
        self.assertEqual(d["verdict"], "INCOMPLETE")

    def test_determinism(self):
        p1, d1 = run_case("pap/fixtures/pap-v0.1/F01-unchanged")
        p2, d2 = run_case("pap/fixtures/pap-v0.1/F01-unchanged")
        # normalize paths
        for d in (d1, d2):
            d["package"]["path"] = "X"
            d["policy"]["path"] = "Y"
        self.assertEqual(json.dumps(d1, sort_keys=True), json.dumps(d2, sort_keys=True))

if __name__ == "__main__":
    unittest.main()
