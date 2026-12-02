import hashlib
import os
import unittest

BASE = os.environ.get("PAP_BASE", "/workspace/contract-builder-independent-py-p2b")
from pap_verify.canonical import H, jcs, parse_json_strict

class TestCanonical(unittest.TestCase):
    def test_domain_separation(self):
        for domain, expected in [
            ("pap.artifact.v1", "sha256:49ade3eaed5c81a07ee5245b923abe3c629747f0eebe57a0052307d5965d5112"),
            ("pap.source.raw.v1", "sha256:8240a5313b027e89a99054c87e683a87d68f59dc566a40f16aa68edcbf1a81b7"),
            ("pap.package.v1", "sha256:4cb73e2896d009395089ea045b54b15eea2bc4c03e519bc08dc0f619da308308"),
        ]:
            self.assertEqual(H(domain, b"hello"), expected)

    def test_framing_ambiguity(self):
        from pap_verify.framing import frame_record
        a = frame_record("x", ["ab", "c"])
        b = frame_record("x", ["a", "bc"])
        self.assertNotEqual(hashlib.sha256(b"pap.test.v1"+b"\x00"+a).hexdigest(),
                           hashlib.sha256(b"pap.test.v1"+b"\x00"+b).hexdigest())
        # expected digests
        def H(domain, octets):
            return "sha256:"+hashlib.sha256(domain.encode()+b"\x00"+octets).hexdigest()
        self.assertEqual(H("pap.test.v1", a), "sha256:a4ff1eac1c490e25d4a23ef485f9219a4a51b2c370ba86ed20ba0d8e5c7334e5")
        self.assertEqual(H("pap.test.v1", b), "sha256:19777dd70824683c8483961510324f7656c03378f3a4b64192e8bee7ff0ecff2")

    def test_jcs_utf16_key_order(self):
        obj = {"a":1, "😀":2, "\ufffd":3, "A":4, "b":5}
        canon = jcs(obj)
        self.assertEqual(canon, '{"A":4,"a":1,"b":5,"😀":2,"\ufffd":3}')
        import hashlib
        self.assertEqual("sha256:"+hashlib.sha256(canon.encode()).hexdigest(),
                         "sha256:9267454f732ed7ef9939b28dc1e451c88c2967ff4a6b1746bf638d313e72b508")

    def test_jcs_string_escaping(self):
        obj = {"s": "\x01\t\n\"\\" + "é😀"}
        canon = jcs(obj)
        self.assertEqual(canon, '{"s":"\\u0001\\t\\n\\"\\\\é😀"}')
        import hashlib
        self.assertEqual("sha256:"+hashlib.sha256(canon.encode()).hexdigest(),
                         "sha256:9033f8f21bc1c3367ebcad55e2298bf113b63f9e5f21c20678de00e760c5ff5d")

    def test_numbers_invalid(self):
        for bad in ["9007199254740992", "1.0", "1e3", "-0"]:
            with self.assertRaises(Exception):
                parse_json_strict(bad)

    def test_input_normalization(self):
        raw = bytes.fromhex("613a20310d0a623a20320d0a")
        # per-file digest
        from pap_verify.package import Package
        # compute manually
        text = raw.decode("utf-8").replace("\r\n","\n").replace("\r","\n")
        norm = text.encode("utf-8")
        from pap_verify.framing import frame_record
        rec = frame_record("input", ["inputs/crlf.yml", norm])
        from pap_verify.canonical import H
        self.assertEqual(H("pap.input.file.v1", rec), "sha256:2633064c5d3066746beae7416e97e87816fe9b031c6f57af4c9b02ca1c00453b")
        payload = frame_record("input", ["inputs/crlf.yml", norm])
        self.assertEqual(H("pap.input.set.v1", payload), "sha256:92e9ec329516a5672fc40fd0b4474f2a2fd7790d87817c37b772af3347df2021")

    def test_package_identity_e1(self):
        import json
        from pap_verify.canonical import jcs, H, parse_json_strict
        m = json.load(open(BASE + '/pap/fixtures/pap-v0.1/F01-unchanged/assurance-package.json'))
        # re-parse strict from file to preserve? json.load okay. Compute identity from parsed object.
        # Need canonical bytes match E.1? We'll just check digest.
        # Re-read raw and parse strict
        raw = open(BASE + '/pap/fixtures/pap-v0.1/F01-unchanged/assurance-package.json').read()
        obj = parse_json_strict(raw)
        ident = H('pap.package.v1', jcs(obj).encode('utf-8'))
        self.assertEqual(ident, 'sha256:77a8d1d0882428efdfa5bfc38faa1ff7ba772aff9373b9e6135a8bb744119020')

if __name__ == "__main__":
    unittest.main()
