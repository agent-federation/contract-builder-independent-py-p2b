import unittest
from pap_verify.identity import extension_closure_digest
from pap_verify.canonical import H, jcs

class TestIdentity(unittest.TestCase):
    def test_e3(self):
        files = [
            ("src/checks/digest.ts", b'export const checkId = "pap.check.digest-integrity/1";\n'),
            ("src/checks/source.ts", b'export const spanCheck = true;\n'),
        ]
        deps = [("zod", "3.23.8", "sha512-9K5fXZ0G8p3oUo4WQ9m2l1v0B9m3r7Yqk1s2V4pL6c0=")]
        impl = extension_closure_digest("checker", "pap.verifier.reference", "0.1.0", files, deps)
        self.assertEqual(impl, "sha256:73f738b733b177c04597b0e6ab9c4d267059ea1556e6f943d543c252c5ef15c0")
        checker = H("pap.checker.identity.v1", jcs({"id": "pap.verifier.reference", "version": "0.1.0", "implementationDigest": impl}))
        self.assertEqual(checker, "sha256:15a0b0149dc95f7b9711e7b28fc4189ed8539b03ffd2c96e967205316d75963f")

    def test_self_check_directions(self):
        from pap_verify.identity import extension_closure_digest
        files = [("a.py", b"x")]
        base = extension_closure_digest("checker", "id", "1", files, [])
        # change byte inside
        changed = extension_closure_digest("checker", "id", "1", [("a.py", b"y")], [])
        self.assertNotEqual(base, changed)
        # outside file not in closure -> same
        self.assertEqual(base, extension_closure_digest("checker", "id", "1", files, []))

if __name__ == "__main__":
    unittest.main()
