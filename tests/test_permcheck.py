import os
import stat
import tempfile
import unittest
from pathlib import Path

from permcheck.core import audit, audit_file


class T(unittest.TestCase):
    def test_modes(self):
        self.assertEqual(audit_file(Path("a.txt"), 0o644), [])
        self.assertIn("world-writable", audit_file(Path("a.txt"), 0o666))
        self.assertTrue(any("executable" in x for x in audit_file(Path("run.sh"), 0o775)))
        self.assertTrue(any("private key" in x for x in audit_file(Path("id_rsa"), 0o644)))
        self.assertEqual(audit_file(Path("id_rsa"), 0o600), [])
        self.assertTrue(audit_file(Path("server.PEM"), 0o640))

    def test_security_key_names(self):
        # FIDO/U2F keys created by `ssh-keygen -t ed25519-sk` / `ecdsa-sk`
        for name in ("id_ed25519_sk", "id_ecdsa_sk"):
            self.assertTrue(any("private key" in x for x in audit_file(Path(name), 0o644)), name)
            self.assertEqual(audit_file(Path(name), 0o600), [], name)
        self.assertEqual(audit_file(Path("id_ed25519_sk.pub"), 0o644), [])

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_audit_dir(self):
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d, "ok.txt"); ok.write_text("x"); ok.chmod(0o644)
            bad = Path(d, "bad.txt"); bad.write_text("x"); bad.chmod(0o666)
            res = audit(d)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0][0].endswith("bad.txt"))


if __name__ == "__main__":
    unittest.main()
