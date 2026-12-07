import io
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from permcheck.cli import main
from permcheck.core import audit, audit_dir, audit_file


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

    def test_custom_named_key_in_ssh_dir(self):
        header = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"
        with tempfile.TemporaryDirectory() as d:
            ssh = Path(d, ".ssh"); ssh.mkdir()
            for name in ("id_rsa_github", "deploy_key"):
                key = Path(ssh, name); key.write_text(header)
                self.assertTrue(any("private key" in x for x in audit_file(key, 0o644)), name)
                self.assertEqual(audit_file(key, 0o600), [], name)
            Path(ssh, "id_rsa_github.pub").write_text(header)
            Path(ssh, "config").write_text("Host *\n")
            Path(ssh, "blob").write_bytes(b"\x00\xff" * 100)
            for name in ("id_rsa_github.pub", "config", "blob", "missing"):
                self.assertEqual(audit_file(Path(ssh, name), 0o644), [], name)
            outside = Path(d, "deploy_key"); outside.write_text(header)
            self.assertEqual(audit_file(outside, 0o644), [])  # only .ssh dirs are read

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_audit_dir(self):
        with tempfile.TemporaryDirectory() as d:
            ok = Path(d, "ok.txt"); ok.write_text("x"); ok.chmod(0o644)
            bad = Path(d, "bad.txt"); bad.write_text("x"); bad.chmod(0o666)
            res = audit(d)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0][0].endswith("bad.txt"))

    def test_dir_modes(self):
        self.assertTrue(audit_dir(Path("shared"), 0o777))
        self.assertEqual(audit_dir(Path("tmp"), 0o1777), [])  # sticky bit, like /tmp
        self.assertEqual(audit_dir(Path("home"), 0o755), [])

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_audit_world_writable_subdir(self):
        with tempfile.TemporaryDirectory() as d:
            sub = Path(d, "upload"); sub.mkdir(); sub.chmod(0o777)
            res = audit(d)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0][0].endswith("upload"))
            self.assertIn("directory", res[0][2])
            sub.chmod(0o1777)
            self.assertEqual(audit(d), [])

    def test_missing_directory_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main([str(Path(d, "nope"))]), 2)
            self.assertIn("path not found", err.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_single_file_and_several_paths(self):
        with tempfile.TemporaryDirectory() as d:
            key = Path(d, "id_ed25519"); key.write_text("x"); key.chmod(0o644)
            res = audit(key)
            self.assertEqual(len(res), 1)
            self.assertIn("private key", res[0][2])
            key.chmod(0o600)
            self.assertEqual(audit(key), [])
            other = Path(d, "sub"); other.mkdir(); other.chmod(0o755)
            bad = Path(other, "w.txt"); bad.write_text("x"); bad.chmod(0o666)
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main([str(key)]), 0)
                self.assertEqual(main([str(key), str(other)]), 1)

    @unittest.skipIf(os.name == "nt", "POSIX permissions only")
    def test_overlapping_paths_report_once(self):
        with tempfile.TemporaryDirectory() as d:
            sub = Path(d, "sub"); sub.mkdir()
            bad = Path(sub, "w.txt"); bad.write_text("x"); bad.chmod(0o666)
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()) as err:
                self.assertEqual(main([d, str(sub), str(bad), d]), 1)
            self.assertEqual(out.getvalue().count("w.txt"), 1)
            self.assertIn("1 finding(s)", err.getvalue())


if __name__ == "__main__":
    unittest.main()
