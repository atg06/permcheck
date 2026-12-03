from __future__ import annotations

import os
import stat
from pathlib import Path

KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}


def audit_file(path: Path, mode: int):
    """Return a list of problem descriptions for one file mode."""
    problems = []
    if mode & stat.S_IWOTH:
        problems.append("world-writable")
    if (mode & stat.S_IXUSR) and (mode & (stat.S_IWGRP | stat.S_IWOTH)):
        problems.append("executable and writable by group/others")
    is_key = path.name in KEY_NAMES or path.name.lower().endswith(KEY_SUFFIXES)
    if is_key and mode & (stat.S_IRWXG | stat.S_IRWXO):
        problems.append("private key readable/writable by group or others (use 600)")
    return problems


def audit(root) -> list:
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            for problem in audit_file(p, stat.S_IMODE(st.st_mode)):
                findings.append((str(p), oct(stat.S_IMODE(st.st_mode)), problem))
    return findings
