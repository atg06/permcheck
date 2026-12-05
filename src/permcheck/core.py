from __future__ import annotations

import os
import stat
from pathlib import Path

KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
KEY_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv"}


def _looks_like_private_key(path: Path) -> bool:
    """True for a file in a .ssh directory whose first line is a PEM/OpenSSH private key header."""
    if path.parent.name != ".ssh" or path.name.endswith(".pub"):
        return False
    try:
        with open(path, "rb") as f:
            first = f.read(64).split(b"\n", 1)[0].strip()
    except OSError:
        return False
    return first.startswith(b"-----BEGIN ") and first.endswith(b"PRIVATE KEY-----")


def audit_file(path: Path, mode: int):
    """Return a list of problem descriptions for one file mode."""
    problems = []
    if mode & stat.S_IWOTH:
        problems.append("world-writable")
    if (mode & stat.S_IXUSR) and (mode & (stat.S_IWGRP | stat.S_IWOTH)):
        problems.append("executable and writable by group/others")
    is_key = path.name in KEY_NAMES or path.name.lower().endswith(KEY_SUFFIXES)
    if not is_key and mode & (stat.S_IRWXG | stat.S_IRWXO):
        is_key = _looks_like_private_key(path)
    if is_key and mode & (stat.S_IRWXG | stat.S_IRWXO):
        problems.append("private key readable/writable by group or others (use 600)")
    return problems


def audit_dir(path: Path, mode: int):
    """Return a list of problem descriptions for one directory mode."""
    if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
        return ["world-writable directory without sticky bit (others can delete or replace files)"]
    return []


def _check_dir(path: Path, findings: list) -> None:
    try:
        st = path.lstat()
    except OSError:
        return
    if stat.S_ISDIR(st.st_mode):
        for problem in audit_dir(path, stat.S_IMODE(st.st_mode)):
            findings.append((str(path), oct(stat.S_IMODE(st.st_mode)), problem))


def _check_file(path: Path, findings: list) -> None:
    try:
        st = path.lstat()
    except OSError:
        return
    if stat.S_ISREG(st.st_mode):
        for problem in audit_file(path, stat.S_IMODE(st.st_mode)):
            findings.append((str(path), oct(stat.S_IMODE(st.st_mode)), problem))


def audit(root) -> list:
    """Audit a directory tree, or a single file if ``root`` is a file."""
    findings = []
    if Path(root).is_file():
        _check_file(Path(root), findings)
        return findings
    _check_dir(Path(root), findings)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in dirnames:
            _check_dir(Path(dirpath) / name, findings)
        for name in filenames:
            _check_file(Path(dirpath) / name, findings)
    return findings
