import argparse
import os
import sys

from . import __version__
from .core import audit


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="permcheck", description="Audit file permissions (POSIX: Linux/macOS/WSL).")
    p.add_argument("paths", nargs="*", default=["."], metavar="path",
                   help="directories (checked recursively) or single files (default: .)")
    p.add_argument("--version", action="version", version=f"permcheck {__version__}")
    args = p.parse_args(argv)
    if os.name == "nt":
        print("note: Windows does not use POSIX permission bits; run this in WSL, Linux or macOS.", file=sys.stderr)
    missing = [x for x in args.paths if not os.path.exists(x)]
    for x in missing:
        print(f"error: path not found: {x}", file=sys.stderr)
    if missing:
        return 2
    findings = []
    seen = set()
    for x in args.paths:
        for finding in audit(x):
            # Overlapping paths (e.g. "." and "sub") must not report a file twice.
            key = (os.path.abspath(finding[0]), finding[2])
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    for path, mode, problem in findings:
        print(f"{path}  [{mode}]  {problem}")
    print(f"{len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
