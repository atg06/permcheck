import argparse
import os
import sys

from .core import audit


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="permcheck", description="Audit file permissions (POSIX: Linux/macOS/WSL).")
    p.add_argument("directory", nargs="?", default=".")
    args = p.parse_args(argv)
    if os.name == "nt":
        print("note: Windows does not use POSIX permission bits; run this in WSL, Linux or macOS.", file=sys.stderr)
    if not os.path.isdir(args.directory):
        print(f"error: not a directory: {args.directory}", file=sys.stderr)
        return 2
    findings = audit(args.directory)
    for path, mode, problem in findings:
        print(f"{path}  [{mode}]  {problem}")
    print(f"{len(findings)} finding(s)", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
