# permcheck

Audit file permissions: world-writable files and loose private-key permissions (POSIX).

Zero dependencies, Python 3.10+.

## Install

```sh
pip install git+https://github.com/atg06/permcheck
```

Or from a clone: `git clone https://github.com/atg06/permcheck && cd permcheck && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `permcheck` is not on PyPI. A package with the same name there is not ours; do not use `pip install permcheck`.

## Usage

```
permcheck                        # audit current directory
permcheck ~/.ssh
permcheck ~/.ssh/id_ed25519 /srv  # single files and several paths
```

Example output:

```
/home/me/.ssh/id_ed25519  [0o644]  private key readable/writable by group or others (use 600)
/srv/uploads  [0o777]  world-writable directory without sticky bit (others can delete or replace files)
2 finding(s)
```

Flags world-writable files, world-writable directories without the sticky bit, executables writable by group/others, and private keys (`id_*`, `*.pem`, `*.key`, and any file in a `.ssh` directory whose first line is a `-----BEGIN ... PRIVATE KEY-----` header) with loose permissions. POSIX only (Linux, macOS, WSL). Exit code 1 if anything is found, 2 if a path does not exist.

## Development

```
python -m unittest discover -s tests
```

Pull requests are welcome.

## License

MIT
