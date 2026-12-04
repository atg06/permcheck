# permcheck

Audit file permissions: world-writable files and loose private-key permissions (POSIX).

Zero dependencies, Python 3.9+.

## Install

```sh
pip install git+https://github.com/atg06/permcheck
```

Or from a clone: `git clone https://github.com/atg06/permcheck && cd permcheck && pip install .`

> **Install only from this GitHub repository.** We have no PyPI account, so `permcheck` is not on PyPI. A package with the same name there is not ours; do not use `pip install permcheck`.

## Usage

```
permcheck            # audit current directory
permcheck ~/.ssh
```

Flags world-writable files, world-writable directories without the sticky bit, executables writable by group/others, and private keys (`id_*`, `*.pem`, `*.key`) with loose permissions. POSIX only (Linux, macOS, WSL). Exit code 1 if anything is found, 2 if the path is not a directory.

## Development

```
python -m unittest discover -s tests
```

Pull requests are welcome.

## License

MIT
