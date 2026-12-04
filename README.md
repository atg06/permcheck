# permcheck

Audit file permissions: world-writable files and loose private-key permissions (POSIX).

Zero dependencies, Python 3.9+.

## Install

```
pip install .
```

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
