# sing-box-manager

Checked on 2026-11-29.

`sing-box-manager` builds signed `sing-box` releases, serves a Django/PostgreSQL
subscription portal, deploys server services to a single VPS, and ships `sbc`, a
cross-platform Go client CLI for Linux, macOS, and Windows.

## Architecture

| Component         | Stack                                      | Purpose                                                          |
| ----------------- | ------------------------------------------ | ---------------------------------------------------------------- |
| Control plane     | Python 3.12, Django 5.2, PostgreSQL 17     | Account management, live server sync, subscription portal, stats |
| Release & deploy  | Python 3.12, Tyro, Pydantic, SOPS/age, SSH | Signed multi-platform releases, VPS bootstrap and deployment     |
| Server data plane | `sing-box` 1.14+                           | Trojan, Hysteria2, NaiveProxy, and Snell v6 inbounds             |
| Desktop client    | Go 1.25 (`sbc`), Cobra, Charmbracelet TUI  | Mixed proxy, Linux TUN service, diagnostics, auto-maintenance    |
| Mobile clients    | Official `sing-box` iOS / Android apps     | Unified remote profiles imported via deep link or SVG QR code    |

## Quick start

Use Linux x86-64 and [Pixi](https://pixi.sh/) with the locked environment:

```sh
pixi install --locked
pixi run check
pixi run sbm --help
```

Every `sbm` command requires `--config PATH` or `SBM_CONFIG`. Copy
[config/inventory/example.yaml](config/inventory/example.yaml) to an untracked
location outside the repository and encrypt it with SOPS before using real
credentials.

## `sbm` commands

| Command                        | Description                                                        |
| ------------------------------ | ------------------------------------------------------------------ |
| `sbm release`                  | Build signed release packages and cross-compiled `sbc` binaries    |
| `sbm deploy --hostname <host>` | Sync code and active release to a VPS (`--bootstrap`, `--dry-run`) |
| `sbm gc`                       | Prune old releases locally or over SSH (`--remote <host>`)         |
| `sbm serve`                    | Start the Django portal service on `127.0.0.1`                     |
| `sbm control-plane <action>`   | Manage PostgreSQL migrations, admin accounts, health, and sync     |
| `sbm stats-collect`            | Snapshot per-user V2Ray traffic counters into local SQLite         |
| `sbm stats-stream`             | Stream per-connection domain statistics into local SQLite          |

## Documentation

| Guide                                         | Scope                                                              |
| --------------------------------------------- | ------------------------------------------------------------------ |
| [OPERATIONS.md](docs/OPERATIONS.md)           | Single-VPS config, release, deploy, control plane, Snell, stats    |
| [SECRET_HANDLING.md](docs/SECRET_HANDLING.md) | SOPS/age inventory, signing keys, credential boundaries, redaction |
| [README_SBC.md](docs/README_SBC.md)           | Linux and macOS `sbc` client, shell hooks, diagnostics, Linux TUN  |
| [README_WIN.md](docs/README_WIN.md)           | Windows `sbc` client, PowerShell installer, tasks, WinINet proxy   |
| [README_MOBILE.md](docs/README_MOBILE.md)     | Official iOS and Android `sing-box` unified remote profiles        |
| [DEVELOPMENT.md](docs/DEVELOPMENT.md)         | Local checks, PostgreSQL/real-binary/VM tests, terminal UI rules   |
| [CONTRIBUTING.md](CONTRIBUTING.md)            | Public-source rules, pre-commit checks, CI policy                  |
| [SECURITY.md](SECURITY.md)                    | Private vulnerability reporting and credential incident response   |

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
