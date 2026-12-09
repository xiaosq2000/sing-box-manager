# sing-box-manager

`sing-box-manager` 2.0 is a pure-Rust toolchain shipping two static binaries:

- **`sbm`**: single-binary VPS portal (`GET`-only subscriber page, subscription envelope, Ed25519-signed client downloads, embedded `install.sh` / `install.ps1`), in-process `sing-box` gRPC traffic collector, SQLite WAL account/usage store, and local operator CLI (`release`, `gc`, `provision`, `deploy`, `account`, `traffic`, `live`, `sync`).
- **`sbc`**: cross-platform client CLI and 4-tab Ratatui TUI (Linux including systemd TUN, macOS, Windows) with Ed25519-verified self-upgrades and zero-restart route/protocol switching.

## Quick start

```sh
pixi install --locked
pixi run fetch-sing-box
pixi run check
pixi run sbm --help
```

Copy `config/inventory/example.yaml` outside the repository and encrypt it with SOPS before using real credentials. Local operator commands (`release`, `provision`, `deploy`, and `gc` outside an installed VPS) take `--config PATH` or `SBM_CONFIG`.

See [SECURITY.md](SECURITY.md) for vulnerability reporting, [docs/RUST_2_0_PLAN.md](docs/RUST_2_0_PLAN.md) for architecture details, and [LICENSE](LICENSE) (GPLv3).
