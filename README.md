# sing-box-manager

`sing-box-manager` is a pure-Rust toolchain shipping two static binaries:

- **`sbm`**: single-binary VPS portal with built-in pure-Rust TLS 1.3 / HTTP/2 + Let's Encrypt ACMEv2 (`TLS-ALPN-01` & `HTTP-01`, zero Nginx/Certbot/Python on VPS), strictly `GET`-only subscriber page, multi-node subscription envelope with per-node HMAC credentials & per-user node policies, Ed25519-signed client downloads, embedded `install.sh` / `install.ps1`, in-process `sing-box` gRPC traffic collector, SQLite WAL account/usage store, and local operator CLI (`check`, `release`, `gc`, `provision`, `deploy`, `rollback`, `tls`, `account`, `traffic`, `live`, `sync`).
- **`sbc`**: cross-platform client CLI and 4-tab Ratatui TUI (Linux including systemd TUN, macOS, Windows) with Ed25519-verified self-upgrades and zero-restart route/protocol switching.

## Quick start

```sh
pixi install --locked
pixi run fetch-sing-box
pixi run check
pixi run sbm --help
```

## Release, deploy, and rollback

```sh
# 1. Bump workspace version (Cargo.toml, pixi.toml, Cargo.lock) and tag a release:
cargo xtask bump-version 0.1.0
git commit -am "chore(release): bump version to 0.1.0" && git tag v0.1.0 && git push origin main v0.1.0

# 2. Fetch SHA256SUMS-verified binaries from GitHub Release and sign locally:
sbm release --from-release v0.1.0

# 3. Deploy atomically to a VPS (add --bootstrap on first setup) or roll back:
sbm deploy <host>
sbm rollback <host> --list
sbm rollback <host>
```

Copy `config/inventory/example.yaml` outside the repository and encrypt it with SOPS before using real credentials. Local operator commands (`release`, `provision`, `deploy`, and `gc` outside an installed VPS) take `--config PATH` or `SBM_CONFIG`.

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE) (GPLv3).
