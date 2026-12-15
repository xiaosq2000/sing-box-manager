# sing-box-manager

`sing-box-manager` is a pure-Rust toolchain shipping two static binaries:

- **`sbm`**: single-binary VPS portal & pure-Rust node manager with built-in TLS 1.3 / HTTP/2 + Let's Encrypt ACMEv2 (`TLS-ALPN-01` & `HTTP-01`, zero Nginx/Certbot/Python/Bash installers on VPS), strictly `GET`-only subscriber page, zero-secret `inventory.yaml`, server-owned SQLite WAL secrets & multi-node subscription envelopes, Ed25519-signed client downloads, embedded `install.sh` / `install.ps1`, in-process `sing-box` gRPC traffic collector, sequential immutable deployment generations (`deployments/dep-<seq>/`), and local operator CLI (`config`, `key`, `check`, `release`, `deploy`, `rollback`, `gc`, `provision`, `tls`, `account`, `secret`, `traffic`, `live`, `sync`).
- **`sbc`**: cross-platform client CLI and 4-tab Ratatui TUI (Linux including systemd TUN, macOS, Windows) with Ed25519-verified upgrade checks and zero-restart route/protocol/node switching.

## Quick start

```sh
pixi install --locked
pixi run fetch-sing-box
pixi run check
pixi run sbm --help
```

Try the [interactive TUI preview](docs/tui-preview.md) with `pixi run tui-preview`. It uses fixtures only and does not change the installed clients or servers.

## Client node selection

```sh
sbc node                           # selectable nodes, protocols, saved and live lines
sbc node sg-edge                   # keep the current protocol if available
sbc node sg-edge --protocol trojan # require this exact pair
sbc protocol hysteria2             # change only the current node's protocol
sbc node --json
```

With `manual` selection, the desktop client can switch among authorized nodes.
Without `--protocol`, it tries the current protocol, the subscription default,
then the first supported protocol on the target. An invalid explicit pair fails
without changing the selection. `auto` follows the subscription default node;
`pinned` only offers the assigned node. An offline switch is saved, not reported
as live. Reapply a pending Linux TUN snapshot with `sbc mode tun`.

## Operator setup, one-step deploy, and rollback

```sh
# 1. Copy the zero-secret inventory template outside the repository and bind it once:
cp config/inventory/example.yaml ~/.config/sbm/inventory.yaml
sbm config use ~/.config/sbm/inventory.yaml

# 2. Import the offline Ed25519 signing seed matching TRUSTED_MANIFEST_PUBLIC_KEYS
#    (or generate a new key with `sbm key init`, update crates/sbm-crypto/src/lib.rs, and tag a release):
sbm key init --from-stdin < /path/to/signing.seed
sbm check

# 3. Deploy in one step from a SHA256SUMS-verified GitHub Release (add --bootstrap on first VPS setup):
sbm deploy --from-release latest --bootstrap

# 4. Manage accounts over SSH automatically via inventory ssh_target, or roll back generations:
sbm account add alice --qr
sbm rollback --list
sbm rollback
```

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE) (GPLv3).
