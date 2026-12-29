# sing-box-manager

`sing-box-manager` is a pure-Rust toolchain shipping two static binaries:

- **`sbm`**: single-binary VPS portal & pure-Rust node manager with built-in TLS 1.3 / HTTP/2 + Let's Encrypt ACMEv2 (`TLS-ALPN-01` & `HTTP-01`, zero Nginx/Certbot/Python/Bash installers on VPS), strictly `GET`-only subscriber page, SOPS-encrypted `inventory.sops.yaml`, server-owned SQLite WAL secrets & multi-node subscription envelopes, Ed25519-signed client downloads, embedded `install.sh` / `install.ps1`, in-process `sing-box` gRPC traffic collector, sequential immutable deployment generations (`deployments/dep-<seq>/`), and local operator CLI (`config`, `key`, `version`, `check`, `billing`, `notify`, `release`, `deploy`, `rollback`, `gc`, `provision`, `tls`, `account`, `secret`, `traffic`, `live`, `quota`, `sync`).
- **`sbc`**: cross-platform client CLI and interactive Ratatui line selector (Linux including systemd TUN, macOS, Windows) with Ed25519-verified upgrade checks and zero-restart route/protocol/node switching.

## Quick start

```sh
pixi install --locked
pixi run fetch-sing-box
pixi run check
pixi run sbm --help
```

Run `sbc` in a terminal to browse lines. A single authorized node opens directly on its protocols. Move with the arrows or `h/j/k/l`; only Enter or Space selects a line. `p` compares outbound latency without changing the selector. `d` checks the **current connection** (exit IP, sites and latency); `s` downloads up to 20 MB through the **current route**, not the highlighted candidate. Switch first to compare throughput. `v` opens details, `o` toggles capture, `r` selects a route, `m` opens the menu, `L` switches languages and `?` shows controls.

Try the [interactive TUI preview](docs/tui-preview.md) with `pixi run tui-preview`. It uses fixtures only and does not change the installed clients or servers.

## Client proxy port

On first install, `sbc` asks the OS for a free HTTP/SOCKS5 port on `127.0.0.1` and saves it. Reinstalls, restarts, and upgrades keep that number.

- `sbc config port` prints the saved port.
- `sbc config port auto` picks and saves a different free port once.
- `sbc config port 7890` sets a specific port (1024–65535).

If you paused the service with `sbc service stop`, run `sbc off` before changing the port and `sbc on` to resume. Update any applications configured manually.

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

## Client subscriptions and rules

```sh
sbc config schedule                         # show both schedules
sbc config schedule refresh on --interval 6h
sbc config schedule upgrade check --interval 24h
sbc refresh --json                          # manual, even with scheduling off
```

While capture is enabled, `sbc` refreshes the subscription and its rule snapshots
every six hours by default. `sbc off` stops background checks. Overdue checks run
when capture resumes. The daily upgrade check is informational: only an explicit
`sbc upgrade` updates binaries.

Desktop profiles use local rules, not independent downloads by the core. Before
saving an update, `sbc` checks the signed manifest, snapshot digests and candidate
configuration with `sing-box check`. If a local snapshot is missing or corrupt,
run `sbc refresh` to fetch it again.

Rule files are named by their content SHA-256. A refresh adds missing files and
atomically replaces `state.json` to select the complete subscription. It leaves
preferences, credentials and the old rule files alone. An interrupted refresh
can leave unused files, but cannot select a partial set. Only an explicit link
change also stages new credentials.

The proxy supervisor generates the launch configuration and restarts its child
when the committed subscription or rule references change. A new ETag alone
does not cause a restart. Check `proxy_snapshot` in `sbc status --json`:
`applied` means the supervised child started with the saved snapshot and its
controller is ready. `pending`, `failed` and `unknown` do not confirm activation.
Linux TUN keeps the last applied system snapshot until you run `sbc mode tun`.

Desktop `sing-box` does not persist its selector, route or DNS cache. A newly
generated profile starts with the choices saved by `sbc`, even after offline
changes. Mobile profiles keep their existing rule downloads and cache.

## Operator setup, one-step deploy, and rollback

Download and verify the static `linux-amd64` operator binary on your workstation (or build locally with `pixi run sbm`):

```sh
curl -fsSLO https://github.com/xiaosq2000/sing-box-manager/releases/latest/download/sbm-linux-amd64 \
  -O https://github.com/xiaosq2000/sing-box-manager/releases/latest/download/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS && install -Dm755 sbm-linux-amd64 ~/.local/bin/sbm
sbm version --check   # read-only check against the latest GitHub Release
```

```sh
# 1. Copy the inventory template outside the repository, encrypt with SOPS + Age, and bind it once:
cp config/inventory/example.yaml ~/.config/sbm/inventory.yaml
sops --encrypt --age "$(age-keygen -y ~/.config/sops/age/keys.txt)" \
  --output ~/.config/sbm/inventory.sops.yaml ~/.config/sbm/inventory.yaml && rm ~/.config/sbm/inventory.yaml
sbm config use ~/.config/sbm/inventory.sops.yaml

# 2. Import the offline Ed25519 signing seed matching TRUSTED_MANIFEST_PUBLIC_KEYS
#    (or inject via SBM_CLIENT_SIGNING_KEY from a password manager):
sbm key init --from-stdin < /path/to/signing.seed
sbm check

# 3. Deploy in one step from a SHA256SUMS-verified GitHub Release (add --bootstrap on first VPS setup):
sbm deploy --from-release latest --bootstrap

# 4. Manage accounts over SSH automatically via inventory ssh_target, or roll back generations:
sbm account add alice --qr
sbm rollback --list
sbm rollback

# 5. Query authoritative VPS provider billing locally (when `nodes.<id>.provider` is configured):
#    `api_key_env` reads process environment only (never `.env`); partial failures still emit
#    the full report and exit non-zero.
sbm check
sbm billing
sbm billing --node main --json

# 6. Sync provider billing from the workstation, then compare policy with enforcement:
sbm quota sync
sbm quota status
sbm quota status --node main

# 7. (Optional, Linux workstation) Verify email alerts and install the managed systemd --user timer:
sbm notify test
sbm quota timer install
sbm quota timer status
```

Use `sbm quota protect --node <id>` to suspend non-privileged accounts, `sbm quota allow --node <id>` to override shared protection, or `sbm quota auto --node <id>` to clear the override. Personal quotas still apply. Multi-node writes require `--node`. Overrides last through the local billing cycle or until the observed provider reset. Provider nodes also accept `--until` with a date (midnight in the billing timezone) or RFC3339 timestamp.

For unattended scheduling, email failure/recovery alerts, and systemd `--user` timer lifecycle management (`install`, `status`, `run`, `uninstall`), see [docs/quota-sync-systemd.md](docs/quota-sync-systemd.md).

See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE) (GPLv3).
