# Schedule quota sync with systemd --user

Run `sbm quota sync` every 15 minutes on a trusted Linux operator workstation, never on a public VPS. Provider API keys stay on the workstation.

## Prerequisites

- Bind a SOPS-encrypted `inventory.sops.yaml` with inline `nodes.<id>.provider.api_key` for unattended runs without a password-manager unlock.
- Keep the Age private key at `~/.config/sops/age/keys.txt` (mode `0600`). The service sets `SOPS_AGE_KEY_FILE` explicitly.
- Install `sbm` v0.16.0+ at `~/.local/bin/sbm`, `sops` at `/usr/local/bin/sops`, and `ssh` at `/usr/bin/ssh`. Adjust the unit paths if needed.
- Verify non-interactive SSH key authentication (`BatchMode=yes`) and passwordless `sudo -n` for the required commands on the Portal and every Edge.
- If the workstation user may log out, run `loginctl enable-linger "$USER"` to keep the user service manager running.

## Pre-flight

Run as the workstation user. The last command writes observations and reconciles enforcement.

```sh
export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"
export SOPS_AGE_KEY_FILE="$HOME/.config/sops/age/keys.txt"
sbm config use ~/.config/sbm/inventory.sops.yaml
sbm check
sbm quota sync --dry-run
sbm quota sync
mkdir -p ~/.config/systemd/user
```

## User units

`~/.config/systemd/user/sbm-quota-sync.service`:

```ini
[Unit]
Description=Sync sbm provider quotas and reconcile enforcement

[Service]
Type=oneshot
Environment=PATH=%h/.local/bin:/usr/local/bin:/usr/bin:/bin
Environment=SOPS_AGE_KEY_FILE=%h/.config/sops/age/keys.txt
ExecStart=%h/.local/bin/sbm quota sync
# Leave headroom for per-node SSH/provider timeout isolation on multi-node fleets.
TimeoutStartSec=300
NoNewPrivileges=yes
```

`~/.config/systemd/user/sbm-quota-sync.timer`:

```ini
[Unit]
Description=Sync sbm quotas every 15 minutes

[Timer]
OnCalendar=*:0/15
RandomizedDelaySec=60s
Persistent=true

[Install]
WantedBy=timers.target
```

## Enable and inspect

```sh
systemctl --user daemon-reload
systemctl --user enable --now sbm-quota-sync.timer
systemctl --user list-timers sbm-quota-sync.timer
systemctl --user status sbm-quota-sync.service
journalctl --user -u sbm-quota-sync.service -n 50
sbm quota status
```

A successful oneshot service returns to inactive. If a node fails, check the journal for the affected node, verify key access and SSH without an interactive shell, then retry with `sbm quota sync --node <id>`. Inspect `sbm quota status --node <id>` for the observation and enforcement receipt. Edge receipts older than 45 minutes show `unknown`.
