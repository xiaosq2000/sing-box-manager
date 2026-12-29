# Schedule quota sync with systemd --user

Run unattended quota sync on a trusted Linux operator workstation, never on a public VPS. Provider API keys, SOPS Age keys, and SMTP passwords stay on the workstation.

## Prerequisites

- Install a stable `sbm` binary (for example `~/.local/bin/sbm`), plus `sops` and `ssh` on `PATH`.
- Keep your Age private key at `~/.config/sops/age/keys.txt` with mode `0600` (or set an absolute `SOPS_AGE_KEY_FILE`).
- Bind a SOPS-encrypted inventory (`sbm config use ~/.config/sbm/inventory.sops.yaml`):
  - Every node with `provider` configured must use an inline `api_key` inside `.sops.yaml` (unattended mode ignores `api_key_env` and `.env`).
  - Optional: configure `notifications.email` (SOPS inline `password`, mandatory TLS on port `465` or `STARTTLS` on port `587`) for failure and recovery alerts.
  - Optional: set `quota_sync.interval` (`5m`, `6m`, `10m`, `12m`, `15m`, `20m`, `30m`, or `60m`; default `15m`). If you change it from `15m`, deploy the updated Portal first (`sbm deploy`) so the Portal enforces the matching `3 × interval` freshness budget.
- Verify non-interactive SSH key authentication (`BatchMode=yes`, without relying on an interactive `SSH_AUTH_SOCK`) and passwordless `sudo -n` on the Portal and every Edge.
- Enable user linger so the timer survives logout and reboots:

```sh
sudo loginctl enable-linger "$USER"
```

## Install and manage the timer

```sh
# 1. Verify static config and test SMTP delivery (when notifications.email is configured):
sbm check
sbm notify test

# 2. Run preflight (SOPS key, inline credentials, SMTP TLS+AUTH, clean-env dry-run,
#    Portal freshness budget) and install + enable the systemd --user units:
sbm quota timer install

# 3. Inspect desired vs installed schedule, systemd state, linger, and alert state:
sbm quota timer status

# 4. Trigger an immediate unattended run through systemd --user (for example after a fix):
sbm quota timer run

# 5. Disable and remove managed units (add --purge-state to clear alert state under lock):
sbm quota timer uninstall
sbm quota timer uninstall --purge-state
```

If you previously installed manual `sbm-quota-sync.{service,timer}` units, pass `--adopt` once (`sbm quota timer install --adopt`) to let `sbm` manage them. `sbm quota timer uninstall` refuses to remove unmanaged unit files.

## Generated units and alert state

`sbm quota timer install` writes two managed units into `~/.config/systemd/user/` (or `$XDG_CONFIG_HOME/systemd/user/`):

- `sbm-quota-sync.service`: runs `Type=oneshot` with `ExecStart=<sbm> --config <inventory.sops.yaml> quota sync --notify`, explicit `PATH`, `SOPS_AGE_KEY_FILE`, `TimeoutStartSec=300`, and `NoNewPrivileges=yes`.
- `sbm-quota-sync.timer`: schedules `OnCalendar=*:0/<m>` (or `OnCalendar=*:00` for `60m`), `AccuracySec=15s`, `RandomizedDelaySec=min(60s, interval/10)`, and `Persistent=true`.

Alert state is stored atomically (`0600` in a `0700` directory) at `$XDG_STATE_HOME/sbm/quota-sync-alert.json` (default `~/.local/state/sbm/quota-sync-alert.json`). Both `sbm quota timer status` and `sbm quota timer uninstall` continue to work even if the inventory cannot currently be decrypted.

A successful oneshot service returns to `inactive (dead)` with `Result=success`. Inspect logs directly with:

```sh
journalctl --user -u sbm-quota-sync.service -n 50
```
