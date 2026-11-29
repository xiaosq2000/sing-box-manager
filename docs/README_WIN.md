# Sing-box Client (`sbc`) for Windows

Checked on 2026-11-29.

`sbc` runs unelevated on Windows 10 and Windows 11 (x64, or ARM64 under x64
emulation), manages background execution with Windows Task Scheduler, and
configures user environment and WinINet desktop proxy settings.

## Installation

Run in Windows PowerShell 5.1 or PowerShell 7:

```powershell
& ([scriptblock]::Create((irm 'https://<portal>/install.ps1')))
```

Paste the subscription link at the prompt. Pass `-Protocol <name>` (for example
`-Protocol snell` or `-Protocol hysteria2`) to override the default protocol.
The script runs in memory without changing PowerShell execution policy and:

1. Downloads `sbc.exe` and verifies the Ed25519-signed `manifest.json`.
2. Downloads `sing-box.exe` and default rule snapshots.
3. Verifies proxy connectivity through a local loopback inbound.
4. Registers `sbc-proxy`, `sbc-config-refresh`, and `sbc-upgrade` scheduled tasks.
5. Adds `%LOCALAPPDATA%\sbc\cli` to the user `PATH`.
6. Sets user environment proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`).

## Commands

| Command                               | Description                                                                        |
| ------------------------------------- | ---------------------------------------------------------------------------------- |
| `sbc on` / `sbc off`                  | Set or clear user environment proxy variables (leaves `sing-box` running)          |
| `sbc desktop on` / `off`              | Enable or disable WinINet system/browser proxy                                     |
| `sbc env` / `sbc env off`             | Print PowerShell statements to set or clear proxy vars in the current session      |
| `sbc route [strategy]`                | Show or switch route strategy (`--list` shows names and meanings)                  |
| `sbc protocol [name]`                 | Show or switch outbound protocol (`trojan`, `hysteria2`, `naive`, `snell`)         |
| `sbc port [number]`                   | Show or change the local proxy listen port                                         |
| `sbc status`                          | Show service, proxy, route, protocol, shells, maintenance, and billing-cycle usage |
| `sbc ip [--dual-stack] [--json]`      | Check exit IP addresses and ASN/location estimates through the active route        |
| `sbc check [URL...]`                  | Check websites (`--preset default\|china\|global\|ai`, `--all`, `--samples 1..5`)  |
| `sbc speed download --size 20MB`      | Measure bounded single-stream download throughput (`1MB` to `99MB`)                |
| `sbc refresh` / `sbc upgrade`         | Manually refresh config or install signed binary upgrades                          |
| `sbc refresh\|upgrade auto\|interval` | Manage independent background maintenance schedules                                |
| `sbc start` / `stop` / `restart`      | Control the `sbc-proxy` scheduled task                                             |
| `sbc link` / `sbc link set`           | Show masked subscription URL or replace it from stdin                              |
| `sbc lang [en\|zh\|auto]`             | Show or set CLI message language (`SBC_LANG` overrides)                            |
| `sbc uninstall [--yes]`               | Stop tasks, revert owned proxy/PATH settings, and delete `%LOCALAPPDATA%\sbc`      |

Linux TUN (`sbc tun`) is Linux-only and reports unavailable on Windows.

### Current session environment and completion

Apply or clear proxy variables in an already-open PowerShell session:

```powershell
sbc env | Invoke-Expression
sbc env off | Invoke-Expression
```

Enable tab completion in PowerShell 5.1 or PowerShell 7 (add to `$PROFILE` to
persist):

```powershell
sbc completion powershell | Out-String | Invoke-Expression
```

## Runtime and files

### Scheduled tasks

| Task                 | Schedule                     | Purpose                                                         |
| -------------------- | ---------------------------- | --------------------------------------------------------------- |
| `sbc-proxy`          | At user logon                | Runs `sbc run` and binds `sing-box.exe` to a Windows Job Object |
| `sbc-config-refresh` | Enabled by default, every 6h | Refreshes subscription configuration                            |
| `sbc-upgrade`        | Enabled by default, every 6h | Installs newer signed binaries and matching configuration       |

Tasks default to S4U logon (no console window) and fall back to interactive
session tasks if local policy forbids unelevated S4U registration. `sbc run`
checks local API port availability before starting and terminates `sing-box.exe`
automatically via the Job Object when the wrapper exits. Retired `.old` binaries
from upgrades are cleaned on the next start.

### Proxy settings

- **Environment variables**: `HTTP_PROXY`, `HTTPS_PROXY`, `FTP_PROXY`,
  `SOCKS_PROXY`, `ALL_PROXY`, and `NO_PROXY` under `HKCU\Environment`, followed
  by `WM_SETTINGCHANGE`.
- **WinINet desktop proxy**: Opt-in via `sbc desktop on`; once enabled, follows
  `sbc on` and `sbc off`. Existing foreign proxies and PAC scripts are preserved
  rather than overwritten.

### File locations (`%LOCALAPPDATA%\sbc`)

| Path                              | Contents                                         |
| --------------------------------- | ------------------------------------------------ |
| `cli\sbc.exe`                     | `sbc` CLI binary (added to user `PATH`)          |
| `bin\`                            | `sing-box.exe` and runtime libraries             |
| `config.json`, `subscription`     | Local proxy configuration and subscription link  |
| `language`, `maintenance.json`    | Saved CLI language and maintenance policy/status |
| `sbc.version`, `sing-box.version` | Installed version markers                        |
| `sing-box.log`                    | Background runtime log (rotates at 10 MiB)       |
| `.lock`                           | Single-process operation lock                    |

See [README_SBC.md](README_SBC.md#network-diagnostics) for diagnostic scopes and
route strategies.
