# Sing-box Client (`sbc`) for Linux and macOS

Checked on 2026-12-06.

`sbc` is a standalone Go CLI (built with `CGO_ENABLED=0`) that installs and
manages `sing-box` on Linux (`amd64`, `arm64`) and macOS (`amd64`, `arm64`). For
Windows, see [README_WIN.md](README_WIN.md).

## Installation

Run the hosted POSIX `sh` one-liner installer:

```sh
curl -fsSL https://<portal>/install.sh | sh
```

Paste the subscription link when prompted (read from stdin, never passed as a
CLI argument). The installer verifies the Ed25519-signed `manifest.json`,
downloads `sbc`, `sing-box`, and default rule snapshots, installs the user
service (`systemd --user` on Linux or `launchd` on macOS), adds `sbc init` to
`~/.bashrc` or `~/.zshrc` (unless `--no-rc`), and verifies proxy connectivity.

Install flags: `--shell bash|zsh`, `--no-rc`, `--auth on|off`, `--route <name>`,
`--protocol <name>`.

## Commands

| Command                                | Description                                                                          |
| -------------------------------------- | ------------------------------------------------------------------------------------ |
| `sbc install`                          | Install or reinstall from a subscription link read from stdin                        |
| `sbc on` / `sbc off`                   | Enable or disable shell (and opted-in desktop) proxy; `off` keeps `sing-box` running |
| `sbc env [on\|off]`                    | Print POSIX/bash proxy exports or `unset` commands                                   |
| `sbc init bash\|zsh`                   | Print shell prompt hook and tab completion                                           |
| `sbc completion bash\|zsh\|powershell` | Print standalone shell completion script                                             |
| `sbc desktop [on\|off]`                | Show or toggle GNOME / macOS desktop proxy (opt-in; follows `on`/`off`)              |
| `sbc docker [on\|off] [--yes]`         | Show or toggle Linux Docker daemon systemd proxy drop-in (restarts Docker)           |
| `sbc tun on\|off`                      | Enable or disable the root-owned Linux TUN service (`sbc-tun.service`)               |
| `sbc status`                           | Show service/TUN status, proxy address, route, protocol, maintenance, traffic        |
| `sbc route [name]` / `--list`          | Show, interactively pick, or switch routing strategy without restart                 |
| `sbc protocol [name]`                  | Show, interactively pick, or switch outbound protocol without restart                |
| `sbc brutal [--up N --down N \| off]`  | Show, set, or clear local Hysteria2 Brutal bandwidth limits (Mbps)                   |
| `sbc port [number]`                    | Show or change the local mixed proxy listen port                                     |
| `sbc ip [--dual-stack] [--json]`       | Observe exit IPs and ASN/location estimates through the active route                 |
| `sbc check [URL...]`                   | Check websites (`--preset default\|china\|global\|ai`, `--all`, `--samples 1..5`)    |
| `sbc speed download [--size 1..99MB]`  | Measure bounded single-stream download throughput (`--json` supported)               |
| `sbc refresh` / `sbc upgrade`          | Refresh config or install signed binary upgrades                                     |
| `sbc refresh\|upgrade auto [on\|off]`  | Enable or disable independent background refresh or upgrade timers                   |
| `sbc refresh\|upgrade interval [dur]`  | Set background refresh or upgrade interval (`1m` to `720h`, default `6h`)            |
| `sbc start` / `stop` / `restart`       | Control the user `sing-box` service                                                  |
| `sbc run`                              | Run `sing-box` in the foreground without a service manager                           |
| `sbc link [set]`                       | Show masked subscription link or replace it from stdin                               |
| `sbc lang [en\|zh\|auto]`              | Show or set CLI language                                                             |
| `sbc uninstall [--yes]`                | Stop services, clean shell rc blocks and desktop proxy, remove local files           |

## Routing strategies and protocols

| Strategy       | Alias   | Behavior                                                      |
| -------------- | ------- | ------------------------------------------------------------- |
| `direct`       | —       | Direct all traffic (including AI)                             |
| `ai-only`      | `ai`    | Proxy community-listed AI services; direct everything else    |
| `gfw-proxy`    | `gfw`   | Proxy GFWList and AI services; direct everything else         |
| `china-direct` | `china` | Direct China destinations; proxy the rest (default)           |
| `global`       | —       | Proxy all traffic except LAN and configured direct exceptions |

Supported outbound protocols: `trojan`, `hysteria2`, `naive`, and `snell` (when
enabled on the server and account).

## Shell integration and proxy switching

`sbc init bash` and `sbc init zsh` install a Bash 3.2-compatible prompt hook
(`_sbc_apply`) that applies `~/.config/sbc/env.sh` automatically on each prompt
when mixed mode is active, and clears `sbc`-owned proxy variables while keeping
unrelated third-party proxy variables intact. When Linux TUN is active
(`/run/sbc-tun/active` exists), `_sbc_apply` suppresses mixed proxy exports and
clears any `sbc`-owned proxy variables.

## Linux TUN

Native Linux hosts with systemd, `sudo`, `/dev/net/tun`, and `nftables` can
enable transparent system-wide capture with a single `sudo` call:

```sh
sbc tun on
sbc tun off
```

- **Isolation**: `sbc tun on` stops the user mixed service, removes `env.sh`,
  turns off a desktop proxy pointing at `sbc` (even without `sbc desktop on`)
  and warns if the desktop proxy points elsewhere, disables opted-in Docker
  proxies, warns about inherited proxy variables in the current shell, and
  activates `sbc-tun.service` running as system user `sbc-tun` with interface
  `sbc-tun0`.
- **Root files and permissions**: `/etc/sbc/tun` (`0750 root:sbc-tun`),
  `/etc/sbc/tun/config.json` (`0640 root:sbc-tun`), `/etc/sbc/tun-control/owner`
  (`0640 root:root`), `/etc/sbc/tun-control/lock` (`0600`), `/var/lib/sbc-tun`
  (`0700 sbc-tun:sbc-tun`), `/usr/local/lib/sbc-tun` (`0755`), and runtime
  marker `/run/sbc-tun/active` (which also gates `sbc.service` via
  `ConditionPathExists=!/run/sbc-tun/active`).
- **Rollback**: If verification (`systemctl is-active`, `sbc-tun0` present,
  Clash API ready, selection check, proxy delay check on non-direct routes)
  fails during `sbc tun on`, `sbc refresh`, or `sbc upgrade`, root restores the
  previous TUN state (or removes failed candidate files if TUN was not installed)
  and removes its temporary `.backup` directory before returning. If rollback
  itself fails, `.backup` is retained on disk for manual recovery.
- **IPv6 policy**: Linux TUN returns empty `NOERROR` responses for `AAAA`
  queries and rejects direct public IPv6 traffic so dual-stack hosts do not leak
  outside the tunnel.
- **Remote safety**: `sbc tun on` refuses to run inside SSH sessions, containers,
  WSL, or shared multi-user machines.
- **Maintenance while TUN is active**: Background timers check for updates and
  write a hint shown by `sbc status` without invoking `sudo`. Run `sbc refresh`
  or `sbc upgrade` interactively to apply updates while preserving the current
  route and protocol.

## Network diagnostics

All diagnostic commands read the active `sbc` runtime (mixed loopback proxy or
active Linux TUN) without modifying config or routing state, and strip URL paths
and query parameters from output.

- `sbc ip [--dual-stack] [--json]`: Queries IPv4 (and IPv6 with `--dual-stack`,
  reported as `policy-skipped` under Linux TUN's IPv4-only policy) via IPify and
  ident.me, plus optional ASN/location lookup via ipwho.is.
- `sbc check [URL...] [--preset default|china|global|ai] [--all] [--samples 1..5] [--json]`:
  Measures first response time and HTTP status without following redirects.
  Default preset checks 17 China + international targets; `--all` checks all 20
  targets including AI sites.
- `sbc speed download [--size 1..99MB] [--json]`: Explicit bounded single-stream
  download (default `20MB`). Plain `sbc speed` prints help without network traffic.

Human-readable output uses a 5-column table: `Target / source`, `First response`,
`Responses`, `HTTP`, and `Exit IP / rate` (or `Category` for `sbc check`).

## Automatic maintenance

`sbc` schedules two independent user timers (default: enabled every `6h`):

- `sbc-config-refresh`: runs `sbc _maintenance refresh`.
- `sbc-upgrade`: runs `sbc _maintenance upgrade`.

Concurrent mutating commands serialize on `~/.config/sbc.operation.lock`
(`flock`). Upgrades stage candidate binaries and config into a temporary
directory, verify them, swap atomically with in-command rollback on failure,
and clean up temporary staging files when healthy (preserving `.upgrade-*` if
recovery itself fails).

## Terminal output

Interactive TTYs render Charmbracelet Lip Gloss tables and Bubble Tea selectors
using the terminal's default foreground/background and ANSI palette slots,
requiring no patched or Nerd Fonts. Non-TTY output, `TERM=dumb`, `NO_COLOR`, and
`CLICOLOR=0` emit plain unstyled text.

## CLI language

`sbc` follows (in order): `SBC_LANG` (`en`/`zh`), the choice saved by
`sbc lang en|zh|auto`, and `LC_ALL` / `LC_MESSAGES` / `LANG`.

## Local file locations

| Path                              | Contents                                           |
| --------------------------------- | -------------------------------------------------- |
| `~/.config/sbc/config.json`       | Local `sing-box` config (`0600`)                   |
| `~/.config/sbc/subscription`      | Subscription URL (`0600`)                          |
| `~/.config/sbc/env.sh`            | Active mixed-mode shell exports (`0600`)           |
| `~/.config/sbc/tun.json`          | Active Linux TUN API port and secret (`0600`)      |
| `~/.config/sbc/maintenance.json`  | Maintenance schedules and recent attempt status    |
| `~/.config/sbc/language`          | Saved CLI language override                        |
| `~/.config/sbc/hysteria2.json`    | Local Hysteria2 Brutal bandwidth override (`0600`) |
| `~/.config/sbc.operation.lock`    | Single-process operation lock                      |
| `~/.config/sbc.engine.lock`       | Running mixed-mode `sing-box` engine lock          |
| `~/.local/share/sbc/cli/sbc`      | Installed `sbc` binary                             |
| `~/.local/share/sbc/bin/sing-box` | Installed `sing-box` binary                        |
| `~/.local/share/sbc/rules/`       | Cached `.srs` rule sets                            |

### Cleaning leftover files from retired features

Complete the `sbc` upgrade first: run `sbc upgrade`, confirm the new build with
`sbc version`, and either re-apply (`sbc refresh` / `sbc tun on`) or stop
(`sbc tun off`) Linux TUN so `sbc-tun.service` uses the current unit definition.
Afterward, remove any remaining obsolete files once:

```sh
rm -rf ~/.config/sbc/region* ~/.config/sbc/diagnostic-targets.json ~/.local/share/sbc/upgrade-recovery.json
sudo rm -rf /etc/opt/chrome/policies/managed/sbc-*.json /etc/sbc/tun.prev-* /usr/local/lib/sbc-tun.prev-* /etc/sbc/tun-control/transaction.json /etc/sbc/tun-control/recover-sbc /etc/sbc/tun-control/blocked
```

`sbc` removes its `~/.local/share/sbc/.upgrade-*` staging directories
automatically after a healthy upgrade or rollback, and retains them only when
rollback itself fails. Inspect any leftover `.upgrade-*` directory before
removing it manually while no `sbc` command is running.

On Linux desktops that used region matching, inspect host timezone, locale, and
GNOME settings with `timedatectl`, `localectl`, and `gsettings` if you want to
restore custom values manually.
