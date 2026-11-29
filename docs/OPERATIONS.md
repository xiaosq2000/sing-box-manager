# Operations Guide

Checked on 2026-11-29.

This guide covers single-VPS configuration, release building, deployment, the
PostgreSQL control plane, Snell v6, and traffic accounting.

## Configuration

Every `sbm` command requires `--config PATH` or `SBM_CONFIG`. Tracked public
source contains only [example.yaml](../config/inventory/example.yaml). Store
real operator inventories as SOPS-encrypted YAML outside public source control.
See [SECRET_HANDLING.md](SECRET_HANDLING.md).

| Top-level key         | Purpose                                                                                                                     |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `sing_box_version`    | Pinned upstream `sing-box` version (for example `1.14.3`)                                                                   |
| `client_signing_key`  | Base64 32-byte Ed25519 private key for signing `sbc` release manifests                                                      |
| `default_protocol`    | Default `proxy` selector choice; prefers `snell` when configured, else `trojan`                                             |
| `upstream_cache_root` | Local cache directory for upstream archives and built server binaries                                                       |
| `web`                 | `allowed_hosts` and `subscription_secret` (auto-generated on deploy if unset)                                               |
| `control_plane`       | Local `port`, PostgreSQL `database_name`, `database_socket_dir`, `database_port`, `secret_key`                              |
| `client_upgrade`      | Portal upgrade banner (`policy`, `message`)                                                                                 |
| `traffic_stats`       | SQLite `database_path`, V2Ray/Clash API listeners, `timezone`, `relay_multiplier`, `domain_top_n`, `show_user_domains`      |
| `deployment`          | `host`, `ip`, protocol ports (`trojan_port`, `hysteria2_port`, `naive_port`, `snell_port`), `tls`, `direct_domain_suffixes` |
| `hysteria2`           | `obfs_password`, optional `up_mbps` / `down_mbps` (Brutal)                                                                  |
| `snell`               | Optional shared Snell v6 server settings (`psk`)                                                                            |
| `vps_info`            | Optional KiwiVM `kiwi_veid` and `kiwi_api_key` for billing-cycle status                                                     |

User accounts, per-user protocol credentials, and subscription counters live in
PostgreSQL and are managed through Django Admin rather than YAML.

## Building releases

Build a complete release locally using the working tree configuration as-is:

```sh
pixi run sbm --config /path/to/runtime.sops.yaml release
```

`sbm release` fetches pinned `sing-box` binaries and rule sets (caching under
`upstream_cache_root`), cross-compiles `sbc` for Linux, macOS, and Windows with
`CGO_ENABLED=0`, renders server and client templates (`desktop`, `desktop-tun`,
`ios`, `android`), writes `manifest.json` + `manifest.json.sig`, and switches
`releases/current` atomically.

Prune old local or remote releases while retaining the active release:

```sh
pixi run sbm --config /path/to/runtime.sops.yaml gc --keep 3
pixi run sbm --config /path/to/runtime.sops.yaml gc --remote <host> --keep 3
```

## Deploying to a VPS

First-time setup on an Ubuntu/Debian host uses `--bootstrap`:

```sh
pixi run sbm --config /path/to/runtime.sops.yaml deploy <host> --bootstrap --certbot-email ops@example.com
```

Subsequent code and release updates run without `--bootstrap`:

```sh
pixi run sbm --config /path/to/runtime.sops.yaml deploy <host> --dry-run
pixi run sbm --config /path/to/runtime.sops.yaml deploy <host>
```

Pass `--skip-code` to sync only release artifacts. Provisioning configures
Nginx, TLS certificates, UFW firewall rules, PostgreSQL, and these systemd units:

| Unit                                      | Role                                                                 |
| ----------------------------------------- | -------------------------------------------------------------------- |
| `sing-box.service`                        | Main proxy server (`trojan`, `hysteria2`, `naive`, `snell` inbounds) |
| `sing-box-manager-control-plane.service`  | Gunicorn/Django portal and admin bound to `127.0.0.1`                |
| `sing-box-manager-sync.service`           | Re-renders and reloads live `sing-box` config from PostgreSQL        |
| `sing-box-manager-traffic-stream.service` | Streams per-connection traffic events into SQLite                    |
| `sing-box-manager-traffic-stats.timer`    | Periodic per-user V2Ray counter collection into SQLite               |
| `certbot-renew.timer`                     | Automatic TLS certificate renewal                                    |

Nginx proxies public subscription and download endpoints over HTTPS and denies
public `/admin/` access.

## Control plane and portal

The Django control plane listens only on `127.0.0.1:<control_plane.port>` and
stores accounts, credentials, and subscription counters in PostgreSQL.

### Management commands

```sh
pixi run sbm --config /path/to/runtime.sops.yaml control-plane <action> [--remote <host>]
```

| Action           | Purpose                                                                           |
| ---------------- | --------------------------------------------------------------------------------- |
| `check`          | Run Django system and configuration checks                                        |
| `migrate`        | Apply PostgreSQL schema migrations under a PostgreSQL advisory lock               |
| `create-admin`   | Create a Django Admin superuser (alias: `createsuperuser`)                        |
| `collect-static` | Collect WhiteNoise static assets                                                  |
| `health`         | Poll the local health endpoint until ready                                        |
| `sync-node`      | Render and reload live server proxy configs from PostgreSQL (alias: `sync`)       |
| `backfill-snell` | Generate per-user Snell credentials for existing accounts (`--dry-run` supported) |

### Accessing Django Admin

Forward the loopback port over SSH:

```sh
ssh -L 47071:127.0.0.1:47071 <host>
```

Open `http://127.0.0.1:47071/admin/` in a local browser. Disabling an account,
disabling portal access, or rotating a user's subscription link invalidates the
affected subscription URLs immediately.

### Public endpoints

| Route                         | Purpose                                                                       |
| ----------------------------- | ----------------------------------------------------------------------------- |
| `/install.sh`                 | POSIX `sh` one-liner installer for Linux and macOS (`sbc`)                    |
| `/install.ps1`                | Windows PowerShell 5.1+ installer (`sbc.exe`)                                 |
| `/sub/<token>/`               | User portal page (QR codes, import links, traffic overview)                   |
| `/sub/<token>?format=mobile`  | Unified mobile JSON profile (`ios` / `android`)                               |
| `/sub/<token>?format=desktop` | Desktop JSON envelope (`config` + `config_tun`) for `sbc`                     |
| `/sub/<token>/files/...`      | Authenticated signed release downloads (`manifest.json`, binaries, rule sets) |

Subscription responses set `Cache-Control: private, no-store` and
`Referrer-Policy: no-referrer`.

## Snell v6

`sing-box` 1.14+ serves Snell v6 directly as a TCP inbound inside
`sing-box.service` when both `deployment.snell_port` and `snell.psk` are set.
Client configs emit a `snell` outbound for accounts with Snell enabled.

1. Set `deployment.snell_port` and `snell.psk` in your runtime inventory.
2. Run `sbm release` and `sbm deploy <host>`.
3. Generate credentials for existing accounts:

```sh
pixi run sbm --config /path/to/runtime.sops.yaml control-plane backfill-snell --remote <host> --dry-run
pixi run sbm --config /path/to/runtime.sops.yaml control-plane backfill-snell --remote <host>
```

4. Sync the live server configuration with `control-plane sync-node --remote <host>`.

## Traffic accounting

`sing-box` exposes local-only V2Ray gRPC stats (`traffic_stats.api_listen`) and
Clash API connection streams (`traffic_stats.connection_api_listen`), stored in
the local SQLite database at `traffic_stats.database_path` (default
`/var/lib/sing-box-manager/traffic-stats.sqlite3`).

- `sbm stats-collect` snapshots per-user uplink/downlink deltas and computes
  current billing-cycle usage returned in `Subscription-Userinfo` headers and
  on the portal page.
- `sbm stats-stream` subscribes to Clash API connection closes and records daily
  per-domain aggregates (`domain_top_n`, `show_user_domains`).
- `relay_multiplier` scales displayed usage when a VPS provider counts ingress
  and egress together.

## Operator upgrade checklist

Before deploying to an existing VPS:

| Check                                   | Action                                                                                                                                                                                                                                                                                                                                    |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Runtime inventory (`runtime.sops.yaml`) | Remove any retired YAML keys (`web_portal`, `trojan`, `naive`, `hysteria2.users`, `snell.users`, `deployment.self_signed_cert`, `deployment.client_region`, `web.port`, `web.host`, `web.session_secret`, `web.subscription_database_path`, `control_plane.enabled`, `control_plane.authoritative`) so strict Pydantic validation passes. |
| PostgreSQL migrations                   | Run `sbm control-plane migrate --remote <host>` (included in `sbm deploy`) to apply `0006_remove_legacy_portal_fields`.                                                                                                                                                                                                                   |
| Dry run                                 | Preview file transfers and remote commands with `sbm deploy <host> --dry-run` before deploying.                                                                                                                                                                                                                                           |
| Health check                            | Confirm `sbm control-plane health --remote <host>` and `systemctl status sing-box sing-box-manager-control-plane` succeed after deploy.                                                                                                                                                                                                   |
