# Rust 2.0 Full-Stack Architecture and Migration Plan

> Baseline date: 2026-12-08
> Target end-state: 100% pure-Rust workspace (Rust Edition 2024, zero Go, zero Python) covering `sbm` (single-binary VPS server with embedded SQLite WAL, native `sing-box` 1.14 stream traffic collection, pure-CLI operator management, release builder, and atomic deployer), `sbm-web` (zero-CDN Chinese subscriber portal and onboarding handbook), and `sbc` (cross-platform client CLI, thin single-unit supervisor, and 4-tab Ratatui TUI).

---

## 1. Overview and Non-Negotiable Design Principles

### 1.1 Baseline (1.x) vs. Target Architecture (2.0)

| Dimension                      | Current 1.x (Go + Python/Django)                                                                                                                                        | Target 2.0 (Pure Rust Workspace)                                                                                                                                                                                                                                                 |
| :----------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Languages & runtimes           | Go `sbc` (~24.9k LOC) + Python `sbm` (~13.6k LOC) + Pixi/Conda + Django + Gunicorn + PostgreSQL + Go custom `sing-box` server build                                     | 8-crate Cargo workspace; static single binaries for both VPS server (`sbm`) and client (`sbc`), using official upstream prebuilt `sing-box` binaries everywhere                                                                                                                  |
| `sing-box` config generation   | Python builds untyped dicts (`desktop_config.py`); Go patches `map[string]any` and reverse-parses local settings via `ReadLocal` (`internal/singbox/singbox.go`)        | Single strongly-typed Rust synthesizer (`crates/sbm-config`) emits Desktop Mixed, Desktop TUN, Mobile TUN, and Server configs directly; zero JSON patching                                                                                                                       |
| VPS runtime & operator surface | Pixi + Python 3.12 + Django + Gunicorn + PostgreSQL (`Account`/`Credential`) + SQLite (`traffic-stats.sqlite3`) + 2 collector units + browser Django Admin + KiwiVM API | Single static `x86_64-unknown-linux-musl` `sbm` binary: strictly unprivileged, **100% HTTP read-only** `sbm serve` + unified SQLite WAL (`sbm.db`) + in-process `services: api` gRPC collector + root `sbm-sync.path` isolation + pure-CLI SSH operator workflow; KiwiVM dropped |
| Traffic collection             | Dual-channel: custom Go-compiled `with_v2ray_api` poller + `sing-box` 1.14 `services: api` stream + ~100 KB cross-midnight reconciliation (`traffic_reconciliation.py`) | Single-channel: official `sing-box` 1.14 native `services: api` gRPC `SubscribeConnections` stream with `connection_id` replay deduplication; optional toggleable domain TopN; zero dual-source reconciliation                                                                   |
| Subscriber web portal          | Monospace prose, flat multi-OS text wall, white pixelated PNG QR code, `pygal` charts with CSS `!important` overrides                                                   | `crates/sbm-web`: Stripe Docs / Linear editorial precision, Rosé Pine Dawn/Main themes, default credential masking & privacy-blurred vector `<svg>` QR, auto-OS tabbed onboarding, pure-Rust inline SVGs, zero CDN                                                               |
| Client background model        | 3 separate OS units/plists/scheduled tasks per user (`proxy`, `config-refresh`, `upgrade`)                                                                              | 1 thin user-space supervisor unit (`sbc run`, zero custom IPC): supervises `sing-box`, writes rotating `sing-box.log`, runs jittered `refresh`/`upgrade` timers; stops completely on `sbc off`                                                                                   |
| Client state & switching       | ~14 scattered files (`internal/paths/paths.go`); overlapping switches (`on`/`off`/`desktop`/`docker`/`tun`)                                                             | 3 typed files (`config.toml`, `credentials.json`, `state.json`); unified single-axis `Off <-> Proxy <-> Tun` state machine with atomic handoff                                                                                                                                   |
| OS integration                 | Windows shells out to embedded PowerShell (`internal/winsettings/registry.ps1`); Linux TUN uses string-path staging                                                     | Native Win32 via `windows-sys` (Registry, WinInet/env broadcast, Job Objects); Linux TUN via `cap-std`/`openat2` directory FDs and typestate rollback                                                                                                                            |
| Client CLI, TUI, and i18n      | 24 flat top-level commands, inline-only BubbleTea views, ~400-line string-key Chinese map (`internal/i18n/zh.go`)                                                       | Hierarchical `clap` tree, universal `--json`, frameless 4-tab `ratatui` TUI (terminal-default + Rosé Pine Main/Dawn, adaptive Nerd Font/Unicode), concise pure-English CLI/TUI/installers                                                                                        |

### 1.2 Non-Negotiable Invariants

1. **Zero throwaway bridge & zero JSON surgery**: No untyped JSON patching, no `ReadLocal` reverse-parsing, and no temporary subprocess bridge (`sbm-render`) between Python and Rust.
2. **100% read-only HTTP server with strict privilege separation**: `sbm serve` runs as an unprivileged user (`sing-box-manager`, `NoNewPrivileges=true`, `ProtectSystem=strict`) and exposes strictly `GET`-only endpoints (`Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, zero external CDN fetches, zero `/admin/` write endpoints, zero operator login/CSRF/session surface). Privileged `sing-box` config writes and `systemctl reload` stay isolated behind the root-owned `sbm-sync.path` / `sbm-sync.service` trigger boundary.
3. **Strict cryptographic trust boundary**: Downloadable binary and `.srs` rule-set SHA-256 digests are verified exclusively against the offline Ed25519-signed `ClientManifestV2`, never against unsigned subscription envelope JSON.
4. **Official upstream `sing-box` binaries end-to-end**: Dropping V2Ray Stats (`with_v2ray_api`) in favor of `sing-box` 1.14's native `services: api` gRPC stream removes custom Go server compilation and achieves a true 100% pure-Rust repository once Go `sbc` retires.
5. **Unprivileged multi-user client support**: Default client installation and `sbc run` remain 100% unprivileged user-space so shared Linux servers and HPC clusters without `sudo` work out of the box, preserving automatic local proxy authentication on shared hosts.
6. **Gate-first, Server/Web-first delivery in small PRs**: PR #64 merges this architecture specification; implementation proceeds via M0 (5-target cross-build verification gate) followed by focused, independently CI-green milestone PRs across 3 shippable phases:
   - **Phase 1 (Server & Web First)**: Shared Rust core + `sbm-web` + `sbm serve` (unified SQLite WAL, native stream collector, temporary `?format=sbc` v1 compatibility adapter) + `sbm` operator CLI, retiring Django/Gunicorn/PostgreSQL/KiwiVM on the VPS immediately while existing `sbc 1.x` devices continue working uninterrupted.
   - **Phase 2 (`sbc 2.0` & 100% Go Removal)**: `sbc-core` + `sbc` client binary, 3-OS E2E + QEMU TUN VM acceptance, deleting 100% of Go code, `[feature.go]`, and the temporary v1 adapter in `sbm serve`.
   - **Phase 3 (Local Operator Tooling & 100% Python Removal)**: Rust `sbm release`, `sbm deploy`, `sbm gc`, and `sbm provision`, deleting 100% of Python code and tests.

---

## 2. Cargo Workspace Topology and Dependency Boundaries

### 2.1 Workspace Layout (8 Crates)

```text
Cargo.toml                     # Workspace root (edition = "2024", resolver = "2")
crates/
├── sbm-model/                 # Pure semantic domain types, EnvelopeV2, UsageV2, ClientManifestV2, RouteStrategy, Secret<T>, token HMAC
├── sbm-crypto/                # Pure-Rust Ed25519 signing/verification (ed25519-dalek) + SHA-256 (sha2), zero C/ASM
├── sbm-config/                # Sole strongly-typed sing-box config synthesizer (DesktopMixed, DesktopTun, MobileTun, ServerNode)
├── sbm-ui/                    # Shared terminal UI system: Ui formatter, clap styles, TuiTheme (Reset + Rosé Pine Main/Dawn), Glyphs, safe_text
├── sbm-web/                   # Zero-CDN Chinese subscriber portal & onboarding handbook (askama, qrcode SVG, hand-crafted SVG charts)
├── sbc-core/                  # Client state machine, 3-file typed storage, thin sbc run supervisor, Clash API, hyper+rustls diagnostics, OS adapters
├── sbc/                       # Client binary: pre-Tokio fast-path, hierarchical CLI, sbc run, 4-tab Ratatui TUI
└── sbm/                       # Unified VPS server (axum + SQLite WAL + gRPC stream collector) and operator CLI (account/traffic/live/sync/release/deploy)
```

### 2.2 Workspace Release Profile and Determinism

```toml
[workspace.package]
edition = "2024"
license = "GPL-3.0-only"

[profile.release]
opt-level = "z"
lto = "fat"
codegen-units = 1
strip = "symbols"
panic = "abort"
```

Deterministic builds pass `--remap-path-prefix` for both workspace root and Cargo registry paths so unchanged sources produce identical SHA-256 digests across builds.

### 2.3 Strict Crate Dependency DAG and Policy Enforcement

Workspace integration tests (replacing `cmd/sbc/policy_test.go` and Go policy checks in `tests/test_public_repository.py`) parse `cargo metadata` and source trees to enforce:

| Crate        | Allowed Internal Deps                                         | Forbidden Dependencies / Patterns                                                                                                                                                                                                                                         |
| :----------- | :------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sbm-model`  | None                                                          | No `tokio`, `clap`, `ratatui`, `crossterm`, `hyper`, `windows-sys`, `rustix`, filesystem, or network I/O                                                                                                                                                                  |
| `sbm-crypto` | `sbm-model`                                                   | Zero C/C++/ASM build scripts (`ring`, `aws-lc-rs`, `openssl-sys` forbidden here); pure Rust `ed25519-dalek` + `sha2` only                                                                                                                                                 |
| `sbm-config` | `sbm-model`                                                   | Pure deterministic transforms only; zero filesystem, network, or subprocess calls                                                                                                                                                                                         |
| `sbm-ui`     | None                                                          | No network or OS service deps; all remote/untrusted strings must pass through `safe_text` before trimming                                                                                                                                                                 |
| `sbm-web`    | `sbm-model`                                                   | Zero external URLs for CSS/JS/fonts/images in rendered HTML; zero JS bundlers; pure-Rust inline SVG generation only                                                                                                                                                       |
| `sbc-core`   | `sbm-model`, `sbm-crypto`, `sbm-config`                       | No `clap` or `ratatui`; TLS pinned to `tokio-rustls` + `ring` + `webpki-roots` (cross-build viability verified in M0); `aws-lc-rs`, `openssl-sys`, `native-tls`, and Apple `security-framework-sys` forbidden workspace-wide; no custom IPC server / Named Pipe DACL code |
| `sbc`        | `sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbc-core` | Fast-path commands (`init`, `env`, `completion`, `__complete`, `--version`) must not initialize a Tokio runtime                                                                                                                                                           |
| `sbm`        | `sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbm-web`  | Committed `prost`-generated stubs from `sing_box_api.proto` (no `protoc` required at build time); zero HTTP write routes; no Python/Django/PostgreSQL/KiwiVM coupling                                                                                                     |

Additional automated source-policy checks:

- `Secret<T>` wrappers redact in `Debug`, `Display`, and `Serialize` (requiring explicit `.expose_secret()` calls only at protocol boundaries).
- `safe_text` strips ANSI escape sequences, C0/DEL/C1 controls, and BiDi override runes before whitespace trimming.
- No hardcoded `/home/` or operator-specific host paths in committed source or tests.

---

## 3. Wire Protocol v2 Specification (`ManifestV2`, `EnvelopeV2`, `UsageV2`)

### 3.1 HTTP Endpoints (Strictly `GET`-Only Public Surface)

| Method & Path                                    | Consumer                        | Semantics                                                                                                                                                                                                                |
| :----------------------------------------------- | :------------------------------ | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /health/`                                   | Monitoring / systemd            | Readiness probe returning `200 {"status":"ok"}` or `503 {"status":"not-ready"}` without leaking internal errors (blocked externally by Nginx)                                                                            |
| `GET /install.sh`                                | Linux / macOS bootstrap         | Pure-English POSIX `sh` bootstrapper fetching `sbc` over HTTPS (`--proto '=https' --max-redirs 0 --noproxy '*'`)                                                                                                         |
| `GET /install.ps1`                               | Windows bootstrap               | Pure-English PowerShell 5.1+ / 7 bootstrapper saving `sbc.exe`                                                                                                                                                           |
| `GET /sub/<token>` (`?format=sbc-v2`)            | `sbc 2.0`                       | Returns pure semantic `EnvelopeV2` JSON with `ETag`, `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, and `If-None-Match` -> `304` (excludes volatile traffic counters so 304 caching works reliably) |
| `GET /sub/<token>` (`?format=sbc`)               | `sbc 1.x` _(Phase 1 only)_      | Temporary ~40-LOC transition adapter wrapping `sbm-config` so existing Go `sbc 1.x` devices keep working until Phase 2 cutover; deleted in M2.3                                                                          |
| `GET /sub/<token>` (`?format=mobile` or omitted) | Official mobile `sing-box` apps | Returns server-synthesized `MobileTun` `sing-box` JSON from `sbm-config` with `ETag` and `304` support                                                                                                                   |
| `GET /sub/<token>/usage`                         | `sbc 2.0` status / TUI          | Returns structured `UsageV2` JSON (current cycle upload/download/total, plan quota, multiplier, billing dates, `updated_at`) without invalidating `EnvelopeV2`'s `ETag`                                                  |
| `GET /sub/<token>/`                              | Subscriber browser              | Returns zero-CDN Chinese HTML from `crates/sbm-web` (SSR `User-Agent` OS hint, privacy-masked token, blurred vector SVG QR, onboarding guide, inline SVG charts)                                                         |
| `GET /sub/<token>/files/<path>`                  | `sbc 2.0` / installers          | Serves manifest-listed artifacts (`manifest.json`, `manifest.json.sig`, `sbc/<platform>/sbc`, `sing-box/<platform>/...`, `rules/<name>.srs`)                                                                             |

### 3.2 `ClientManifestV2` Schema (Ed25519 Signed — Sole Digest Authority)

Signed offline with the build host's Ed25519 private key (`client_signing_key`). `sbc` verifies `manifest.json.sig` against embedded trusted public keys before trusting **any** binary or rule-set SHA-256 digest.

```json
{
  "version": 2,
  "build_id": "<sha256-hex>",
  "sbc_version": "<12-char-sha-or-semver>",
  "sing_box_version": "1.14.3",
  "minimum_sing_box_version": "1.14.0",
  "artifacts": [
    {
      "kind": "sbc",
      "platform": "linux-amd64",
      "path": "sbc/linux-amd64/sbc",
      "size": 2841200,
      "sha256": "<sha256-hex>"
    },
    {
      "kind": "sing-box",
      "platform": "linux-amd64",
      "path": "sing-box/linux-amd64/sing-box.tar.gz",
      "size": 15204112,
      "sha256": "<sha256-hex>"
    },
    {
      "kind": "rule-set",
      "tag": "GeoSite-CN",
      "path": "rules/GeoSite-CN.srs",
      "size": 194512,
      "sha256": "<sha256-hex>"
    }
  ]
}
```

### 3.3 `EnvelopeV2` Schema (Pure Cacheable Semantic Data)

```json
{
  "version": 2,
  "account": {
    "username": "alice"
  },
  "release": {
    "build_id": "<sha256-hex>",
    "manifest_sha256": "<sha256-hex>",
    "sbc_version": "<12-char-sha>",
    "minimum_sbc_version": "2.0.0",
    "sing_box_version": "1.14.3",
    "minimum_sing_box_version": "1.14.0"
  },
  "routing": {
    "default_route": "china-direct",
    "default_protocol": "snell",
    "direct_exceptions": {
      "domains": ["vpn.example.com"],
      "domain_suffixes": [],
      "ip_cidrs": []
    },
    "rule_sets": [
      {
        "tag": "GeoSite-CN",
        "url": "https://raw.githubusercontent.com/Dreista/sing-box-rule-set-cn/rule-set/accelerated-domains.china.conf.srs",
        "path": "rules/GeoSite-CN.srs"
      }
    ]
  },
  "nodes": [
    {
      "name": "vpn.example.com",
      "host": "vpn.example.com",
      "ip": "8.8.8.8",
      "tls": {
        "server_name": "vpn.example.com"
      },
      "protocols": {
        "trojan": { "port": 8443, "password": "<credential>" },
        "hysteria2": {
          "port": 58080,
          "port_range": "20000:50000",
          "hop_interval": "30s",
          "password": "<credential>",
          "obfs_type": "salamander",
          "obfs_password": "<credential>",
          "up_mbps": 100,
          "down_mbps": 500
        },
        "naive": {
          "port": 9443,
          "username": "alice",
          "password": "<credential>"
        },
        "snell": {
          "port": 10443,
          "psk": "<credential>",
          "userkey": "<credential>",
          "version": 6
        }
      }
    }
  ]
}
```

### 3.4 `UsageV2` Schema (`GET /sub/<token>/usage`)

```json
{
  "version": 2,
  "cycle_start": "2026-12-01",
  "cycle_end": "2026-12-31",
  "timezone": "Asia/Shanghai",
  "upload_bytes": 1073741824,
  "download_bytes": 5368709120,
  "total_bytes": 6442450944,
  "relay_multiplier": 2.0,
  "plan_total_bytes": 1099511627776,
  "updated_at": "2026-12-08T05:30:00Z"
}
```

Key protocol guarantees:

- **True `304 Not Modified` caching**: Decoupling volatile traffic counters into `/usage` ensures `GET /sub/<token>?format=sbc-v2` only changes when account credentials, routing inputs, node metadata, or release pointers actually change.
- **Bootstrap-safe dialing**: Carrying explicit `nodes[].ip` alongside `tls.server_name` matches existing `desktop_config.py` semantics so proxy startup never deadlocks on DNS resolution.
- **No unsigned digest trust**: `routing.rule_sets[]` omits `sha256`; when bootstrapping `.srs` snapshots from `/files/rules/...`, `sbc` matches `path` against the verified Ed25519-signed `ClientManifestV2`.
- **Schema floor enforcement**: If the local `sbc` version is below `release.minimum_sbc_version`, `sbc` refuses to synthesize an incompatible config and surfaces an upgrade requirement.
- **Deterministic local synthesis**: Changing listen port, local auth, Brutal bandwidth override, or switching between Mixed and TUN simply re-runs `sbm_config::synthesize(&envelope, &local_config, profile)`.

---

## 4. Server & Operator Architecture (`sbm 2.0` — Phase 1 & Phase 3)

### 4.1 Unified SQLite WAL Store (`/var/lib/sing-box-manager/sbm.db`)

Consolidates PostgreSQL (`accounts`, `credentials`) and `traffic-stats.sqlite3` into a single SQLite database (`PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, `0600` owned by `SERVICE_USER`):

- `accounts`: `id`, `username` (unique, `^[a-zA-Z0-9_-]{3,32}$`), `enabled`, `subscription_counter` (48-bit random positive integer, rotated on rename/reset), `created_at`, `updated_at`.
- `credentials`: `id`, `account_id` (FK cascade), `protocol` (`trojan` | `hysteria2` | `naive` | `snell`), `secret`, `enabled`; unique `(account_id, protocol)` and partial unique `(secret) WHERE protocol = 'snell'`.
- `connection_checkpoints`: `connection_id` (PK), `username`, `protocol`, `domain`, `accounted_upload`, `accounted_download`, `closed`, `updated_at` — deduplicates `sing-box` reconnect replay frames.
- `daily_usage`: `(usage_date, username, protocol)` PK -> `upload_bytes`, `download_bytes`, `updated_at`.
- `monthly_usage`: `(cycle_month, username, protocol)` PK -> `upload_bytes`, `download_bytes`, `updated_at`.
- `daily_domains` _(populated only when `traffic_stats.record_domains = true`, default `false`)_: `(usage_date, username, protocol, domain)` PK -> `upload_bytes`, `download_bytes`, `connections`, `updated_at`.
- `stats_metadata`: key/value store for schema version and migration markers.

`sbm migrate-legacy` performs a verified one-shot import from an existing PostgreSQL dump/connection (`accounts`, `credentials`, preserving `subscription_counter`) and existing `traffic-stats.sqlite3` (`daily_usage`, `monthly_usage`) with exact row and byte parity checks.

### 4.2 Single-Channel Native Stream Traffic Collection & Vendor-Neutral Billing

- **Single collector inside `sbm serve`**: One in-process Tokio task connects to the official upstream `sing-box` 1.14 native `services: [{type: "api"}]` gRPC listener (`127.0.0.1:19090`, bearer secret) and subscribes to `/daemon.StartedService/SubscribeConnections` (`interval = 5_000_000_000` ns) using committed `prost`-generated stubs from `sing_box_api.proto`.
- **Replay deduplication & batching**: On initial/reconnect frames (`reset = true`), `sbm` reconciles against `connection_checkpoints` (pruning entries absent from the live + 1,000-closed replay ring), accumulates deltas in memory, and commits batched writes to SQLite WAL every 60s (and on graceful shutdown).
- **Trade-off documented**: Drops custom Go `with_v2ray_api` server builds and ~100 KB of dual-source cross-midnight reconciliation. Normal `sbm serve` restarts (~100 ms) lose zero bytes via the 1,000-closed-connection replay ring; only a prolonged `sbm serve` outage spanning >1,000 closed connections can undercount overflow connections.
- **Vendor-neutral billing config (KiwiVM removed)**: Billing cycle and plan cap are declared statically in inventory YAML under `traffic_stats`:
  - `enabled: true`, `billing_day: 1` (`1..=28`, or clamped to month end), `plan_total_bytes` (optional), `relay_multiplier` (default `1.0`), `timezone` (e.g. `Asia/Shanghai`), `record_domains: false`, `show_user_domains: false`, `connection_api_listen: 127.0.0.1:19090`, `connection_api_secret`.

### 4.3 Privilege Separation and 100% Read-Only HTTP Surface

| Component                            | Linux User                        | Systemd Hardening / Scope                                                                                                         | Permissions                                                                                                                                                                                                                                                                               |
| :----------------------------------- | :-------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sbm.service` (`sbm serve`)          | `sing-box-manager` (unprivileged) | `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ReadWritePaths=/var/lib/sing-box-manager` | Serves strictly `GET`-only public routes (`axum` on `127.0.0.1:<port>` behind Nginx) and writes traffic batches to `sbm.db`. Cannot touch `/usr/local/etc/sing-box/` or `systemctl`.                                                                                                      |
| `sbm-sync.path` + `sbm-sync.service` | `root`                            | Triggered by writes to `/var/lib/sing-box-manager/node-sync.trigger`                                                              | Runs `sbm sync`: opens `sbm.db` read-only (or drops euid to `sing-box-manager` to read), synthesizes server config via `sbm_config::synthesize_server`, validates with `sing-box check`, atomically swaps `/usr/local/etc/sing-box/config.json` (`0600`), and reloads `sing-box.service`. |

### 4.4 Pure-CLI Operator Workflow (No Web Admin, No Operator TUI)

All operator tasks run through `sbm` CLI (universal `--json` on read commands), eliminating operator password stores (`argon2`), sessions, CSRF middleware, remote Admin HTTP APIs, and a bespoke 5-tab operator TUI:

- **Account & sync commands** (run directly on VPS, or from workstation/laptop via global `--remote <host>`, `SBM_REMOTE`, or saved `sbm remote <host>` in `~/.config/sbm/config.toml`):
  - `sbm remote [<host> | --clear]` (show, persist, or clear the default SSH remote target; `--local` forces local execution)
  - `sbm account list [--json]`
  - `sbm account show <username> [--qr] [--json]` (unified view: state, protocols, cycle usage, portal/subscription/mobile import links, and optional terminal QR)
  - `sbm account add <username> [--protocols all|trojan,hysteria2,naive,snell] [--show-link] [--qr]`
  - `sbm account enable|disable|delete <username>`
  - `sbm account rotate <username> [--protocol <name>]`
  - `sbm account link <username> [--qr]` / `sbm account reset-link <username> [--qr]`
  - `sbm sync [--dry-run]`
  - **SQLite WAL ownership invariant**: Remote DB mutations over SSH always execute via `sudo -u sbm env SBM_LOCAL=1 /usr/local/bin/sbm ...` (never directly as `root`) so `-wal` and `-shm` sidecar files remain strictly owned by `sbm` and never lock out `sbm serve`, then touch `node-sync.trigger` for `sbm-sync.path`.
- **Traffic & live inspection commands**:
  - `sbm traffic [summary|user <name>|daily|domains] [--cycle YYYY-MM] [--json]`
  - `sbm traffic report --html <path>` _(optional on-demand local read-only HTML report reusing `sbm-web` SVG components)_
  - `sbm live [--user <name>] [--remote <host>]` _(connects on demand to `127.0.0.1:19090` `SubscribeConnections` stream)_
- **Build, release, and deployment commands (ported in Phase 3)**:
  - `sbm release` (SOPS/age config loader, upstream `sing-box` asset fetch & verification, `sbc` build/artifact assembly, Ed25519 manifest signing, content-addressed `releases/` store)
  - `sbm deploy <host> [--bootstrap] [--dry-run]` (atomic `rsync` of single static `sbm` binary + `releases/` + hardened systemd units — zero remote Pixi/Python/Django/PostgreSQL)
  - `sbm gc [--keep N] [--remote <host>] [--dry-run]`
  - `sbm migrate-legacy`

---

## 5. Subscriber Web Portal and Visual Onboarding Handbook (`crates/sbm-web`)

### 5.1 Visual Tokens and Constraints

- **Aesthetic**: Stripe Docs / Linear / Raycast technical editorial minimalism paired with Rosé Pine Dawn (light) and Rosé Pine Main (dark) semantic CSS custom properties. Explicit `System / Light / Dark` theme switcher persisted in `localStorage` with zero-flash initial `<script>` check.
- **Zero external network dependencies**: No Google Fonts, no external JS/CSS CDNs, no external images. Every asset (CSS, `<3 KB` vanilla JS, rounded `<svg>` QR code, inline `<svg>` charts and icons) is compiled into `crates/sbm-web` and rendered server-side.
- **Dual typography stack**:
  - Prose & UI: `"Inter", "PingFang SC", "HarmonyOS Sans SC", "MiSans", "Hiragino Sans GB", "Microsoft YaHei UI", system-ui, -apple-system, sans-serif` (`line-height: 1.65`, clear heading scale, generous vertical rhythm).
  - Code, URLs, ports & metrics: `"Maple Mono NF CN", "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace` with `font-variant-numeric: tabular-nums`.
- **Palette tokens**:

| Token         | Light (Rosé Pine Dawn) | Dark (Rosé Pine Main) | Usage                                            |
| :------------ | :--------------------- | :-------------------- | :----------------------------------------------- |
| `--bg`        | `#faf4ed`              | `#191724`             | Page canvas                                      |
| `--surface`   | `#fffaf3`              | `#1f1d2e`             | Primary cards                                    |
| `--surface-2` | `#f2e9e1`              | `#26233a`             | Code blocks, pill tabs, table headers            |
| `--border`    | `#dfdad9`              | `#403d52`             | `1px` hairline borders and dividers              |
| `--text`      | `#575279`              | `#e0def4`             | Primary text                                     |
| `--muted`     | `#797593`              | `#908caa`             | Captions, metadata, timestamps                   |
| `--foam`      | `#286983`              | `#9ccfd8`             | Upload series, primary interactive links/accents |
| `--iris`      | `#907aa9`              | `#c4a7e7`             | Download series, active highlights               |
| `--gold`      | `#ea9d34`              | `#f6c177`             | Warnings, metered download hints                 |
| `--love`      | `#b4637a`              | `#eb6f92`             | High-quota alerts, credential warnings           |

### 5.2 Five-Section Single-Page Information Architecture (Chinese Subscriber Copy)

1. **Header + Quota & Privacy-Protected Credential Card**:
   - Compact header: brand glyph, username badge, billing cycle dates & timezone, `System / Light / Dark` toggle.
   - Segmented inline `<svg>` billing quota bar showing Upload (`--foam`), Download (`--iris`), Total, Plan % (when `plan_total_bytes` is configured, accounting for `relay_multiplier`), and last-updated timestamp.
   - Masked subscription credential bar displaying `https://portal.example.com/sub/abcd••••••••wxyz` by default:
     - **Copy button** copies the full real subscription URL to clipboard _without unmasking it on screen_, morphing to `✓ 已复制` for 1.8s;
     - **Eye toggle** reveals/hides the full link locally on demand;
     - Concise security note reminding the user that the link is a credential.
2. **Auto-Detected OS Tabbed Setup Guide (`macOS` · `Linux` · `Windows` · `iOS` · `Android`)**:
   - Server inspects `User-Agent` to preselect the visitor's OS tab on initial HTML render (zero layout shift); pure-CSS radio inputs keep tabs usable even with JS disabled, enhanced by JS for active-pill transitions.
   - **Desktop tabs (`macOS`, `Linux`, `Windows`)**:
     - Step 1: One-click copyable install command block (`curl -fsSL "https://<host>/install.sh" | sh` on Unix; `& ([scriptblock]::Create((irm 'https://<host>/install.ps1')))` on Windows).
     - Step 2: One-click copy subscription link + prominent callout card explaining that the terminal prompt is English and hides pasted characters (no echo — paste once and press Enter).
     - Step 3: Post-install quickstart introducing `sbc` (interactive TUI), `sbc on` / `sbc off`, `sbc scope desktop on`, and `sbc mode tun` (on the Linux tab).
   - **Mobile tabs (`iOS`, `Android`)**:
     - Step 1: Official `sing-box` app acquisition guidance (iOS note on non-mainland App Store region; Android guidance toward official Google Play / GitHub releases).
     - Step 2: Primary button `在 sing-box 中一键导入` (`sing-box://import-remote-profile?url=...#<name>`) + theme-tinted rounded vector `<svg>` QR code rendered with default privacy blur (`点击显示凭据二维码` overlay that unblurs on click and re-blurs on second click or blur) + fallback remote URL copy & JSON download link + `Auto Update` guidance.
3. **Visual Routing Strategy Matrix, Enabled Protocol Guide, and `sbc 2.0` Cheat-Sheet**:
   - **5-Route Traffic-Flow Matrix**:

| Mode (`sbc route <name>`) | Domestic Sites | Overseas Mirrors / Datasets | GFW-Blocked Sites | AI Services | Recommended Use                      |
| :------------------------ | :------------- | :-------------------------- | :---------------- | :---------- | :----------------------------------- |
| `china-direct` (default)  | `直连`         | `代理`                      | `代理`            | `代理`      | General daily browsing               |
| `gfw-proxy`               | `直连`         | `直连`                      | `代理`            | `代理`      | Low-quota daily usage                |
| `ai-only`                 | `直连`         | `直连`                      | `直连`            | `代理`      | Servers / large downloads / research |
| `global`                  | `代理`         | `代理`                      | `代理`            | `代理`      | Full tunnel except LAN & exceptions  |
| `direct`                  | `直连`         | `直连`                      | `直连`            | `直连`      | Temporary bypass / debugging         |

- **Account-Aware Protocol Selector Cards**: Displays badges and guidance only for protocols enabled on this account (`Snell`, `Trojan`, `Hysteria2 + Brutal`, `Naive`).
- **Chinese-Annotated `sbc 2.0` Quick Reference**: Compact cheat-sheet mapping key English CLI commands and TUI shortcuts (`sbc`, `sbc on/off`, `sbc mode tun`, `sbc route`, `sbc protocol`, `sbc check`, `sbc status`) to clear Chinese explanations.

4. **Pure-Rust Inline `<svg>` Telemetry Section** (rendered when traffic collection is enabled):
   - **30-Day Daily Usage Stacked Bar Chart**: Hand-crafted semantic `<svg>` using `var(--foam)` (upload) and `var(--iris)` (download), crisp gridlines, hover/focus `<title>` tooltips, and graceful empty state.
   - **Top Domains Breakdown** (rendered only when both `record_domains` and `show_user_domains` are enabled): Clean responsive table with inline proportional meter bars (`tabular-nums` bytes and connection counts).
5. **Progressive `<details>` Troubleshooting Drawers**:
   - New shell window proxy activation (`sbc init`), metered large-download advice (`sbc route ai-only`), desktop/Docker/Linux TUN notes, and how to contact the operator to rotate a leaked link.

### 5.3 Local Browser Preview Target

`crates/sbm-web/examples/preview.rs` renders deterministic static HTML snapshots into `/tmp/sbm-web-preview/` (normal usage, near-quota warning, empty telemetry, single-protocol vs all-4-protocol accounts, desktop/mobile UA presets) for direct visual inspection in a local browser.

---

## 6. Client Architecture (`sbc 2.0` — Phase 2)

### 6.1 Pre-Tokio Synchronous Fast-Path

In `crates/sbc/src/main.rs`, CLI parsing runs synchronously before building a Tokio runtime. Latency-sensitive shell commands execute and exit immediately (`< 1.5 ms` cold start, zero thread-pool spin-up):

- `sbc init <bash|zsh>`: Reads cached state/paths, emits idempotent shell hook + completion loader.
- `sbc env [on|off]`: Prints POSIX `export`/`unset` or PowerShell `$env:...` statements from local state.
- `sbc completion <bash|zsh|fish|powershell>` and hidden `sbc __complete <kind>`: Prints static/dynamic completions from `clap_complete` and local cached state.
- `sbc --version` / `sbc version`: Prints `sbc <version>` (preserving installer verification contract).

All supervisor, Clash API, diagnostic, and install/upgrade commands enter a compact `tokio::runtime::Builder::new_current_thread()` runtime only when invoked.

### 6.2 Thin Single-Unit User Supervisor (`sbc run`, Zero Custom IPC)

Replaces 3 OS units/plists/tasks per machine with **1 user service** without introducing a resident RPC server, Unix Domain Socket, or Windows Named Pipe DACL:

| Platform | User Service Artifact                                                                                       | Fallback Without Service Manager              |
| :------- | :---------------------------------------------------------------------------------------------------------- | :-------------------------------------------- |
| Linux    | `~/.config/systemd/user/sbc.service` (`ExecStart=.../sbc run`)                                              | `sbc run` (foreground in containers/clusters) |
| macOS    | `~/Library/LaunchAgents/io.sbc.service.plist` (`RunAtLoad`, `KeepAlive`)                                    | `sbc run`                                     |
| Windows  | Single Scheduled Task `sbc` (`S4U` logon type with automatic `InteractiveToken` fallback) running `sbc run` | `sbc run`                                     |

Responsibilities of `sbc run`:

1. **Child `sing-box` supervision (`Proxy` mode)**: Spawns `sing-box run -D <data_dir> -c <runtime_config>`, binding child lifetime via `PR_SET_PDEATHSIG(SIGKILL)` on Linux and `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows. Restarts crashed children with exponential backoff capped at 30s.
2. **Size-bounded rotating log file**: Captures `sing-box` stdout/stderr plus supervisor lifecycle events into `<data>/sing-box.log` (2 files × 2 MB rotation). Logs survive crashes and `sbc off`, and are read directly by `sbc logs` and TUI Tab 4 without an IPC daemon.
3. **In-process maintenance scheduler**: Runs jittered `tokio::time` loops for `refresh` (default every 6h, jitter 10%) and `upgrade` (default check-only or auto-apply per `config.toml`). In `Tun` mode, `sbc run` runs in lightweight timer-only mode (no user-space `sing-box` child) to check updates and record `tun_update_available` in `state.json`. In `Off` mode, the OS user service is stopped completely — zero idle background processes remain.
4. **Direct CLI/TUI control (zero custom IPC)**:
   - Route/protocol hot-switching, active connections, and live log streaming talk directly to the active loopback Clash API (unified for both `Proxy` and `Tun`).
   - Explicit `sbc refresh` / `sbc upgrade` acquire an exclusive local file lock (`flock` on Unix, `LockFileEx` on Windows), update files/binaries atomically, and restart the OS user service when the binary or synthesized config changed — eliminating daemon self-upgrade IPC races.

### 6.3 Single-Axis Capture State Machine (`CaptureMode`)

```text
               sbc on / mode proxy                         sbc mode tun
     ┌───────────────────────────────────┐       ┌───────────────────────────────┐
     ▼                                   │       │                               ▼
   [Off]                             [Proxy] ────┴──────────────────────────── [Tun]
     ▲                              { scopes:                                    │
     │                                shell, desktop, docker }                   │
     └─────────────────────────────── sbc off ───────────────────────────────────┘
```

| Current State | User Action                 | Exact Atomic Behavior                                                                                                                                                                                                                                                                                                                                            |
| :------------ | :-------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Off`         | `sbc on`                    | Synthesizes runtime config, starts `sbc` user service (`Proxy` mode), activates saved `Proxy` scopes (`shell`, optional `desktop`/`docker`).                                                                                                                                                                                                                     |
| `Proxy`       | `sbc mode tun`              | Records current `Proxy` scopes, clears shell env file and opted-in desktop proxy settings, switches user service to timer-only (stopping user `sing-box`), stages TUN artifacts, invokes single `sudo -- <self> _tun-apply ...` transaction, persists `Tun`. On `sudo` cancel or verification failure, cleanly restores `Proxy` or reports exact rollback state. |
| `Tun`         | `sbc mode proxy`            | Runs `sudo -- <self> _tun-off`, waits for `/run/sbc-tun/active` removal, switches `sbc` user service back to `Proxy` (`sing-box`), restores remembered `Proxy` scopes.                                                                                                                                                                                           |
| `Proxy`       | `sbc off`                   | Clears shell env file and opted-in desktop proxy settings; stops the `sbc` user service cleanly (zero background processes left running).                                                                                                                                                                                                                        |
| `Tun`         | `sbc off`                   | Runs `sudo -- <self> _tun-off`, stops the `sbc` user service, transitions persisted state to `Off`.                                                                                                                                                                                                                                                              |
| `Proxy`       | `sbc scope desktop on\|off` | Immediately applies GNOME `gsettings` / macOS `networksetup` / Windows WinInet registry and persists scope toggle.                                                                                                                                                                                                                                               |
| `Tun`         | `sbc scope desktop on\|off` | Persists the `Proxy` scope preference for when the user returns to `Proxy`, noting TUN currently captures system traffic directly (no refusal error).                                                                                                                                                                                                            |

### 6.4 Consolidated Disk Layout and Path Continuity

Platform base directories and binary paths remain compatible with external integrations:

| Platform | Config Dir                                                        | Data Dir                                    | Binaries                                        |
| :------- | :---------------------------------------------------------------- | :------------------------------------------ | :---------------------------------------------- |
| Linux    | `$XDG_CONFIG_HOME/sbc` (`~/.config/sbc`)                          | `$XDG_DATA_HOME/sbc` (`~/.local/share/sbc`) | `<data>/cli/sbc`, `<data>/bin/sing-box`         |
| macOS    | `~/Library/Application Support/sbc`                               | `~/Library/Application Support/sbc`         | `<data>/cli/sbc`, `<data>/bin/sing-box`         |
| Windows  | `%LOCALAPPDATA%\sbc` (executable-relative fallback for S4U tasks) | `%LOCALAPPDATA%\sbc`                        | `<data>\cli\sbc.exe`, `<data>\bin\sing-box.exe` |

Files inside Config/Data dirs (replacing ~14 legacy files):

- `<config>/config.toml` (`0600`): User preferences (`listen_port`, `auth_mode: auto|on|off`, `capture_mode`, `proxy_scopes`, `active_route`, `active_protocol`, `brutal_override: Option<{up_mbps, down_mbps}>`, `theme: auto|rose-pine-main|rose-pine-dawn`, `schedules: { refresh, upgrade }`).
- `<config>/credentials.json` (`0600`): `subscription_link`, `local_proxy_auth: Option<{username, password}>`, `clash_api_secret`, `tun_api_secret`.
- `<config>/state.json` (`0600`): Last fetched `EnvelopeV2`, `etag`, cached `UsageV2`, installed `sbc`/`sing-box` versions, pending upgrade info, active TUN metadata (`interface`, `api_port`, `source_hash`, `ipv6_policy`, `since`, `tun_update_available`).
- `<config>/env.sh` (`0600`, Unix only): Materialized shell export snippet sourced by the `sbc init` prompt hook while `Proxy` + `shell` scope is active; removed atomically when inactive.
- `<data>/runtime/sing-box.json` (`0600`): Ephemeral generated `sing-box` config synthesized from `(state.envelope, config, credentials)`.
- `<data>/rules/*.srs`: Verified rule sets.
- `<data>/sing-box.log` (+ `.1` rotated): Size-bounded rotating log file.

All writes use atomic temp-file (`0600`) + `rename` inside the target directory, with unique `.old-*` executable retirement on Windows.

### 6.5 Native OS Backends and Hardened Linux TUN

1. **Windows Native Win32 (`windows-sys`, zero PowerShell settings calls)**:
   - Direct Registry manipulation on `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`ProxyEnable`, `ProxyServer`, `ProxyOverride`) and `HKCU\Environment` (`PATH`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, case-preserving cleanup).
   - Immediate OS notification via `InternetSetOptionW` (`INTERNET_OPTION_SETTINGS_CHANGED`, `INTERNET_OPTION_REFRESH`) and `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, ..., "Environment", SMTO_ABORTIFHUNG, 5000, ...)`.
   - Process cleanup via `CreateJobObjectW` + `SetInformationJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + `AssignProcessToJobObject`.
   - Detached self-uninstall cleanup using a locked sentinel file in `<data>` so a concurrent reinstall cannot race deletion.
2. **Linux Hardened TUN (`TunBackend` trait -> Phase 2 `SystemdTunBackend`)**:
   - Trait `TunBackend` abstracts preflight, stage, apply, verify, and teardown so macOS `utun` and Windows `wintun` slot in later without protocol or state-machine changes.
   - Preflight refuses non-native Linux, WSL2 (`/proc/version` / `/proc/sys/kernel/osrelease`), remote SSH sessions (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`), shared hosts, or missing `sudo`/`ip`/`useradd`/`systemctl`.
   - Root unit `/etc/systemd/system/sbc-tun.service` preserves full systemd hardening: dedicated `sbc-tun` user/group, `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `DevicePolicy=closed`, `DeviceAllow=/dev/net/tun rw`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `LockPersonality=yes`, `SystemCallArchitectures=native`, and `/run/sbc-tun/active` marker.
   - Root helper `_tun-apply` uses `cap-std::fs::Dir` / `rustix` `openat2(RESOLVE_NO_SYMLINKS)` under an exclusive `flock` on `/etc/sbc/tun-control/lock`, driven by a typestate transaction (`Staged -> Swapped -> Started -> Verified`) whose `Drop` implementation automatically restores the previous snapshot and stops the unit if `sing-box check`, interface `sbc-tun0` bring-up, or Clash API readiness fails.
3. **Diagnostic Engine (`sbc-core::diagnostic`)**:
   - Built directly on `tokio` + `hyper` + `tokio-rustls` (`ring` + `webpki-roots` + injectable `RootCertStore` for isolated fixtures).
   - Per-request fresh connection (no keep-alive reuse, `Accept-Encoding: identity`, `Cache-Control: no-cache`, redirects disabled), supporting an explicit `BeforeDial` pre/post-connect hook, explicit proxy vs direct dialer (never inheriting ambient env proxy), exact TTFB measurement (`first_response_ms`), and bounded single-stream download throughput (`1..=99` decimal MB).

---

## 7. Client CLI Hierarchy and 4-Tab Ratatui TUI (`sbc 2.0`)

### 7.1 CLI Command Surface (Concise Pure English, Universal `--json`)

Running bare `sbc` on an interactive TTY launches the 4-tab Ratatui TUI (non-TTY prints `--help`). Every query and diagnostic command accepts `--json` emitting a versioned JSON schema (`"schema_version": 2`).

| Group        | Command                                                                                     | Description                                                                                                    |
| :----------- | :------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------- |
| **TUI**      | `sbc` / `sbc tui`                                                                           | Launch interactive 4-tab Ratatui TUI (default on TTY)                                                          |
| **Control**  | `sbc on` / `sbc off`                                                                        | Enable or disable active capture mode                                                                          |
| **Control**  | `sbc mode [proxy\|tun] [--json]`                                                            | Show or smoothly switch capture mode (`proxy` <-> `tun`)                                                       |
| **Observe**  | `sbc status [--json]`                                                                       | Show capture mode, service/core health, route, protocol, scopes, traffic quota (`/usage`), and pending updates |
| **Observe**  | `sbc logs [--follow] [--lines N]`                                                           | Print or follow `<data>/sing-box.log` (works even after crash or `sbc off`)                                    |
| **Switch**   | `sbc route [name] [--list] [--json]`                                                        | Show, list, or hot-switch route strategy via Clash API without restart                                         |
| **Switch**   | `sbc protocol [name] [--json]`                                                              | Show or hot-switch outbound protocol via Clash API without restart                                             |
| **Diagnose** | `sbc ip [--dual-stack] [--json]`                                                            | Observe exit IPv4 (and optional IPv6) through active route                                                     |
| **Diagnose** | `sbc check [URL...] [--preset default\|china\|global\|ai\|--all] [--samples 1..5] [--json]` | Measure website reachability and TTFB through active route                                                     |
| **Diagnose** | `sbc speed [--size 20MB] [--json]`                                                          | Measure bounded single-stream download throughput (`1..99 MB`)                                                 |
| **Maintain** | `sbc refresh` / `sbc upgrade`                                                               | Acquire local lock, refresh subscription or apply verified binary upgrade, and reload service                  |
| **Shell**    | `sbc env [on\|off]`                                                                         | Print POSIX or PowerShell proxy environment commands                                                           |
| **Scopes**   | `sbc scope desktop [on\|off] [--json]`                                                      | Show or toggle GNOME / macOS / Windows system proxy scope                                                      |
| **Scopes**   | `sbc scope docker [on\|off] [--yes] [--json]`                                               | Show or toggle Linux Docker daemon systemd proxy drop-in                                                       |
| **Config**   | `sbc config port [number] [--json]`                                                         | Show or change local mixed proxy port                                                                          |
| **Config**   | `sbc config brutal [--up N --down N \| off] [--json]`                                       | Show, set (`1..10000` Mbps), or clear local Hysteria2 Brutal override                                          |
| **Config**   | `sbc config auth [auto\|on\|off] [--json]`                                                  | Show or change local proxy password policy                                                                     |
| **Config**   | `sbc config schedule [refresh\|upgrade] ... [--json]`                                       | Show or configure built-in supervisor refresh/upgrade intervals                                                |
| **Config**   | `sbc config theme [auto\|rose-pine-main\|rose-pine-dawn] [--json]`                          | Show or select TUI theme (default follows terminal background)                                                 |
| **Config**   | `sbc config link [set]`                                                                     | Show masked subscription link or replace from stdin                                                            |
| **Service**  | `sbc run` / `sbc service <start\|stop\|restart>`                                            | Run thin supervisor in foreground or control OS user service                                                   |
| **Setup**    | `sbc install [--shell bash\|zsh] [--no-rc] [--auth on\|off] [--route R] [--protocol P]`     | Install from subscription link on stdin                                                                        |
| **Setup**    | `sbc uninstall [--yes]`                                                                     | Stop service/TUN and remove `sbc` files and shell rc block                                                     |
| **Setup**    | `sbc init <bash\|zsh>`                                                                      | Emit shell prompt hook, `PATH`, and interactive completion loader                                              |
| **Setup**    | `sbc completion <bash\|zsh\|fish\|powershell>`                                              | Print shell completion script with dynamic `__complete` hooks                                                  |
| **Internal** | `sbc _tun-apply`, `sbc _tun-off`, `sbc __complete`                                          | Hidden root helper and dynamic completion entrypoints                                                          |

### 7.2 4-Tab Ratatui TUI Design (`crates/sbm-ui` + `crates/sbc`)

Visual and interaction grammar:

- **Frameless high-precision layout**:
  - Top 2 rows: sleek numbered tab bar (`1 Overview` `2 Routes` `3 Diagnostics` `4 Live`) with subtle active accent + 1-row `─` hairline separator.
  - Main workspace: when `width >= 78`, horizontal master/inspector split separated by a single 1-cell `│` hairline divider; when `width < 78`, automatic vertical stack separated by a 1-row `─` rule; zero panics down to `(10, 2)`.
  - Bottom 2 rows: hairline/toast notification bar + compact keycap hint footer (`j/k` navigate, `Enter` select/apply, `1-4` or `Tab` switch tab, `r` refresh, `?` help modal, `q` quit).
  - Mouse click hit-testing (only clickable for tabs fitting the current viewport width) and scroll-wheel support in lists and inspectors.
- **Themes & Glyphs**:
  - `TuiTheme` supports `auto` (transparent `Color::Reset` canvas blending cleanly into the host terminal), `rose-pine-main`, and `rose-pine-dawn`.
  - `Glyphs::detect()` enables Nerd Font glyphs on Ghostty, Kitty, WezTerm, Alacritty, iTerm.app, Rio, Herdr (`HERDR_ENV=1`), or `NERD_FONT=1` under UTF-8 locales, falling back cleanly to universal Unicode (`◈`, `✓`, `▲`, `✗`, `●`, `○`, `▸`).
  - `NO_COLOR` and `TERM=dumb` disable ANSI color cleanly.
- **Tab Breakdown**:
  1. **`1 Overview`**: Master capture toggle (`Off / Proxy / Tun`), scope toggles (`Shell`, `Desktop`, `Docker`), current route & protocol quick-view, billing cycle traffic progress bar (fetched from `/usage`), service status, and upgrade badge. Actions requiring `sudo` (e.g., switching to `Tun`) suspend the Ratatui alternate screen cleanly via a `PendingAction` runner and resume afterward.
  2. **`2 Routes & Protocols`**: Left pane lists the 5 routing strategies + enabled protocols (`Snell`, `Trojan`, `Hysteria2`, `Naive`) with concurrent latency probes (`p`); right inspector shows traffic rules, Hysteria2 Brutal override state, and endpoint details; `Enter` hot-switches immediately via Clash API.
  3. **`3 Diagnostics`**: One-key launch of exit IP observation (`i`, optional dual-stack `v`), preset connectivity matrix (`c`, cycling `default`/`china`/`global`/`ai`/`all`), and explicit bounded download throughput (`s`, 20 MB default) with live spinner updates and scrollable inspector detail.
  4. **`4 Connections & Logs`**: Sub-toggle between live Clash active connections stream (domain/host, matched rule, outbound chain, upload/download counters, `/` filter, `x` close connection) and rotating `<data>/sing-box.log` / Clash WS log tail (`f` pause/follow).
- **Automated TUI Test Matrix**: `ratatui::backend::TestBackend` tests exercise every tab, modal, mouse hit-test boundary, scroll clamping, Nerd-Font vs Unicode mode, and bootstrap/hydrating states across `(120, 34)`, `(80, 24)`, `(60, 24)`, `(40, 8)`, `(40, 5)`, and `(10, 2)`.

---

## 8. Cross-Compilation Gate (M0) and Reproducible Release Pipeline

### 8.1 Target Matrix

| Artifact | Release Platform    | Rust Target Triple           | Locked Build Strategy (Verified in M0)                                                              |
| :------- | :------------------ | :--------------------------- | :-------------------------------------------------------------------------------------------------- |
| `sbc`    | `linux-amd64`       | `x86_64-unknown-linux-musl`  | `cargo-zigbuild` (static ELF, zero glibc floor)                                                     |
| `sbc`    | `linux-arm64`       | `aarch64-unknown-linux-musl` | `cargo-zigbuild` (static ELF)                                                                       |
| `sbc`    | `darwin-amd64`      | `x86_64-apple-darwin`        | `cargo-zigbuild` + deterministic `LC_UUID` normalization                                            |
| `sbc`    | `darwin-arm64`      | `aarch64-apple-darwin`       | `cargo-zigbuild` + deterministic `LC_UUID` & ad-hoc `CodeDirectory` normalization                   |
| `sbc`    | `windows-amd64`     | `x86_64-pc-windows-gnu`      | `cargo-zigbuild` (PE32+ importing built-in Windows OS + UCRT DLLs only; zero `cargo-xwin` / WinSDK) |
| `sbm`    | VPS (`linux-amd64`) | `x86_64-unknown-linux-musl`  | `cargo-zigbuild` (static ELF with bundled SQLite, zero remote deps)                                 |

### 8.2 M0 Cross-Build Verification Gate Result (2026-12-08)

All 6 targets (`sbc` × 5 client targets linking `tokio-rustls` + `ring` + `webpki-roots` + `ed25519-dalek` + `windows-sys`, plus static `sbm` linking bundled `rusqlite`) build cleanly from a single Linux host via `pixi`-locked `zig` + `cargo-zigbuild` (`pixi run check-cross-rust`) with identical SHA-256 digests across independent clean rebuilds (`--remap-path-prefix`, `CARGO_INCREMENTAL=0`, `SOURCE_DATE_EPOCH=0`):

- **Windows**: `x86_64-pc-windows-gnu` via `cargo-zigbuild` eliminates `cargo-xwin` and the Microsoft WinSDK download, imports only standard Windows OS + Universal CRT DLLs (zero MinGW runtime DLLs), and is natively deterministic.
- **macOS**: `cargo-zigbuild` links `ring` cleanly against standard `/usr/lib/libSystem.B.dylib`, `/usr/lib/libcharset.1.dylib`, and `/usr/lib/libiconv.2.dylib`; `xtask` replaces Zig's random 16-byte Mach-O `LC_UUID` with a deterministic content-derived UUID and refreshes affected SHA-256 page slots in the ad-hoc `LC_CODE_SIGNATURE` `CodeDirectory`.
- **Hosted native verification**: CI (`ci.yml`) runs the Linux-cross-built `aarch64-apple-darwin` binary (`codesign --verify --deep --strict` + `_m0-probe`) on `macos-latest` and the `x86_64-pc-windows-gnu` binary (`_m0-probe`) on `windows-latest`.
- **Fallback retained**: If a future upstream `ring`/Zig upgrade breaks Linux-hosted macOS/Windows cross-linking, the release pipeline can switch cleanly to GitHub Actions 3-OS native builds + local offline Ed25519 signing.

---

## 9. Phased Delivery Roadmap, Milestone PRs, and Clean-Slate Cut Lists

PR #64 lands this finalized specification on `main`. Each milestone below is delivered as its own focused, independently reviewable, CI-green PR.

### M0 — Workspace Skeleton & 5-Target Cross-Build Gate (PR #65)

- [x] Initialize Cargo workspace (`Cargo.toml`, `rust-toolchain.toml`), crate dependency policy test, and `xtask` build entrypoint.
- [x] Run the M0 cross-build PoC (`tokio-rustls` + `ring` + `webpki-roots` + `windows-sys` across all 5 targets, plus static `sbm` with bundled SQLite) and lock Linux-hosted `cargo-zigbuild` (`x86_64-pc-windows-gnu` for Windows + deterministic Mach-O normalization) with hosted `macos-latest`/`windows-latest` binary execution in CI.
- **Verification**: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, deterministic 6-target build verification (`pixi run check-cross-rust`), and full `pixi run check` green.

---

### Phase 1: Server, `sbm-web`, and VPS Modernization (Zero `sbm-render` Bridge)

#### M1.1 — Shared Rust Core (`sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbm-web`)

- [x] Implement `crates/sbm-model` (`EnvelopeV2`, `UsageV2`, `ClientManifestV2`, `RouteStrategy`, `ProtocolCredentials`, `Secret<T>`, HMAC-SHA256 subscription token cross-checked against existing Python test vectors).
- [x] Implement `crates/sbm-crypto` (pure-Rust Ed25519 signing/verification + SHA-256).
- [x] Implement `crates/sbm-config` synthesizing `DesktopMixed`, `DesktopTun`, `MobileTun`, and `ServerNode` (with `services: [{type: "api"}]`, without `experimental.v2ray_api`); validate every protocol/OS/route combination against the pinned upstream `sing-box check` binary.
- [x] Implement `crates/sbm-ui` (`Ui`, `clap_styles()`, `auto` / Rosé Pine Main / Dawn `TuiTheme`, `Glyphs::detect()`, CJK width helpers, `safe_text`, `Spinner`).
- [x] Implement `crates/sbm-web` (`askama` templates, Rosé Pine Dawn/Main CSS, `<3 KB` JS, rounded vector `<svg>` QR code with privacy blur, inline `<svg>` quota bar / 30-day stacked bar chart / optional domain bars, and `examples/preview.rs` writing `/tmp/sbm-web-preview/`).
- **Verification**: `cargo test --workspace`, real `sing-box check` parity suite, and local browser inspection of `/tmp/sbm-web-preview/`.

#### M1.2 — `sbm` Single-Binary Server, Unified SQLite WAL, Native Collector & Operator CLI

- [x] Implement unified SQLite WAL store (`sbm.db`) and lossless `sbm migrate-legacy` importer from existing PostgreSQL (`accounts`/`credentials`) and `traffic-stats.sqlite3` with exact row/byte reconciliation tests.
- [x] Implement `sbm serve` (`axum` on `127.0.0.1:<port>` behind Nginx):
  - Strictly `GET`-only public routes: `/health/`, `/install.sh`, `/install.ps1`, `/sub/<token>` (`sbc-v2`, `mobile`, and temporary Phase 1 `?format=sbc` v1 adapter), `/sub/<token>/usage`, `/sub/<token>/` (in-process `sbm_web::render`), `/sub/<token>/files/<path>`.
  - In-process `daemon.StartedService/SubscribeConnections` gRPC collector (using committed `prost` stubs) with `connection_checkpoints` replay deduplication and optional `record_domains` toggle.
- [x] Implement pure-CLI operator subcommands (`sbm account ...`, `sbm traffic ...`, `sbm live`, `sbm sync`) with `sudo -u sing-box-manager` SSH invocation discipline and hardened systemd units (`sbm.service` + root `sbm-sync.path` / `sbm-sync.service`).
- **Verification**: Native Rust integration tests running official upstream `sing-box` server binary + `sbm serve` + both v2 and temporary v1 client probes + `sbm migrate-legacy` fixture parity tests.

#### M1.3 — Phase 1 VPS Runtime Cutover

- [x] Wire temporary deployment support to ship the static `x86_64-unknown-linux-musl` `sbm` binary + hardened systemd units to the VPS.
- [x] Execute **Phase 1 Clean-Slate Cut List** (Section 10.1): retire Django, Gunicorn, PostgreSQL, KiwiVM, legacy web templates/`pygal`/`segno`, and `with_v2ray_api` custom `sing-box` server builds.
- **Verification**: Full native server/sync acceptance harness, existing Go `sbc 1.x` compatibility smoke test against `sbm serve`, and full CI green.

---

### Phase 2: `sbc 2.0` Client & 100% Go Removal

#### M2.1 — `sbc-core` Runtime, State Machine, Thin Supervisor, Win32, and Linux TUN

- [x] Implement 3-file typed storage (`config.toml`, `credentials.json`, `state.json`) and atomic file writer (`0600` + Windows `.old-*` retirement).
- [x] Implement single-axis `CaptureMode` state machine (`Off <-> Proxy <-> Tun`) with full transition and rollback tests.
- [x] Implement thin 1-unit `sbc run` supervisor (`PR_SET_PDEATHSIG` / Win32 Job Object, rotating `sing-box.log`, jittered `refresh`/`upgrade` timers, timer-only `Tun` mode, clean stop on `Off`) and file-lock coordination (`flock` / `LockFileEx`).
- [x] Implement loopback Clash API REST + WebSocket client (`/configs`, `/proxies`, `/connections`, `/logs`).
- [x] Implement `tokio` + `hyper` + `tokio-rustls` diagnostic engine (`ip`, `check`, `speed`) with `BeforeDial`, redirect blocking, exact TTFB timing, and injectable test `RootCertStore`.
- [x] Implement OS service managers (1 unit/plist/task per platform), Unix shell/GNOME/macOS/Docker adapters, native Win32 Registry/WinInet/Env/JobObject adapters (`windows-sys`), and Linux `SystemdTunBackend` (`cap-std`/`openat2` + typestate rollback).
- **Verification**: `cargo test -p sbc-core`, cross-compile checks, and Windows-hosted disposable Registry/JobObject tests.

#### M2.2 — `sbc` Binary, 4-Tab Ratatui TUI, and Pure-English Installers

- [x] Implement `crates/sbc` with pre-Tokio synchronous fast-path (`init`, `env`, `completion`, `__complete`, `--version`), hierarchical CLI with universal `--json`, and 4-tab `ratatui` TUI (`1 Overview`, `2 Routes & Protocols`, `3 Diagnostics`, `4 Connections & Logs`).
- [x] Add `ratatui::backend::TestBackend` matrix covering all 4 tabs, mouse hit-testing, scroll clamping, Nerd-Font vs Unicode, and `(120, 34)` down to `(10, 2)`.
- [x] Rewrite `install.sh` and `install.ps1` as concise pure-English v2 bootstrappers matching v2 CLI flags and paths.
- **Verification**: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and verified 5-target client build.

#### M2.3 — Cross-Platform E2E, QEMU TUN Acceptance, and Phase 2 Cutover (100% Go Removal)

- [x] Port 3-OS client E2E tests (installer + real service manager + proxy + diagnostics + upgrade/rollback) to Rust integration tests running on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- [x] Update `scripts/dev/test-tun-vm.sh` and `scripts/dev/tun-vm/*` to validate Rust `sbc 2.0` Linux TUN apply, verification, route/protocol switching, and rollback inside QEMU.
- [x] Execute **Phase 2 Clean-Slate Cut List** (Section 9.2): delete 100% of Go code, `[feature.go]`, AND the temporary `?format=sbc` v1 adapter in `sbm serve`.
- **Verification**: Full CI matrix (`ubuntu-latest`, `macos-latest`, `windows-latest`), QEMU TUN VM acceptance, secret & public-tree checks.

---

### Phase 3: Local Operator Tooling (`sbm release`/`deploy`/`provision`) & 100% Python Removal

#### M3.1 — Rust Release Builder, SOPS/Age Loader, GC, Provisioner, and Deployer

- [x] Implement SOPS/age inventory decryption and typed YAML config loader (`SBM_CONFIG` / `--config`) in `crates/sbm`.
- [x] Implement deterministic `sbm release` (fetching & verifying official upstream `sing-box` archives for client + server, assembling `sbc` binaries via the M0-locked build strategy, Ed25519 manifest signing, content-addressed `releases/` store) and `sbm gc`.
- [x] Implement `sbm provision` and atomic `rsync` `sbm deploy` shipping only the static `sbm` binary, `releases/`, and hardened systemd units.
- [x] Evaluate and optionally implement local-only read-only operator ergonomics (`sbm traffic report --html <path>` or interactive `sbm` operator view reusing M2.2 `sbm-ui`/`ratatui`, keeping VPS 100% zero-admin) based on Phase 1–2 daily soak feedback. _(Deferred — pure CLI `sbm traffic`/`account`/`live` with `--json` and terminal QR covers current daily operations without extra UI maintenance.)_
- **Verification**: Dry-run and disposable container/VM provisioning and deployment tests.

#### M3.2 — Final End-to-End Acceptance and Phase 3 Cutover (100% Python Removal)

- [x] Rehearse full native lifecycle across automated Rust integration suites (`sbm release` → `sbm serve` → `sbm gc` → `sbm deploy --dry-run`, 3-OS `sbc` E2E lifecycle, real KVM Linux TUN VM acceptance, and live `sbm sync` / gRPC `SubscribeConnections` stream).
- [x] Execute **Phase 3 Clean-Slate Cut List** (Section 10.3): delete `sing_box_manager/`, `tests/*.py`, `pyproject.toml`, and Python tooling.
- **Verification**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, 5-target release build determinism check, secret & public-tree scans, and full GitHub Actions matrix green.

---

## 10. Clean-Slate Cut Lists and Verification Gates

### 10.1 Phase 1 Clean-Slate Cut List (Executed in M1.3)

| Category                                        | Exact Paths / Entries to Remove                                                                                                                                                                                                                                                                                                                           |
| :---------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Django control plane & PostgreSQL runtime       | Delete `sing_box_manager/control_plane/`, `sing_box_manager/account_copy/`, `[feature.control-plane-test]` (`postgresql`), `django`, `gunicorn`, `psycopg`, `argon2-cffi`, `whitenoise` from `pixi.toml`                                                                                                                                                  |
| Replaced web, chart, and KiwiVM stack           | Delete `sing_box_manager/web/charts.py`, `sing_box_manager/web/vps_info.py`, `sing_box_manager/kiwivm.py`, `sing_box_manager/web/static/`; remove `pygal` and `segno` from `pixi.toml`                                                                                                                                                                    |
| Legacy traffic collectors & custom server build | Delete `sing_box_manager/traffic_store.py`, `sing_box_manager/traffic_stats.py`, `sing_box_manager/traffic_models.py`, `sing_box_manager/traffic_reconciliation.py`, `sing_box_manager/connection_stats.py`, `sing_box_manager/connection_tracking.py`, `sing_box_manager/proto/*_pb2*.py`, `fetch-sing-box-server`, `grpcio`, `protobuf`, `grpcio-tools` |
| Remote VPS Python/Pixi dependencies             | Remove remote `pixi install`, Python virtualenv, Gunicorn, PostgreSQL, and legacy collector units from deployment scripts                                                                                                                                                                                                                                 |

### 10.2 Phase 2 Clean-Slate Cut List (Executed in M2.3)

| Category                                     | Exact Paths / Entries to Remove                                                                                            |
| :------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- |
| Go `sbc` source & tests                      | Delete `cmd/sbc/`, `internal/` (all Go packages), `go.mod`, `go.sum`                                                       |
| Go toolchain config                          | Delete `[feature.go]` and `format-go` / `lint-go` / `test-go` tasks from `pixi.toml` (achieving 100% zero Go)              |
| Legacy desktop config & bilingual installers | Delete `sing_box_manager/desktop_config.py`; remove Chinese/English translation tables from `install.sh` and `install.ps1` |
| Temporary v1 wire adapter                    | Delete `?format=sbc` compatibility handler from `crates/sbm`                                                               |

### 10.3 Phase 3 Clean-Slate Cut List (Executed in M3.2)

| Category                       | Exact Paths / Entries to Remove                                                                                                                                                                                                                |
| :----------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Remaining Python operator code | Delete `sing_box_manager/` (`cli.py`, `deploy.py`, `provision.py`, `release/`, `settings.py`, `ssh.py`, `remote_config.py`, `runtime_env.py`, `subscription.py`)                                                                               |
| Python test suite & tooling    | Delete `tests/*.py` (porting public-tree & contract checks into Rust/shell), `pyproject.toml`, and `python` / `ruff` / `ty` / `pytest` / `pydantic` / `httpx` / `pygithub` / `tyro` / `cryptography` / `pillow` / `zxing-cpp` from `pixi.toml` |

### 10.4 Standard Verification Gates per PR / Milestone

1. **Formatting & Linting**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `codespell`, `taplo fmt --check`, `prettier --check`, `shfmt`/`shellcheck` on remaining shell scripts.
2. **Unit & Contract Suites**: `cargo test --workspace` (including workspace dependency-policy test, `sbm-config` real upstream `sing-box check` suite, `sbm-web` HTML/SVG invariant tests, `sbm migrate-legacy` parity tests, and `ratatui::backend::TestBackend` matrix).
3. **Cross-Platform Build & Determinism**: 5-target client build (`linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64`) + static `sbm` `linux-amd64` build verifying reproducible digests (via M0-locked strategy).
4. **Security & Public-Tree Gates**: `scripts/dev/check-public-tree.py --history` and `scripts/dev/check-secrets.sh`.
5. **End-to-End Acceptance**: Native VPS server/sync integration harness, 3-OS CI runner E2E (`ubuntu-latest`, `macos-latest`, `windows-latest`), and QEMU Linux TUN VM acceptance (`scripts/dev/test-tun-vm.sh`).
