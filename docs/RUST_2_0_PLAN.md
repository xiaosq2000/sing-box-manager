# Rust 2.0 Full-Stack Architecture and Migration Plan

> Baseline date: 2026-12-08
> Target end-state: 100% pure-Rust workspace (Rust Edition 2024) covering `sbc` (cross-platform client CLI, user supervisor daemon, and Ratatui TUI), `sbm-web` (zero-CDN subscriber portal and visual onboarding handbook), and `sbm` (single-binary VPS server with embedded SQLite WAL, in-process traffic collection, operator Ratatui TUI, deterministic release builder, and atomic deployer).

---

## 1. Overview and Non-Negotiable Design Principles

### 1.1 Baseline (1.x) vs. Target Architecture (2.0)

| Dimension                     | Current 1.x (Go + Python/Django)                                                                                                                                  | Target 2.0 (Pure Rust Workspace)                                                                                                                                                                 |
| :---------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Languages & runtimes          | Go `sbc` (~24.9k LOC) + Python `sbm` (~14.0k LOC) + Pixi/Conda + Django + Gunicorn + PostgreSQL                                                                   | Single Cargo workspace; static single binaries for both client (`sbc`) and VPS server (`sbm`)                                                                                                    |
| `sing-box` config generation  | Python builds untyped dicts; Go patches `map[string]any` and reverse-parses its own settings via `ReadLocal` (`internal/singbox/singbox.go`)                      | Single strongly-typed Rust synthesizer (`crates/sbm-config`) emits Desktop Mixed, Desktop TUN, Mobile TUN, and Server configs directly; zero JSON patching                                       |
| Client background model       | No resident supervisor on Unix; 3 separate OS units/plists/scheduled tasks per user (`proxy`, `config-refresh`, `upgrade`)                                        | One lightweight user-space supervisor (`sbc daemon`, ~2-3 MB RSS) managing `sing-box`, built-in jittered timers, ring-buffered logs, and local IPC                                               |
| Client state & switching      | ~14 scattered files (`internal/paths/paths.go`); overlapping switches (`on`/`off`/`desktop`/`docker`/`tun`/`start`/`stop`) with scattered `if tunActive` refusals | 3 typed files (`config.toml`, `credentials.json`, `state.json`); unified single-axis `Off <-> Proxy <-> Tun` state machine with automatic handoff                                                |
| OS integration                | Windows shells out to embedded PowerShell (`internal/winsettings/registry.ps1`) and raw `LazyDLL` structs; Linux TUN uses string-path staging                     | Native Win32 via `windows-sys` (Registry, WinInet/env broadcast, Job Objects, Named Pipe DACL); Linux TUN via `cap-std`/`openat2` directory FDs and typestate rollback                           |
| CLI, TUI, and i18n            | 24 flat top-level commands, inline-only BubbleTea views, ~400-line string-key Chinese map + Cobra error-rewrite shims                                             | Hierarchical `clap` tree, universal `--json`, frameless 4-tab `ratatui` TUI (truecolor presets + adaptive Nerd Font/Unicode), concise English CLI/TUI/installers                                 |
| Subscriber web portal         | All-monospace body prose, flat multi-OS text wall, white pixelated PNG QR code, `pygal` charts with CSS `!important` overrides                                    | `crates/sbm-web`: Stripe Docs / Linear editorial precision, Rosé Pine Dawn/Main themes, default credential masking & QR privacy blur, auto-OS tabbed onboarding, pure-Rust inline SVGs, zero CDN |
| VPS runtime & admin (Phase 2) | Pixi + Python 3.12 + Django + Gunicorn + PostgreSQL + separate collector units; browser Django Admin over SSH tunnel                                              | Single static `x86_64-unknown-linux-musl` `sbm` binary (`axum` + SQLite WAL + in-process collector); local `sbm` CLI & 5-tab Ratatui operator TUI                                                |

### 1.2 Non-Negotiable Invariants

1. **Zero workaround architecture**: No untyped JSON patching, no reverse-parsing generated `sing-box` configs (`ReadLocal`), no dual-language config generators, and no throwaway Phase 1 web templates that must be rewritten in Phase 2.
2. **Clean v2 cutover**: Both the client binary and the client-server wire protocol (`ManifestV2`, `EnvelopeV2`) advance cleanly to v2 without dragging Go 1.x on-disk layouts or v1 compatibility shims forward.
3. **Unprivileged multi-user support**: Default client installation and `sbc daemon` remain 100% unprivileged user-space so shared Linux servers and HPC clusters without `sudo` work out of the box, preserving automatic local proxy authentication on shared hosts.
4. **Read-only public subscriber surface**: `/sub/<token>/` remains strictly `GET`-only with `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, zero external CDN fetches, and token redaction across all logs and errors.
5. **Two clean, shippable phases**:
   - **Phase 1**: Shared Rust core (`sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbm-web`) + `sbc 2.0` + thin `sbm-render` bridge for existing Python `sbm`, deleting 100% of Go code, `desktop_config.py`, `pygal`, `segno`, and legacy web templates.
   - **Phase 2**: `sbm 2.0` single-binary VPS server (`axum` + SQLite WAL + in-process traffic collection) and local operator Ratatui TUI, deleting 100% of Python/Django/PostgreSQL code and remote Pixi dependencies.

---

## 2. Cargo Workspace Topology and Dependency Boundaries

### 2.1 Workspace Layout

```text
Cargo.toml                     # Workspace root (edition = "2024", resolver = "2")
crates/
├── sbm-model/                 # Pure semantic domain types, EnvelopeV2, ManifestV2, RouteStrategy, Secret<T>, token HMAC
├── sbm-crypto/                # Pure-Rust Ed25519 signing/verification (ed25519-dalek) + SHA-256 (sha2), zero C/ASM
├── sbm-config/                # Sole strongly-typed sing-box config synthesizer (DesktopMixed, DesktopTun, MobileTun, ServerNode)
├── sbm-ui/                    # Shared terminal UI system: Ui formatter, clap styles, TuiTheme presets, Glyphs, safe_text
├── sbm-web/                   # Zero-CDN subscriber portal & onboarding handbook (askama, qrcode SVG, hand-crafted SVG charts)
├── sbc-core/                  # Client state machine, typed storage, daemon supervisor & IPC, Clash API, hyper+rustls diagnostics, OS adapters
├── sbc/                       # Client binary: pre-Tokio fast-path, hierarchical CLI, sbc daemon, 4-tab Ratatui TUI
├── sbm-render/                # [Phase 1 bridge, folded into sbm in Phase 2] Stateless CLI invoked by Python sbm for v2 envelope/config/HTML
└── sbm/                       # [Phase 2] Unified server (axum + SQLite WAL + traffic collectors) and operator CLI / 5-tab Ratatui TUI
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

Workspace integration tests (replacing `cmd/sbc/policy_test.go` and Go checks in `tests/test_public_repository.py`) parse `cargo metadata` and source trees to enforce:

| Crate           | Allowed Internal Deps                                         | Forbidden Dependencies / Patterns                                                                                                                                                           |
| :-------------- | :------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sbm-model`     | None                                                          | No `tokio`, `clap`, `ratatui`, `crossterm`, `hyper`, `windows-sys`, `rustix`, filesystem, or network I/O                                                                                    |
| `sbm-crypto`    | `sbm-model`                                                   | Zero C/C++/ASM build scripts (`ring`, `aws-lc-rs`, `openssl-sys` forbidden here); pure Rust `ed25519-dalek` + `sha2` only                                                                   |
| `sbm-config`    | `sbm-model`                                                   | Pure deterministic transforms only; zero filesystem, network, or subprocess calls                                                                                                           |
| `sbm-ui`        | None                                                          | No network/OS daemon deps; all remote/untrusted strings must sanitize via `safe_text` before trimming                                                                                       |
| `sbm-web`       | `sbm-model`                                                   | Zero external URLs for CSS/JS/fonts/images in rendered HTML; zero runtime JS bundlers; pure Rust SVG generation only                                                                        |
| `sbc-core`      | `sbm-model`, `sbm-crypto`, `sbm-config`                       | No `clap` or `ratatui`; TLS locked to `rustls` with `ring` provider + `webpki-roots`; `aws-lc-rs`, `openssl-sys`, `native-tls`, and Apple `security-framework-sys` forbidden workspace-wide |
| `sbc`           | `sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbc-core` | Fast-path commands (`init`, `env`, `completion`, `__complete`, `--version`) must not initialize a Tokio runtime                                                                             |
| `sbm-render`    | `sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-web`            | Stateless stdin/stdout JSON/HTML/config generator; zero network or DB connections                                                                                                           |
| `sbm` (Phase 2) | `sbm-model`, `sbm-crypto`, `sbm-config`, `sbm-ui`, `sbm-web`  | Single-binary server + operator CLI/TUI; no Python/Django/PostgreSQL runtime coupling                                                                                                       |

Additional automated source-policy checks:

- `Secret<T>` wrappers redact in `Debug`, `Display`, and `Serialize` (except explicit `.expose_secret()` calls at protocol boundaries).
- `safe_text` strips ANSI escape sequences, C0/DEL/C1 controls, and BiDi override runes before whitespace trimming.
- No hardcoded `/home/` or operator-specific host paths in committed source or tests.

---

## 3. Wire Protocol v2 Specification (`ManifestV2` and `EnvelopeV2`)

### 3.1 HTTP Endpoints

| Method & Path                                    | Consumer                        | Semantics                                                                                                                                                |
| :----------------------------------------------- | :------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /health/`                                   | Monitoring / systemd            | Readiness probe returning `200 {"status":"ok"}` or `503 {"status":"not-ready"}` without leaking internal errors                                          |
| `GET /install.sh`                                | Linux / macOS bootstrap         | Pure-English POSIX `sh` bootstrapper fetching `sbc` over HTTPS (`--proto '=https' --max-redirs 0 --noproxy '*'`)                                         |
| `GET /install.ps1`                               | Windows bootstrap               | Pure-English PowerShell 5.1+ / 7 bootstrapper saving `sbc.exe`                                                                                           |
| `GET /sub/<token>` (`?format=sbc-v2`)            | `sbc 2.0`                       | Returns semantic `EnvelopeV2` JSON with `ETag`, `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`; supports `If-None-Match` -> `304`    |
| `GET /sub/<token>` (`?format=mobile` or omitted) | Official mobile `sing-box` apps | Returns synthesized `MobileTun` `sing-box` JSON from `sbm-config` with `ETag` and `304` support                                                          |
| `GET /sub/<token>/`                              | Subscriber browser              | Returns zero-CDN HTML from `crates/sbm-web` (SSR `User-Agent` OS hint, privacy-masked token, blurred vector SVG QR, onboarding guide, inline SVG charts) |
| `GET /sub/<token>/files/<path>`                  | `sbc 2.0` / installers          | Serves manifest-listed artifacts (`manifest.json`, `manifest.json.sig`, `sbc/<platform>/sbc`, `sing-box/<platform>/...`, `rules/<name>.srs`)             |

### 3.2 `ClientManifestV2` Schema (Ed25519 Signed)

Signed offline with the build host's Ed25519 private key (`client_signing_key`). `sbc` verifies `manifest.json.sig` against embedded trusted public keys (`<ed25519-pubkey-b64>`) before trusting any download digest.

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

### 3.3 `EnvelopeV2` Schema (Pure Semantic Data, Zero Raw `sing-box` JSON)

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
    "sing_box_version": "1.14.3",
    "minimum_sing_box_version": "1.14.0"
  },
  "routing": {
    "default_route": "china-direct",
    "default_protocol": "trojan",
    "direct_exceptions": {
      "domains": [],
      "domain_suffixes": [],
      "ip_cidrs": []
    },
    "rule_sets": [
      {
        "tag": "GeoSite-CN",
        "path": "rules/GeoSite-CN.srs",
        "sha256": "<sha256-hex>"
      }
    ]
  },
  "nodes": [
    {
      "name": "vpn.example.com",
      "host": "vpn.example.com",
      "tls": {
        "server_name": "vpn.example.com"
      },
      "protocols": {
        "trojan": { "port": 443, "password": "<credential>" },
        "hysteria2": {
          "port": 8443,
          "password": "<credential>",
          "obfs_type": "salamander",
          "obfs_password": "<credential>",
          "up_mbps": 100,
          "down_mbps": 500
        },
        "naive": {
          "port": 4443,
          "username": "alice",
          "password": "<credential>"
        },
        "snell": {
          "port": 9443,
          "psk": "<credential>",
          "userkey": "<credential>",
          "version": 6
        }
      }
    }
  ],
  "traffic": {
    "cycle_start": "2026-12-01",
    "cycle_end": "2026-12-31",
    "timezone": "Asia/Shanghai",
    "upload_bytes": 1073741824,
    "download_bytes": 5368709120,
    "total_bytes": 6442450944,
    "relay_multiplier": 1.0,
    "plan_total_bytes": 1099511627776,
    "updated_at": "2026-12-08T05:30:00Z"
  }
}
```

Key protocol improvements over v1:

- **Single conditional poll**: Because `release.manifest_sha256` and `release.sbc_version` / `release.sing_box_version` live inside `EnvelopeV2`, `sbc daemon` performs a single `GET /sub/<token>?format=sbc-v2` with `If-None-Match` to learn both config updates and release availability.
- **Deterministic local synthesis**: Changing listen port, local auth, Brutal bandwidth override, or switching between Mixed and TUN simply re-runs `sbm_config::synthesize(envelope, local_settings, profile)` — eliminating `singbox.Patch`, `singbox.ReadLocal`, and `tun.Prepare` JSON surgery.
- **Structured traffic telemetry**: Eliminates fragile `subscription-userinfo` header string parsing; `sbc status` and the Ratatui `1 Overview` quota gauge read typed fields directly.

---

## 4. Client Architecture (`sbc 2.0`)

### 4.1 Pre-Tokio Synchronous Fast-Path

In `crates/sbc/src/main.rs`, CLI parsing runs synchronously before building a Tokio runtime. Latency-sensitive shell commands execute and exit immediately (`< 1.5 ms` cold start, zero thread-pool spin-up):

- `sbc init <bash|zsh>`: Reads cached state/paths, emits idempotent shell hook + completion loader.
- `sbc env [on|off]`: Prints POSIX `export`/`unset` or PowerShell `$env:...` statements from local state.
- `sbc completion <bash|zsh|fish|powershell>` and hidden `sbc __complete <kind>`: Prints static/dynamic completions from `clap_complete` and local cached state.
- `sbc --version` / `sbc version`: Prints `sbc <version>` (preserving installer verification contract).

All daemon, IPC, Clash API, diagnostic, and install/upgrade operations enter a compact `tokio::runtime::Builder::new_current_thread()` (or 2-thread in daemon) runtime only when invoked.

### 4.2 Single User-Space Supervisor (`sbc daemon`)

Replaces 3 OS units/plists/tasks per machine with **1 user service**:

| Platform | User Service Artifact                                                                     | Fallback Without Service Manager                     |
| :------- | :---------------------------------------------------------------------------------------- | :--------------------------------------------------- |
| Linux    | `~/.config/systemd/user/sbc.service` (`ExecStart=.../sbc daemon run`)                     | `sbc daemon run` (foreground in containers/clusters) |
| macOS    | `~/Library/LaunchAgents/io.sbc.daemon.plist` (`RunAtLoad`, `KeepAlive`)                   | `sbc daemon run`                                     |
| Windows  | Single Scheduled Task `sbc` (`S4U` logon type with automatic `InteractiveToken` fallback) | `sbc daemon run`                                     |

Responsibilities of `sbc daemon`:

1. **Child `sing-box` supervision**: Spawns `sing-box run -D <data_dir> -c <runtime_config>` when mode is `Proxy`, binding child lifetime via `PR_SET_PDEATHSIG(SIGKILL)` on Linux and `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` on Windows. Restarts crashed children with exponential backoff capped at 30s.
2. **Unified log capture**: Captures `sing-box` stdout/stderr plus daemon structured events into an in-memory ring buffer (2,000 lines, queryable/streamable via IPC for `sbc daemon logs` and TUI Tab 4) and a size-bounded rotating file (`sing-box.log`).
3. **In-process maintenance scheduler**: Runs jittered `tokio::time` loops for `refresh` (default every 6h, jitter 10%) and `upgrade` (default check-only or auto-apply per `config.toml`), triggered immediately on IPC request or config change — zero external OS timer units or `schtasks` XML churn.
4. **Authenticated local IPC**:
   - Unix: Unix Domain Socket at `$XDG_RUNTIME_DIR/sbc/daemon.sock` (fallback `<data_dir>/run/daemon.sock`) inside a `0700` user-owned directory, framing length-prefixed JSON-RPC requests and server-sent event streams (live logs, connection updates, probe progress).
   - Windows: Named Pipe `\\.\pipe\sbc-<current-user-sid>` created with an explicit security descriptor DACL granting access exclusively to the current user SID (`windows-sys`).

### 4.3 Single-Axis Capture State Machine (`CaptureMode`)

```text
               sbc on / mode proxy                         sbc mode tun
     ┌───────────────────────────────────┐       ┌───────────────────────────────┐
     ▼                                   │       │                               ▼
   [Off]                             [Proxy] ────┴──────────────────────────── [Tun]
     ▲                              { scopes:                                    │
     │                                shell, desktop, docker }                   │
     └─────────────────────────────── sbc off ───────────────────────────────────┘
```

| Current State | User Action                 | Exact Atomic Behavior                                                                                                                                                                                                                                                                                                                                  |
| :------------ | :-------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Off`         | `sbc on`                    | Starts `sbc daemon` (if needed), starts `sing-box` in `Proxy` mode, activates saved `Proxy` scopes (`shell`, optional `desktop`/`docker`). If last active mode was `Tun` and user passes `sbc mode tun`, transitions to `Tun`.                                                                                                                         |
| `Proxy`       | `sbc mode tun`              | Records current `Proxy` scopes, clears shell env file and opted-in desktop proxy settings, suspends user-space `sing-box`, stages TUN artifacts, invokes single `sudo -- <self> _tun-apply ...` transaction, transitions persisted state to `Tun`. On `sudo` cancel or verification failure, cleanly restores `Proxy` or reports exact rollback state. |
| `Tun`         | `sbc mode proxy`            | Runs `sudo -- <self> _tun-off`, waits for `/run/sbc-tun/active` removal, starts user-space `sing-box`, restores remembered `Proxy` scopes.                                                                                                                                                                                                             |
| `Proxy`       | `sbc off`                   | Clears shell env file and opted-in desktop proxy settings; stops user-space `sing-box` child (keeping lightweight `sbc daemon` alive for IPC/TUI or stopping cleanly per policy; never leaves dangling proxy env vars).                                                                                                                                |
| `Tun`         | `sbc off`                   | Runs `sudo -- <self> _tun-off`, transitions state to `Off` (never leaves mixed proxy half-enabled).                                                                                                                                                                                                                                                    |
| `Proxy`       | `sbc scope desktop on\|off` | Immediately applies GNOME `gsettings` / macOS `networksetup` / Windows WinInet registry and persists scope toggle.                                                                                                                                                                                                                                     |
| `Tun`         | `sbc scope desktop on\|off` | Persists the `Proxy` scope preference cleanly for when the user returns to `Proxy`, noting TUN currently captures system traffic directly (no refusal error).                                                                                                                                                                                          |

### 4.4 Consolidated Disk Layout and Path Continuity

Platform base directories and binary paths remain compatible with external integrations:

| Platform | Config Dir                                                        | Data Dir                                    | Binaries                                        |
| :------- | :---------------------------------------------------------------- | :------------------------------------------ | :---------------------------------------------- |
| Linux    | `$XDG_CONFIG_HOME/sbc` (`~/.config/sbc`)                          | `$XDG_DATA_HOME/sbc` (`~/.local/share/sbc`) | `<data>/cli/sbc`, `<data>/bin/sing-box`         |
| macOS    | `~/Library/Application Support/sbc`                               | `~/Library/Application Support/sbc`         | `<data>/cli/sbc`, `<data>/bin/sing-box`         |
| Windows  | `%LOCALAPPDATA%\sbc` (executable-relative fallback for S4U tasks) | `%LOCALAPPDATA%\sbc`                        | `<data>\cli\sbc.exe`, `<data>\bin\sing-box.exe` |

Files inside Config/Data dirs (replacing 14 legacy files):

- `<config>/config.toml` (`0600`): User preferences (`listen_port`, `auth_mode: auto|on|off`, `capture_mode`, `proxy_scopes`, `active_route`, `active_protocol`, `brutal_override: Option<{up_mbps, down_mbps}>`, `theme`, `schedules: { refresh, upgrade }`).
- `<config>/credentials.json` (`0600`): `subscription_link`, `local_proxy_auth: Option<{username, password}>`, `clash_api_secret`, `tun_api_secret`.
- `<config>/state.json` (`0600`): Last fetched `EnvelopeV2`, `etag`, installed `sbc`/`sing-box` versions, pending upgrade info, active TUN metadata (`interface`, `api_port`, `source_hash`, `ipv6_policy`, `since`).
- `<config>/env.sh` (`0600`, Unix only): Materialized shell export snippet sourced by the `sbc init` prompt hook while `Proxy` + `shell` scope is active; removed atomically when inactive.
- `<data>/runtime/sing-box.json` (`0600`): Ephemeral generated `sing-box` config synthesized from `(state.envelope, config, credentials)`.
- `<data>/rules/*.srs`: Verified rule sets.

All writes use atomic temp-file (`0600`) + `rename` inside the target directory, with unique `.old-*` executable retirement on Windows.

### 4.5 Native OS Backends and Hardened Linux TUN

1. **Windows Native Win32 (`windows-sys`, zero PowerShell settings calls)**:
   - Direct Registry manipulation on `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings` (`ProxyEnable`, `ProxyServer`, `ProxyOverride`) and `HKCU\Environment` (`PATH`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, case-preserving cleanup).
   - Immediate OS notification via `InternetSetOptionW` (`INTERNET_OPTION_SETTINGS_CHANGED`, `INTERNET_OPTION_REFRESH`) and `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, ..., "Environment", SMTO_ABORTIFHUNG, 5000, ...)`.
   - Process cleanup via `CreateJobObjectW` + `SetInformationJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) + `AssignProcessToJobObject`.
   - Detached self-uninstall cleanup on Windows using a locked sentinel file in `<data>` so a concurrent reinstall cannot race deletion.
2. **Linux Hardened TUN (`TunBackend` trait -> Phase 1 `SystemdTunBackend`)**:
   - Trait `TunBackend` abstracts preflight, stage, apply, verify, and teardown so macOS `utun` and Windows `wintun` slot in cleanly later without protocol or state-machine changes.
   - Preflight refuses non-native Linux, WSL2 (`/proc/version` / `/proc/sys/kernel/osrelease`), remote SSH sessions (`SSH_CONNECTION`/`SSH_CLIENT`/`SSH_TTY`), shared hosts, or missing `sudo`/`ip`/`useradd`/`systemctl`.
   - Root unit `/etc/systemd/system/sbc-tun.service` preserves full systemd hardening: dedicated `sbc-tun` user/group, `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `DevicePolicy=closed`, `DeviceAllow=/dev/net/tun rw`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `LockPersonality=yes`, `SystemCallArchitectures=native`, and `/run/sbc-tun/active` marker.
   - Root helper `_tun-apply` uses `cap-std::fs::Dir` / `rustix` `openat2(RESOLVE_NO_SYMLINKS)` under an exclusive `flock` on `/etc/sbc/tun-control/lock`, driven by a typestate transaction (`Staged -> Swapped -> Started -> Verified`) whose `Drop` implementation automatically restores the previous snapshot and stops the unit if `sing-box check`, interface `sbc-tun0` bring-up, or Clash API readiness fails.
3. **Diagnostic Engine (`sbc-core::diagnostic`)**:
   - Built directly on `tokio` + `hyper` + `tokio-rustls` (`ring` + `webpki-roots` + injectable `RootCertStore` for isolated fixtures).
   - Per-request fresh connection (no keep-alive reuse, `Accept-Encoding: identity`, `Cache-Control: no-cache`, redirects disabled), supporting an explicit `BeforeDial` pre/post-connect hook, explicit proxy vs direct dialer (never inheriting ambient env proxy), exact TTFB measurement (`first_response_ms`), and bounded single-stream download throughput (`1..=99` decimal MB).

---

## 5. CLI Command Hierarchy and 4-Tab Ratatui TUI (`sbc 2.0`)

### 5.1 CLI Command Surface (Concise English, Universal `--json`)

Running bare `sbc` on an interactive TTY launches the Ratatui TUI (non-TTY prints `--help`). Every query and diagnostic command accepts `--json` emitting a versioned JSON schema (`"schema_version": 2`).

| Group        | Command                                                                                     | Description                                                                                                                |
| :----------- | :------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------- |
| **TUI**      | `sbc` / `sbc tui`                                                                           | Launch interactive 4-tab Ratatui TUI (default on TTY)                                                                      |
| **Control**  | `sbc on` / `sbc off`                                                                        | Enable or disable active capture mode                                                                                      |
| **Control**  | `sbc mode [proxy\|tun] [--json]`                                                            | Show or smoothly switch capture mode (`proxy` <-> `tun`)                                                                   |
| **Observe**  | `sbc status [--json]`                                                                       | Show capture mode, daemon/core health, route, protocol, scopes, traffic quota, and pending updates                         |
| **Switch**   | `sbc route [name] [--list] [--json]`                                                        | Show, list, or hot-switch route strategy via Clash API without restart                                                     |
| **Switch**   | `sbc protocol [name] [--json]`                                                              | Show or hot-switch outbound protocol via Clash API without restart                                                         |
| **Diagnose** | `sbc ip [--dual-stack] [--json]`                                                            | Observe exit IPv4 (and optional IPv6) through active route                                                                 |
| **Diagnose** | `sbc check [URL...] [--preset default\|china\|global\|ai\|--all] [--samples 1..5] [--json]` | Measure website reachability and TTFB through active route                                                                 |
| **Diagnose** | `sbc speed [--size 20MB] [--json]`                                                          | Measure bounded single-stream download throughput (`1..99 MB`)                                                             |
| **Maintain** | `sbc refresh` / `sbc upgrade`                                                               | Trigger immediate subscription refresh or signed binary upgrade via daemon                                                 |
| **Shell**    | `sbc env [on\|off]`                                                                         | Print POSIX or PowerShell proxy environment commands                                                                       |
| **Scopes**   | `sbc scope desktop [on\|off] [--json]`                                                      | Show or toggle GNOME / macOS / Windows system proxy scope                                                                  |
| **Scopes**   | `sbc scope docker [on\|off] [--yes] [--json]`                                               | Show or toggle Linux Docker daemon systemd proxy drop-in                                                                   |
| **Config**   | `sbc config port [number] [--json]`                                                         | Show or change local mixed proxy port                                                                                      |
| **Config**   | `sbc config brutal [--up N --down N \| off] [--json]`                                       | Show, set (`1..10000` Mbps), or clear local Hysteria2 Brutal override                                                      |
| **Config**   | `sbc config auth [auto\|on\|off] [--json]`                                                  | Show or change local proxy password policy                                                                                 |
| **Config**   | `sbc config schedule [refresh\|upgrade] ... [--json]`                                       | Show or configure built-in daemon refresh/upgrade intervals                                                                |
| **Config**   | `sbc config theme [name] [--json]`                                                          | Show or select TUI palette (`rose-pine`, `rose-pine-moon`, `rose-pine-dawn`, `catppuccin-mocha`, `catppuccin-latte`, etc.) |
| **Config**   | `sbc config link [set]`                                                                     | Show masked subscription link or replace from stdin                                                                        |
| **Daemon**   | `sbc daemon <start\|stop\|restart\|run\|logs> [--follow] [--lines N]`                       | Control user supervisor service or stream ring-buffered logs                                                               |
| **Setup**    | `sbc install [--shell bash\|zsh] [--no-rc] [--auth on\|off] [--route R] [--protocol P]`     | Install from subscription link on stdin                                                                                    |
| **Setup**    | `sbc uninstall [--yes]`                                                                     | Stop daemon/TUN and remove `sbc` files and shell rc block                                                                  |
| **Setup**    | `sbc init <bash\|zsh>`                                                                      | Emit shell prompt hook, `PATH`, and interactive completion loader                                                          |
| **Setup**    | `sbc completion <bash\|zsh\|fish\|powershell>`                                              | Print shell completion script with dynamic `__complete` hooks                                                              |
| **Internal** | `sbc _tun-apply`, `sbc _tun-off`, `sbc __complete`                                          | Hidden root helper and dynamic completion entrypoints                                                                      |

### 5.2 4-Tab Ratatui TUI Design (`crates/sbm-ui` + `crates/sbc`)

Visual and interaction grammar:

- **Frameless high-precision layout**:
  - Top 2 rows: sleek numbered tab bar (`1 Overview` `2 Routes` `3 Diagnostics` `4 Live`) with subtle active pill/accent + 1-row `─` hairline separator.
  - Main workspace: when `width >= 78`, horizontal master/inspector split separated by a single 1-cell `│` hairline divider; when `width < 78`, automatic vertical stack separated by a 1-row `─` rule; zero panics down to `(10, 2)`.
  - Bottom 2 rows: hairline/toast notification bar + compact keycap hint footer (`j/k` navigate, `Enter` select/apply, `1-4` or `Tab` switch tab, `r` refresh, `?` help modal, `q` quit).
  - Full mouse click hit-testing (only clickable for tabs that fit in the current viewport width) and scroll-wheel support in lists and inspectors.
- **Themes & Glyphs**:
  - Truecolor `TuiTheme` structs with built-in Rosé Pine (`Main`, `Moon`, `Dawn`) and Catppuccin (`Mocha`, `Macchiato`, `Frappé`, `Latte`) presets; default transparent `Color::Reset` canvas so the TUI blends cleanly into the terminal background unless explicitly previewing another palette.
  - `Glyphs::detect()` automatically enables Nerd Font glyphs on Ghostty, Kitty, WezTerm, Alacritty, iTerm.app, Rio, Herdr (`HERDR_ENV=1`), or `NERD_FONT=1` under UTF-8 locales, falling back cleanly to universal Unicode (`◈`, `✓`, `▲`, `✗`, `●`, `○`, `▸`).
  - `NO_COLOR` and `TERM=dumb` disable ANSI color cleanly.
- **Tab Breakdown**:
  1. **`1 Overview`**: Master capture toggle (`Off / Proxy / Tun`), scope toggles (`Shell`, `Desktop`, `Docker`), current route & protocol quick-view, billing cycle traffic progress bar (upload/download/quota %), daemon PID/uptime, and upgrade badge. Actions requiring `sudo` (e.g., switching to `Tun`) suspend the Ratatui alternate screen cleanly via a `PendingAction` runner and resume afterward.
  2. **`2 Routes & Protocols`**: Left pane lists the 5 routing strategies with descriptions and live active badge + available protocols (`Trojan`, `Hysteria2`, `Naive`, `Snell`) with concurrent latency probe results (`p` to probe all); right inspector shows traffic rules, Hysteria2 Brutal override state, and endpoint details; `Enter` hot-switches immediately via Clash API.
  3. **`3 Diagnostics`**: One-key launch of exit IP observation (`i`, optional dual-stack `v`), preset connectivity matrix (`c`, cycling `default`/`china`/`global`/`ai`/`all`), and explicit bounded download throughput (`s`, 20 MB default) with live spinner updates and scrollable inspector detail.
  4. **`4 Connections & Logs`**: Sub-toggle between live Clash active connections stream (domain/host, matched rule, outbound chain, upload/download counters, `/` filter, `x` close connection) and live `sbc daemon` / `sing-box` ring-buffered log tail (`f` pause/follow).
- **Automated TUI Test Matrix**: `ratatui::backend::TestBackend` tests exercise every tab, modal, mouse hit-test boundary, scroll clamping, Nerd-Font vs Unicode mode, and bootstrap/hydrating states across `(120, 34)`, `(80, 24)`, `(60, 24)`, `(40, 8)`, `(40, 5)`, and `(10, 2)`.

---

## 6. Subscriber Web Portal and Visual Onboarding Handbook (`crates/sbm-web`)

### 6.1 Visual Tokens and Constraints

- **Aesthetic**: Stripe Docs / Linear / Raycast technical editorial minimalism paired with Rosé Pine Dawn (light) and Rosé Pine Main (dark) semantic CSS custom properties. Explicit `System / Light / Dark` theme switcher in the header persisted in `localStorage` with zero-flash initial `<script>` check.
- **Zero external network dependencies**: No Google Fonts, no external JS/CSS CDNs, no image hosting. Every asset (CSS, `<3 KB` vanilla JS, rounded `<svg>` QR code, inline `<svg>` charts and icons) is compiled into `crates/sbm-web` and rendered server-side.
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

### 6.2 Five-Section Single-Page Information Architecture (Chinese Subscriber Copy)

1. **Header + Quota & Privacy-Protected Credential Card**:
   - Compact header: brand glyph, username badge, billing cycle dates & timezone, `System / Light / Dark` toggle.
   - Segmented inline `<svg>` billing quota bar showing Upload (`--foam`), Download (`--iris`), Total, Plan % (accounting for `relay_multiplier`), and last-updated timestamp.
   - Masked subscription credential bar displaying `https://portal.example.com/sub/abcd••••••••wxyz` by default:
     - **Copy button** copies the full real subscription URL to clipboard _without unmasking it on screen_, smoothly morphing to `✓ 已复制` for 1.8s;
     - **Eye toggle** reveals/hides the full link locally on demand;
     - Concise security note reminding the user that the link is a credential.
2. **Auto-Detected OS Tabbed Setup Guide (`macOS` · `Linux` · `Windows` · `iOS` · `Android`)**:
   - Server inspects `User-Agent` to preselect the visitor's OS tab on initial HTML render (zero layout shift); pure-CSS radio inputs keep tabs usable even with JS disabled, enhanced by JS for smooth active-pill transitions.
   - **Desktop tabs (`macOS`, `Linux`, `Windows`)**:
     - Step 1: One-click copyable install command block (`curl -fsSL "https://<host>/install.sh" | sh` on Unix; `& ([scriptblock]::Create((irm 'https://<host>/install.ps1')))` on Windows).
     - Step 2: One-click copy subscription link + explicit callout card: _“终端提示粘贴订阅链接时为密码隐藏输入，屏幕上不会回显任何字符，粘贴一次后直接按回车即可。”_
     - Step 3: Post-install quickstart introducing `sbc` (open interactive TUI), `sbc on` / `sbc off`, `sbc scope desktop on`, and `sbc mode tun` (on the Linux tab).
   - **Mobile tabs (`iOS`, `Android`)**:
     - Step 1: Official `sing-box` app acquisition guidance (iOS note on non-mainland App Store region; Android guidance toward official Google Play / GitHub releases to avoid fake apps).
     - Step 2: Prominent primary button `在 sing-box 中一键导入` (`sing-box://import-remote-profile?url=...#<name>`) + theme-tinted rounded vector `<svg>` QR code rendered with default privacy blur (`点击显示凭据二维码` overlay that unblurs on click and re-blurs on second click or blur) + fallback remote URL copy & JSON download link + guidance to enable `Auto Update` inside the mobile app.
3. **Visual Routing Strategy Matrix, Enabled Protocol Guide, and `sbc 2.0` Cheat-Sheet**:
   - **5-Route Traffic-Flow Matrix**: Clear visual pill matrix (`直连` / `代理` / `例外直连`) comparing all 5 strategies across 4 traffic categories:

| Mode (`sbc route <name>`) | Domestic Sites | Overseas Mirrors / Datasets | GFW-Blocked Sites | AI Services | Recommended Use                      |
| :------------------------ | :------------- | :-------------------------- | :---------------- | :---------- | :----------------------------------- |
| `china-direct` (default)  | `直连`         | `代理`                      | `代理`            | `代理`      | General daily browsing               |
| `gfw-proxy`               | `直连`         | `直连`                      | `代理`            | `代理`      | Low-quota daily usage                |
| `ai-only`                 | `直连`         | `直连`                      | `直连`            | `代理`      | Servers / large downloads / research |
| `global`                  | `代理`         | `代理`                      | `代理`            | `代理`      | Full tunnel except LAN & exceptions  |
| `direct`                  | `直连`         | `直连`                      | `直连`            | `直连`      | Temporary bypass / debugging         |

- **Account-Aware Protocol Selector Cards**: Dynamically displays badges and guidance only for protocols enabled on this account (`Trojan`, `Hysteria2 + Brutal`, `Naive`, `Snell`) — e.g., recommending `Hysteria2` on high-loss Wi-Fi/cellular links and `Naive`/`Trojan` behind strict firewalls.
- **Chinese-Annotated `sbc 2.0` Quick Reference**: Compact cheat-sheet mapping key English CLI commands and TUI shortcuts (`sbc`, `sbc on/off`, `sbc mode tun`, `sbc route`, `sbc protocol`, `sbc check`, `sbc status`) to clear Chinese explanations.

4. **Pure-Rust Inline `<svg>` Telemetry Section** (rendered when traffic collection is enabled):
   - **30-Day Daily Usage Stacked Bar Chart**: Hand-crafted semantic `<svg>` using `var(--foam)` (upload) and `var(--iris)` (download), crisp gridlines, hover/focus `<title>` tooltips, and graceful empty state.
   - **Top Domains Breakdown** (only when `show_user_domains` is enabled): Clean responsive table with inline proportional meter bars (`tabular-nums` bytes and connection counts).
5. **Progressive `<details>` Troubleshooting Drawers**:
   - New shell window proxy activation (`sbc init`), metered large-download advice (`sbc route ai-only`), desktop/Docker/Linux TUN notes, and how to contact the operator to rotate a leaked link.

### 6.3 Local Browser Preview Target

`crates/sbm-web/examples/preview.rs` renders deterministic static HTML snapshots into `/tmp/sbm-web-preview/` (normal usage, near-quota warning, empty telemetry, single-protocol vs all-4-protocol accounts, desktop/mobile UA presets) so typography, spacing, dark/light themes, and SVG QR scannability can be inspected directly in a local browser during development.

---

## 7. Cross-Compilation, Toolchain, and Reproducible Release Pipeline

### 7.1 Target Matrix (Built on a Single `linux-64` Host)

| Release Platform | Rust Target Triple           | Linker / Builder | Binary Characteristics                                             |
| :--------------- | :--------------------------- | :--------------- | :----------------------------------------------------------------- |
| `linux-amd64`    | `x86_64-unknown-linux-musl`  | `cargo-zigbuild` | Fully static ELF; zero glibc version floor on legacy cluster nodes |
| `linux-arm64`    | `aarch64-unknown-linux-musl` | `cargo-zigbuild` | Fully static ELF                                                   |
| `darwin-amd64`   | `x86_64-apple-darwin`        | `cargo-zigbuild` | Pure-Rust TLS/crypto; zero Apple private C framework linkage       |
| `darwin-arm64`   | `aarch64-apple-darwin`       | `cargo-zigbuild` | Pure-Rust TLS/crypto; zero Apple private C framework linkage       |
| `windows-amd64`  | `x86_64-pc-windows-msvc`     | `cargo-xwin`     | Official Tier-1 MSVC ABI with static CRT (`+crt-static`)           |

Additionally, `sbm-render` (Phase 1) and `sbm` (Phase 2) build for `x86_64-unknown-linux-musl` (and `aarch64-unknown-linux-musl` if targeting ARM VPS hosts), producing a single static server binary with zero remote runtime dependencies.

### 7.2 Single Unified Build Entrypoint

Wrap `cargo-zigbuild` and `cargo-xwin` behind a single command (`pixi run build-sbc` / `cargo xtask build-clients`) invoked identically by developers, CI (`pixi run check-cross`), and `sbm release`:

- Pins Rust toolchain via `rust-toolchain.toml` and cross-build helpers cleanly.
- Enforces `RUSTFLAGS` with `--remap-path-prefix` for reproducible SHA-256 digests.
- Enforces `tokio-rustls` with `ring` provider and `webpki-roots` (plus optional `SSL_CERT_FILE` / injected test CA pool); bans `aws-lc-rs`, `openssl-sys`, `native-tls`, and `security-framework-sys` via workspace policy tests.

---

## 8. Two-Phase Execution Roadmap and Milestone Checklists

### Phase 1: Shared Rust Core + `sbm-web` + `sbc 2.0` (100% Go Removal)

#### M1.1 — Workspace Foundation, `sbm-config`, `sbm-web`, and `sbm-render`

- [ ] Initialize Cargo workspace (`Cargo.toml`, `rust-toolchain.toml`) and crate dependency policy tests.
- [ ] Implement `crates/sbm-model` (`EnvelopeV2`, `ClientManifestV2`, `RouteStrategy`, `ProtocolCredentials`, `Secret<T>`, HMAC-SHA256 subscription token) with full unit tests and cross-checked token vectors.
- [ ] Implement `crates/sbm-crypto` (Ed25519 signing/verification + SHA-256 verification).
- [ ] Implement `crates/sbm-config` synthesizing `DesktopMixed`, `DesktopTun`, `MobileTun`, and `ServerNode` configs; validate every protocol/OS/route combination against the pinned `sing-box check` binary (`tests/fixtures/profiles/*.json` parity baseline).
- [ ] Implement `crates/sbm-web` (`askama` templates, Rosé Pine Dawn/Main CSS, `<3 KB` JS, rounded vector `<svg>` QR code, inline `<svg>` quota bar / 30-day trend chart / domain share bars, and `examples/preview.rs` generating `/tmp/sbm-web-preview/`).
- [ ] Implement `crates/sbm-render` static CLI and wire Python `sing_box_manager` (`views.py`, `projections.py`, `client_downloads.py`, `release/builder.py`) to delegate `EnvelopeV2`, `ClientManifestV2`, `?format=mobile`, and `/sub/<token>/` HTML rendering to `sbm-render`.
- **Verification**: `cargo test --workspace`, real `sing-box check` validation across all synthesized profiles, visual browser inspection of `/tmp/sbm-web-preview/`, and `pixi run test-postgres`.

#### M1.2 — Client Core, `sbc daemon`, Native Win32, and Hardened Linux TUN

- [ ] Implement typed storage (`config.toml`, `credentials.json`, `state.json`) and atomic file writer in `crates/sbc-core`.
- [ ] Implement single-axis `CaptureMode` state machine (`Off <-> Proxy <-> Tun`) and unit-test every transition and failure rollback.
- [ ] Implement `sbc daemon`: child `sing-box` lifecycle (`PR_SET_PDEATHSIG` / Win32 Job Object), ring-buffered log stream, jittered in-process `refresh`/`upgrade` scheduler, and authenticated IPC (Unix Domain Socket `0700` + Windows user-SID Named Pipe).
- [ ] Implement loopback Clash API REST + WebSocket client (`/configs`, `/proxies`, `/connections`).
- [ ] Implement `tokio` + `hyper` + `tokio-rustls` (`ring` + `webpki-roots`) diagnostic engine (`ip`, `check`, `speed`) with `BeforeDial`, redirect blocking, exact TTFB timing, and injectable test `RootCertStore`.
- [ ] Implement OS service managers (1 unit/plist/task per platform), Unix shell/GNOME/macOS/Docker adapters, native Win32 Registry/WinInet/Env/JobObject adapters (`windows-sys`), and Linux `SystemdTunBackend` using `cap-std`/`openat2` directory descriptors and typestate rollback.
- **Verification**: `cargo test -p sbc-core`, cross-compile checks for Windows & macOS, and Windows-hosted unit tests for disposable Registry keys & Job Objects.

#### M1.3 — Shared UI (`sbm-ui`), Hierarchical `sbc` CLI, 4-Tab Ratatui TUI, and Installers

- [ ] Implement `crates/sbm-ui` (`Ui`, `clap_styles()`, Rosé Pine & Catppuccin `TuiTheme` presets, `Glyphs::detect()`, CJK width helpers, `safe_text`, `Spinner`).
- [ ] Implement `crates/sbc` with pre-Tokio synchronous fast-path (`init`, `env`, `completion`, `__complete`, `--version`), complete hierarchical subcommand tree with universal `--json`, and 4-tab `ratatui` TUI (`1 Overview`, `2 Routes & Protocols`, `3 Diagnostics`, `4 Connections & Logs`).
- [ ] Add `ratatui::backend::TestBackend` matrix covering all 4 tabs, mouse hit-testing, scroll clamping, Nerd-Font vs Unicode rendering, and `(120,34)` down to `(10,2)`.
- [ ] Rewrite `sing_box_manager/web/client/install.sh` and `install.ps1` as concise pure-English v2 bootstrappers matching the new CLI flags and v2 paths.
- [ ] Wire `pixi.toml` (`format-rust`, `lint-rust`, `test-rust`, `build-sbc`, `check-cross`) and `.github/workflows/{ci,sbc}.yml` (all GitHub Actions pinned to 40-char commit SHAs).
- **Verification**: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pixi run check-cross` (all 5 targets built cleanly from Linux with deterministic digests).

#### M1.4 — Cross-Platform E2E, QEMU Linux TUN Acceptance, and Phase 1 Cutover

- [ ] Port client E2E tests (installer + real service manager + proxy + diagnostics + upgrade/rollback) to Rust integration tests running across `ubuntu-latest`, `macos-latest`, and `windows-latest`.
- [ ] Update `scripts/dev/test-tun-vm.sh` and `scripts/dev/tun-vm/*` to validate Rust `sbc 2.0` Linux TUN apply, verification, route/protocol switching, and rollback inside QEMU.
- [ ] Execute the **Phase 1 Clean-Slate Cut List** (Section 9.1).
- **Verification**: Full `pixi run check`, `pixi run check-cross`, `pixi run test-postgres`, `bash scripts/dev/check-secrets.sh`, `pixi run python scripts/dev/check-public-tree.py --history`, 3-OS CI E2E matrix, and QEMU TUN VM acceptance.

---

### Phase 2: `sbm 2.0` Single-Binary Server & Operator Ratatui TUI (100% Python/Django/PG Removal)

#### M2.1 — Embedded SQLite (WAL) Store and Lossless Data Migrator

- [ ] Design versioned SQLite (WAL, `foreign_keys = ON`, `busy_timeout`) schema in `crates/sbm` covering `accounts`, `credentials`, `traffic_checkpoints`, `traffic_daily`, `traffic_domains`, and `traffic_destinations`.
- [ ] Implement a verified one-shot `sbm migrate-legacy` command importing existing PostgreSQL accounts/credentials (preserving `subscription_counter` so active links remain valid if desired) and existing traffic history into the new SQLite database with exact row/byte reconciliation checks.
- **Verification**: Unit and fixture migration tests proving exact byte/counter parity against `tests/fixtures/traffic-v2.sql` and synthetic PostgreSQL dumps.

#### M2.2 — `sbm serve`: Single-Binary `axum` Server & In-Process Traffic Collectors

- [ ] Implement `sbm serve` (`axum` on `127.0.0.1:<port>` behind Nginx):
  - Public routes: `/health/`, `/install.sh`, `/install.ps1`, `/sub/<token>` (`sbc-v2` & `mobile`), `/sub/<token>/` (calling `sbm_web::render` directly in-process), `/sub/<token>/files/<path>`.
  - Authenticated loopback/Unix-socket operator admin API (no public admin exposure).
- [ ] Implement in-process async traffic collectors directly inside `sbm serve` (eliminating separate Python `stats-collect` and `stats-stream` systemd units):
  - Periodic gRPC stats polling against server `sing-box` (`tonic` / `prost` generated from `sing_box_api.proto`);
  - Persistent Clash API `/connections` stream tracker writing aggregated domain/destination stats to SQLite WAL;
  - Transactional node config sync (`sbm_config::synthesize_server`) + `sing-box check` + atomic config swap & systemd reload on account/credential changes.
- **Verification**: Native Rust integration tests running real `sing-box` server binary + `sbm serve` + `sbc 2.0` end-to-end over loopback TLS.

#### M2.3 — Local Operator `sbm` CLI, 5-Tab Ratatui TUI, Release Builder, and Deployer

- [ ] Implement SOPS/age inventory decryption and strongly-typed configuration loader (`SBM_CONFIG` / `--config`).
- [ ] Implement local operator CLI and 5-tab Ratatui TUI (`sbm` / `sbm tui`, using `crates/sbm-ui`):
  1. `1 Accounts`: Create/toggle/delete accounts, inspect/rotate per-protocol credentials, copy/reset subscription URLs, trigger immediate node sync.
  2. `2 Traffic`: Billing cycle overview, per-user ranking, 30-day trend, protocol split, and domain/destination drill-down.
  3. `3 Live`: Real-time active server connections stream.
  4. `4 Releases`: Build signed releases (`sbm release`), inspect manifest digests, run GC (`sbm gc`).
  5. `5 Deploy`: Preflight check, dry-run diff, and atomic `rsync` single-binary deployment (`sbm deploy`, `sbm provision`).
- [ ] Update VPS provisioning and systemd units to ship only the single static `sbm` binary, content-addressed `releases/`, and hardened units — zero remote Pixi, Python, Gunicorn, or PostgreSQL installation.
- **Verification**: Full dry-run & disposable VM/container provisioning and deployment harness tests.

#### M2.4 — Phase 2 Final Acceptance and Python/Django Clean-Slate Cutover

- [ ] Rehearse full end-to-end lifecycle (`sbm release` -> `sbm deploy` -> `sbm serve` -> `sbc install` / `sbc upgrade` / `sbc tun on` / `/sub/<token>/` -> `sbm tui` traffic inspection) in disposable native acceptance harness.
- [ ] Execute the **Phase 2 Clean-Slate Cut List** (Section 9.2).
- **Verification**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo xtask check-cross`, secret & public-tree scans, and full GitHub Actions matrix green.

---

## 9. Clean-Slate Cut Lists and Verification Gates

### 9.1 Phase 1 Clean-Slate Cut List (Executed in M1.4)

| Category                            | Exact Paths / Entries to Remove or Replace                                                                                                                                                                                                                                                                                                                                     |
| :---------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Go `sbc` source & tests             | Delete `cmd/sbc/`, `internal/` (all 19 Go packages), `go.mod`, `go.sum`                                                                                                                                                                                                                                                                                                        |
| Go toolchain config                 | Delete `[feature.go]` and `format-go` / `lint-go` / `test-go` tasks from `pixi.toml`; replace with Rust workspace tasks                                                                                                                                                                                                                                                        |
| Repository policy tests             | Replace `test_go_build_enforces_cgo_disabled` in `tests/test_public_repository.py` with Rust workspace dependency & cross-build policy checks                                                                                                                                                                                                                                  |
| Replaced Python config renderer     | Delete `sing_box_manager/desktop_config.py` and v1 envelope assembly paths (delegated to `sbm-render` / `sbm-config`)                                                                                                                                                                                                                                                          |
| Replaced Python web & chart stack   | Delete `sing_box_manager/web/charts.py`, `sing_box_manager/control_plane/mobile.py`, `sing_box_manager/web/static/styles.css`, `sing_box_manager/web/static/traffic.css`, `sing_box_manager/web/static/subscription.js`, `sing_box_manager/control_plane/templates/control_plane/subscription.html`, `usage.html`, `domains.html`; remove `pygal` and `segno` from `pixi.toml` |
| Legacy bilingual installer branches | Remove Chinese/English translation tables from `sing_box_manager/web/client/install.sh` and `install.ps1`                                                                                                                                                                                                                                                                      |

### 9.2 Phase 2 Clean-Slate Cut List (Executed in M2.4)

| Category                            | Exact Paths / Entries to Remove                                                                                                                                                                                                  |
| :---------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Python `sbm` & Django control plane | Delete `sing_box_manager/` (all Python modules, Django migrations, admin templates, gRPC Python stubs)                                                                                                                           |
| Python test suite & tooling         | Delete `tests/*.py` (porting public-tree & contract checks into Rust/shell checks), `pyproject.toml`, `ruff` / `ty` / `pytest` / `django` / `gunicorn` / `psycopg` / `postgresql` / `grpcio` / `protobuf` entries in `pixi.toml` |
| Remote VPS runtime dependencies     | Remove remote `pixi install`, Python virtualenv, Gunicorn, and PostgreSQL provisioning from deployment scripts                                                                                                                   |

### 9.3 Standard Verification Gates per PR / Milestone

1. **Formatting & Linting**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `codespell`, `taplo fmt --check`, `prettier --check`, `shfmt`/`shellcheck` on remaining shell scripts.
2. **Unit & Contract Suites**: `cargo test --workspace` (including workspace dependency-policy test, `sbm-config` real `sing-box check` suite, `sbm-web` HTML/SVG invariant tests, and `ratatui::backend::TestBackend` matrix).
3. **Cross-Compilation & Determinism**: 5-target Linux-hosted build (`linux-amd64`, `linux-arm64`, `darwin-amd64`, `darwin-arm64`, `windows-amd64`) verifying exit 0, `sbc version` output, and reproducible digest stability across clean rebuilds.
4. **Security & Public-Tree Gates**: `scripts/dev/check-public-tree.py --history` and `scripts/dev/check-secrets.sh`.
5. **End-to-End Acceptance**: 3-OS CI runner E2E (`ubuntu-latest`, `macos-latest`, `windows-latest`) plus QEMU Linux TUN VM acceptance (`scripts/dev/test-tun-vm.sh`).
