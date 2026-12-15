//! Async command handlers for the `sbc` CLI surface.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sbc_core::clash::{ClashClient, PROXY_SELECTOR};
use sbc_core::diagnostic::{
    CheckPreset, CheckTarget, DiagnosticSample, DiagnosticSites, MAX_CHECK_TARGETS,
    measure_download_speed, observe_exit_ip, parse_check_target, parse_ip_details,
};
use sbc_core::paths::{
    FileLock, Layout, current_platform_tag, ensure_private_dir, now_utc_rfc3339, write_file_atomic,
};
use sbc_core::portal::{EnvelopeAndManifestFetch, PortalClient, extract_sing_box_archive};
use sbc_core::scopes::DesktopProxy;
use sbc_core::service::ServiceManager;
use sbc_core::state_machine::ScopeToggleOutcome;
use sbc_core::storage::{
    AuthMode, BrutalOverride, CaptureMode, ClientConfig, ClientState, ClientStorage,
    CredentialsStore, DEFAULT_LOCAL_PROXY_USERNAME, StoredProxyAuth, ThemeSetting, UpgradeMode,
    random_hex_secret,
};
use sbc_core::supervisor::{
    MaintenanceRunner, PortalMaintenanceRunner, SupervisorOptions, read_log_tail, run_supervisor,
};
use sbc_core::trust::{
    SubscriptionLink, is_shared_host, should_enable_local_auth, trusted_public_keys,
};
use sbc_core::tun::TunBackend;
use sbm_model::{
    Protocol, ROUTE_STRATEGIES, RouteStrategy, SUPPORTED_PROTOCOLS, Secret, Usage,
    redact_subscription_tokens,
};
use sbm_ui::{Ui, format_bytes, safe_text};
use serde::Serialize;
use serde_json::json;
use tokio::sync::{Notify, Semaphore, watch};

use crate::build_version;
use crate::cli::{
    BrutalArgs, CheckArgs, CliError, ConfigCommand, InternalTunApplyArgs, IpArgs,
    JSON_SCHEMA_VERSION, LinkAction, LogsArgs, ModeArg, PortArg, RouteArgs, ScheduleCommand,
    ScopeCommand, ServiceAction, SpeedArgs, auth_mode_str, format_duration_secs,
    parse_duration_secs, parse_speed_size_mb, theme_choice_from_setting, theme_setting_str,
    upgrade_mode_str, validate_brutal_pair,
};
use crate::install_ops::{
    commit_sbc_binary, commit_sing_box_archive, commit_staged_rule_sets,
    download_sbc_from_manifest, download_sing_box_from_manifest, stage_rule_sets_from_manifest,
};
use crate::platform::{
    PlatformDesktop, PlatformService, PlatformTun, build_controller, build_diagnostic_requester,
    clash_client_for_state, read_subscription_link_from_stdin,
};

fn ui_for(storage: &ClientStorage) -> Ui {
    let theme = storage
        .load_config()
        .map(|c| theme_choice_from_setting(c.theme))
        .unwrap_or_default();
    Ui::detect(theme)
}

fn print_json(value: &impl Serialize) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|err| err.to_string())?;
    println!("{text}");
    Ok(())
}

/// Enable active capture (`Proxy` mode; idempotent if already `Tun` and active).
pub async fn cmd_on(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let ctl = build_controller(storage)?;
    let cfg = storage.load_config()?;
    if cfg.capture_mode == CaptureMode::Tun && ctl.tun.is_active() {
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "capture_mode": "tun",
                "active": true,
            }))?;
            return Ok(());
        }
        println!(
            "{}",
            ui_for(storage).ok("Capture is already active in TUN mode")
        );
        return Ok(());
    }

    ctl.enable_proxy()?;
    let cfg = storage.load_config()?;
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "capture_mode": cfg.capture_mode.as_str(),
            "listen_port": cfg.listen_port,
            "active": true,
        }))?;
        return Ok(());
    }
    println!(
        "{}",
        ui_for(storage).ok(&format!(
            "Proxy capture enabled on 127.0.0.1:{}",
            cfg.listen_port
        ))
    );
    Ok(())
}

/// Disable active capture (`Proxy` or `Tun`) and stop services cleanly.
pub async fn cmd_off(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let ctl = build_controller(storage)?;
    ctl.disable()?;
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "capture_mode": "off",
            "active": false,
        }))?;
        return Ok(());
    }
    println!("{}", ui_for(storage).ok("Capture disabled"));
    Ok(())
}

/// Show or switch capture mode (`proxy` <-> `tun`).
pub async fn cmd_mode(
    storage: &ClientStorage,
    target: Option<ModeArg>,
    json_out: bool,
) -> Result<(), CliError> {
    match target {
        None => {
            let cfg = storage.load_config()?;
            let state = storage.load_state().unwrap_or_default();
            let tun_active = PlatformTun::detect(storage.layout()).is_active();
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "capture_mode": cfg.capture_mode.as_str(),
                    "listen_port": cfg.listen_port,
                    "tun_active": tun_active,
                    "active_tun": state.active_tun,
                }))?;
                return Ok(());
            }
            let ui = ui_for(storage);
            println!("{}", ui.header("Capture mode"));
            println!("{}", ui.kv("Mode", cfg.capture_mode.as_str(), 12));
            if cfg.capture_mode == CaptureMode::Proxy {
                println!(
                    "{}",
                    ui.kv("Listen", &format!("127.0.0.1:{}", cfg.listen_port), 12)
                );
            } else if let Some(tun) = state.active_tun {
                println!("{}", ui.kv("Interface", &tun.interface, 12));
                println!("{}", ui.kv("IPv6", &tun.ipv6_policy, 12));
            }
            Ok(())
        }
        Some(ModeArg::Proxy) => {
            let ctl = build_controller(storage)?;
            ctl.enable_proxy()?;
            let cfg = storage.load_config()?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "capture_mode": "proxy",
                    "listen_port": cfg.listen_port,
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!(
                    "Switched to Proxy mode (127.0.0.1:{})",
                    cfg.listen_port
                ))
            );
            Ok(())
        }
        Some(ModeArg::Tun) => {
            let ctl = build_controller(storage)?;
            let active = ctl.enable_tun()?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "capture_mode": "tun",
                    "active_tun": active,
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!(
                    "Switched to Linux TUN mode ({}, {})",
                    active.interface, active.ipv6_policy
                ))
            );
            Ok(())
        }
    }
}

/// Snapshot consumed by both `sbc status` and the TUI `Overview` tab.
#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub schema_version: u32,
    pub installed: bool,
    pub account: Option<String>,
    pub capture_mode: String,
    pub listen_port: u16,
    pub service_active: bool,
    pub core_ready: bool,
    pub tun_active: bool,
    pub route: String,
    pub protocol: Option<String>,
    pub available_protocols: Vec<String>,
    pub shell_scope_saved: bool,
    pub shell_scope_active: bool,
    pub desktop_scope_saved: bool,
    pub desktop_scope_state: String,
    pub sbc_version: String,
    pub sing_box_version: Option<String>,
    pub pending_upgrade: Option<sbc_core::storage::PendingUpgrade>,
    pub active_tun: Option<sbc_core::storage::ActiveTunState>,
    pub usage: Option<Usage>,
    pub last_refresh_at: Option<String>,
}

/// Gather live status across storage, OS services, scopes, Clash API, and optional `/usage`.
pub async fn collect_status(
    storage: &ClientStorage,
    fetch_live_usage: bool,
) -> Result<StatusSnapshot, String> {
    let layout = storage.layout();
    let cfg = storage.load_config().unwrap_or_default();
    let creds = storage.load_credentials().ok().flatten();
    let state = storage.load_state().unwrap_or_default();
    let installed = creds.is_some();

    let service_active = PlatformService::detect(layout)
        .map(|s| s.is_active())
        .unwrap_or(false);
    let tun_active = PlatformTun::detect(layout).is_active();

    let mut core_ready = false;
    let mut active_route = cfg.active_route;
    let mut active_protocol = cfg.active_protocol.map(|p| p.as_str().to_string());
    let mut available_protocols: Vec<String> = available_protocols_from_state(&state)
        .into_iter()
        .map(|p| p.as_str().to_string())
        .collect();

    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(&cfg, c, &state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        core_ready = true;
        if let Ok((mode, _)) = clash.modes().await {
            active_route = mode;
        }
        if let Ok((now, all)) = clash.selected(PROXY_SELECTOR).await {
            if !now.is_empty() {
                active_protocol = Some(now);
            }
            if !all.is_empty() {
                available_protocols = all;
            }
        }
    }

    if active_protocol.is_none() {
        active_protocol = state
            .envelope
            .as_ref()
            .map(|e| e.routing.default_protocol.as_str().to_string());
    }

    let mut usage = state.usage.clone();
    if fetch_live_usage
        && let Some(ref c) = creds
        && let Ok(link) = SubscriptionLink::parse(c.subscription_link.expose_secret())
    {
        let portal = PortalClient {
            timeout: Duration::from_secs(3),
            ..PortalClient::default()
        };
        if let Ok(Some(fresh)) = portal.fetch_usage(&link).await {
            usage = Some(fresh.clone());
            // Merge ONLY `usage` under a non-blocking lock after verifying subscription identity
            // so concurrent mutations (refresh/upgrade/mode) are never overwritten.
            if let Ok(Some(_lock)) = FileLock::try_acquire(&layout.lock_file())
                && let Ok(Some(current_creds)) = storage.load_credentials()
                && current_creds.subscription_link.expose_secret()
                    == c.subscription_link.expose_secret()
                && let Ok(mut fresh_state) = storage.load_state()
            {
                fresh_state.usage = Some(fresh);
                let _ = storage.save_state(&fresh_state);
            }
        }
    }

    #[cfg(not(windows))]
    let shell_scope_active = layout.env_file().is_file();
    #[cfg(windows)]
    let shell_scope_active = creds.as_ref().is_some_and(|creds| {
        use sbc_core::win32::{WinProxyState, WindowsEnvironment, native::NativeWindowsRegistry};
        let Ok(auth) = sbc_core::storage::resolve_local_auth(&cfg, creds, is_shared_host()) else {
            return false;
        };
        WindowsEnvironment::new(NativeWindowsRegistry).state(cfg.listen_port, auth.as_ref())
            == Ok(WinProxyState::On)
    });

    let desktop_scope_state = PlatformDesktop::detect()
        .and_then(|d| d.state(cfg.listen_port).ok())
        .map(|s| s.as_str().to_string())
        .unwrap_or_else(|| "unavailable".to_string());

    Ok(StatusSnapshot {
        schema_version: JSON_SCHEMA_VERSION,
        installed,
        account: state.envelope.as_ref().map(|e| e.account.username.clone()),
        capture_mode: cfg.capture_mode.as_str().to_string(),
        listen_port: cfg.listen_port,
        service_active,
        core_ready,
        tun_active,
        route: active_route.as_str().to_string(),
        protocol: active_protocol,
        available_protocols,
        shell_scope_saved: cfg.proxy_scopes.shell,
        shell_scope_active,
        desktop_scope_saved: cfg.proxy_scopes.desktop,
        desktop_scope_state,
        sbc_version: build_version().to_string(),
        sing_box_version: state.installed_sing_box_version,
        pending_upgrade: state.pending_upgrade,
        active_tun: state.active_tun,
        usage,
        last_refresh_at: state.last_refresh_at,
    })
}

/// Execute `sbc status [--json]`.
pub async fn cmd_status(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let snap = collect_status(storage, true).await?;
    if json_out {
        print_json(&snap)?;
        return Ok(());
    }

    let ui = ui_for(storage);
    println!("{}", ui.header("sbc status"));
    if !snap.installed {
        println!("{}", ui.warn("Not installed; run `sbc install` first"));
        return Ok(());
    }
    if let Some(ref acct) = snap.account {
        println!("{}", ui.kv("Account", acct, 12));
    }
    let capture_desc = match snap.capture_mode.as_str() {
        "proxy" => format!("proxy (127.0.0.1:{})", snap.listen_port),
        "tun" => {
            if let Some(ref tun) = snap.active_tun {
                format!("tun ({}, {})", tun.interface, tun.ipv6_policy)
            } else {
                "tun".to_string()
            }
        }
        other => other.to_string(),
    };
    println!("{}", ui.kv("Capture", &capture_desc, 12));
    let health = format!(
        "service={} core={}",
        if snap.service_active {
            "active"
        } else {
            "stopped"
        },
        if snap.core_ready { "ready" } else { "offline" }
    );
    println!("{}", ui.kv("Health", &health, 12));
    println!("{}", ui.kv("Route", &snap.route, 12));
    println!(
        "{}",
        ui.kv("Protocol", snap.protocol.as_deref().unwrap_or("none"), 12)
    );
    let scopes = format!(
        "shell={} desktop={}",
        if snap.shell_scope_active { "on" } else { "off" },
        snap.desktop_scope_state
    );
    println!("{}", ui.kv("Scopes", &scopes, 12));

    if let Some(ref usage) = snap.usage {
        let billed = usage.billed_bytes();
        let quota = match usage.plan_total_bytes {
            Some(cap) if cap > 0 => {
                let pct = usage.quota_percent().unwrap_or(0.0);
                format!(
                    "{} / {} ({pct:.1}%) [{}..{}]",
                    format_bytes(billed),
                    format_bytes(cap),
                    usage.cycle_start,
                    usage.cycle_end
                )
            }
            _ => format!(
                "{} [{}..{}]",
                format_bytes(billed),
                usage.cycle_start,
                usage.cycle_end
            ),
        };
        println!("{}", ui.kv("Quota", &quota, 12));
    }

    let ver = match &snap.sing_box_version {
        Some(sb) => format!("sbc {} / sing-box {sb}", snap.sbc_version),
        None => format!("sbc {}", snap.sbc_version),
    };
    println!("{}", ui.kv("Versions", &ver, 12));

    if let Some(ref upg) = snap.pending_upgrade {
        let mut parts = Vec::new();
        if let Some(ref v) = upg.sbc_version {
            parts.push(format!("sbc {v}"));
        }
        if let Some(ref v) = upg.sing_box_version {
            parts.push(format!("sing-box {v}"));
        }
        if !parts.is_empty() {
            println!(
                "{}",
                ui.warn(&format!(
                    "Upgrade available ({}); run `sbc upgrade`",
                    parts.join(", ")
                ))
            );
        }
    }
    if snap
        .active_tun
        .as_ref()
        .is_some_and(|t| t.tun_update_available)
    {
        println!(
            "{}",
            ui.warn("Updated config/binaries are ready for TUN; run `sbc mode tun` to re-apply")
        );
    }
    Ok(())
}

fn sanitize_log_line(raw: &str) -> String {
    redact_subscription_tokens(&safe_text(raw))
}

/// Execute `sbc logs [--follow] [--lines N] [--json]`.
pub async fn cmd_logs(
    storage: &ClientStorage,
    args: &LogsArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let layout = storage.layout();
    let lines: Vec<String> = read_log_tail(layout, args.lines)?
        .into_iter()
        .map(|l| sanitize_log_line(&l))
        .collect();

    if !args.follow {
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "lines": lines,
            }))?;
        } else {
            for line in &lines {
                println!("{line}");
            }
        }
        return Ok(());
    }

    for line in &lines {
        if json_out {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "line": line,
                }))
                .unwrap_or_default()
            );
        } else {
            println!("{line}");
        }
    }

    let log_path = layout.log_file();
    let mut offset = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
    let mut partial = String::new();
    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            _ = &mut ctrl_c => break,
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                let Ok(meta) = fs::metadata(&log_path) else {
                    offset = 0;
                    continue;
                };
                if meta.len() < offset {
                    offset = 0;
                    partial.clear();
                }
                if meta.len() > offset
                    && let Ok(mut f) = fs::File::open(&log_path)
                    && f.seek(SeekFrom::Start(offset)).is_ok()
                {
                    let mut buf = Vec::new();
                    if let Ok(n) = f.read_to_end(&mut buf) {
                        offset += n as u64;
                        partial.push_str(&String::from_utf8_lossy(&buf));
                        while let Some(pos) = partial.find('\n') {
                            let line = sanitize_log_line(partial[..pos].trim_end_matches('\r'));
                            partial.drain(..=pos);
                            if json_out {
                                println!(
                                    "{}",
                                    serde_json::to_string(&json!({
                                        "schema_version": JSON_SCHEMA_VERSION,
                                        "line": line,
                                    }))
                                    .unwrap_or_default()
                                );
                            } else {
                                println!("{line}");
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Execute `sbc route [name] [--list] [--json]`.
pub async fn cmd_route(
    storage: &ClientStorage,
    args: &RouteArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let cfg = storage.load_config()?;
    let creds = storage.load_credentials()?;
    let state = storage.load_state().unwrap_or_default();

    if let Some(ref raw_name) = args.name {
        let strategy = RouteStrategy::parse_with_alias(raw_name)?;
        let hot_switched = apply_route_change(storage, strategy).await?;
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "route": strategy.as_str(),
                "summary": strategy.summary_en(),
                "hot_switched": hot_switched,
            }))?;
            return Ok(());
        }
        let note = if hot_switched {
            "hot-switched"
        } else {
            "saved"
        };
        println!(
            "{}",
            ui_for(storage).ok(&format!("Route set to {} ({note})", strategy.as_str()))
        );
        return Ok(());
    }

    let mut active = cfg.active_route;
    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(&cfg, c, &state)
        && let Ok((live_mode, _)) = clash.modes().await
    {
        active = live_mode;
    }

    if json_out {
        let items: Vec<_> = ROUTE_STRATEGIES
            .iter()
            .map(|r| {
                json!({
                    "name": r.as_str(),
                    "alias": r.alias(),
                    "summary": r.summary_en(),
                    "active": *r == active,
                })
            })
            .collect();
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "active": active.as_str(),
            "routes": items,
        }))?;
        return Ok(());
    }

    let ui = ui_for(storage);
    if !args.list {
        println!(
            "{}",
            ui.header(&format!("Active route: {}", active.as_str()))
        );
        println!("  {}", active.summary_en());
        return Ok(());
    }
    let rows: Vec<Vec<String>> = ROUTE_STRATEGIES
        .iter()
        .map(|r| {
            let mark = if *r == active { ui.glyphs.active } else { " " };
            vec![
                format!("{mark} {}", r.as_str()),
                r.alias().unwrap_or("-").to_string(),
                r.summary_en().to_string(),
            ]
        })
        .collect();
    println!("{}", ui.table(&["Route", "Alias", "Summary"], &rows));
    Ok(())
}

/// TUI actions can queue behind an operation awaiting network I/O or service
/// readiness. A blocking lock waiter must not occupy the worker it needs.
async fn acquire_config_lock(storage: &ClientStorage) -> Result<FileLock, String> {
    let path = storage.layout().lock_file();
    tokio::task::spawn_blocking(move || FileLock::acquire(&path))
        .await
        .map_err(|err| format!("wait for config lock: {err}"))?
}

/// Persist `strategy` in `config.toml`, synthesize runtime config, and hot-switch via Clash API
/// under a single exclusive lock, rolling back persisted config if live switching fails.
pub async fn apply_route_change(
    storage: &ClientStorage,
    strategy: RouteStrategy,
) -> Result<bool, String> {
    let _lock = acquire_config_lock(storage).await?;
    let prev_cfg = storage.load_config()?;
    let creds = storage.load_credentials()?;
    let state = storage.load_state().unwrap_or_default();

    let mut next_cfg = prev_cfg.clone();
    next_cfg.active_route = strategy;

    let mut hot_switched = false;
    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        clash.set_mode(strategy).await.map_err(|e| e.to_string())?;
        hot_switched = true;
    }

    if let Some(ref c) = creds
        && state.envelope.is_some()
        && let Err(err) = storage
            .synthesize_config(Layout::current_os(), &next_cfg, c, &state, false, None)
            .and_then(|rendered| storage.write_runtime_config(&rendered))
    {
        if hot_switched && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state) {
            let _ = clash.set_mode(prev_cfg.active_route).await;
        }
        return Err(err);
    }

    if let Err(err) = storage.save_config(&next_cfg) {
        if hot_switched
            && let Some(ref c) = creds
            && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state)
        {
            let _ = clash.set_mode(prev_cfg.active_route).await;
        }
        return Err(err);
    }
    Ok(hot_switched)
}

/// Execute `sbc protocol [name] [--json]`.
pub async fn cmd_protocol(
    storage: &ClientStorage,
    name: Option<&str>,
    json_out: bool,
) -> Result<(), CliError> {
    let cfg = storage.load_config()?;
    let creds = storage.load_credentials()?;
    let state = storage.load_state().unwrap_or_default();

    if let Some(raw_name) = name {
        let proto = Protocol::from_str(raw_name)?;
        let hot_switched = apply_protocol_change(storage, proto).await?;
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "protocol": proto.as_str(),
                "display_name": proto.display_name(),
                "hot_switched": hot_switched,
            }))?;
            return Ok(());
        }
        let note = if hot_switched {
            "hot-switched"
        } else {
            "saved"
        };
        println!(
            "{}",
            ui_for(storage).ok(&format!(
                "Protocol set to {} ({note})",
                proto.display_name()
            ))
        );
        return Ok(());
    }

    let mut active = cfg
        .active_protocol
        .or_else(|| state.envelope.as_ref().map(|e| e.routing.default_protocol))
        .map(|p| p.as_str().to_string());
    let mut available: Vec<String> = available_protocols_from_state(&state)
        .into_iter()
        .map(|p| p.as_str().to_string())
        .collect();

    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(&cfg, c, &state)
        && let Ok((now, all)) = clash.selected(PROXY_SELECTOR).await
    {
        if !now.is_empty() {
            active = Some(now);
        }
        if !all.is_empty() {
            available = all;
        }
    }

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "active": active,
            "available": available,
        }))?;
        return Ok(());
    }

    let ui = ui_for(storage);
    println!(
        "{}",
        ui.header(&format!(
            "Active protocol: {}",
            active.as_deref().unwrap_or("none")
        ))
    );
    if !available.is_empty() {
        let rows: Vec<Vec<String>> = available
            .iter()
            .map(|p| {
                let mark = if active.as_deref() == Some(p.as_str()) {
                    ui.glyphs.active
                } else {
                    " "
                };
                let label = Protocol::from_str(p)
                    .map(|pr| pr.display_name())
                    .unwrap_or(p.as_str());
                vec![format!("{mark} {p}"), label.to_string()]
            })
            .collect();
        println!("{}", ui.table(&["Protocol", "Name"], &rows));
    }
    Ok(())
}

/// Validate `proto` against the active primary node, synthesize runtime config, and hot-switch
/// via Clash API under a single exclusive lock with rollback on failure.
pub async fn apply_protocol_change(
    storage: &ClientStorage,
    proto: Protocol,
) -> Result<bool, String> {
    let _lock = acquire_config_lock(storage).await?;
    let prev_cfg = storage.load_config()?;
    let creds = storage.load_credentials()?;
    let state = storage.load_state().unwrap_or_default();

    if let Some(ref env) = state.envelope {
        let offered = env
            .primary_node()
            .is_some_and(|n| n.protocols.enabled_protocols().contains(&proto));
        if !offered {
            return Err(format!(
                "protocol `{}` is not enabled on this subscription",
                proto.as_str()
            ));
        }
    }

    let mut next_cfg = prev_cfg.clone();
    next_cfg.active_protocol = Some(proto);

    let mut prev_live: Option<String> = None;
    let mut hot_switched = false;
    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        if let Ok((now, _)) = clash.selected(PROXY_SELECTOR).await {
            prev_live = Some(now);
        }
        clash
            .select(PROXY_SELECTOR, proto.as_str())
            .await
            .map_err(|e| e.to_string())?;
        hot_switched = true;
    }

    if let Some(ref c) = creds
        && state.envelope.is_some()
        && let Err(err) = storage
            .synthesize_config(Layout::current_os(), &next_cfg, c, &state, false, None)
            .and_then(|rendered| storage.write_runtime_config(&rendered))
    {
        if hot_switched
            && let Some(ref prev_name) = prev_live
            && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state)
        {
            let _ = clash.select(PROXY_SELECTOR, prev_name).await;
        }
        return Err(err);
    }

    if let Err(err) = storage.save_config(&next_cfg) {
        if hot_switched
            && let Some(ref prev_name) = prev_live
            && let Some(ref c) = creds
            && let Some(clash) = clash_client_for_state(&prev_cfg, c, &state)
        {
            let _ = clash.select(PROXY_SELECTOR, prev_name).await;
        }
        return Err(err);
    }
    Ok(hot_switched)
}

pub fn available_protocols_from_state(state: &ClientState) -> Vec<Protocol> {
    if let Some(ref env) = state.envelope
        && let Some(node) = env.primary_node()
    {
        let out = node.protocols.enabled_protocols();
        if !out.is_empty() {
            return out;
        }
    }
    SUPPORTED_PROTOCOLS.to_vec()
}

/// Result returned by `run_ip_observation` (shared by CLI and TUI).
#[derive(Debug, Clone, Serialize)]
pub struct IpObservation {
    pub schema_version: u32,
    pub ipv4: Option<String>,
    pub ipv4_error: Option<String>,
    pub ipv4_ttfb_ms: Option<f64>,
    pub ipv6: Option<String>,
    pub ipv6_error: Option<String>,
    pub ipv6_ttfb_ms: Option<f64>,
    pub details: Option<sbc_core::diagnostic::IpDetails>,
}

/// Run exit IP observation through the active capture route.
pub async fn run_ip_observation(
    storage: &ClientStorage,
    dual_stack: bool,
) -> Result<IpObservation, String> {
    let cfg = storage.load_config()?;
    let creds = storage
        .load_credentials()?
        .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
    let state = storage.load_state().unwrap_or_default();
    let req = build_diagnostic_requester(storage.layout(), &cfg, &creds, &state).await?;
    let sites = DiagnosticSites::default();

    let skip_v6_by_tun_policy = cfg.capture_mode == CaptureMode::Tun
        && state
            .active_tun
            .as_ref()
            .is_some_and(|t| t.ipv6_policy == "ipv4-only");

    let (v4_res, v6_res) = if dual_stack && !skip_v6_by_tun_policy {
        let (r4, r6) = tokio::join!(
            observe_exit_ip(&req, &sites, 4),
            observe_exit_ip(&req, &sites, 6)
        );
        (r4, Some(r6))
    } else if dual_stack {
        (
            observe_exit_ip(&req, &sites, 4).await,
            Some(Err("skipped (TUN IPv6 policy is ipv4-only)".to_string())),
        )
    } else {
        (observe_exit_ip(&req, &sites, 4).await, None)
    };

    let (ipv4, ipv4_ttfb_ms, ipv4_error) = match v4_res {
        Ok((ip, sample)) => (Some(ip), sample.first_response_ms, None),
        Err(err) => (None, None, Some(err)),
    };
    let (ipv6, ipv6_ttfb_ms, ipv6_error) = match v6_res {
        Some(Ok((ip, sample))) => (Some(ip), sample.first_response_ms, None),
        Some(Err(err)) => (None, None, Some(err)),
        None => (None, None, None),
    };

    let mut details = None;
    if let Some(ref ip) = ipv4 {
        let base = sites.ip_details.trim_end_matches('/');
        let url = format!("{base}/{ip}");
        let sample = req.fetch(&url, 16 * 1024, false).await;
        if sample.passed(false) {
            details = parse_ip_details(&sample.body, ip).ok();
        }
    }

    Ok(IpObservation {
        schema_version: JSON_SCHEMA_VERSION,
        ipv4,
        ipv4_error,
        ipv4_ttfb_ms,
        ipv6,
        ipv6_error,
        ipv6_ttfb_ms,
        details,
    })
}

/// Execute `sbc ip [--dual-stack] [--json]`.
pub async fn cmd_ip(
    storage: &ClientStorage,
    args: &IpArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let obs = run_ip_observation(storage, args.dual_stack).await?;
    let ok = obs.ipv4.is_some() || obs.ipv6.is_some();
    if json_out {
        print_json(&obs)?;
        return if ok {
            Ok(())
        } else {
            Err(CliError::SilentFailure)
        };
    }
    let ui = ui_for(storage);
    println!("{}", ui.header("Exit IP observation"));
    match &obs.ipv4 {
        Some(ip) => {
            let ms = obs
                .ipv4_ttfb_ms
                .map(|m| format!(" ({m:.0} ms)"))
                .unwrap_or_default();
            println!("{}", ui.kv("IPv4", &format!("{ip}{ms}"), 12));
        }
        None => println!(
            "{}",
            ui.kv(
                "IPv4",
                obs.ipv4_error.as_deref().unwrap_or("unavailable"),
                12
            )
        ),
    }
    if args.dual_stack {
        match &obs.ipv6 {
            Some(ip) => {
                let ms = obs
                    .ipv6_ttfb_ms
                    .map(|m| format!(" ({m:.0} ms)"))
                    .unwrap_or_default();
                println!("{}", ui.kv("IPv6", &format!("{ip}{ms}"), 12));
            }
            None => println!(
                "{}",
                ui.kv(
                    "IPv6",
                    obs.ipv6_error.as_deref().unwrap_or("unavailable"),
                    12
                )
            ),
        }
    }
    if let Some(ref det) = obs.details {
        let loc = det.location();
        if !loc.is_empty() {
            println!("{}", ui.kv("Location", &loc, 12));
        }
        if det.asn > 0 || !det.organization.is_empty() {
            let org = if det.asn > 0 && !det.organization.is_empty() {
                format!("AS{} {}", det.asn, det.organization)
            } else if det.asn > 0 {
                format!("AS{}", det.asn)
            } else {
                det.organization.clone()
            };
            println!("{}", ui.kv("Network", &org, 12));
        }
    }
    if ok {
        Ok(())
    } else {
        Err(CliError::SilentFailure)
    }
}

/// Per-target summary returned by `run_check_matrix` (shared by CLI and TUI).
#[derive(Debug, Clone, Serialize)]
pub struct CheckTargetResult {
    pub id: String,
    pub category: String,
    pub url: String,
    pub passed: usize,
    pub total: usize,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub http_outcome: String,
    pub issue: String,
    pub median_ttfb_ms: Option<f64>,
    pub samples: Vec<DiagnosticSample>,
}

/// Execute concurrent bounded website reachability probes.
pub async fn run_check_matrix(
    storage: &ClientStorage,
    targets: Vec<CheckTarget>,
    samples_per_target: usize,
) -> Result<Vec<CheckTargetResult>, String> {
    if !(1..=5).contains(&samples_per_target) {
        return Err("samples must be between 1 and 5".to_string());
    }
    if targets.is_empty() {
        return Err("no targets to check".to_string());
    }
    if targets.len() > MAX_CHECK_TARGETS {
        return Err(format!(
            "too many targets ({}); maximum is {MAX_CHECK_TARGETS}",
            targets.len()
        ));
    }

    let cfg = storage.load_config()?;
    let creds = storage
        .load_credentials()?
        .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
    let state = storage.load_state().unwrap_or_default();
    let req = Arc::new(build_diagnostic_requester(storage.layout(), &cfg, &creds, &state).await?);
    let sem = Arc::new(Semaphore::new(6));

    let mut handles = Vec::with_capacity(targets.len());
    for target in targets {
        let req_c = Arc::clone(&req);
        let sem_c = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = sem_c.acquire().await.ok();
            let mut samples = Vec::with_capacity(samples_per_target);
            for _ in 0..samples_per_target {
                samples.push(req_c.fetch(&target.url, 4096, false).await);
            }
            summarize_check_target(target, samples)
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        results.push(h.await.map_err(|err| format!("check task failed: {err}"))?);
    }
    Ok(results)
}

fn summarize_check_target(
    target: CheckTarget,
    samples: Vec<DiagnosticSample>,
) -> CheckTargetResult {
    let total = samples.len();
    let passed = samples.iter().filter(|s| s.passed(false)).count();
    let mut ttfbs: Vec<f64> = samples.iter().filter_map(|s| s.first_response_ms).collect();
    ttfbs.sort_by(|a, b| a.total_cmp(b));
    let median_ttfb_ms = if ttfbs.is_empty() {
        None
    } else {
        Some(ttfbs[ttfbs.len() / 2])
    };
    let last = samples.last();
    let http_status = last.and_then(|s| s.http_status);
    let http_outcome = last
        .map(|s| s.http_outcome.clone())
        .unwrap_or_else(|| "not-tested".to_string());
    let issue = samples
        .iter()
        .find(|s| !s.issue.is_empty())
        .map(|s| s.issue.clone())
        .unwrap_or_default();

    CheckTargetResult {
        id: target.id,
        category: target.category,
        url: redact_subscription_tokens(&target.url),
        passed,
        total,
        ok: passed > 0,
        http_status,
        http_outcome,
        issue,
        median_ttfb_ms,
        samples,
    }
}

/// Execute `sbc check [URL...] [--preset ...] [--all] [--samples N] [--json]`.
pub async fn cmd_check(
    storage: &ClientStorage,
    args: &CheckArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let targets = if !args.urls.is_empty() {
        if args.urls.len() > MAX_CHECK_TARGETS {
            return Err(format!(
                "too many URLs ({}); maximum is {MAX_CHECK_TARGETS}",
                args.urls.len()
            )
            .into());
        }
        let mut parsed = Vec::with_capacity(args.urls.len());
        for raw in &args.urls {
            parsed.push(parse_check_target(raw).map_err(|_| {
                format!(
                    "invalid HTTPS diagnostic target: {:?}",
                    redact_subscription_tokens(raw)
                )
            })?);
        }
        parsed
    } else if args.all {
        CheckPreset::All.targets()
    } else {
        CheckPreset::parse(&args.preset)?.targets()
    };

    let results = run_check_matrix(storage, targets, args.samples).await?;
    let passed_targets = results.iter().filter(|r| r.ok).count();

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "samples": args.samples,
            "passed_targets": passed_targets,
            "total_targets": results.len(),
            "results": results,
        }))?;
        return if passed_targets > 0 {
            Ok(())
        } else {
            Err(CliError::SilentFailure)
        };
    }

    let ui = ui_for(storage);
    println!(
        "{}",
        ui.header(&format!(
            "Connectivity check ({passed_targets}/{} reachable)",
            results.len()
        ))
    );
    let rows: Vec<Vec<String>> = results
        .iter()
        .map(|r| {
            let status = if r.ok {
                format!(
                    "{} {}",
                    ui.glyphs.ok,
                    r.http_status
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "ok".to_string())
                )
            } else {
                let why = if !r.issue.is_empty() {
                    r.issue.as_str()
                } else {
                    r.http_outcome.as_str()
                };
                format!("{} {why}", ui.glyphs.err)
            };
            let ttfb = r
                .median_ttfb_ms
                .map(|m| format!("{m:.0} ms"))
                .unwrap_or_else(|| "-".to_string());
            vec![r.id.clone(), r.category.clone(), status, ttfb]
        })
        .collect();
    println!(
        "{}",
        ui.table(&["Target", "Group", "Status", "TTFB"], &rows)
    );
    if passed_targets > 0 {
        Ok(())
    } else {
        Err(CliError::SilentFailure)
    }
}

/// Run bounded single-stream download throughput measurement (shared by CLI and TUI).
pub async fn run_speed_test(
    storage: &ClientStorage,
    size_mb: u64,
) -> Result<DiagnosticSample, String> {
    let cfg = storage.load_config()?;
    let creds = storage
        .load_credentials()?
        .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
    let state = storage.load_state().unwrap_or_default();
    let req = build_diagnostic_requester(storage.layout(), &cfg, &creds, &state).await?;
    let sites = DiagnosticSites::default();
    measure_download_speed(&req, &sites, size_mb).await
}

/// Execute `sbc speed [--size 20MB] [--json]`.
pub async fn cmd_speed(
    storage: &ClientStorage,
    args: &SpeedArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let size_mb = parse_speed_size_mb(&args.size)?;
    let sample = run_speed_test(storage, size_mb).await?;
    let ok = sample.passed(true);

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "requested_mb": size_mb,
            "ok": ok,
            "sample": sample,
        }))?;
        return if ok {
            Ok(())
        } else {
            Err(CliError::SilentFailure)
        };
    }

    let ui = ui_for(storage);
    println!("{}", ui.header(&format!("Download speed ({size_mb} MB)")));
    if ok {
        let mbps = sample
            .mbit_per_second
            .map(|v| format!("{v:.2} Mbps"))
            .unwrap_or_else(|| "-".to_string());
        let ttfb = sample
            .first_response_ms
            .map(|v| format!("{v:.0} ms"))
            .unwrap_or_else(|| "-".to_string());
        let elapsed = sample
            .transfer_ms
            .map(|v| format!("{:.2} s", v / 1000.0))
            .unwrap_or_else(|| "-".to_string());
        println!("{}", ui.kv("Throughput", &mbps, 12));
        println!(
            "{}",
            ui.kv("Downloaded", &format_bytes(sample.payload_bytes), 12)
        );
        println!("{}", ui.kv("TTFB", &ttfb, 12));
        println!("{}", ui.kv("Duration", &elapsed, 12));
        if !sample.stop_reason.is_empty() {
            println!("{}", ui.kv("Completed", &sample.stop_reason, 12));
        }
        Ok(())
    } else {
        let why = if !sample.issue.is_empty() {
            sample.issue.as_str()
        } else {
            sample.http_outcome.as_str()
        };
        println!("{}", ui.err(&format!("Speed test failed: {why}")));
        Err(CliError::SilentFailure)
    }
}

/// Result of refreshing subscription metadata and rule snapshots (no stdout output).
#[derive(Debug, Clone, Serialize)]
pub struct RefreshSummary {
    pub updated: bool,
    pub updated_rules: usize,
    pub tun_reapply_needed: bool,
    pub last_refresh_at: Option<String>,
}

/// Hold the configuration lock through the last authenticated probe so a
/// concurrent stop cannot release the API port under us.
struct PendingRestart<'a> {
    _lock: &'a FileLock,
    service: PlatformService,
    api: Option<ClashClient>,
}

fn restart_probe(cfg: &ClientConfig, creds: &CredentialsStore) -> Result<ClashClient, String> {
    if creds.clash_api_port == 0
        || creds.clash_api_port == cfg.listen_port
        || creds.clash_api_secret.expose_secret().is_empty()
    {
        return Err("missing or invalid Clash API credentials; run `sbc install` again before updating the running proxy".into());
    }
    Ok(ClashClient::new(
        creds.clash_api_port,
        creds.clash_api_secret.clone(),
    ))
}

/// Validate the service and its probe before committing files or advancing
/// the ETag. A registered but idle job can still start at login during commit.
fn prepare_restart<'a>(
    storage: &ClientStorage,
    lock: &'a FileLock,
    cfg: &ClientConfig,
    needed: bool,
) -> Result<Option<PendingRestart<'a>>, String> {
    debug_assert_eq!(lock.path(), storage.layout().lock_file());
    if !needed {
        return Ok(None);
    }
    let service = PlatformService::detect(storage.layout())?;
    match service.active_checked() {
        Ok(false) | Err(_) if service.foreground_only() => return Ok(None),
        Err(err) => return Err(err),
        Ok(_) => {}
    }
    let api = if cfg.capture_mode == CaptureMode::Proxy {
        let creds = storage.load_credentials()?.ok_or("missing credentials")?;
        Some(restart_probe(cfg, &creds)?)
    } else {
        None
    };
    Ok(Some(PendingRestart {
        _lock: lock,
        service,
        api,
    }))
}

async fn finish_restart(pending: Option<PendingRestart<'_>>) -> Result<bool, String> {
    let Some(pending) = pending else {
        return Ok(false);
    };
    // A login-triggered supervisor takes supervisor.lock, not the config
    // lock. It may have loaded the old files since the preflight check.
    if !pending.service.active_checked()? {
        return Ok(false);
    }
    pending.service.restart()?;
    // Scheduler acceptance alone does not mean the replacement works. Do not
    // wait for scope writes: the supervisor needs the config lock for those.
    if let Some(api) = pending.api {
        api.wait_ready(Duration::from_secs(20))
            .await
            .map_err(|err| {
                format!(
                    "sing-box did not become ready after restart: {err}; check `sbc logs -n 30`"
                )
            })?;
    }
    Ok(true)
}

/// Core subscription refresh routine shared by CLI, TUI, and supervisor.
///
/// Stages & verifies all required rule sets and synthesizes the candidate runtime config
/// BEFORE committing files or advancing `state.etag`.
pub async fn perform_refresh(
    storage: &ClientStorage,
    restart_service: bool,
) -> Result<RefreshSummary, String> {
    let lock = acquire_config_lock(storage).await?;
    perform_refresh_locked(storage, &lock, restart_service).await
}

async fn perform_refresh_locked(
    storage: &ClientStorage,
    lock: &FileLock,
    restart_service: bool,
) -> Result<RefreshSummary, String> {
    let layout = storage.layout();
    let mut cfg = storage.load_config()?;
    let creds = storage
        .load_credentials()?
        .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
    let mut state = storage.load_state()?;
    let link = SubscriptionLink::parse(creds.subscription_link.expose_secret())?;

    let portal = PortalClient::default();
    let local_version = build_version().to_string();
    let keys = trusted_public_keys();
    let fetch = portal
        .fetch_envelope_and_manifest(&link, state.etag.as_deref(), &local_version, &keys, false)
        .await?;
    let usage_opt = portal.fetch_usage(&link).await.ok().flatten();
    if let Some(usage) = usage_opt {
        state.usage = Some(usage);
    }

    let mut updated_envelope = false;
    let mut updated_rules = 0usize;

    match fetch {
        EnvelopeAndManifestFetch::NotModified => {
            state.last_refresh_at = Some(now_utc_rfc3339());
            storage.save_state(&state)?;
        }
        EnvelopeAndManifestFetch::Updated {
            envelope,
            etag,
            manifest,
        } => {
            updated_envelope = true;
            // Verify manifest & stage every required rule set BEFORE modifying local files or ETag.
            let staged_rules = if let Some(manifest) = manifest {
                stage_rule_sets_from_manifest(
                    &portal,
                    &link,
                    &manifest,
                    &envelope,
                    &layout.rules_dir(),
                )
                .await?
            } else {
                Vec::new()
            };

            let mut candidate_cfg = cfg.clone();
            let mut cfg_changed = false;
            if let Some(saved_proto) = candidate_cfg.active_protocol
                && let Some(node) = envelope.primary_node()
                && !node.protocols.enabled_protocols().contains(&saved_proto)
            {
                candidate_cfg.active_protocol = Some(envelope.routing.default_protocol);
                cfg_changed = true;
            }

            let mut candidate_state = state.clone();
            candidate_state.envelope = Some(*envelope);
            candidate_state.etag = etag;
            candidate_state.last_refresh_at = Some(now_utc_rfc3339());
            if let Some(tun) = candidate_state.active_tun.as_mut() {
                tun.tun_update_available = true;
            }

            // Synthesize & validate candidate config BEFORE committing rules or ETag.
            let rendered = storage.synthesize_config(
                Layout::current_os(),
                &candidate_cfg,
                &creds,
                &candidate_state,
                false,
                None,
            )?;

            let pending = prepare_restart(
                storage,
                lock,
                &candidate_cfg,
                restart_service && candidate_cfg.capture_mode == CaptureMode::Proxy,
            )?;
            updated_rules = commit_staged_rule_sets(&layout.rules_dir(), &staged_rules)?;
            storage.write_runtime_config(&rendered)?;
            if cfg_changed {
                storage.save_config(&candidate_cfg)?;
                cfg = candidate_cfg;
            }
            storage.save_state(&candidate_state)?;
            state = candidate_state;

            finish_restart(pending).await?;
        }
    }

    Ok(RefreshSummary {
        updated: updated_envelope,
        updated_rules,
        tun_reapply_needed: cfg.capture_mode == CaptureMode::Tun && updated_envelope,
        last_refresh_at: state.last_refresh_at,
    })
}

/// Execute `sbc refresh [--json]`.
pub async fn cmd_refresh(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let summary = perform_refresh(storage, true).await?;

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "updated": summary.updated,
            "updated_rules": summary.updated_rules,
            "tun_reapply_needed": summary.tun_reapply_needed,
            "last_refresh_at": summary.last_refresh_at,
        }))?;
        return Ok(());
    }

    let ui = ui_for(storage);
    if summary.updated {
        println!(
            "{}",
            ui.ok(&format!(
                "Subscription refreshed ({} rule snapshots updated)",
                summary.updated_rules
            ))
        );
        if summary.tun_reapply_needed {
            println!(
                "{}",
                ui.warn("Run `sbc mode tun` to apply updated rules/config to Linux TUN")
            );
        }
    } else {
        println!("{}", ui.ok("Subscription is already up to date"));
    }
    Ok(())
}

/// Result of verified binary/rule upgrade (no stdout output).
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeSummary {
    pub upgraded: bool,
    pub sbc_updated: bool,
    pub sing_box_updated: bool,
    pub rules_updated: usize,
    pub sbc_version: String,
    pub sing_box_version: String,
    pub tun_reapply_needed: bool,
}

/// Core all-or-nothing verified upgrade routine shared by CLI, TUI, and supervisor.
///
/// Downloads and verifies ALL needed binaries and rule sets in memory FIRST before
/// replacing any live files or updating installed version metadata.
pub async fn perform_upgrade(
    storage: &ClientStorage,
    restart_service: bool,
) -> Result<UpgradeSummary, String> {
    let lock = acquire_config_lock(storage).await?;
    perform_upgrade_locked(storage, &lock, restart_service).await
}

async fn perform_upgrade_locked(
    storage: &ClientStorage,
    lock: &FileLock,
    restart_service: bool,
) -> Result<UpgradeSummary, String> {
    let layout = storage.layout();
    let cfg = storage.load_config()?;
    let creds = storage
        .load_credentials()?
        .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
    let mut state = storage.load_state()?;
    let link = SubscriptionLink::parse(creds.subscription_link.expose_secret())?;

    let platform_tag = current_platform_tag();
    if platform_tag == "unsupported" {
        return Err("unsupported platform for sbc upgrade".to_string());
    }

    let portal = PortalClient::default();
    let keys = trusted_public_keys();
    let manifest = portal.fetch_verified_manifest(&link, &keys).await?;

    let sbc_changed = state.installed_sbc_version.as_deref() != Some(manifest.sbc_version.as_str())
        || !layout.sbc_binary().is_file();
    let sb_changed = state.installed_sing_box_version.as_deref()
        != Some(manifest.sing_box_version.as_str())
        || !layout.sing_box_binary().is_file();

    // 1. Download & SHA-256 verify EVERY required payload before touching disk.
    let staged_sb = if sb_changed {
        Some(download_sing_box_from_manifest(&portal, &link, &manifest, platform_tag).await?)
    } else {
        None
    };
    let staged_sbc = if sbc_changed {
        Some(download_sbc_from_manifest(&portal, &link, &manifest, platform_tag).await?)
    } else {
        None
    };
    let staged_rules = if let Some(ref env) = state.envelope {
        stage_rule_sets_from_manifest(&portal, &link, &manifest, env, &layout.rules_dir()).await?
    } else {
        Vec::new()
    };

    // 2. Prepare candidate state & synthesize config before committing any file.
    let mut candidate_state = state.clone();
    if sb_changed {
        candidate_state.installed_sing_box_version = Some(manifest.sing_box_version.clone());
    }
    if sbc_changed {
        candidate_state.installed_sbc_version = Some(manifest.sbc_version.clone());
    }
    candidate_state.pending_upgrade = None;

    let rendered = if candidate_state.envelope.is_some() {
        Some(storage.synthesize_config(
            Layout::current_os(),
            &cfg,
            &creds,
            &candidate_state,
            false,
            None,
        )?)
    } else {
        None
    };

    // 2b. Validate candidate `sing-box` binary + staged rule-sets + config via `sing-box check`
    //     BEFORE committing ANY live file to disk.
    let has_rule_updates = staged_rules.iter().any(|r| r.bytes.is_some());
    if let Some(ref cfg_out) = rendered
        && (staged_sb.is_some() || has_rule_updates)
    {
        let cfg_json = cfg_out.to_json_pretty().map_err(|e| e.to_string())?;
        validate_staged_upgrade(layout, staged_sb.as_ref(), &staged_rules, &cfg_json)?;
    }

    let any_changed = sbc_changed || sb_changed || has_rule_updates;
    let pending = prepare_restart(
        storage,
        lock,
        &cfg,
        restart_service && any_changed && cfg.capture_mode == CaptureMode::Proxy,
    )?;
    // 3. Commit verified files atomically.
    if let Some((sb_bytes, is_zip)) = staged_sb {
        commit_sing_box_archive(&sb_bytes, is_zip, &layout.bin_dir())?;
    }
    let rules_updated = if state.envelope.is_some() {
        commit_staged_rule_sets(&layout.rules_dir(), &staged_rules)?
    } else {
        0
    };
    if let Some(sbc_bytes) = staged_sbc {
        commit_sbc_binary(&sbc_bytes, &layout.sbc_binary())?;
    }

    if any_changed && let Some(tun) = candidate_state.active_tun.as_mut() {
        tun.tun_update_available = true;
    }
    if any_changed && let Some(ref cfg_out) = rendered {
        storage.write_runtime_config(cfg_out)?;
    }
    state = candidate_state;
    storage.save_state(&state)?;

    finish_restart(pending).await?;

    Ok(UpgradeSummary {
        upgraded: any_changed,
        sbc_updated: sbc_changed,
        sing_box_updated: sb_changed,
        rules_updated,
        sbc_version: manifest.sbc_version,
        sing_box_version: manifest.sing_box_version,
        tun_reapply_needed: cfg.capture_mode == CaptureMode::Tun && any_changed,
    })
}

/// Validate a staged `sing-box` binary + staged rule-sets + synthesized config inside an
/// isolated temporary directory via `sing-box check -D <tmp> -c <tmp/config.json>` BEFORE
/// committing any file to the live installation.
pub(crate) fn validate_staged_upgrade(
    layout: &Layout,
    staged_sb: Option<&(Vec<u8>, bool)>,
    staged_rules: &[crate::install_ops::StagedRuleSet],
    cfg_json: &str,
) -> Result<(), String> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Stage inside `layout.data` (same executable filesystem as `bin/sing-box`) so hardened
    // hosts mounting `/tmp` with `noexec` can still execute the candidate binary.
    let tmp_root = layout
        .data
        .join(format!(".upgrade-check-{}-{nonce}", std::process::id()));
    ensure_private_dir(&tmp_root)?;
    struct DirGuard(std::path::PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = DirGuard(tmp_root.clone());

    let tmp_rules = tmp_root.join("rules");
    ensure_private_dir(&tmp_rules)?;
    if let Ok(entries) = std::fs::read_dir(layout.rules_dir()) {
        for entry in entries.flatten() {
            let src = entry.path();
            if src.is_file()
                && src.extension().and_then(|e| e.to_str()) == Some("srs")
                && let Some(name) = src.file_name()
            {
                std::fs::copy(&src, tmp_rules.join(name))
                    .map_err(|err| format!("stage existing rule {}: {err}", src.display()))?;
            }
        }
    }
    for rule in staged_rules {
        if let Some(ref bytes) = rule.bytes {
            write_file_atomic(&tmp_rules.join(&rule.leaf), bytes, 0o600)?;
        }
    }

    let tmp_cfg = tmp_root.join("config.json");
    write_file_atomic(&tmp_cfg, cfg_json.as_bytes(), 0o600)?;

    let check_bin = if let Some((sb_bytes, is_zip)) = staged_sb {
        let tmp_bin_dir = tmp_root.join("bin");
        ensure_private_dir(&tmp_bin_dir)?;
        extract_sing_box_archive(sb_bytes, *is_zip, &tmp_bin_dir)?
    } else {
        layout.sing_box_binary()
    };

    let mut check = std::process::Command::new(&check_bin);
    // Match the supervisor's search path, including libraries packaged alongside sing-box.
    #[cfg(target_os = "linux")]
    check.env("LD_LIBRARY_PATH", check_bin.parent().unwrap_or(&tmp_root));
    #[cfg(target_os = "macos")]
    check.env("DYLD_LIBRARY_PATH", check_bin.parent().unwrap_or(&tmp_root));
    let status = check
        .args(["check", "-D"])
        .arg(&tmp_root)
        .arg("-c")
        .arg(&tmp_cfg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|err| format!("run candidate sing-box check: {err}"))?;
    if !status.success() {
        return Err(
            "candidate sing-box check failed; keeping current installation unchanged".to_string(),
        );
    }
    Ok(())
}

/// Execute `sbc upgrade [--json]`.
pub async fn cmd_upgrade(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let summary = perform_upgrade(storage, true).await?;

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "upgraded": summary.upgraded,
            "sbc_updated": summary.sbc_updated,
            "sing_box_updated": summary.sing_box_updated,
            "rules_updated": summary.rules_updated,
            "sbc_version": summary.sbc_version,
            "sing_box_version": summary.sing_box_version,
            "tun_reapply_needed": summary.tun_reapply_needed,
        }))?;
        return Ok(());
    }

    let ui = ui_for(storage);
    if summary.upgraded {
        println!(
            "{}",
            ui.ok(&format!(
                "Upgraded to sbc {} / sing-box {} ({} rules updated)",
                summary.sbc_version, summary.sing_box_version, summary.rules_updated
            ))
        );
        if summary.tun_reapply_needed {
            println!(
                "{}",
                ui.warn("Run `sbc mode tun` to apply the upgraded sing-box binary to Linux TUN")
            );
        }
    } else {
        println!(
            "{}",
            ui.ok(&format!(
                "Already up to date (sbc {} / sing-box {})",
                summary.sbc_version, summary.sing_box_version
            ))
        );
    }
    Ok(())
}

/// Execute `sbc scope desktop ...`.
pub async fn cmd_scope(
    storage: &ClientStorage,
    action: &ScopeCommand,
    json_out: bool,
) -> Result<(), CliError> {
    match action {
        ScopeCommand::Desktop { state: None } => {
            let cfg = storage.load_config()?;
            let live = PlatformDesktop::detect()
                .and_then(|d| d.state(cfg.listen_port).ok())
                .map(|s| s.as_str().to_string())
                .unwrap_or_else(|| "unavailable".to_string());
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "scope": "desktop",
                    "saved": cfg.proxy_scopes.desktop,
                    "live": live,
                }))?;
                return Ok(());
            }
            let ui = ui_for(storage);
            println!("{}", ui.header("Desktop proxy scope"));
            println!(
                "{}",
                ui.kv(
                    "Saved",
                    if cfg.proxy_scopes.desktop {
                        "on"
                    } else {
                        "off"
                    },
                    10
                )
            );
            println!("{}", ui.kv("Live", &live, 10));
            Ok(())
        }
        ScopeCommand::Desktop {
            state: Some(on_off),
        } => {
            let ctl = build_controller(storage)?;
            let outcome = ctl.set_desktop_scope(on_off.as_bool())?;
            let note = match outcome {
                ScopeToggleOutcome::AppliedNow => "applied",
                ScopeToggleOutcome::DeferredWhileTunActive => "saved (deferred while TUN active)",
                ScopeToggleOutcome::SavedWhileOff => "saved (will apply on `sbc on`)",
            };
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "scope": "desktop",
                    "enabled": on_off.as_bool(),
                    "outcome": note,
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!(
                    "Desktop scope {} ({note})",
                    if on_off.as_bool() {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ))
            );
            Ok(())
        }
    }
}

/// Execute `sbc config <port|brutal|auth|schedule|theme|link> ...`.
pub async fn cmd_config(
    storage: &ClientStorage,
    action: &ConfigCommand,
    json_out: bool,
) -> Result<(), CliError> {
    match action {
        ConfigCommand::Port { port: None } => {
            let cfg = storage.load_config()?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "listen_port": cfg.listen_port,
                }))?;
                return Ok(());
            }
            println!("{}", cfg.listen_port);
            Ok(())
        }
        ConfigCommand::Port {
            port: Some(request),
        } => {
            let requested = match request {
                PortArg::Auto => None,
                PortArg::Number(port) => Some(*port),
            };
            let (port, reloaded) = build_controller(storage)?.set_proxy_port(requested)?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "listen_port": port,
                    "reloaded": reloaded,
                }))?;
            } else {
                println!(
                    "{}",
                    ui_for(storage).ok(&format!("Local listen port set to {port}"))
                );
            }
            Ok(())
        }
        ConfigCommand::Brutal(args) => cmd_config_brutal(storage, args, json_out).await,
        ConfigCommand::Auth { mode: None } => {
            let cfg = storage.load_config()?;
            let shared = is_shared_host();
            let effective = should_enable_local_auth(cfg.auth_mode, shared);
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "auth_mode": auth_mode_str(cfg.auth_mode),
                    "shared_host": shared,
                    "effective_enabled": effective,
                }))?;
                return Ok(());
            }
            let ui = ui_for(storage);
            println!("{}", ui.kv("Policy", auth_mode_str(cfg.auth_mode), 12));
            println!(
                "{}",
                ui.kv("Effective", if effective { "on" } else { "off" }, 12)
            );
            Ok(())
        }
        ConfigCommand::Auth {
            mode: Some(mode_arg),
        } => {
            let next_mode: AuthMode = (*mode_arg).into();
            let shared = is_shared_host();
            let will_enable = should_enable_local_auth(next_mode, shared);
            let (prev_mode, was_proxy) = {
                let _lock = FileLock::acquire(&storage.layout().lock_file())?;
                let mut cfg = storage.load_config()?;
                let prev = cfg.auth_mode;
                if will_enable && cfg.proxy_scopes.desktop {
                    return Err(
                        "disable desktop scope (`sbc scope desktop off`) before enabling local proxy authentication"
                            .into(),
                    );
                }
                if let Some(mut creds) = storage.load_credentials()?
                    && will_enable
                    && creds.local_proxy_auth.is_none()
                {
                    creds.local_proxy_auth = Some(StoredProxyAuth {
                        username: DEFAULT_LOCAL_PROXY_USERNAME.to_string(),
                        password: random_hex_secret(16)?,
                    });
                    storage.save_credentials(&creds)?;
                }
                cfg.auth_mode = next_mode;
                storage.save_config(&cfg)?;
                (prev, cfg.capture_mode == CaptureMode::Proxy)
            };
            if was_proxy {
                let ctl = build_controller(storage)?;
                if let Err(err) = ctl.enable_proxy() {
                    if let Ok(_lock) = FileLock::acquire(&storage.layout().lock_file())
                        && let Ok(mut cfg) = storage.load_config()
                    {
                        cfg.auth_mode = prev_mode;
                        let _ = storage.save_config(&cfg);
                    }
                    let _ = ctl.enable_proxy();
                    return Err(err.into());
                }
            }
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "auth_mode": auth_mode_str(next_mode),
                    "effective_enabled": will_enable,
                    "reloaded": was_proxy,
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!(
                    "Local auth policy set to {} (effective: {})",
                    auth_mode_str(next_mode),
                    if will_enable { "on" } else { "off" }
                ))
            );
            Ok(())
        }
        ConfigCommand::Schedule { target } => {
            cmd_config_schedule(storage, target.as_ref(), json_out).await
        }
        ConfigCommand::Theme { choice: None } => {
            let cfg = storage.load_config()?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "theme": theme_setting_str(cfg.theme),
                }))?;
                return Ok(());
            }
            println!("{}", theme_setting_str(cfg.theme));
            Ok(())
        }
        ConfigCommand::Theme { choice: Some(arg) } => {
            let setting: ThemeSetting = (*arg).into();
            let _lock = FileLock::acquire(&storage.layout().lock_file())?;
            let mut cfg = storage.load_config()?;
            cfg.theme = setting;
            storage.save_config(&cfg)?;
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "theme": theme_setting_str(setting),
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!("Theme set to {}", theme_setting_str(setting)))
            );
            Ok(())
        }
        ConfigCommand::Link { action: None } => {
            let creds = storage
                .load_credentials()?
                .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
            let link = SubscriptionLink::parse(creds.subscription_link.expose_secret())?;
            let masked = link.masked();
            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "link": masked,
                }))?;
                return Ok(());
            }
            println!("{masked}");
            Ok(())
        }
        ConfigCommand::Link {
            action: Some(LinkAction::Set),
        } => {
            let raw = read_subscription_link_from_stdin("New subscription link: ")?;
            let link = SubscriptionLink::parse(&raw)?;
            let portal = PortalClient::default();
            let local_version = build_version().to_string();
            let keys = trusted_public_keys();
            let (envelope, etag, manifest) = match portal
                .fetch_envelope_and_manifest(&link, None, &local_version, &keys, false)
                .await?
            {
                EnvelopeAndManifestFetch::Updated {
                    envelope,
                    etag,
                    manifest,
                } => (*envelope, etag, manifest),
                EnvelopeAndManifestFetch::NotModified => {
                    return Err("unexpected 304 Not Modified for new subscription link".into());
                }
            };
            let usage = portal.fetch_usage(&link).await.ok().flatten();
            let staged_rules = if let Some(manifest) = manifest {
                stage_rule_sets_from_manifest(
                    &portal,
                    &link,
                    &manifest,
                    &envelope,
                    &storage.layout().rules_dir(),
                )
                .await?
            } else {
                Vec::new()
            };

            let reloaded = {
                let lock = acquire_config_lock(storage).await?;
                let cfg = storage.load_config()?;
                let mut creds = storage
                    .load_credentials()?
                    .ok_or_else(|| "sbc is not installed; run `sbc install` first".to_string())?;
                let mut state = storage.load_state()?;
                creds.subscription_link = Secret::from(link.base_url());
                state.envelope = Some(envelope);
                state.etag = etag;
                state.usage = usage;
                state.last_refresh_at = Some(now_utc_rfc3339());
                if let Some(tun) = state.active_tun.as_mut() {
                    tun.tun_update_available = true;
                }
                // Synthesize & validate candidate config BEFORE committing rules, credentials, or ETag.
                let rendered = storage.synthesize_config(
                    Layout::current_os(),
                    &cfg,
                    &creds,
                    &state,
                    false,
                    None,
                )?;
                let pending =
                    prepare_restart(storage, &lock, &cfg, cfg.capture_mode == CaptureMode::Proxy)?;
                commit_staged_rule_sets(&storage.layout().rules_dir(), &staged_rules)?;
                storage.write_runtime_config(&rendered)?;
                storage.save_credentials(&creds)?;
                storage.save_state(&state)?;
                finish_restart(pending).await?
            };

            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "link": link.masked(),
                    "reloaded": reloaded,
                }))?;
                return Ok(());
            }
            println!(
                "{}",
                ui_for(storage).ok(&format!("Subscription link updated ({})", link.masked()))
            );
            Ok(())
        }
    }
}

async fn cmd_config_brutal(
    storage: &ClientStorage,
    args: &BrutalArgs,
    json_out: bool,
) -> Result<(), CliError> {
    let want_off = args.off
        || args
            .state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("off"));
    if let Some(ref raw) = args.state
        && !raw.eq_ignore_ascii_case("off")
    {
        return Err(format!("unexpected argument {raw:?}; use `--up N --down N` or `off`").into());
    }

    if !want_off && args.up.is_none() && args.down.is_none() {
        let cfg = storage.load_config()?;
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "brutal_override": cfg.brutal_override,
            }))?;
            return Ok(());
        }
        let ui = ui_for(storage);
        match cfg.brutal_override {
            Some(b) => println!(
                "{}",
                ui.kv(
                    "Brutal",
                    &format!("up={} Mbps, down={} Mbps", b.up_mbps, b.down_mbps),
                    10
                )
            ),
            None => println!("{}", ui.kv("Brutal", "subscription default", 10)),
        }
        return Ok(());
    }

    let next_override = if want_off {
        None
    } else {
        let (Some(up), Some(down)) = (args.up, args.down) else {
            return Err("provide both `--up <Mbps>` and `--down <Mbps>`, or `off`".into());
        };
        let (up_mbps, down_mbps) = validate_brutal_pair(up, down)?;
        Some(BrutalOverride { up_mbps, down_mbps })
    };

    let reloaded = {
        let lock = acquire_config_lock(storage).await?;
        let mut cfg = storage.load_config()?;
        cfg.brutal_override = next_override;
        let pending =
            prepare_restart(storage, &lock, &cfg, cfg.capture_mode == CaptureMode::Proxy)?;
        if let Some(creds) = storage.load_credentials()? {
            let mut state = storage.load_state()?;
            if state.envelope.is_some() {
                let rendered = storage.synthesize_config(
                    Layout::current_os(),
                    &cfg,
                    &creds,
                    &state,
                    false,
                    None,
                )?;
                storage.write_runtime_config(&rendered)?;
            }
            if cfg.capture_mode == CaptureMode::Tun
                && let Some(tun) = state.active_tun.as_mut()
            {
                tun.tun_update_available = true;
                storage.save_state(&state)?;
            }
        }
        storage.save_config(&cfg)?;
        finish_restart(pending).await?
    };

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "brutal_override": next_override,
            "reloaded": reloaded,
        }))?;
        return Ok(());
    }
    let ui = ui_for(storage);
    match next_override {
        Some(b) => println!(
            "{}",
            ui.ok(&format!(
                "Hysteria2 Brutal override set to up={} Mbps, down={} Mbps",
                b.up_mbps, b.down_mbps
            ))
        ),
        None => println!("{}", ui.ok("Hysteria2 Brutal override cleared")),
    }
    Ok(())
}

async fn cmd_config_schedule(
    storage: &ClientStorage,
    target: Option<&ScheduleCommand>,
    json_out: bool,
) -> Result<(), CliError> {
    let Some(cmd) = target else {
        let cfg = storage.load_config()?;
        if json_out {
            print_json(&json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "schedules": cfg.schedules,
            }))?;
            return Ok(());
        }
        let ui = ui_for(storage);
        println!("{}", ui.header("Maintenance schedules"));
        println!(
            "{}",
            ui.kv(
                "Refresh",
                &format!(
                    "{} (every {})",
                    if cfg.schedules.refresh_enabled {
                        "on"
                    } else {
                        "off"
                    },
                    format_duration_secs(cfg.schedules.refresh_interval_secs)
                ),
                10
            )
        );
        println!(
            "{}",
            ui.kv(
                "Upgrade",
                &format!(
                    "{} (every {})",
                    upgrade_mode_str(cfg.schedules.upgrade_mode),
                    format_duration_secs(cfg.schedules.upgrade_interval_secs)
                ),
                10
            )
        );
        return Ok(());
    };

    let schedules = {
        let lock = acquire_config_lock(storage).await?;
        let mut cfg = storage.load_config()?;
        match cmd {
            ScheduleCommand::Refresh { state, interval } => {
                if let Some(st) = state {
                    cfg.schedules.refresh_enabled = st.as_bool();
                }
                if let Some(raw) = interval {
                    cfg.schedules.refresh_interval_secs = parse_duration_secs(raw)?;
                }
            }
            ScheduleCommand::Upgrade { mode, interval } => {
                if let Some(m) = mode {
                    cfg.schedules.upgrade_mode = UpgradeMode::from(*m);
                }
                if let Some(raw) = interval {
                    cfg.schedules.upgrade_interval_secs = parse_duration_secs(raw)?;
                }
            }
        }
        let pending = prepare_restart(storage, &lock, &cfg, cfg.capture_mode != CaptureMode::Off)?;
        storage.save_config(&cfg)?;
        finish_restart(pending).await?;
        cfg.schedules
    };

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "schedules": schedules,
        }))?;
        return Ok(());
    }
    println!("{}", ui_for(storage).ok("Maintenance schedule updated"));
    Ok(())
}

/// Supervisor maintenance runner sharing the exact verified refresh/upgrade pipeline with CLI.
struct CliMaintenanceRunner {
    storage: ClientStorage,
    reload: Arc<Notify>,
}

impl MaintenanceRunner for CliMaintenanceRunner {
    fn run_refresh(&self) -> Result<(), String> {
        let Some(lock) = FileLock::try_acquire(&self.storage.layout().lock_file())? else {
            return Ok(());
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("build maintenance runtime: {err}"))?;
        let summary = rt.block_on(perform_refresh_locked(&self.storage, &lock, false))?;
        if summary.updated && !summary.tun_reapply_needed {
            self.reload.notify_one();
        }
        Ok(())
    }

    fn run_upgrade_check(&self) -> Result<(), String> {
        let checker = PortalMaintenanceRunner::new(self.storage.clone(), build_version());
        checker.run_upgrade_check()
    }
}

/// Execute `sbc run` thin user-space supervisor.
pub async fn cmd_run(storage: &ClientStorage) -> Result<(), CliError> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = tx.send(true);
    });

    let reload = Arc::new(Notify::new());
    let opts = SupervisorOptions {
        maintenance: Arc::new(CliMaintenanceRunner {
            storage: storage.clone(),
            reload: Arc::clone(&reload),
        }),
        reload: Some(reload),
        ..SupervisorOptions::default()
    };
    // Login starts have no parent `sbc on` to apply saved scopes. Poll the
    // supervisor first so it owns its lock before probing, and cancel the
    // probe immediately if this supervisor exits or loses the startup race.
    let mut supervisor = std::pin::pin!(run_supervisor(storage, opts, rx));
    tokio::select! {
        biased;
        result = &mut supervisor => result?,
        result = reconcile_ready_service(storage, None) => {
            if let Err(err) = result {
                sbc_core::supervisor::RotatingLog::for_layout(storage.layout())
                    .write_event(&format!("restoring proxy scopes failed: {err}"));
            }
            supervisor.await?;
        }
    }
    Ok(())
}

async fn reconcile_ready_service(
    storage: &ClientStorage,
    lock: Option<&FileLock>,
) -> Result<(), String> {
    let cfg = storage.load_config()?;
    if cfg.capture_mode != CaptureMode::Proxy
        || !PlatformService::detect(storage.layout())?.is_active()
    {
        return Ok(());
    }
    let creds = storage.load_credentials()?.ok_or("missing credentials")?;
    let api =
        clash_client_for_state(&cfg, &creds, &storage.load_state()?).ok_or("missing Clash API")?;
    let ctl = build_controller(storage)?;
    loop {
        api.wait_ready(Duration::from_secs(20))
            .await
            .map_err(|err| err.to_string())?;
        if let Some(lock) = lock {
            return ctl.reconcile_service_scopes_locked(lock, cfg.listen_port);
        }
        if ctl.reconcile_service_scopes(cfg.listen_port)? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        match term.as_mut() {
            Some(sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            None => {
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Execute `sbc service <start|stop|restart>`.
pub async fn cmd_service(
    storage: &ClientStorage,
    action: ServiceAction,
    json_out: bool,
) -> Result<(), CliError> {
    let svc = PlatformService::detect(storage.layout())?;
    // Serialize mode selection and start with prepare_restart + config commit.
    // This includes the TUN timer: it reads the schedule only at startup.
    let lock = acquire_config_lock(storage).await?;
    let label = match action {
        ServiceAction::Start if svc.active_checked()? => {
            reconcile_ready_service(storage, Some(&lock)).await?;
            "started"
        }
        ServiceAction::Start | ServiceAction::Restart
            if storage.load_config()?.capture_mode == CaptureMode::Proxy =>
        {
            // A stopped session may have changed its port. Activate its saved
            // scopes only after the proxy has passed readiness on restart.
            build_controller(storage)?.enable_proxy_locked(&lock)?;
            if matches!(action, ServiceAction::Start) {
                "started"
            } else {
                "restarted"
            }
        }
        ServiceAction::Start => {
            svc.start()?;
            "started"
        }
        ServiceAction::Stop => {
            svc.stop()?;
            "stopped"
        }
        ServiceAction::Restart => {
            svc.restart()?;
            "restarted"
        }
    };
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "service": label,
            "active": svc.is_active(),
        }))?;
        return Ok(());
    }
    println!("{}", ui_for(storage).ok(&format!("User service {label}")));
    Ok(())
}

/// Execute hidden root helper `sbc _tun-apply` (strictly Linux-only).
#[cfg(target_os = "linux")]
pub fn cmd_internal_tun_apply(args: &InternalTunApplyArgs) -> Result<(), String> {
    use sbc_core::paths::current_euid;
    use sbc_core::scopes::RealCommandRunner;
    use sbc_core::tun::{
        LinuxTunPaths, RealServiceIdentityOps, RootApplyOptions, TunOwner, apply_root_tun,
        default_linux_tun_verifier, run_unprivileged_sing_box_check,
    };

    validate_linux_staged_path(&args.config, false)?;
    validate_linux_staged_path(&args.bin_dir, true)?;
    validate_linux_staged_path(&args.rules_dir, true)?;

    let euid = current_euid();
    let sudo_uid: u32 = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            "SUDO_UID is missing; invoke Linux TUN apply via `sbc mode tun`".to_string()
        })?;
    let sudo_user = std::env::var("SUDO_USER")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| {
            "SUDO_USER is missing; invoke Linux TUN apply via `sbc mode tun`".to_string()
        })?;

    apply_root_tun(RootApplyOptions {
        paths: LinuxTunPaths::default(),
        staged_config: args.config.clone(),
        staged_bin_dir: args.bin_dir.clone(),
        staged_rules_dir: args.rules_dir.clone(),
        owner: TunOwner {
            uid: sudo_uid,
            user: sudo_user,
        },
        euid,
        runner: Arc::new(RealCommandRunner),
        identity: Arc::new(RealServiceIdentityOps),
        checker: Arc::new(run_unprivileged_sing_box_check),
        verify: Arc::new(default_linux_tun_verifier),
    })
}

/// Reject relative paths, `..` traversal, and ancestor symlinks before passing paths to root TUN apply.
#[cfg(target_os = "linux")]
fn validate_linux_staged_path(path: &std::path::Path, expect_dir: bool) -> Result<(), String> {
    use std::path::{Component, PathBuf};
    if !path.is_absolute() {
        return Err(format!(
            "staged TUN path must be absolute: {}",
            path.display()
        ));
    }
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "staged TUN path must not contain `..`: {}",
                path.display()
            ));
        }
        prefix.push(comp);
        if prefix.as_os_str() == "/" {
            continue;
        }
        let meta = fs::symlink_metadata(&prefix)
            .map_err(|err| format!("stat staged path {}: {err}", prefix.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "staged TUN path must not traverse symlink {}",
                prefix.display()
            ));
        }
    }
    let final_meta = fs::symlink_metadata(path)
        .map_err(|err| format!("stat staged path {}: {err}", path.display()))?;
    if expect_dir && !final_meta.is_dir() {
        return Err(format!(
            "staged TUN directory is not a directory: {}",
            path.display()
        ));
    }
    if !expect_dir && !final_meta.is_file() {
        return Err(format!(
            "staged TUN config is not a regular file: {}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn cmd_internal_tun_apply(_args: &InternalTunApplyArgs) -> Result<(), String> {
    Err("Linux TUN helper is supported only on Linux".to_string())
}

/// Execute hidden root helper `sbc _tun-off` (strictly Linux-only).
#[cfg(target_os = "linux")]
pub fn cmd_internal_tun_off() -> Result<(), String> {
    use sbc_core::paths::current_euid;
    use sbc_core::scopes::RealCommandRunner;
    use sbc_core::tun::{LinuxTunPaths, stop_root_tun};

    stop_root_tun(
        &LinuxTunPaths::default(),
        current_euid(),
        &RealCommandRunner,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn cmd_internal_tun_off() -> Result<(), String> {
    Err("Linux TUN helper is supported only on Linux".to_string())
}

/// Probe latencies concurrently for all protocols offered via Clash API (used by TUI Tab 2).
pub async fn probe_protocol_delays(
    client: &ClashClient,
    protocols: &[String],
) -> Vec<(String, Result<u64, String>)> {
    let mut handles = Vec::with_capacity(protocols.len());
    for proto in protocols {
        let c = client.clone();
        let name = proto.clone();
        handles.push(tokio::spawn(async move {
            let res = c
                .delay(&name, Duration::from_secs(5))
                .await
                .map(|d| d.as_millis() as u64)
                .map_err(|e| e.to_string());
            (name, res)
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(pair) = h.await {
            out.push(pair);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn competing_maintenance_commands_leave_the_lock_owner_runnable() {
        let dir = std::env::temp_dir().join(format!("sbc-lock-owner-{}", std::process::id()));
        let storage = ClientStorage::new(Layout::in_dir(&dir));
        let lock = FileLock::acquire(&storage.layout().lock_file()).unwrap();
        // A watchdog releases the lock even on regression, instead of hanging CI.
        let (tx, rx) = std::sync::mpsc::channel();
        let owner = std::thread::spawn(move || {
            let progressed = rx.recv_timeout(Duration::from_secs(5)).is_ok();
            drop(lock);
            progressed
        });
        // Poll both lock waiters before the task that lets the owner finish.
        let (refresh, upgrade, _) = tokio::join!(
            biased;
            perform_refresh(&storage, true),
            perform_upgrade(&storage, true),
            async { let _ = tx.send(()); }
        );
        assert!(
            owner.join().unwrap(),
            "a lock waiter blocked the only worker"
        );
        assert!(refresh.unwrap_err().contains("not installed"));
        assert!(upgrade.unwrap_err().contains("not installed"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn restart_preflight_requires_a_distinct_authenticated_api() {
        let cfg = ClientConfig::default();
        let mut creds: CredentialsStore =
            serde_json::from_str(r#"{"subscription_link":"fixture"}"#).unwrap();
        assert!(restart_probe(&cfg, &creds).is_err());
        creds.clash_api_secret = Secret::from("fixture");
        assert!(restart_probe(&cfg, &creds).is_err());
        creds.clash_api_port = cfg.listen_port;
        assert!(restart_probe(&cfg, &creds).is_err());
        creds.clash_api_port = 19091;
        assert!(restart_probe(&cfg, &creds).is_ok());
        creds.clash_api_secret = Secret::from("");
        assert!(restart_probe(&cfg, &creds).is_err());
    }

    #[test]
    fn summarizes_check_samples_and_redacts_tokens() {
        let target = CheckTarget {
            id: "custom".to_string(),
            url: "https://vpn.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w".to_string(),
            category: "custom".to_string(),
        };
        let make_sample = |ok: bool, ms: f64| DiagnosticSample {
            transport: if ok { "responded" } else { "failed" }.to_string(),
            issue: if ok {
                String::new()
            } else {
                "timeout".to_string()
            },
            http_status: ok.then_some(200),
            http_outcome: if ok { "accepted" } else { "not-tested" }.to_string(),
            first_response_ms: Some(ms),
            payload_bytes: 128,
            transfer_ms: None,
            mbit_per_second: None,
            stop_reason: String::new(),
            body: Vec::new(),
        };
        let summary = summarize_check_target(
            target,
            vec![
                make_sample(true, 180.0),
                make_sample(true, 90.0),
                make_sample(false, 5000.0),
            ],
        );
        assert!(summary.ok);
        assert_eq!(summary.passed, 2);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.median_ttfb_ms, Some(180.0));
        assert_eq!(summary.issue, "timeout");
        assert!(!summary.url.contains("Gs7Ne0JyRFlItsrdAAky8w"));
    }

    #[test]
    #[cfg(unix)]
    fn validate_staged_upgrade_aborts_on_failing_check_without_touching_live_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("sbc-upg-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let layout = Layout {
            config: dir.join("config"),
            data: dir.join("data"),
            exe_suffix: String::new(),
        };
        std::fs::create_dir_all(layout.bin_dir()).unwrap();
        std::fs::create_dir_all(layout.rules_dir()).unwrap();

        let fake_sb = layout.sing_box_binary();
        std::fs::write(&fake_sb, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake_sb, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(layout.rules_dir().join("existing.srs"), b"live-rule").unwrap();

        let cfg_json = r#"{"inbounds":[]}"#;
        let staged = vec![crate::install_ops::StagedRuleSet {
            leaf: "existing.srs".to_string(),
            bytes: Some(b"new-bad-rule".to_vec()),
        }];
        let invalid = (b"not an archive".to_vec(), false);
        assert!(validate_staged_upgrade(&layout, Some(&invalid), &staged, cfg_json).is_err());
        assert_eq!(std::fs::read(&fake_sb).unwrap(), b"#!/bin/sh\nexit 1\n");
        let err = validate_staged_upgrade(&layout, None, &staged, cfg_json).unwrap_err();
        assert!(err.contains("keeping current installation unchanged"));
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        // Passing check succeeds and still never touches live files.
        let script = if cfg!(target_os = "linux") {
            "#!/bin/sh\ntest \"${LD_LIBRARY_PATH:-}\" = \"${0%/*}\"\n"
        } else {
            // macOS strips DYLD_* when launching the protected /bin/sh.
            "#!/bin/sh\nexit 0\n"
        };
        std::fs::write(&fake_sb, script).unwrap();
        validate_staged_upgrade(&layout, None, &staged, cfg_json).unwrap();
        assert_eq!(
            std::fs::read(layout.rules_dir().join("existing.srs")).unwrap(),
            b"live-rule"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
