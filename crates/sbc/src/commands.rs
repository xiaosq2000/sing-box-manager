//! Async command handlers for the `sbc` CLI surface.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;
use std::time::Duration;

use sbc_core::clash::{ClashClient, PROXY_SELECTOR};
use sbc_core::diagnostic::{
    CheckPreset, CheckTarget, DiagnosticSample, DiagnosticSites, MAX_CHECK_TARGETS,
    measure_download_speed, observe_exit_ip, parse_check_target, parse_ip_details,
};
use sbc_core::paths::{FileLock, Layout};
use sbc_core::portal::{PortalClient, ProgressObserver};
use sbc_core::scopes::{DesktopProxy, ScopeState};
use sbc_core::service::ServiceManager;
use sbc_core::state_machine::ScopeToggleOutcome;
use sbc_core::storage::{
    AuthMode, BrutalOverride, CaptureMode, ClientStorage, DEFAULT_LOCAL_PROXY_USERNAME,
    StoredProxyAuth, UpgradeMode, random_hex_secret,
};
use sbc_core::supervisor::{ProxySnapshot, proxy_pid, read_log_tail, wait_proxy_applied};
use sbc_core::trust::{SubscriptionLink, is_shared_host, should_enable_local_auth};
use sbc_core::tun::TunBackend;
use sbc_core::update::{ActivationStatus, PlanWarning, UpdateExecutor, UpdateReport};
use sbc_platform::{detect_desktop, detect_service, detect_tun};
use sbm_model::{ClientOs, ROUTE_STRATEGIES, RouteStrategy, Usage, redact_subscription_tokens};
use sbm_ui::{Ui, format_bytes, safe_text};
use serde::Serialize;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::build_version;
use crate::cli::{
    BrutalArgs, CheckArgs, CliError, ConfigCommand, InternalTunApplyArgs, IpArgs,
    JSON_SCHEMA_VERSION, LinkAction, LogsArgs, ModeArg, RouteArgs, ScheduleCommand, ScopeCommand,
    ServiceAction, SpeedArgs, auth_mode_str, format_duration_secs, parse_duration_secs,
    parse_speed_size_mb, upgrade_mode_str, validate_brutal_pair,
};
use crate::platform::{
    build_controller, build_diagnostic_requester, clash_client_for_state, pick_loopback_port,
    read_subscription_link_from_stdin,
};
pub(crate) mod progress;
pub(crate) mod selection;
pub use selection::{
    LineStatus, apply_line_change, apply_protocol_change, available_protocols_from_state, cmd_node,
    cmd_protocol,
};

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
            Ui::detect().ok("Capture is already active in TUN mode")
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
        Ui::detect().ok(&format!(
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
    println!("{}", Ui::detect().ok("Capture disabled"));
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
            let tun_active = detect_tun(storage.layout()).is_active();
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
            let ui = Ui::detect();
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
                Ui::detect().ok(&format!(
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
                Ui::detect().ok(&format!(
                    "Switched to Linux TUN mode ({}, {})",
                    active.interface, active.ipv6_policy
                ))
            );
            Ok(())
        }
    }
}

/// Snapshot consumed by both `sbc status` and the interactive line selector.
#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub schema_version: u32,
    pub installed: bool,
    pub account: Option<String>,
    pub capture_mode: String,
    pub listen_port: u16,
    pub service_active: bool,
    pub core_ready: bool,
    pub proxy_snapshot: Option<ProxySnapshot>,
    pub tun_active: bool,
    pub route: String,
    pub live_route: Option<RouteStrategy>,
    pub protocol: Option<String>,
    #[serde(flatten)]
    pub lines: LineStatus,
    pub available_protocols: Vec<String>,
    pub shell_scope_saved: bool,
    pub shell_scope_active: bool,
    pub desktop_scope_saved: bool,
    pub desktop_scope_state: String,
    pub sbc_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_sbc_version: Option<String>,
    pub sing_box_version: Option<String>,
    pub pending_upgrade: Option<sbc_core::storage::PendingUpgrade>,
    pub pending_activation_retry: bool,
    pub active_tun: Option<sbc_core::storage::ActiveTunState>,
    pub usage: Option<Usage>,
    pub usage_fresh: bool,
    pub usage_fetched_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quota_nodes: Vec<sbm_model::QuotaProtectedNode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_usage: Vec<sbm_model::NodeSharedUsage>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quota_fresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_fetched_at: Option<String>,
    pub quota_stale: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cycle_stale: bool,
    pub last_refresh_at: Option<String>,
}

/// Gather live status across storage, OS services, scopes, Clash API, `/usage` and `/quota`.
pub async fn collect_status(
    storage: &ClientStorage,
    fetch_live_usage: bool,
) -> Result<StatusSnapshot, String> {
    let fetched = refresh_usage(storage, fetch_live_usage).await;
    let cfg = storage.load_config().unwrap_or_default();
    let state = storage.load_state().unwrap_or_default();
    status_for(storage, fetched, &cfg, &state).await
}

#[derive(Clone, Default)]
pub struct LiveFetch {
    pub usage_fetched_at: Option<String>,
    pub quota_fetched_at: Option<String>,
}

impl From<UpdateReport> for LiveFetch {
    fn from(report: UpdateReport) -> Self {
        Self {
            usage_fetched_at: report.usage_fetched_at,
            quota_fetched_at: report.quota_fetched_at,
        }
    }
}

/// Fetch outside the lock, then merge into the latest state. Read status only after
/// the merge so a concurrent switch cannot pair a new account with an old response.
pub(crate) async fn refresh_usage(storage: &ClientStorage, live: bool) -> LiveFetch {
    if !live {
        return LiveFetch::default();
    }
    fetch_and_merge(storage).await.unwrap_or_default()
}

async fn fetch_and_merge(storage: &ClientStorage) -> Option<LiveFetch> {
    let creds = storage.load_credentials().ok()??;
    let link = SubscriptionLink::parse(creds.subscription_link.expose_secret()).ok()?;
    let core_version = storage
        .load_state()
        .ok()
        .and_then(|s| s.installed_sing_box_version);
    let portal = PortalClient {
        core_version,
        timeout: Duration::from_secs(3),
        ..PortalClient::default()
    };
    let (usage, quota) = tokio::join!(portal.fetch_usage(&link), portal.fetch_quota(&link));
    if usage.result.is_err() && quota.result.is_err() {
        return None;
    }
    let storage = storage.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = FileLock::acquire(&storage.layout().lock_file()).ok()?;
        if storage.load_credentials().ok()??.subscription_link != creds.subscription_link {
            return None;
        }
        let mut state = storage.load_state().ok()?;
        let before_usage = state.usage_fetch_started_at.clone();
        let before_quota = state.quota_fetch_started_at.clone();
        let usage_fresh = state.apply_usage_commit(usage);
        let quota_fresh = state.apply_quota_commit(quota);
        if before_usage != state.usage_fetch_started_at
            || before_quota != state.quota_fetch_started_at
        {
            storage.save_state(&state).ok()?;
        }
        Some(LiveFetch {
            usage_fetched_at: usage_fresh.then_some(state.usage_fetched_at).flatten(),
            quota_fetched_at: quota_fresh.then_some(state.quota_fetched_at).flatten(),
        })
    })
    .await
    .ok()?
}

// Keep the displayed choices and selector readback on the same subscription.
pub(crate) async fn status_for(
    storage: &ClientStorage,
    fetched: LiveFetch,
    cfg: &sbc_core::storage::ClientConfig,
    state: &sbc_core::storage::ClientState,
) -> Result<StatusSnapshot, String> {
    let layout = storage.layout();
    let creds = storage.load_credentials().ok().flatten();
    let installed = creds.is_some();

    let service_active = detect_service(layout)
        .map(|s| s.is_active())
        .unwrap_or(false);
    let tun_active = detect_tun(layout).is_active();

    let mut core_ready = false;
    let mut live_route = None;
    let mut live_tag = None;
    if let Some(ref c) = creds
        && let Some(clash) = clash_client_for_state(cfg, c, state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        core_ready = true;
        if let Ok((mode, _)) = clash.modes().await {
            live_route = Some(mode);
        }
        if selection::current_snapshot(storage, cfg, state) {
            live_tag = clash
                .selected(PROXY_SELECTOR)
                .await
                .ok()
                .map(|(now, _)| now);
        }
    }
    let proxy_snapshot = (cfg.capture_mode == CaptureMode::Proxy).then(|| {
        match selection::proxy_status(storage, state) {
            ProxySnapshot::Applied if !core_ready => ProxySnapshot::Unknown,
            status => status,
        }
    });
    if proxy_snapshot.is_some_and(|status| status != ProxySnapshot::Applied) {
        live_tag = None;
        live_route = None;
    }
    let lines = selection::line_status(cfg, state, live_tag.as_deref());
    let active_protocol = lines
        .live_line
        .as_ref()
        .map(|l| l.protocol.as_str().to_owned());
    let available_protocols =
        available_protocols_from_state(state, lines.current().map(|l| l.node.as_str()))
            .into_iter()
            .map(|p| p.as_str().to_string())
            .collect();

    let usage_fresh = fetched.usage_fetched_at.is_some()
        && fetched.usage_fetched_at == state.usage_fetched_at
        && state.usage.is_some();
    let quota_fresh = fetched.quota_fetched_at.is_some()
        && fetched.quota_fetched_at == state.quota_fetched_at
        && state.quota_status.is_some();
    let projected = state.display_usage(usage_fresh);
    let projected_quota = state.display_quota(quota_fresh);

    let shell_scope_active = if Layout::current_os() == ClientOs::Windows {
        cfg.capture_mode == CaptureMode::Proxy && cfg.proxy_scopes.shell
    } else {
        layout.env_file().is_file()
    };

    let desktop_scope_state = detect_desktop()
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
        proxy_snapshot,
        tun_active,
        route: live_route.unwrap_or(cfg.active_route).as_str().to_string(),
        live_route,
        protocol: active_protocol,
        lines,
        available_protocols,
        shell_scope_saved: cfg.proxy_scopes.shell,
        shell_scope_active,
        desktop_scope_saved: cfg.proxy_scopes.desktop,
        desktop_scope_state,
        sbc_version: build_version().to_string(),
        installed_sbc_version: state.installed_sbc_version.clone(),
        sing_box_version: state.installed_sing_box_version.clone(),
        pending_upgrade: state.pending_upgrade.clone(),
        pending_activation_retry: state.pending_activation_retry,
        active_tun: state.active_tun.clone(),
        quota_stale: projected.as_ref().is_some_and(|p| p.quota_stale),
        cycle_stale: projected.as_ref().is_some_and(|p| p.cycle_stale),
        usage: projected.map(|p| p.usage),
        usage_fresh,
        usage_fetched_at: state.usage_fetched_at.clone(),
        quota_fresh,
        quota_nodes: projected_quota
            .as_ref()
            .map_or_else(Vec::new, |q| q.nodes.clone()),
        shared_usage: projected_quota.map_or_else(Vec::new, |q| q.shared_usage),
        quota_fetched_at: state.quota_fetched_at.clone(),
        last_refresh_at: state.last_refresh_at.clone(),
    })
}

pub(crate) fn is_active_protection(n: &sbm_model::QuotaProtectedNode) -> bool {
    n.decision == sbm_model::QuotaDecision::Suspended
        || n.node_protected
        || n.node_blocked
        || n.personal_exceeded
        || n.privileged_exempt
        || n.recovering
}

pub(crate) fn protection_label(n: &sbm_model::QuotaProtectedNode, zh: bool) -> String {
    use sbm_model::{QuotaDecision as D, QuotaEnforcement as E, QuotaObservation as O};
    let t = |z: &'static str, e: &'static str| if zh { z } else { e };
    let exempt = n.privileged_exempt && !n.recovering;
    let status = match (n.decision, n.enforcement) {
        _ if exempt => t("节点保护豁免", "Exempt"),
        (_, E::Pending) if n.recovering => t("恢复处理中", "Recovering"),
        (D::Suspended, E::Verified) => t("已暂停", "Suspended"),
        (D::Suspended, E::Pending) => t("等待生效", "Pending"),
        (D::Allowed, E::Pending) => t("已允许 · 同步中", "Allowed · syncing"),
        (D::Unknown, _) | (_, E::Unknown) => t("状态同步中", "Syncing"),
        (D::Allowed, _) => t("已允许", "Allowed"),
    };
    let health = if exempt {
        ""
    } else {
        match n.observation {
            O::Healthy | O::Disabled => "",
            O::Degraded => t(" · 可能有延迟", " · delayed"),
        }
    };
    format!("{status}{health}")
}

fn protection_lines(
    nodes: &[sbm_model::QuotaProtectedNode],
    zh: bool,
    compact: bool,
) -> Vec<String> {
    use sbm_model::{QuotaDecision as D, QuotaEnforcement as E};
    let t = |z: &'static str, e: &'static str| if zh { z } else { e };
    let mut lines = vec![];
    for n in nodes.iter().filter(|n| is_active_protection(n)) {
        let protection = protection_label(n, zh);
        lines.push(format!("{protection} · {}", n.node_id));
        if !compact && n.decision == D::Suspended {
            if n.node_blocked {
                lines.push(t("节点流量保护", "Node protection").into());
            }
            if n.personal_exceeded {
                lines.push(t("个人月配额已达上限", "Personal quota reached").into());
            }
        }
        if let Some(date) = &n.resume_date {
            let label = if n.decision == D::Suspended && n.enforcement == E::Verified {
                t("预计恢复", "Resume")
            } else {
                t("周期重置", "Reset")
            };
            lines.push(format!("{label} {date}"));
        }
    }

    lines
}

impl StatusSnapshot {
    fn use_quota_endpoint(&self) -> bool {
        let Some(quota_at) = self.quota_fetched_at.as_deref() else {
            return false;
        };
        if self.quota_fresh {
            return true;
        }
        if self.usage_fresh {
            return false;
        }
        // When both caches are offline, prefer whichever endpoint succeeded more recently
        // so a split transient /quota 503 never lets an older cached /quota mask a newer /usage.
        let parse = |raw: &str| chrono::DateTime::parse_from_rfc3339(raw).ok();
        !matches!(
            (parse(quota_at), self.usage_fetched_at.as_deref().and_then(parse)),
            (Some(q), Some(u)) if u > q
        )
    }

    pub(crate) fn effective_quota_nodes(&self) -> &[sbm_model::QuotaProtectedNode] {
        if self.use_quota_endpoint() {
            &self.quota_nodes
        } else {
            self.usage
                .as_ref()
                .map_or(&[], |u| u.quota_protected_nodes.as_slice())
        }
    }

    pub(crate) fn shared_usage_for(&self, node_id: &str) -> Option<&sbm_model::NodeSharedUsage> {
        self.shared_usage
            .iter()
            .find(|u| u.node_id == node_id && u.limit_bytes > 0)
    }

    /// Shared wording for status and the subscription popup. Receipt and telemetry
    /// describe different things: a verified restriction can use degraded data.
    pub(crate) fn usage_lines(&self, zh: bool, compact: bool) -> Vec<String> {
        let nodes = self.effective_quota_nodes();
        let t = |z: &'static str, e: &'static str| if zh { z } else { e };
        let freshness = |fresh| {
            if fresh {
                t("最新", "fresh")
            } else {
                t("缓存", "cached")
            }
        };
        let mut lines = vec![];
        if self.usage.is_some() {
            lines.push(format!(
                "{} ({})",
                t("流量", "Usage"),
                freshness(self.usage_fresh)
            ));
        }
        let personal = self.usage.as_ref().and_then(|u| u.account_quota.as_ref());
        if let Some(q) = personal
            && let Some(pct) = q.quota_percent()
        {
            let label = if self.quota_stale {
                t("旧周期缓存", "Past cycle")
            } else if compact {
                t("个人月配额", "Personal")
            } else {
                t("门户节点个人月配额", "Personal monthly quota")
            };
            if compact {
                lines.push(format!("{label} {pct:.1}%"));
            } else {
                lines.push(format!(
                    "{label} · {}: {} / {} ({pct:.1}%) · {} {}",
                    q.node_id,
                    format_bytes(q.billed_bytes),
                    format_bytes(q.limit_bytes),
                    t("重置", "reset"),
                    q.resume_date
                ));
            }
        }
        if !self.shared_usage.is_empty() {
            lines.push(format!(
                "{} ({})",
                t("共享用量", "Shared Usage"),
                freshness(self.quota_fresh)
            ));
            for su in &self.shared_usage {
                let Some(pct) = su.used_percent() else {
                    continue;
                };
                let rem = format_bytes(su.remaining_bytes());
                let reset = su
                    .reset_date_slash()
                    .map(|d| format!("  {} {d}", t("重置日", "Resets")))
                    .unwrap_or_default();
                let body = if zh {
                    format!("剩余 {rem} ({pct:.1}%)")
                } else {
                    format!("{rem} left ({pct:.1}%)")
                };
                if su.stale && !compact {
                    let note = t("流量统计数据可能有延迟", "usage data may be delayed");
                    lines.push(format!("{}: {body}{reset} · {note}", su.node_id));
                } else {
                    lines.push(format!("{}: {body}{reset}", su.node_id));
                    if su.stale {
                        lines.push(t("流量统计数据可能有延迟", "Usage data may be delayed").into());
                    }
                }
            }
        }
        let has_active_protection = nodes.iter().any(is_active_protection);
        if self.use_quota_endpoint() && has_active_protection {
            lines.push(format!(
                "{} ({})",
                t("保护", "Protection"),
                freshness(self.quota_fresh)
            ));
        }
        lines.extend(protection_lines(nodes, zh, compact));
        if compact
            && let Some(q) = personal
            && q.limit_bytes > 0
        {
            lines.push(format!(
                "{} {} / {}",
                t("个人用量", "Personal Usage"),
                format_bytes(q.billed_bytes),
                format_bytes(q.limit_bytes)
            ));
            if !has_active_protection {
                lines.push(format!(
                    "{} {} · {}",
                    t("重置", "Reset"),
                    q.resume_date,
                    q.node_id
                ));
            }
        }
        if let Some(at) = self.usage_fetched_at.as_deref().or_else(|| {
            (has_active_protection || !self.shared_usage.is_empty())
                .then_some(self.quota_fetched_at.as_deref())
                .flatten()
        }) {
            lines.push(format!("{} {at}", t("获取于", "Fetched")));
        }
        lines
    }
}

fn chinese_locale() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.is_empty())
        .is_some_and(|v| v.starts_with("zh"))
}

/// Execute `sbc status [--json]`.
pub async fn cmd_status(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let snap = collect_status(storage, true).await?;
    if json_out {
        print_json(&snap)?;
        return Ok(());
    }

    let ui = Ui::detect();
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
    if let Some(status) = snap.proxy_snapshot {
        println!("{}", ui.kv("Snapshot", status.label(), 12));
    }
    println!("{}", ui.kv("Route", &snap.route, 12));
    selection::print_lines(&ui, &snap.lines, snap.capture_mode == "off");
    let scopes = format!(
        "shell={} desktop={}",
        if snap.shell_scope_active { "on" } else { "off" },
        snap.desktop_scope_state
    );
    println!("{}", ui.kv("Scopes", &scopes, 12));

    let zh = chinese_locale();
    for line in snap.usage_lines(zh, false) {
        println!("{}", safe_text(&line));
    }
    if let Some(ref usage) = snap.usage {
        let billed = usage.billed_bytes();
        let recorded = format!(
            "{} [{}..{}]",
            format_bytes(billed),
            usage.cycle_start,
            usage.cycle_end
        );
        println!(
            "{}",
            ui.kv(
                if zh {
                    "已记录用量"
                } else {
                    "Recorded usage"
                },
                &recorded,
                14
            )
        );
    }

    let ver = match &snap.sing_box_version {
        Some(sb) => format!("sbc {} / sing-box {sb}", snap.sbc_version),
        None => format!("sbc {}", snap.sbc_version),
    };
    println!("{}", ui.kv("Versions", &ver, 12));

    if snap.pending_activation_retry {
        println!(
            "{}",
            ui.warn("Saved on disk; retry activation with sbc refresh or sbc upgrade")
        );
    }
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
            Ui::detect().ok(&format!("Route set to {} ({note})", strategy.as_str()))
        );
        return Ok(());
    }

    let mut active = cfg.active_route;
    let can_read_live_route =
        cfg.capture_mode == CaptureMode::Tun || selection::current_snapshot(storage, &cfg, &state);
    if let Some(ref c) = creds
        && can_read_live_route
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

    let ui = Ui::detect();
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

/// Validate before hot-switching, then save only the user preference.
pub async fn apply_route_change(
    storage: &ClientStorage,
    strategy: RouteStrategy,
) -> Result<bool, String> {
    let _lock = FileLock::acquire(&storage.layout().lock_file())?;
    let cfg = storage.load_config()?;
    let state = storage.load_state()?;
    let mut next = cfg.clone();
    next.active_route = strategy;
    let Some(creds) = storage
        .load_credentials()?
        .filter(|_| state.envelope.is_some())
    else {
        storage.save_config(&next)?;
        return Ok(false);
    };
    storage.synthesize_config(Layout::current_os(), &next, &creds, &state, false, None)?;
    let mut live = None;
    if selection::current_snapshot(storage, &cfg, &state)
        && let Some(clash) = clash_client_for_state(&cfg, &creds, &state)
        && clash.ready(Duration::from_secs(2)).await.is_ok()
    {
        let (prior, _) = clash.modes().await.map_err(|e| e.to_string())?;
        if prior != strategy {
            let result = clash.set_mode(strategy).await;
            let actual = clash.modes().await.ok().map(|(mode, _)| mode);
            if result.is_err() || actual != Some(strategy) {
                let err = result
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "route readback failed".into());
                return Err(if actual == Some(prior) {
                    err
                } else {
                    restore_route(&clash, prior, err).await
                });
            }
        }
        live = Some((clash, prior));
    }
    if let Err(err) = storage.save_config(&next) {
        if let Some((clash, prior)) = live
            && prior != strategy
        {
            return Err(restore_route(&clash, prior, err).await);
        }
        return Err(err);
    }
    Ok(live.is_some())
}

async fn restore_route(clash: &ClashClient, prior: RouteStrategy, err: String) -> String {
    if clash.set_mode(prior).await.is_ok()
        && matches!(clash.modes().await, Ok((now, _)) if now == prior)
    {
        err
    } else {
        format!("{err}; could not confirm restoration of the live route")
    }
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
    let ui = Ui::detect();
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

    let ui = Ui::detect();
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

    let ui = Ui::detect();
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

pub async fn perform_refresh(storage: &ClientStorage) -> Result<UpdateReport, String> {
    refresh(storage, None, None).await
}

async fn refresh(
    storage: &ClientStorage,
    link: Option<&SubscriptionLink>,
    progress: Option<ProgressObserver>,
) -> Result<UpdateReport, String> {
    let service = detect_service(storage.layout())?;
    UpdateExecutor::new(storage, &service)?
        .refresh_with_progress(link, progress)
        .await
}

pub async fn perform_upgrade(
    storage: &ClientStorage,
    progress: Option<ProgressObserver>,
) -> Result<UpdateReport, String> {
    let service = detect_service(storage.layout())?;
    let report = UpdateExecutor::new(storage, &service)?
        .upgrade_with_progress(progress)
        .await?;
    if report.sbc_updated {
        let _ = sbc_platform::register_toast_identity();
    }
    Ok(report)
}

fn show_update(
    report: UpdateReport,
    json_out: bool,
    message: String,
    link: Option<String>,
) -> Result<(), CliError> {
    if json_out {
        let mut value = json!(&report);
        value["schema_version"] = json!(JSON_SCHEMA_VERSION);
        value["rules_updated"] = json!(report.updated_rules);
        if let Some(link) = link {
            value["link"] = json!(link);
            value["reloaded"] =
                json!(report.updated && report.proxy_snapshot == Some(ProxySnapshot::Applied));
        }
        print_json(&value)?;
    } else {
        let ui = Ui::detect();
        println!("{}", ui.ok(&message));
        if report.rules_not_updated {
            println!("{}", ui.warn("Rules not updated; kept trusted local rules"));
        }
        if report.warnings.contains(&PlanWarning::DowngradeSkipped) {
            println!("{}", ui.warn("Skipped older software from the portal"));
        }
        if report.software_only {
            println!("{}", ui.warn("Software only; no subscription was verified"));
        }
        if let Some(status) = report.proxy_snapshot {
            println!("{}", ui.kv("Snapshot", status.label(), 12));
        }
        if let Some(err) = &report.activation_error {
            println!(
                "{}",
                ui.warn(&format!(
                    "Saved on disk; activation failed: {err}. Retry with sbc refresh or sbc upgrade"
                ))
            );
        } else if report.activation == ActivationStatus::Pending {
            println!(
                "{}",
                ui.warn("Saved on disk; service activation unconfirmed")
            );
        }
        if report.tun_reapply_needed {
            println!(
                "{}",
                ui.warn("Run `sbc mode tun` to apply the saved snapshot to Linux TUN")
            );
        }
    }
    if report.activation_error.is_some() {
        return Err(CliError::SilentFailure);
    }
    Ok(())
}

pub async fn cmd_refresh(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let report = refresh(storage, None, progress::observer(json_out)).await?;
    let message = if report.updated {
        format!(
            "Subscription saved ({} new rule files)",
            report.updated_rules
        )
    } else {
        "Subscription is already up to date".into()
    };
    if !json_out && let Ok(state) = storage.load_state() {
        // Print only notices received by this refresh, not stale cached restrictions.
        let nodes = if report.quota_fetched_at.is_some()
            && report.quota_fetched_at == state.quota_fetched_at
        {
            state.quota_status.as_ref().map(|q| q.nodes.as_slice())
        } else if report.usage_fetched_at.is_some()
            && report.usage_fetched_at == state.usage_fetched_at
        {
            state
                .usage
                .as_ref()
                .map(|u| u.quota_protected_nodes.as_slice())
        } else {
            None
        };
        for line in protection_lines(nodes.unwrap_or_default(), chinese_locale(), false) {
            println!("{}", safe_text(&line));
        }
    }
    show_update(report, json_out, message, None)
}

pub async fn cmd_upgrade(storage: &ClientStorage, json_out: bool) -> Result<(), CliError> {
    let report = perform_upgrade(storage, progress::observer(json_out)).await?;
    let message = format!(
        "{} (sbc {} / sing-box {}, {} rules updated)",
        if report.upgraded {
            "Upgrade saved"
        } else {
            "Already up to date"
        },
        report.sbc_version,
        report.sing_box_version,
        report.updated_rules
    );
    show_update(report, json_out, message, None)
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
            let live = detect_desktop()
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
            let ui = Ui::detect();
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
                Ui::detect().ok(&format!(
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

/// Execute `sbc config <port|brutal|auth|schedule|link> ...`.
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
        ConfigCommand::Port { port: Some(value) } => {
            let (port, prev_port, was_proxy, desktop_moved) = {
                let _lock = FileLock::acquire(&storage.layout().lock_file())?;
                let mut cfg = storage.load_config()?;
                let prev = cfg.listen_port;
                let api = storage.load_credentials()?.map_or(0, |c| c.clash_api_port);
                let port = match value.as_str() {
                    "auto" => pick_loopback_port(&[prev, api])?,
                    number => number
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p >= 1024)
                        .ok_or("expected a port from 1024 to 65535 or 'auto'")?,
                };
                if port == api {
                    return Err(format!("Port {port} is reserved for the Clash API").into());
                }
                let was_proxy = cfg.capture_mode == CaptureMode::Proxy;
                if was_proxy && !detect_service(storage.layout())?.is_active() {
                    return Err("Cannot confirm an active proxy service. If you used `sbc service stop`, run `sbc off` before changing the port.".into());
                }

                // Release an sbc-owned desktop proxy bound to `prev` before switching port so
                // `enable_proxy()` does not classify the old sbc port as a foreign proxy.
                let mut desktop_moved = false;
                if was_proxy
                    && cfg.proxy_scopes.desktop
                    && prev != port
                    && let Some(desktop) = detect_desktop()
                {
                    match desktop.state(prev)? {
                        ScopeState::Other => {
                            return Err(format!(
                                "{} desktop proxy is set to another proxy; clear it before changing port",
                                desktop.name()
                            )
                            .into());
                        }
                        ScopeState::On => {
                            desktop.disable()?;
                            desktop_moved = true;
                        }
                        ScopeState::Off => {}
                    }
                }

                cfg.listen_port = port;
                storage.save_config(&cfg)?;
                (port, prev, was_proxy, desktop_moved)
            };

            if was_proxy {
                let ctl = build_controller(storage)?;
                if let Err(err) = ctl.enable_proxy() {
                    // Roll back persisted port and restore previous working Proxy session.
                    if let Ok(_lock) = FileLock::acquire(&storage.layout().lock_file())
                        && let Ok(mut cfg) = storage.load_config()
                    {
                        cfg.listen_port = prev_port;
                        let _ = storage.save_config(&cfg);
                    }
                    let _ = ctl.enable_proxy();
                    if desktop_moved && let Some(desktop) = detect_desktop() {
                        let _ = desktop.enable(prev_port);
                    }
                    return Err(err.into());
                }
            }

            if json_out {
                print_json(&json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "listen_port": port,
                    "reloaded": was_proxy,
                }))?;
                return Ok(());
            }
            let ui = Ui::detect();
            println!("{}", ui.ok(&format!("Local listen port set to {port}")));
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
            let ui = Ui::detect();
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
                Ui::detect().ok(&format!(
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
            let report = refresh(storage, Some(&link), progress::observer(json_out)).await?;
            show_update(
                report,
                json_out,
                format!("Subscription link updated ({})", link.masked()),
                Some(link.masked()),
            )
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
        let ui = Ui::detect();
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

    let capture_mode = {
        let _lock = FileLock::acquire(&storage.layout().lock_file())?;
        let mut cfg = storage.load_config()?;
        cfg.brutal_override = next_override;
        if let Some(creds) = storage.load_credentials()? {
            let mut state = storage.load_state()?;
            if state.envelope.is_some() {
                storage.synthesize_config(
                    Layout::current_os(),
                    &cfg,
                    &creds,
                    &state,
                    false,
                    None,
                )?;
            }
            if cfg.capture_mode == CaptureMode::Tun
                && let Some(tun) = state.active_tun.as_mut()
            {
                tun.tun_update_available = true;
                storage.save_state(&state)?;
            }
        }
        storage.save_config(&cfg)?;
        cfg.capture_mode
    };

    if capture_mode == CaptureMode::Proxy {
        let svc = detect_service(storage.layout())?;
        if svc.is_active() {
            svc.restart()?;
        }
    }

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "brutal_override": next_override,
            "reloaded": capture_mode == CaptureMode::Proxy,
        }))?;
        return Ok(());
    }
    let ui = Ui::detect();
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
        let ui = Ui::detect();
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

    let (schedules, should_restart) = {
        let _lock = FileLock::acquire(&storage.layout().lock_file())?;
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
        storage.save_config(&cfg)?;
        (cfg.schedules, cfg.capture_mode != CaptureMode::Off)
    };

    if should_restart {
        let svc = detect_service(storage.layout())?;
        if svc.is_active() {
            svc.restart()?;
        }
    }

    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "schedules": schedules,
        }))?;
        return Ok(());
    }
    println!("{}", Ui::detect().ok("Maintenance schedule updated"));
    Ok(())
}

/// Execute `sbc run` thin user-space supervisor.
pub async fn cmd_run(storage: &ClientStorage) -> Result<(), CliError> {
    sbc_platform::run_production_supervisor(storage).await?;
    Ok(())
}

/// Execute `sbc service <start|stop|restart>`.
pub async fn cmd_service(
    storage: &ClientStorage,
    action: ServiceAction,
    json_out: bool,
) -> Result<(), CliError> {
    let _lock = FileLock::acquire(&storage.layout().lock_file())?;
    let svc = detect_service(storage.layout())?;
    let was_active = action == ServiceAction::Start && svc.is_active();
    let prior_pid = proxy_pid(storage.layout());
    let label = match action {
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
    // Starting an already active service cannot acknowledge an earlier
    // failed upgrade. An explicit stop cancels any pending restart.
    let mut state = storage.load_state()?;
    if state.pending_activation_retry && !was_active {
        let clear = action == ServiceAction::Stop
            || match storage.load_config()?.capture_mode {
                CaptureMode::Proxy => {
                    wait_proxy_applied(storage.layout(), &state, prior_pid).await
                        == ProxySnapshot::Applied
                }
                CaptureMode::Tun => svc.is_active(),
                CaptureMode::Off => false,
            };
        if clear {
            state.pending_activation_retry = false;
            storage.save_state(&state)?;
        }
    }
    if json_out {
        print_json(&json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "service": label,
            "active": svc.is_active(),
        }))?;
        return Ok(());
    }
    println!("{}", Ui::detect().ok(&format!("User service {label}")));
    Ok(())
}

/// Execute hidden root helper `sbc _tun-apply` (strictly Linux-only).
#[cfg(target_os = "linux")]
pub fn cmd_internal_tun_apply(args: &InternalTunApplyArgs) -> Result<(), String> {
    use sbc_core::paths::current_euid;
    use sbc_platform::command::RealCommandRunner;
    use sbc_platform::linux::tun::{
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
    use sbc_platform::command::RealCommandRunner;
    use sbc_platform::linux::tun::{LinuxTunPaths, stop_root_tun};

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
