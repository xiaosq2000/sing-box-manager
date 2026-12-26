//! Zero-CDN Chinese subscriber portal and visual onboarding handbook (`crates/sbm-web`).

pub mod svg;

use std::fmt;

use askama::Template;
use sbm_model::{PortalViewModel, Protocol, build_mobile_import_links, mask_subscription_url};

pub use sbm_model::ENVELOPE_VERSION;
pub use svg::{format_bytes, render_daily_chart_svg, render_qr_svg, render_quota_bar_svg};

/// Compiled-in Rosé Pine Dawn/Main stylesheet (zero external requests).
pub const PORTAL_CSS: &str = include_str!("../assets/portal.css");

/// Compiled-in zero-flash `<head>` theme bootstrapper.
pub const THEME_BOOT_JS: &str = r#"try{var t=localStorage.getItem("sbm-theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t);}catch(e){}"#;

/// Compiled-in vanilla JS for theme persistence, masked copy, eye reveal, and QR privacy blur.
pub const PORTAL_JS: &str = include_str!("../assets/portal.js");

/// Errors produced while rendering the subscriber portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebRenderError(pub String);

impl fmt::Display for WebRenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WebRenderError {}

struct ProtocolCardView {
    title: &'static str,
    guidance: &'static str,
    is_default: bool,
}

struct DomainRowView {
    domain: String,
    bar_percent: u32,
    upload_text: String,
    download_text: String,
    total_text: String,
    connections: u64,
}

#[derive(Template)]
#[template(path = "portal.html")]
struct PortalTemplate<'a> {
    quota_banner: Option<String>,
    quota_reset: Option<&'a str>,
    css: &'static str,
    theme_boot_js: &'static str,
    js: &'static str,
    username: &'a str,
    detected_os: &'static str,
    masked_url: String,
    full_url: &'a str,
    unix_install_cmd: String,
    windows_install_cmd: String,
    mobile_remote_url: String,
    mobile_import_uri: String,
    qr_svg: String,
    default_route: &'static str,
    default_protocol: &'static str,
    protocol_cards: Vec<ProtocolCardView>,
    has_usage: bool,
    cycle_start: String,
    cycle_end: String,
    timezone: String,
    updated_at: String,
    upload_text: String,
    download_text: String,
    billed_text: String,
    show_multiplier: bool,
    multiplier_text: String,
    has_plan_cap: bool,
    plan_cap_text: String,
    quota_percent_text: String,
    quota_badge_class: &'static str,
    quota_svg: String,
    traffic_enabled: bool,
    daily_chart_svg: String,
    show_domains_table: bool,
    domain_rows: Vec<DomainRowView>,
}

fn protocol_card(proto: Protocol, is_default: bool) -> ProtocolCardView {
    let (title, guidance) = match proto {
        Protocol::Snell => (
            "Snell v6",
            "均衡主力。轻量私有加密协议，握手开销小、延迟低、长连接稳定，速度与隐蔽性均衡，日常浏览与开发直接首选。",
        ),
        Protocol::Trojan => (
            "Trojan",
            "老牌兼容备用。对各类网络环境兼容性好，但协议特征较易被识别、隐蔽性弱于 Naive 与 Snell，仅建议在其他协议不可用时临时兜底。",
        ),
        Protocol::Hysteria2 => (
            "Hysteria2 + Brutal",
            "弱网与高峰最快。基于 QUIC / UDP，在晚间网络高峰、高丢包或拥堵线路下吞吐优势明显；但可能遭遇运营商 UDP QoS 限速或阻断，且协议开销使流量消耗相对更大（桌面端可用 sbc config brutal 微调带宽）。",
        ),
        Protocol::Naive => (
            "Naive",
            "隐蔽性最强。直接复用浏览器原生 HTTPS/TLS 协议栈，最不易被流量特征识别；适合严苛网络或敏感时段主力使用，稳定性高，极端弱网下速度略逊于 UDP 协议。",
        ),
    };
    ProtocolCardView {
        title,
        guidance,
        is_default,
    }
}

fn quota_banner(b: &sbm_model::PortalQuotaBanner) -> Option<String> {
    use sbm_model::{QuotaDecision, QuotaEnforcement, QuotaObservation};
    let n = &b.node;
    let mut parts = vec![];
    match n.enforcement {
        QuotaEnforcement::Pending if n.recovering => parts.push("流量限制恢复处理中".into()),
        _ if n.privileged_exempt && !n.recovering => {
            parts.push("门户节点处于流量保护期，当前账户不受此次限制".into());
            if b.subject_to_auto && n.enforcement == QuotaEnforcement::Unknown {
                parts.push("个人配额执行回执未知".into());
            }
        }
        QuotaEnforcement::Verified if n.decision == QuotaDecision::Suspended => {
            let reset = n
                .resume_date
                .as_ref()
                .map(|date| format!("，预计于 {date} 恢复"))
                .unwrap_or_default();
            if n.node_blocked {
                parts.push(format!("门户节点当前处于流量保护期{reset}"));
            }
            if n.personal_exceeded {
                parts.push(format!("当前账户本月门户节点流量配额已达上限{reset}"));
            }
        }
        QuotaEnforcement::Pending if n.decision == QuotaDecision::Suspended => {
            parts.push("流量保护策略生效中，等待执行确认".into())
        }
        QuotaEnforcement::Verified | QuotaEnforcement::Pending => {}
        QuotaEnforcement::Unknown => parts.push("流量保护执行回执未知，尚无法确认当前限制".into()),
    }
    if b.subject_to_auto && n.observation == QuotaObservation::Degraded {
        parts.push(
            if b.measured {
                "流量统计降级，按最近已知计量判断"
            } else {
                "流量统计降级，本周期暂无可用计量"
            }
            .into(),
        );
    }
    (!parts.is_empty()).then(|| parts.join("；"))
}

/// Render the complete zero-CDN HTML document for `GET /sub/<token>/`.
pub fn render_portal_html(model: &PortalViewModel) -> Result<String, WebRenderError> {
    let full_url = model.subscription_url.expose_secret().as_str();
    let masked_url = mask_subscription_url(full_url);
    let mobile = build_mobile_import_links(full_url, &model.username);
    let qr_svg = render_qr_svg(&mobile.import_uri).map_err(WebRenderError)?;

    let origin = model.origin.trim_end_matches('/');
    let unix_install_cmd = format!(r#"curl -fsSL "{origin}/install.sh" | sh"#);
    let windows_install_cmd = format!("& ([scriptblock]::Create((irm '{origin}/install.ps1')))");

    let protocol_cards: Vec<ProtocolCardView> = model
        .enabled_protocols
        .iter()
        .map(|&p| protocol_card(p, p == model.default_protocol))
        .collect();

    let progress = model.usage.as_ref().and_then(svg::progress);
    let quota_reset = progress.as_ref().map(|p| p.reset);
    let (
        has_usage,
        cycle_start,
        cycle_end,
        timezone,
        updated_at,
        upload_text,
        download_text,
        billed_text,
        show_multiplier,
        multiplier_text,
        has_plan_cap,
        plan_cap_text,
        quota_percent_text,
        quota_badge_class,
        quota_svg,
    ) = if let Some(usage) = &model.usage {
        let mult = if usage.relay_multiplier.is_finite() && usage.relay_multiplier > 0.0 {
            usage.relay_multiplier
        } else {
            1.0
        };
        let show_mult = (mult - 1.0).abs() > 0.01;
        let mult_txt = if (mult.fract()).abs() < 0.01 {
            format!("{mult:.0}")
        } else {
            format!("{mult:.1}")
        };
        let (has_cap, cap_txt, pct_txt, badge_cls) = if let Some(q) = &progress {
            let cap = q.cap;
            let pct = q.percent;
            let cls = if pct >= 95.0 {
                "badge badge--danger"
            } else if pct >= 80.0 {
                "badge badge--warn"
            } else {
                "badge badge--accent"
            };
            (true, format_bytes(cap), format!("{pct:.1}%"), cls)
        } else {
            (false, String::new(), String::new(), "badge")
        };
        (
            true,
            usage.cycle_start.clone(),
            usage.cycle_end.clone(),
            usage.timezone.clone(),
            usage.updated_at.clone(),
            format_bytes(usage.upload_bytes),
            format_bytes(usage.download_bytes),
            format_bytes(progress.as_ref().map_or(usage.billed_bytes(), |p| p.billed)),
            show_mult,
            mult_txt,
            has_cap,
            cap_txt,
            pct_txt,
            badge_cls,
            if has_cap {
                render_quota_bar_svg(usage)
            } else {
                String::new()
            },
        )
    } else {
        (
            false,
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            false,
            String::new(),
            false,
            String::new(),
            String::new(),
            "badge",
            String::new(),
        )
    };

    let daily_chart_svg = if model.traffic_enabled {
        render_daily_chart_svg(&model.daily_series)
    } else {
        String::new()
    };

    let show_domains_table =
        model.traffic_enabled && model.show_user_domains && !model.top_domains.is_empty();
    let max_domain_bytes = model
        .top_domains
        .iter()
        .map(|d| d.total_bytes())
        .max()
        .unwrap_or(1)
        .max(1);
    let domain_rows = if show_domains_table {
        model
            .top_domains
            .iter()
            .map(|row| {
                let pct = ((row.total_bytes() as f64) * 100.0 / (max_domain_bytes as f64))
                    .round()
                    .clamp(2.0, 100.0) as u32;
                DomainRowView {
                    domain: row.domain.clone(),
                    bar_percent: pct,
                    upload_text: format_bytes(row.upload_bytes),
                    download_text: format_bytes(row.download_bytes),
                    total_text: format_bytes(row.total_bytes()),
                    connections: row.connections,
                }
            })
            .collect()
    } else {
        Vec::new()
    };

    let template = PortalTemplate {
        quota_banner: model.quota_banner.as_ref().and_then(quota_banner),
        quota_reset,
        css: PORTAL_CSS,
        theme_boot_js: THEME_BOOT_JS,
        js: PORTAL_JS,
        username: &model.username,
        detected_os: model.detected_os.id(),
        masked_url,
        full_url,
        unix_install_cmd,
        windows_install_cmd,
        mobile_remote_url: mobile.remote_url,
        mobile_import_uri: mobile.import_uri,
        qr_svg,
        default_route: model.default_route.as_str(),
        default_protocol: model.default_protocol.as_str(),
        protocol_cards,
        has_usage,
        cycle_start,
        cycle_end,
        timezone,
        updated_at,
        upload_text,
        download_text,
        billed_text,
        show_multiplier,
        multiplier_text,
        has_plan_cap,
        plan_cap_text,
        quota_percent_text,
        quota_badge_class,
        quota_svg,
        traffic_enabled: model.traffic_enabled,
        daily_chart_svg,
        show_domains_table,
        domain_rows,
    };

    template
        .render()
        .map_err(|err| WebRenderError(format!("render portal template: {err}")))
}
