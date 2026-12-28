//! Self-contained subscriber portal. Only compiled assets and generated SVG are trusted HTML.

pub mod svg;

use askama::Template;
use sbm_model::{PortalViewModel, Protocol, build_mobile_import_links, mask_subscription_url};
use std::fmt;

pub use sbm_model::ENVELOPE_VERSION;
pub use svg::{
    format_bytes, render_daily_chart_svg, render_qr_svg, render_quota_bar_svg,
    render_shared_usage_bar_svg,
};

pub const PORTAL_CSS: &str = include_str!("../assets/portal.css");
pub const THEME_BOOT_JS: &str = r#"try{let t=localStorage.getItem("sbm-theme");if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch{}"#;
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

#[derive(Template)]
#[template(path = "portal.html")]
struct PortalTemplate<'a> {
    model: &'a PortalViewModel,
    nodes: Vec<NodeView<'a>>,
    expand_nodes: bool,
    contact: Option<&'a str>,
    quota_banners: Vec<String>,
    full_url: &'a str,
    masked_url: String,
    commands: [(&'static str, String); 2],
    mobile_remote_url: String,
    mobile_import_uri: String,
    qr_svg: String,
    usage: Option<UsageView<'a>>,
    protocols: Vec<(&'static str, &'static str)>,
}

struct NodeView<'a> {
    name: &'a str,
    is_default: bool,
    note: Option<&'a str>,
    shared_usage: Option<SharedUsageView>,
}

struct SharedUsageView {
    percent: String,
    remaining: String,
    reset: Option<String>,
    stale: bool,
    bar: String,
}

struct UsageView<'a> {
    period: &'a sbm_model::Usage,
    billed_text: String,
    upload_text: String,
    download_text: String,
    quota: Option<QuotaView<'a>>,
    chart: String,
    domains: Vec<(&'a str, String, String, u64)>,
}

struct QuotaView<'a> {
    billed: String,
    limit: String,
    percent: String,
    reset: &'a str,
    bar: String,
}

fn quota_banner(b: &sbm_model::PortalQuotaBanner) -> Option<String> {
    use sbm_model::{QuotaDecision, QuotaEnforcement, QuotaObservation};
    let label = match b.node_name.trim() {
        "" => b.node.node_id.as_str(),
        name => name,
    };
    let n = &b.node;
    let mut parts = vec![];
    match n.enforcement {
        QuotaEnforcement::Pending if n.recovering => {
            parts.push(format!("{label} 流量限制恢复处理中"))
        }
        _ if n.privileged_exempt && !n.recovering => {
            parts.push(format!("{label} 处于流量保护期，当前账户不受此次限制"));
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
                parts.push(format!("{label} 当前处于流量保护期{reset}"));
            }
            if n.personal_exceeded {
                parts.push(format!("当前账户本月 {label} 流量配额已达上限{reset}"));
            }
        }
        QuotaEnforcement::Pending if n.decision == QuotaDecision::Suspended => {
            parts.push(format!("{label} 流量保护策略生效中，等待执行确认"))
        }
        QuotaEnforcement::Verified | QuotaEnforcement::Pending => {}
        QuotaEnforcement::Unknown => {
            parts.push(format!("{label} 流量保护执行回执未知，尚无法确认当前限制"))
        }
    }
    if b.subject_to_auto && n.observation == QuotaObservation::Degraded {
        let degraded = if b.measured {
            "流量统计降级，按最近已知计量判断"
        } else {
            "流量统计降级，本周期暂无可用计量"
        };
        if parts.is_empty() {
            parts.push(format!("{label} {degraded}"));
        } else {
            parts.push(degraded.into());
        }
    }
    (!parts.is_empty()).then(|| parts.join("；"))
}

pub fn render_portal_html(model: &PortalViewModel) -> Result<String, WebRenderError> {
    let full_url = model.subscription_url.expose_secret();
    let mobile = build_mobile_import_links(full_url, &model.username);
    let origin = model.origin.trim_end_matches('/');
    let usage = model
        .usage
        .as_ref()
        .filter(|_| model.traffic_enabled)
        .map(|period| {
            let quota = period.account_quota.as_ref().filter(|q| q.limit_bytes > 0);
            UsageView {
                period,
                billed_text: format_bytes(period.billed_bytes()),
                upload_text: format_bytes(period.upload_bytes),
                download_text: format_bytes(period.download_bytes),
                quota: quota.map(|q| QuotaView {
                    billed: format_bytes(q.billed_bytes),
                    limit: format_bytes(q.limit_bytes),
                    percent: format!("{:.1}%", q.quota_percent().unwrap_or_default()),
                    reset: &q.resume_date,
                    bar: render_quota_bar_svg(period),
                }),
                chart: render_daily_chart_svg(&model.daily_series),
                domains: model
                    .top_domains
                    .iter()
                    .filter(|_| model.show_user_domains)
                    .map(|row| {
                        (
                            row.domain.as_str(),
                            format_bytes(row.upload_bytes),
                            format_bytes(row.download_bytes),
                            row.connections,
                        )
                    })
                    .collect(),
            }
        });
    let nodes: Vec<NodeView<'_>> = model
        .nodes
        .iter()
        .map(|node| {
            let shared_usage = node.shared_usage.as_ref().and_then(|su| {
                let pct = su.used_percent()?;
                let remaining = format_bytes(su.remaining_bytes());
                let bar = render_shared_usage_bar_svg(pct, &remaining);
                Some(SharedUsageView {
                    percent: format!("{pct:.1}%"),
                    remaining,
                    reset: su.reset_date_slash(),
                    stale: su.stale,
                    bar,
                })
            });
            NodeView {
                name: &node.name,
                is_default: node.is_default,
                note: node.note.as_deref(),
                shared_usage,
            }
        })
        .collect();
    let expand_nodes = nodes.iter().any(|n| n.shared_usage.is_some());
    PortalTemplate {
        model,
        nodes,
        expand_nodes,
        contact: model.contact.as_ref().map(|c| c.expose_secret().as_str()),
        quota_banners: model
            .quota_banners
            .iter()
            .filter_map(quota_banner)
            .collect(),
        full_url,
        masked_url: mask_subscription_url(full_url),
        commands: [
            ("unix", format!(r#"curl -fsSL "{origin}/install.sh" | sh"#)),
            (
                "windows",
                format!("& ([scriptblock]::Create((irm '{origin}/install.ps1')))"),
            ),
        ],
        qr_svg: render_qr_svg(&mobile.import_uri).map_err(WebRenderError)?,
        mobile_remote_url: mobile.remote_url,
        mobile_import_uri: mobile.import_uri,
        protocols: model
            .enabled_protocols
            .iter()
            .map(|p| match p {
                Protocol::Snell => ("Snell v6", "轻量均衡，适合日常主力使用"),
                Protocol::Trojan => ("Trojan", "老牌通用，适合临时备用"),
                Protocol::Hysteria2 => ("Hysteria2", "弱网与高峰更快，适合网络波动时切换"),
                Protocol::Naive => ("Naive", "伪装接近普通网页，适合限制较多的网络"),
            })
            .collect(),
        usage,
    }
    .render()
    .map_err(|err| WebRenderError(format!("render portal template: {err}")))
}
