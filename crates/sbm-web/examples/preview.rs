//! Deterministic, fixture-only subscriber pages for local browser review.
use sbm_model::{
    AccountQuotaUsage, DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, NodeSharedUsage,
    PortalNodeSummary, PortalOs, PortalQuotaBanner, PortalViewModel, Protocol, QuotaDecision,
    QuotaEnforcement, QuotaObservation, QuotaProtectedNode, RouteStrategy, Usage,
};
use sbm_web::render_portal_html;
use std::{fmt::Write, fs, path::Path};

fn sample(os: PortalOs, multi: bool) -> PortalViewModel {
    let mut nodes = Vec::new();
    if multi {
        nodes.push(PortalNodeSummary {
            name: "lax-a".into(),
            is_default: true,
            note: Some("适合日常浏览和视频通话".into()),
            shared_usage: Some(NodeSharedUsage {
                node_id: "lax-a".into(),
                used_bytes: 420 << 30,
                limit_bytes: 900 << 30,
                reset_date: Some("2026-12-01".into()),
                reset_at_unix: None,
                stale: false,
            }),
        });
    }
    nodes.push(PortalNodeSummary {
        name: "lax-b".into(),
        is_default: !multi,
        note: Some("晚间高峰备用".into()),
        shared_usage: Some(NodeSharedUsage {
            node_id: "lax-b".into(),
            used_bytes: 720 << 30,
            limit_bytes: 900 << 30,
            reset_date: Some("2026-12-15".into()),
            reset_at_unix: None,
            stale: false,
        }),
    });
    let daily_series = (1..=30)
        .map(|day| {
            let unit = ((day * 7 + 3) % 11 + 1) << 26;
            DailyTrafficPoint {
                date: format!("2026-11-{day:02}"),
                upload_bytes: unit,
                download_bytes: unit * 7,
            }
        })
        .collect();
    PortalViewModel {
        nodes,
        contact: Some("支持邮箱：help@example.org".into()),
        quota_banners: vec![],
        username: "alice".into(),
        origin: "https://portal.example.com".into(),
        subscription_url: "https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w".into(),
        detected_os: os,
        default_route: RouteStrategy::ChinaDirect,
        default_protocol: Protocol::Snell,
        enabled_protocols: vec![
            Protocol::Snell,
            Protocol::Trojan,
            Protocol::Hysteria2,
            Protocol::Naive,
        ],
        traffic_enabled: true,
        daily_series,
        show_user_domains: false,
        top_domains: vec![],
        usage: Some(Usage {
            version: ENVELOPE_VERSION,
            cycle_start: "2026-11-01".into(),
            cycle_end: "2026-11-30".into(),
            timezone: "Asia/Shanghai".into(),
            updated_at: "2026-11-30 15:30".into(),
            upload_bytes: 12 << 30,
            download_bytes: 84 << 30,
            total_bytes: 96 << 30,
            billed_bytes: 96 << 30,
            relay_multiplier: 1.0,
            plan_total_bytes: None,
            account_quota: None,
            quota_protected_nodes: vec![],
            nodes: vec![],
        }),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = Path::new("/tmp/sbm-web-preview");
    fs::create_dir_all(dir)?;
    let mut edge = sample(PortalOs::Android, false);
    edge.usage = None;
    edge.traffic_enabled = false;
    edge.daily_series.clear();
    let mut protected = edge.clone();
    protected.detected_os = PortalOs::Windows;
    protected.contact = None;
    protected.nodes[0].shared_usage = Some(NodeSharedUsage {
        node_id: "lax-b".into(),
        used_bytes: 900 << 30,
        limit_bytes: 900 << 30,
        reset_date: Some("2026-12-01".into()),
        reset_at_unix: None,
        stale: false,
    });
    protected.quota_banners.push(PortalQuotaBanner {
        node_name: "lax-b".into(),
        node: QuotaProtectedNode {
            node_id: "lax-b".into(),
            decision: QuotaDecision::Suspended,
            enforcement: QuotaEnforcement::Verified,
            observation: QuotaObservation::Disabled,
            resume_date: Some("2026-12-01".into()),
            reset_at_unix: None,
            node_protected: true,
            node_blocked: true,
            personal_exceeded: false,
            privileged_exempt: false,
            recovering: false,
        },
        subject_to_auto: false,
        measured: false,
    });
    let mut capped = sample(PortalOs::Linux, true);
    capped.usage.as_mut().unwrap().account_quota = Some(AccountQuotaUsage {
        node_id: "lax-a".into(),
        billed_bytes: 96 << 30,
        limit_bytes: 100 << 30,
        resume_date: "2026-12-01".into(),
    });
    capped.show_user_domains = true;
    capped.top_domains = ["docs.example.org", "api.example.org"]
        .into_iter()
        .map(|domain| DomainTrafficRow {
            domain: domain.into(),
            upload_bytes: 1 << 30,
            download_bytes: 8 << 30,
            connections: 184,
        })
        .collect();
    let mut empty = sample(PortalOs::MacOs, false);
    empty.daily_series.clear();
    let usage = empty.usage.as_mut().unwrap();
    usage.upload_bytes = 0;
    usage.download_bytes = 0;
    usage.total_bytes = 0;
    usage.billed_bytes = 0;
    let mut index = String::from(
        "<!doctype html><meta charset=utf-8><title>订阅门户预览</title><h1>订阅门户预览</h1><ul>",
    );
    for (file, model) in [
        ("multi-node-macos.html", sample(PortalOs::MacOs, true)),
        ("single-node-ios.html", sample(PortalOs::Ios, false)),
        ("edge-only-android.html", edge),
        ("personal-quota-linux-domains.html", capped),
        ("protected-no-usage-windows.html", protected),
        ("empty-telemetry-macos.html", empty),
    ] {
        fs::write(dir.join(file), render_portal_html(&model)?)?;
        writeln!(index, r#"<li><a href="{file}">{file}</a></li>"#)?;
    }
    index.push_str("</ul>");
    fs::write(dir.join("index.html"), index)?;
    println!("{}/index.html", dir.display());
    Ok(())
}
