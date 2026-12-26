//! Local browser preview generator rendering deterministic static HTML snapshots
//! into `/tmp/sbm-web-preview/` for visual QA across themes, OS tabs, and quota states.

use std::fs;
use std::path::PathBuf;

use sbm_model::{
    DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, PortalOs, PortalViewModel, Protocol,
    RouteStrategy, Secret, Usage,
};
use sbm_web::render_portal_html;

fn sample_series(days: usize, scale_mib: u64) -> Vec<DailyTrafficPoint> {
    (0..days)
        .map(|i| {
            let day = (i % 30) + 1;
            let wave = ((i * 7 + 3) % 11 + 1) as u64;
            DailyTrafficPoint {
                date: format!("2026-11-{day:02}"),
                upload_bytes: wave * 120 * scale_mib * 1024 * 1024 / 100,
                download_bytes: wave * 640 * scale_mib * 1024 * 1024 / 100,
            }
        })
        .collect()
}

fn main() {
    let out_dir = PathBuf::from("/tmp/sbm-web-preview");
    fs::create_dir_all(&out_dir).expect("create /tmp/sbm-web-preview");

    let scenarios: Vec<(&str, &str, PortalViewModel)> = vec![
        (
            "normal-macos.html",
            "Normal usage · macOS UA · 4 protocols",
            PortalViewModel {
                quota_banner: None,
                username: "alice".to_string(),
                origin: "https://portal.example.com".to_string(),
                subscription_url: Secret::from(
                    "https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w",
                ),
                detected_os: PortalOs::MacOs,
                default_route: RouteStrategy::ChinaDirect,
                default_protocol: Protocol::Snell,
                enabled_protocols: vec![
                    Protocol::Snell,
                    Protocol::Trojan,
                    Protocol::Hysteria2,
                    Protocol::Naive,
                ],
                traffic_enabled: true,
                usage: Some(Usage {
                    version: ENVELOPE_VERSION,
                    cycle_start: "2026-12-01".to_string(),
                    cycle_end: "2026-12-31".to_string(),
                    timezone: "Asia/Shanghai".to_string(),
                    upload_bytes: 12 * 1024 * 1024 * 1024,
                    download_bytes: 84 * 1024 * 1024 * 1024,
                    total_bytes: 96 * 1024 * 1024 * 1024,
                    account_quota: None,
                    quota_protected_nodes: vec![],
                    billed_bytes: 192 * 1024 * 1024 * 1024,
                    relay_multiplier: 2.0,
                    plan_total_bytes: Some(1024 * 1024 * 1024 * 1024),
                    updated_at: "2026-12-08 15:30".to_string(),
                    nodes: Vec::new(),
                }),
                daily_series: sample_series(30, 120),
                show_user_domains: false,
                top_domains: Vec::new(),
            },
        ),
        (
            "near-quota-linux-domains.html",
            "Near quota warning (96%) · Linux UA · Top domains enabled",
            PortalViewModel {
                quota_banner: None,
                username: "research-lab".to_string(),
                origin: "https://portal.example.com".to_string(),
                subscription_url: Secret::from(
                    "https://portal.example.com/sub/ZY3JCODrsDneON5Luarfcg",
                ),
                detected_os: PortalOs::Linux,
                default_route: RouteStrategy::AiOnly,
                default_protocol: Protocol::Hysteria2,
                enabled_protocols: vec![Protocol::Snell, Protocol::Trojan, Protocol::Hysteria2],
                traffic_enabled: true,
                usage: Some(Usage {
                    version: ENVELOPE_VERSION,
                    cycle_start: "2026-12-01".to_string(),
                    cycle_end: "2026-12-31".to_string(),
                    timezone: "Asia/Shanghai".to_string(),
                    upload_bytes: 60 * 1024 * 1024 * 1024,
                    download_bytes: 432 * 1024 * 1024 * 1024,
                    total_bytes: 492 * 1024 * 1024 * 1024,
                    account_quota: Some(sbm_model::AccountQuotaUsage {
                        node_id: "main".to_string(),
                        limit_bytes: 1024 * 1024 * 1024 * 1024,
                        billed_bytes: 984 * 1024 * 1024 * 1024,
                        resume_date: "2027-01-01".to_string(),
                    }),
                    quota_protected_nodes: vec![],
                    billed_bytes: 984 * 1024 * 1024 * 1024,
                    relay_multiplier: 2.0,
                    plan_total_bytes: Some(1024 * 1024 * 1024 * 1024),
                    updated_at: "2026-12-08 15:30".to_string(),
                    nodes: Vec::new(),
                }),
                daily_series: sample_series(30, 320),
                show_user_domains: true,
                top_domains: vec![
                    DomainTrafficRow {
                        domain: "api.anthropic.com".to_string(),
                        upload_bytes: 4 * 1024 * 1024 * 1024,
                        download_bytes: 48 * 1024 * 1024 * 1024,
                        connections: 1842,
                    },
                    DomainTrafficRow {
                        domain: "github.com".to_string(),
                        upload_bytes: 2 * 1024 * 1024 * 1024,
                        download_bytes: 26 * 1024 * 1024 * 1024,
                        connections: 930,
                    },
                    DomainTrafficRow {
                        domain: "generativelanguage.googleapis.com".to_string(),
                        upload_bytes: 1024 * 1024 * 1024,
                        download_bytes: 14 * 1024 * 1024 * 1024,
                        connections: 615,
                    },
                ],
            },
        ),
        (
            "empty-telemetry-windows.html",
            "Empty telemetry · Windows UA · Single protocol",
            PortalViewModel {
                quota_banner: None,
                username: "carol".to_string(),
                origin: "https://portal.example.com".to_string(),
                subscription_url: Secret::from(
                    "https://portal.example.com/sub/VE04EfLaSqK76FY5daRSwg",
                ),
                detected_os: PortalOs::Windows,
                default_route: RouteStrategy::ChinaDirect,
                default_protocol: Protocol::Trojan,
                enabled_protocols: vec![Protocol::Trojan],
                traffic_enabled: true,
                usage: Some(Usage {
                    version: ENVELOPE_VERSION,
                    cycle_start: "2026-12-01".to_string(),
                    cycle_end: "2026-12-31".to_string(),
                    timezone: "Asia/Shanghai".to_string(),
                    upload_bytes: 0,
                    download_bytes: 0,
                    total_bytes: 0,
                    billed_bytes: 0,
                    relay_multiplier: 1.0,
                    account_quota: None,
                    quota_protected_nodes: vec![],
                    plan_total_bytes: None,
                    updated_at: "2026-12-08 15:30".to_string(),
                    nodes: Vec::new(),
                }),
                daily_series: Vec::new(),
                show_user_domains: false,
                top_domains: Vec::new(),
            },
        ),
        (
            "mobile-ios.html",
            "Mobile iOS UA · QR privacy blur & deep link",
            PortalViewModel {
                quota_banner: None,
                username: "dave".to_string(),
                origin: "https://portal.example.com".to_string(),
                subscription_url: Secret::from(
                    "https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w",
                ),
                detected_os: PortalOs::Ios,
                default_route: RouteStrategy::GfwProxy,
                default_protocol: Protocol::Snell,
                enabled_protocols: vec![Protocol::Snell, Protocol::Hysteria2],
                traffic_enabled: false,
                usage: None,
                daily_series: Vec::new(),
                show_user_domains: false,
                top_domains: Vec::new(),
            },
        ),
    ];

    let mut index = String::from(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>sbm-web Preview</title></head><body><h1>sbm-web Local Snapshots</h1><ul>",
    );
    for (filename, label, model) in scenarios {
        let html = render_portal_html(&model).expect("render preview");
        let dest = out_dir.join(filename);
        fs::write(&dest, html).expect("write snapshot");
        index.push_str(&format!(
            "<li><a href=\"{filename}\">{filename}</a> — {label}</li>"
        ));
        println!("wrote {}", dest.display());
    }
    index.push_str("</ul></body></html>");
    let index_path = out_dir.join("index.html");
    fs::write(&index_path, index).expect("write index.html");
    println!("wrote {}", index_path.display());
}
