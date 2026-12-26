//! HTML, SVG, privacy, zero-CDN, and XSS invariant tests for `crates/sbm-web`.

use sbm_model::{
    DailyTrafficPoint, DomainTrafficRow, ENVELOPE_VERSION, PortalOs, PortalViewModel, Protocol,
    RouteStrategy, Secret, Usage,
};
use sbm_web::{PORTAL_JS, THEME_BOOT_JS, render_portal_html};

#[test]
fn independent_quota_banner_is_escaped() {
    let mut m = base_model();
    m.usage = None;
    m.quota_banner = Some(sbm_model::PortalQuotaBanner {
        node: sbm_model::QuotaProtectedNode {
            node_id: "main".into(),
            decision: sbm_model::QuotaDecision::Suspended,
            enforcement: sbm_model::QuotaEnforcement::Verified,
            observation: sbm_model::QuotaObservation::Disabled,
            resume_date: Some("保护期 <script>".into()),
            node_protected: true,
            node_blocked: true,
            personal_exceeded: false,
            privileged_exempt: false,
            recovering: false,
        },
        subject_to_auto: false,
        measured: false,
    });
    let html = sbm_web::render_portal_html(&m).unwrap();
    assert!(html.contains("门户节点当前处于流量保护期"));
    m.quota_banner.as_mut().unwrap().node.privileged_exempt = true;
    assert!(
        render_portal_html(&m)
            .unwrap()
            .contains("门户节点处于流量保护期，当前账户不受此次限制")
    );
    assert!(html.contains("保护期 &#60;script&#62;") || html.contains("保护期 &lt;script&gt;"));
}
#[test]
fn only_positive_personal_quota_renders_progress() {
    let mut m = base_model();
    let shared = render_portal_html(&m).unwrap();
    for forbidden in [
        "共享套餐参考",
        "12.0%",
        "class=\"quota-svg\"",
        "个人配额使用率",
    ] {
        assert!(!shared.contains(forbidden));
    }
    m.usage.as_mut().unwrap().account_quota = Some(sbm_model::AccountQuotaUsage {
        node_id: "main".into(),
        limit_bytes: 8 << 30,
        billed_bytes: 2 << 30,
        resume_date: "2027-01-01".into(),
    });
    let personal = render_portal_html(&m).unwrap();
    assert!(personal.contains("门户节点个人月配额") && personal.contains("预计 2027-01-01 重置"));
    assert!(personal.contains("25.0%</span>") && personal.contains("width=\"150.00\""));
    assert!(!personal.contains("12.0%"));
    m.usage
        .as_mut()
        .unwrap()
        .account_quota
        .as_mut()
        .unwrap()
        .limit_bytes = 0;
    assert_eq!(render_portal_html(&m).unwrap(), shared);
}

fn base_model() -> PortalViewModel {
    PortalViewModel {
        quota_banner: None,
        username: "alice".to_string(),
        origin: "https://portal.example.com".to_string(),
        subscription_url: Secret::from("https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w"),
        detected_os: PortalOs::MacOs,
        default_route: RouteStrategy::ChinaDirect,
        default_protocol: Protocol::Snell,
        enabled_protocols: vec![Protocol::Snell, Protocol::Trojan],
        traffic_enabled: true,
        usage: Some(Usage {
            version: ENVELOPE_VERSION,
            cycle_start: "2026-12-01".to_string(),
            cycle_end: "2026-12-31".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            upload_bytes: 1024 * 1024 * 1024,
            download_bytes: 5 * 1024 * 1024 * 1024,
            total_bytes: 6 * 1024 * 1024 * 1024,
            billed_bytes: 12 * 1024 * 1024 * 1024,
            relay_multiplier: 2.0,
            plan_total_bytes: Some(100 * 1024 * 1024 * 1024),
            account_quota: None,
            quota_protected_nodes: vec![],
            updated_at: "2026-12-08 15:30".to_string(),
            nodes: Vec::new(),
        }),
        daily_series: vec![
            DailyTrafficPoint {
                date: "2026-12-07".to_string(),
                upload_bytes: 512 * 1024 * 1024,
                download_bytes: 2 * 1024 * 1024 * 1024,
            },
            DailyTrafficPoint {
                date: "2026-12-08".to_string(),
                upload_bytes: 512 * 1024 * 1024,
                download_bytes: 3 * 1024 * 1024 * 1024,
            },
        ],
        show_user_domains: false,
        top_domains: vec![DomainTrafficRow {
            domain: "secret-domain.example".to_string(),
            upload_bytes: 100,
            download_bytes: 200,
            connections: 3,
        }],
    }
}

#[test]
fn rendered_html_has_zero_external_assets_and_small_js_budget() {
    assert!(sbm_web::PORTAL_CSS.len() < 12 * 1024);
    let total_js_bytes = THEME_BOOT_JS.len() + PORTAL_JS.len();
    assert!(
        total_js_bytes < 3072,
        "inline JS exceeded 3 KB budget: {total_js_bytes} bytes"
    );

    let html = render_portal_html(&base_model()).expect("render portal");
    assert!(!html.contains("<link "));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<img "));
    assert!(!html.contains("@import"));
    assert!(!html.contains("fonts.googleapis.com"));
    assert!(!html.contains("cdn."));
}

#[test]
fn credential_is_masked_by_default_and_qr_is_privacy_blurred() {
    let html = render_portal_html(&base_model()).expect("render portal");
    assert!(html.contains(">https://portal.example.com/sub/Gs7N••••••••ky8w</span>"));
    assert!(html.contains(r#"data-blurred="true""#));
    assert!(html.contains("点击查看订阅二维码"));
    assert!(html.contains("订阅二维码，默认已模糊防窥"));
    assert!(html.contains(r#"<svg xmlns="http://www.w3.org/2000/svg""#));
}

#[test]
fn ssr_preselects_detected_os_tab_and_filters_enabled_protocols() {
    for os in [
        PortalOs::MacOs,
        PortalOs::Linux,
        PortalOs::Windows,
        PortalOs::Ios,
        PortalOs::Android,
    ] {
        let mut model = base_model();
        model.detected_os = os;
        let html = render_portal_html(&model).expect("render");
        let checked_marker = format!(r#"id="os-{}" checked"#, os.id());
        assert!(
            html.contains(&checked_marker),
            "expected preselected radio {checked_marker}"
        );
    }

    let html = render_portal_html(&base_model()).expect("render");
    assert!(html.contains("<strong>Snell v6</strong>"));
    assert!(html.contains("<strong>Trojan</strong>"));
    assert!(html.contains("老牌兼容备用。对各类网络环境兼容性好"));
    assert!(!html.contains("<strong>Hysteria2 + Brutal</strong>"));
    assert!(!html.contains("<strong>Naive</strong>"));
}

#[test]
fn domains_table_respects_flag_and_escapes_untrusted_text() {
    let mut model = base_model();
    let hidden = render_portal_html(&model).expect("render hidden domains");
    assert!(!hidden.contains("secret-domain.example"));

    model.show_user_domains = true;
    model.username = "alice<script>alert(1)</script>".to_string();
    model.top_domains[0].domain = "bad\"'><img src=x>.example".to_string();
    let shown = render_portal_html(&model).expect("render shown domains");
    assert!(shown.contains("热门访问域名"));
    assert!(!shown.contains("<script>alert(1)</script>"));
    assert!(!shown.contains("<img src=x>"));
    assert!(
        shown.contains("&lt;script&gt;alert(1)&lt;/script&gt;")
            || shown.contains("&#60;script&#62;alert(1)&#60;/script&#62;")
    );
}

#[test]
fn empty_daily_series_renders_graceful_empty_chart_svg() {
    let mut model = base_model();
    model.daily_series.clear();
    let html = render_portal_html(&model).expect("render empty chart");
    assert!(html.contains("暂无每日流量记录"));
}

#[test]
fn mobile_config_links_are_distinct_from_desktop_install_links() {
    let html = render_portal_html(&base_model()).unwrap();
    let buttons: Vec<_> = html
        .lines()
        .filter(|line| line.contains("data-copy-text=") && line.contains("?format=mobile"))
        .collect();
    assert_eq!(buttons.len(), 2);
    assert!(
        buttons
            .iter()
            .all(|line| line.contains(">复制手机版配置链接</button>"))
    );
    let windows = html
        .split_once(r#"<div class="os-panel" data-panel="windows">"#)
        .unwrap()
        .1
        .split_once("</ol>")
        .unwrap()
        .0;
    assert!(windows.contains(">复制订阅链接</button>"));
    assert!(!windows.contains("?format=mobile"));
    assert!(
        windows.contains("终端提示为英文；粘贴订阅链接时会隐藏显示，粘贴一次后直接按回车即可。")
    );
}

#[test]
fn quickstart_commands_match_sbc_cli_syntax() {
    let mut model = base_model();
    model.enabled_protocols.push(Protocol::Hysteria2);
    let html = render_portal_html(&model).expect("render portal");
    assert!(html.contains("安装完成后浏览器等桌面应用与终端默认都会走代理"));
    assert!(html.contains("个人 GNOME 桌面安装后默认同时接管桌面应用与终端"));
    assert!(html.contains("服务器或共享环境仅作用于终端"));
    assert!(html.contains("默认作用于终端；重新打开终端"));
    assert!(html.contains("sbc scope desktop on"));
    assert!(html.contains("需要输入管理员密码"));
    assert!(html.contains("sbc mode tun"));
    assert!(html.contains("sbc config brutal"));
}
