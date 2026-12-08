//! HTML, SVG, privacy, zero-CDN, and XSS invariant tests for `crates/sbm-web`.

use sbm_model::{
    DailyTrafficPoint, DomainTrafficRow, PortalOs, PortalViewModel, Protocol, RouteStrategy,
    Secret, UsageV2,
};
use sbm_web::{PORTAL_JS, THEME_BOOT_JS, render_portal_html};

fn base_model() -> PortalViewModel {
    PortalViewModel {
        username: "alice".to_string(),
        origin: "https://portal.example.com".to_string(),
        subscription_url: Secret::from("https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w"),
        detected_os: PortalOs::MacOs,
        default_route: RouteStrategy::ChinaDirect,
        default_protocol: Protocol::Snell,
        enabled_protocols: vec![Protocol::Snell, Protocol::Trojan],
        traffic_enabled: true,
        usage: Some(UsageV2 {
            version: 2,
            cycle_start: "2026-12-01".to_string(),
            cycle_end: "2026-12-31".to_string(),
            timezone: "Asia/Shanghai".to_string(),
            upload_bytes: 1024 * 1024 * 1024,
            download_bytes: 5 * 1024 * 1024 * 1024,
            total_bytes: 6 * 1024 * 1024 * 1024,
            relay_multiplier: 2.0,
            plan_total_bytes: Some(100 * 1024 * 1024 * 1024),
            updated_at: "2026-12-08 15:30".to_string(),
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
        is_legacy_sbc_v1: false,
    }
}

#[test]
fn rendered_html_has_zero_external_assets_and_small_js_budget() {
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
    assert!(html.contains("点击显示凭据二维码"));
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
    assert!(html.contains("当前周期暂无可展示的每日流量数据"));
}

#[test]
fn quickstart_commands_match_v1_and_v2_release_cli_syntax() {
    let mut model = base_model();
    model.enabled_protocols.push(Protocol::Hysteria2);
    model.is_legacy_sbc_v1 = false;
    let v2 = render_portal_html(&model).expect("render v2 portal");
    assert!(v2.contains("sbc scope desktop on"));
    assert!(v2.contains("sbc mode tun"));
    assert!(v2.contains("sbc config brutal"));

    model.is_legacy_sbc_v1 = true;
    let v1 = render_portal_html(&model).expect("render v1 portal");
    assert!(v1.contains("sbc desktop on"));
    assert!(v1.contains("sbc tun on"));
    assert!(v1.contains("sbc brutal"));
    assert!(v1.contains("sbc --help"));
    assert!(!v1.contains("sbc scope desktop on"));
    assert!(!v1.contains("sbc config brutal"));
}
