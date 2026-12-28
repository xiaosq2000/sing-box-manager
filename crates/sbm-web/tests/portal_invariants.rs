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
    m.traffic_enabled = false;
    m.quota_banners.push(sbm_model::PortalQuotaBanner {
        node_name: "  ".into(),
        node: sbm_model::QuotaProtectedNode {
            node_id: "main".into(),
            decision: sbm_model::QuotaDecision::Suspended,
            enforcement: sbm_model::QuotaEnforcement::Verified,
            observation: sbm_model::QuotaObservation::Disabled,
            resume_date: Some("保护期 <script>".into()),
            reset_at_unix: None,
            node_protected: true,
            node_blocked: true,
            personal_exceeded: false,
            privileged_exempt: false,
            recovering: false,
        },
        subject_to_auto: false,
    });
    let mut edge = m.quota_banners[0].clone();
    edge.node_name = "Edge <img>".into();
    edge.node.node_id = "edge".into();
    m.quota_banners.push(edge);
    let html = render_portal_html(&m).unwrap();
    assert_eq!(html.matches(r#"<aside class="notice""#).count(), 2);
    assert!(html.contains("main 当前处于流量保护期"));
    assert!(html.contains("Edge &#60;img&#62;") || html.contains("Edge &lt;img&gt;"));
    assert!(!html.contains("Edge <img>") && !html.contains("保护期 <script>"));
    m.quota_banners[0].node.privileged_exempt = true;
    assert!(
        render_portal_html(&m)
            .unwrap()
            .contains("main 处于流量保护期，当前账户不受此次限制")
    );
    assert!(html.contains("保护期 &#60;script&#62;") || html.contains("保护期 &lt;script&gt;"));

    // Non-blocking sync-lag entries (Allowed/Unknown without active restriction) must not emit top banners.
    m.quota_banners = vec![
        sbm_model::PortalQuotaBanner {
            node_name: "LAX-A".into(),
            node: sbm_model::QuotaProtectedNode {
                node_id: "main".into(),
                decision: sbm_model::QuotaDecision::Allowed,
                enforcement: sbm_model::QuotaEnforcement::Verified,
                observation: sbm_model::QuotaObservation::Degraded,
                resume_date: None,
                reset_at_unix: None,
                node_protected: false,
                node_blocked: false,
                personal_exceeded: false,
                privileged_exempt: false,
                recovering: false,
            },
            subject_to_auto: true,
        },
        sbm_model::PortalQuotaBanner {
            node_name: "LAX-B <edge>".into(),
            node: sbm_model::QuotaProtectedNode {
                node_id: "edge".into(),
                decision: sbm_model::QuotaDecision::Unknown,
                enforcement: sbm_model::QuotaEnforcement::Unknown,
                observation: sbm_model::QuotaObservation::Degraded,
                resume_date: None,
                reset_at_unix: None,
                node_protected: false,
                node_blocked: false,
                personal_exceeded: false,
                privileged_exempt: false,
                recovering: false,
            },
            subject_to_auto: true,
        },
    ];
    let suppressed_html = render_portal_html(&m).unwrap();
    assert_eq!(
        suppressed_html.matches(r#"<aside class="notice""#).count(),
        0
    );

    // Active restrictions use plain-language syncing / delayed-data wording and escape node names.
    m.quota_banners = vec![
        sbm_model::PortalQuotaBanner {
            node_name: "LAX-A".into(),
            node: sbm_model::QuotaProtectedNode {
                node_id: "main".into(),
                decision: sbm_model::QuotaDecision::Suspended,
                enforcement: sbm_model::QuotaEnforcement::Verified,
                observation: sbm_model::QuotaObservation::Degraded,
                resume_date: None,
                reset_at_unix: None,
                node_protected: true,
                node_blocked: true,
                personal_exceeded: false,
                privileged_exempt: false,
                recovering: false,
            },
            subject_to_auto: true,
        },
        sbm_model::PortalQuotaBanner {
            node_name: "LAX-B <edge>".into(),
            node: sbm_model::QuotaProtectedNode {
                node_id: "edge".into(),
                decision: sbm_model::QuotaDecision::Suspended,
                enforcement: sbm_model::QuotaEnforcement::Unknown,
                observation: sbm_model::QuotaObservation::Degraded,
                resume_date: None,
                reset_at_unix: None,
                node_protected: true,
                node_blocked: true,
                personal_exceeded: false,
                privileged_exempt: false,
                recovering: false,
            },
            subject_to_auto: true,
        },
    ];
    let degraded_html = render_portal_html(&m).unwrap();
    assert_eq!(degraded_html.matches(r#"<aside class="notice""#).count(), 2);
    assert!(degraded_html.contains("LAX-A 当前处于流量保护期；流量统计数据可能有延迟"));
    assert!(
        degraded_html.contains("LAX-B &#60;edge&#62; 流量限制状态同步中；流量统计数据可能有延迟")
            || degraded_html
                .contains("LAX-B &lt;edge&gt; 流量限制状态同步中；流量统计数据可能有延迟")
    );
    assert!(
        !degraded_html.contains("<edge>")
            && !degraded_html.contains("流量统计降级")
            && !degraded_html.contains("执行回执未知")
    );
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
    assert!(personal.contains(">12.0 GiB</dd>"));
    assert!(personal.contains("个人配额\u{3000}2.00 GiB / 8.00 GiB · 25.0%</span>"));
    assert!(personal.contains("预计 2027-01-01 重置") && personal.contains("width=\"150.00\""));
    assert!(!personal.contains("12.0%") && !personal.contains("quota-clip"));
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
        nodes: vec![],
        contact: None,
        quota_banners: vec![],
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
    assert!(html.contains("@supports (color: oklch(0 0 0))"));
    assert!(!html.contains("box-shadow") && !html.contains("下载 JSON"));
    assert!(html.contains(r#"<button type="button" class="qr-toggle" data-qr-toggle"#));
    let theme = html
        .split_once(r#"id="theme-toggle""#)
        .unwrap()
        .1
        .split_once("</button>")
        .unwrap()
        .0;
    assert!(theme.contains("aria-label") && theme.contains("title=") && theme.contains("<svg"));
    assert!(!theme.contains("aria-pressed"));
    assert!(PORTAL_JS.contains(r#"if (!document.execCommand("copy"))"#));
    assert!(
        html.contains("点击显示二维码") && html.contains("#111111") && html.contains("#ffffff")
    );
    assert!(!html.contains("<details open") && !html.contains("<summary>联系管理员</summary>"));
    let footer = html.split_once("<footer>").unwrap().1;
    let i_guide = footer.find("<summary>使用说明</summary>").unwrap();
    let i_faq = footer.find("<summary>常见问题</summary>").unwrap();
    let i_usage = footer.find("<summary>个人用量</summary>").unwrap();
    assert!(i_guide < i_faq && i_faq < i_usage);
    assert!(html.find("订阅链接").unwrap() < html.find("ipcheck.ing").unwrap());
    assert!(!html.contains("浏览器等桌面应用也会走代理吗"));
    assert!(!html.contains("可在面板中开启桌面范围"));
    let guide = html.split_once("<summary>使用说明</summary>").unwrap().1;
    assert!(guide.find("常用命令").unwrap() < guide.find("分流模式").unwrap());
}

#[test]
fn credential_is_masked_by_default_and_qr_is_privacy_blurred() {
    let html = render_portal_html(&base_model()).expect("render portal");
    assert!(html.contains(">https://portal.example.com/sub/Gs7N••••••••ky8w</span>"));
    assert!(html.contains(r#"data-blurred="true""#));
    assert!(html.contains("点击显示二维码"));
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
    let reference = html.split_once("<summary>使用说明</summary>").unwrap().1;
    assert!(reference.contains("Snell v6") && reference.contains("Trojan"));
    assert!(!reference.contains("Hysteria2") && !reference.contains("Naive"));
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
    assert!(shown.contains("<details><summary>查看热门访问域名</summary>"));
    assert!(shown.contains("&#60;img src=x&#62;"));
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
    assert_eq!(buttons.len(), 1);
    assert!(buttons[0].contains(">复制配置链接</button>"));
    assert_eq!(
        html.matches(r#"data-copy-text="https://portal.example.com/sub/Gs7Ne0JyRFlItsrdAAky8w""#)
            .count(),
        1
    );
    assert!(html.contains("install.sh") && html.contains("install.ps1"));
    let (main, reference) = html.split_once("<footer>").unwrap();
    for text in ["GNOME", "brutal", "TUN", "sbc mode tun"] {
        assert!(!main.contains(text));
    }
    for command in [
        "sbc on / off",
        "sbc route ai-only",
        "sbc mode tun",
        "sbc check",
    ] {
        assert!(reference.contains(command));
    }
}

#[test]
fn nodes_and_contact_are_escaped_plain_text() {
    let mut m = base_model();
    m.nodes.push(sbm_model::PortalNodeSummary {
        name: "<name>".into(),
        is_default: true,
        note: Some("<note>".into()),
        shared_usage: None,
    });
    m.contact = Some("https://example.org/<contact>".into());
    m.daily_series[1].date = "2026-<date>".into();
    let html = render_portal_html(&m).unwrap();
    let nodes = html
        .split_once(r#"<details id="nodes"><summary>可用节点</summary>"#)
        .unwrap()
        .1
        .split_once("</details>")
        .unwrap()
        .0;
    assert!(nodes.contains("&#60;name&#62;") && nodes.contains("&#60;note&#62;"));
    assert!(nodes.contains("默认") && !nodes.contains("Snell") && !nodes.contains("Trojan"));
    assert!(html.contains("&#60;date&#62;") && !html.contains("<date>"));
    assert!(html.contains("<details><summary>联系管理员</summary><p>https://example.org/&#60;contact&#62;</p></details>"));
    assert!(!html.contains(r#"href="https://example.org/"#));
    let footer = html.split_once("<footer>").unwrap().1;
    let order = [
        "<summary>使用说明</summary>",
        "<summary>常见问题</summary>",
        "<summary>可用节点</summary>",
        "<summary>个人用量</summary>",
        "<summary>联系管理员</summary>",
    ]
    .map(|marker| footer.find(marker).unwrap());
    assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(html.contains("建议在配置详情中开启自动更新。") && !html.contains("先选节点"));
    m.nodes.push(sbm_model::PortalNodeSummary {
        name: "other".into(),
        is_default: false,
        note: None,
        shared_usage: None,
    });
    let html = render_portal_html(&m).unwrap();
    assert!(
        html.contains("先选节点、再选线路") && !html.contains("建议在配置详情中开启自动更新。")
    );
}

#[test]
fn shared_usage_renders_color_tiers_expands_nodes_and_escapes_reset_date() {
    let mut m = base_model();
    m.nodes = vec![
        sbm_model::PortalNodeSummary {
            name: "Tokyo".into(),
            is_default: true,
            note: Some("CN2".into()),
            shared_usage: Some(sbm_model::NodeSharedUsage {
                node_id: "tokyo".into(),
                used_bytes: 420 << 30,
                limit_bytes: 900 << 30,
                reset_date: Some("2027-01-15".into()),
                reset_at_unix: None,
                stale: false,
            }),
        },
        sbm_model::PortalNodeSummary {
            name: "Singapore".into(),
            is_default: false,
            note: None,
            shared_usage: Some(sbm_model::NodeSharedUsage {
                node_id: "sg".into(),
                used_bytes: 720 << 30,
                limit_bytes: 900 << 30,
                reset_date: Some("2027-01-20".into()),
                reset_at_unix: None,
                stale: true,
            }),
        },
        sbm_model::PortalNodeSummary {
            name: "Los Angeles".into(),
            is_default: false,
            note: None,
            shared_usage: Some(sbm_model::NodeSharedUsage {
                node_id: "lax".into(),
                used_bytes: 900 << 30,
                limit_bytes: 900 << 30,
                reset_date: Some("2027-02-<script>".into()),
                reset_at_unix: None,
                stale: false,
            }),
        },
    ];
    let html = render_portal_html(&m).unwrap();
    assert!(html.contains(r#"<details id="nodes" open><summary>可用节点</summary>"#));
    assert!(html.contains(r#"<p class="nodes-caption">共享用量</p>"#));
    assert!(html.contains("<span>剩余 480 GiB</span><small>已用 46.7%</small>"));
    assert!(html.contains("重置日 2027/01/15"));
    assert!(html.contains(r#"fill="var(--success)""#));
    assert!(html.contains(
        "<span>剩余 180 GiB</span><small>已用 80.0%</small><small>流量统计数据可能有延迟</small>"
    ));
    assert!(!html.contains(r#"<aside class="notice""#) && !html.contains("旧数据"));
    assert!(html.contains(r#"fill="var(--warn)""#));
    assert!(html.contains("<span>剩余 0 B</span><small>已用 100.0%</small>"));
    assert!(html.contains(r#"fill="var(--danger)""#));
    assert!(!html.contains("共享用量 ·"));
    assert!(!html.contains("2027/02/<script>"));
    assert!(
        html.contains("重置日 2027/02/&#60;script&#62;")
            || html.contains("重置日 2027/02/&lt;script&gt;")
    );
}

#[test]
fn usage_and_domains_are_absent_without_telemetry() {
    let mut m = base_model();
    m.show_user_domains = true;
    m.usage = None;
    let html = render_portal_html(&m).unwrap();
    assert!(!html.contains("个人用量") && !html.contains("secret-domain.example"));
}
