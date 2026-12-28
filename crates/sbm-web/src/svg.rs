//! Inline, theme-aware usage graphics and a scanner-safe, fixed-contrast QR code.

use askama::Template;
use qrcode::{Color, EcLevel, QrCode};
use sbm_model::{DailyTrafficPoint, Usage};
use std::fmt::Write as _;

/// Format bytes cleanly with binary IEC units (`tabular-nums` friendly).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx + 1 < UNITS.len() {
        value /= 1024.0;
        idx += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[idx])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[idx])
    } else {
        format!("{value:.2} {}", UNITS[idx])
    }
}

pub fn render_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
        .map_err(|err| format!("encode QR code: {err}"))?;
    let width = code.width();
    const QUIET: usize = 4;
    let size = width + QUIET * 2;
    let mut svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" aria-hidden="true" shape-rendering="crispEdges"><rect width="{size}" height="{size}" fill="#ffffff"/><path fill="#111111" d=""##
    );
    // One path segment per contiguous run of dark modules.
    for y in 0..width {
        let mut x = 0;
        while x < width {
            if code[(x, y)] == Color::Light {
                x += 1;
                continue;
            }
            let start = x;
            while x < width && code[(x, y)] == Color::Dark {
                x += 1;
            }
            let len = x - start;
            let _ = write!(svg, "M{} {}h{len}v1h-{len}z", start + QUIET, y + QUIET);
        }
    }
    svg.push_str(r#""/></svg>"#);
    Ok(svg)
}

pub fn render_quota_bar_svg(usage: &Usage) -> String {
    let Some(pct) = usage.account_quota.as_ref().and_then(|q| q.quota_percent()) else {
        return String::new();
    };
    let ink = if pct >= 95.0 {
        "var(--danger)"
    } else if pct >= 80.0 {
        "var(--warn)"
    } else {
        "currentColor"
    };
    let fill = pct.clamp(0.0, 100.0) * 6.0;
    format!(
        r#"<svg class="quota-svg" viewBox="0 0 600 4" preserveAspectRatio="none" role="img" aria-label="个人配额使用率 {pct:.1}%"><rect width="600" height="4" rx="2" fill="var(--border)"/><rect width="{fill:.2}" height="4" rx="2" fill="{ink}"/></svg>"#
    )
}

pub fn render_shared_usage_bar_svg(pct: f64, remaining_text: &str) -> String {
    let ink = if pct >= 90.0 {
        "var(--danger)"
    } else if pct >= 70.0 {
        "var(--warn)"
    } else {
        "var(--success)"
    };
    let fill = pct.clamp(0.0, 100.0) * 6.0;
    format!(
        r#"<svg class="quota-svg" viewBox="0 0 600 4" preserveAspectRatio="none" role="img" aria-label="共享用量已用 {pct:.1}%，剩余 {remaining_text}"><rect width="600" height="4" rx="2" fill="var(--border)"/><rect width="{fill:.2}" height="4" rx="2" fill="{ink}"/></svg>"#
    )
}

#[derive(Template)]
#[template(
    ext = "html",
    source = r#"<g><title>{{ date }} · 上传 {{ up }} · 下载 {{ down }} · 合计 {{ total }}</title>
<rect x="{{ x }}" y="{{ top }}" width="12" height="{{ up_height }}" fill="var(--bar-up)"/>
<rect x="{{ x }}" y="{{ middle }}" width="12" height="{{ down_height }}" fill="var(--bar-down)"/>
{% if let Some(label) = tick %}<text x="{{ x + 6 }}" y="166" text-anchor="middle">{{ label }}</text>{% endif %}</g>"#
)]
struct Day<'a> {
    date: &'a str,
    tick: Option<&'a str>,
    x: usize,
    top: u32,
    middle: u32,
    up_height: u32,
    down_height: u32,
    up: String,
    down: String,
    total: String,
}

pub fn render_daily_chart_svg(series: &[DailyTrafficPoint]) -> String {
    let series = &series[series.len().saturating_sub(30)..];
    let max = series
        .iter()
        .map(DailyTrafficPoint::total_bytes)
        .max()
        .unwrap_or(0);
    if max == 0 {
        return r#"<svg class="chart-svg" viewBox="0 0 640 80" role="img" aria-label="暂无每日流量记录"><text x="320" y="44" text-anchor="middle">暂无每日流量记录</text></svg>"#.into();
    }
    let mut svg = String::from(
        r#"<svg class="chart-svg" viewBox="0 0 640 176" role="img" aria-label="近 30 天每日上传和下载流量">"#,
    );
    for step in 0..=2 {
        let y = 140 - 64 * step;
        let label = format_bytes((max as f64 * step as f64 / 2.0).round() as u64);
        let _ = write!(
            svg,
            r#"<path d="M84 {y}H640" stroke="var(--border)" stroke-width="1" vector-effect="non-scaling-stroke"/><text x="76" y="{}" text-anchor="end">{label}</text>"#,
            y + 4
        );
    }
    let height = |bytes: u64| (bytes as f64 / max as f64 * 128.0).round() as u32;
    for (i, point) in series.iter().enumerate() {
        let slot = 30 - series.len() + i;
        let down_height = height(point.download_bytes);
        let total_height = height(point.total_bytes());
        let day = Day {
            date: &point.date,
            tick: (slot % 6 == 5).then(|| point.date.get(5..).unwrap_or(&point.date)),
            x: 88 + 18 * slot,
            top: 140 - total_height,
            middle: 140 - down_height,
            up_height: total_height - down_height,
            down_height,
            up: format_bytes(point.upload_bytes),
            down: format_bytes(point.download_bytes),
            total: format_bytes(point.total_bytes()),
        };
        day.render_into(&mut svg).expect("writing to a String");
    }
    svg.push_str("</svg>");
    svg
}
