//! Pure-Rust inline `<svg>` generators: rounded vector QR codes, segmented
//! billing quota bars, and 30-day stacked daily traffic charts.

use std::fmt::Write as _;

use qrcode::{Color, EcLevel, QrCode};
use sbm_model::{DailyTrafficPoint, Usage};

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

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn in_finder_zone(x: usize, y: usize, width: usize) -> bool {
    let tl = x < 7 && y < 7;
    let tr = x >= width.saturating_sub(7) && y < 7;
    let bl = x < 7 && y >= width.saturating_sub(7);
    tl || tr || bl
}

/// Render a high-contrast rounded vector `<svg>` QR code (EC level M, 4-module quiet zone).
///
/// Uses fixed high-contrast light surface (`#fffaf3`) and deep ink (`#26233a`) inside
/// the SVG frame so camera scanners work reliably under both light and dark portal themes.
pub fn render_qr_svg(content: &str) -> Result<String, String> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), EcLevel::M)
        .map_err(|err| format!("encode QR code: {err}"))?;
    let width = code.width();
    let quiet = 4usize;
    let total = width + quiet * 2;

    let mut svg = String::with_capacity(width * width * 24);
    let _ = write!(
        svg,
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" role="img" aria-label="sing-box 订阅二维码" shape-rendering="geometricPrecision"><rect width="{total}" height="{total}" rx="2" fill="#fffaf3"/>"##
    );

    // Draw smooth finder patterns (7x7 outer ring + 3x3 inner eye) at three corners.
    let corners = [(0usize, 0usize), (width - 7, 0), (0, width - 7)];
    for (cx, cy) in corners {
        let ox = cx + quiet;
        let oy = cy + quiet;
        let _ = write!(
            svg,
            r##"<rect x="{ox}" y="{oy}" width="7" height="7" rx="1.6" fill="#26233a"/><rect x="{ix}" y="{iy}" width="5" height="5" rx="1.0" fill="#fffaf3"/><rect x="{ex}" y="{ey}" width="3" height="3" rx="0.7" fill="#26233a"/>"##,
            ix = ox + 1,
            iy = oy + 1,
            ex = ox + 2,
            ey = oy + 2,
        );
    }

    // Draw remaining dark data modules as one compact path with rounded joins.
    svg.push_str(
        r##"<path fill="#26233a" stroke="#26233a" stroke-width=".18" stroke-linejoin="round" d=""##,
    );
    for y in 0..width {
        for x in 0..width {
            if in_finder_zone(x, y, width) {
                continue;
            }
            if code[(x, y)] == Color::Dark {
                let px = x + quiet;
                let py = y + quiet;
                let _ = write!(svg, "M{px}.1 {py}.1h.78v.78h-.78z");
            }
        }
    }
    svg.push_str(r#""/></svg>"#);
    Ok(svg)
}

pub(crate) struct Progress<'a> {
    pub billed: u64,
    pub cap: u64,
    pub percent: f64,
    pub reset: Option<&'a str>,
}

pub(crate) fn progress(usage: &Usage) -> Option<Progress<'_>> {
    if let Some(q) = &usage.account_quota
        && let Some(percent) = q.quota_percent()
    {
        return Some(Progress {
            billed: q.billed_bytes,
            cap: q.limit_bytes,
            percent,
            reset: Some(&q.resume_date),
        });
    }
    Some(Progress {
        billed: usage.billed_bytes(),
        cap: usage.plan_total_bytes?,
        percent: usage.quota_percent()?,
        reset: None,
    })
}

/// Render the segmented horizontal billing quota progress bar `<svg>`.
pub fn render_quota_bar_svg(usage: &Usage) -> String {
    let width = 600.0f64;
    let height = 14.0f64;

    let quota = progress(usage);
    let (up_w, down_w, fill_accent) = if let Some(q) = &quota {
        let pct = q.percent;
        let total_ratio = (pct / 100.0).clamp(0.0, 1.0);
        // Personal billed bytes have no all-node upload/download split.
        let up_share = if q.reset.is_none() && usage.total_bytes > 0 {
            ((usage.upload_bytes as f64) / (usage.total_bytes as f64)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let up_ratio = (total_ratio * up_share).clamp(0.0, total_ratio);
        let down_ratio = (total_ratio - up_ratio).max(0.0);
        let accent = if pct >= 95.0 {
            Some("var(--love)")
        } else if pct >= 80.0 {
            Some("var(--gold)")
        } else {
            None
        };
        (up_ratio * width, down_ratio * width, accent)
    } else if usage.total_bytes > 0 {
        let up_share = (usage.upload_bytes as f64) / (usage.total_bytes as f64);
        let down_share = (1.0 - up_share).max(0.0);
        (up_share * width, down_share * width, None)
    } else {
        (0.0, 0.0, None)
    };

    let up_color = fill_accent.unwrap_or("var(--foam)");
    let down_color = fill_accent.unwrap_or("var(--iris)");
    let title = if let Some(q) = quota {
        format!(
            "{} / {} ({:.1}%)",
            format_bytes(q.billed),
            format_bytes(q.cap),
            q.percent
        )
    } else {
        format!(
            "上传 {} · 下载 {} · 合计 {}",
            format_bytes(usage.upload_bytes),
            format_bytes(usage.download_bytes),
            format_bytes(usage.total_bytes),
        )
    };

    let mut svg = String::with_capacity(512);
    let _ = write!(
        svg,
        r#"<svg class="quota-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 14" preserveAspectRatio="none" role="img" aria-label="{}"><title>{}</title><defs><clipPath id="quota-clip"><rect x="0" y="0" width="600" height="14" rx="7"/></clipPath></defs><g clip-path="url(#quota-clip)"><rect x="0" y="0" width="{width}" height="{height}" fill="var(--surface-2)"/>"#,
        xml_escape(&title),
        xml_escape(&title),
    );
    if up_w > 0.0 {
        let _ = write!(
            svg,
            r#"<rect x="0" y="0" width="{up_w:.2}" height="{height}" fill="{up_color}"/>"#
        );
    }
    if down_w > 0.0 {
        let _ = write!(
            svg,
            r#"<rect x="{up_w:.2}" y="0" width="{down_w:.2}" height="{height}" fill="{down_color}"/>"#
        );
    }
    svg.push_str("</g></svg>");
    svg
}

/// Render a 30-day daily usage stacked bar chart `<svg>` (or a clean empty state).
pub fn render_daily_chart_svg(series: &[DailyTrafficPoint]) -> String {
    let max_bytes = series
        .iter()
        .map(DailyTrafficPoint::total_bytes)
        .max()
        .unwrap_or(0);
    if series.is_empty() || max_bytes == 0 {
        return r#"<svg class="chart-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 120" role="img" aria-label="暂无近期流量记录"><rect x="1" y="1" width="718" height="118" rx="10" fill="var(--surface-2)" stroke="var(--border)"/><text x="360" y="65" text-anchor="middle" fill="var(--muted)" font-size="13">暂无每日流量记录</text></svg>"#.to_string();
    }

    let left = 64.0f64;
    let right = 706.0f64;
    let top = 16.0f64;
    let bottom = 186.0f64;
    let plot_w = right - left;
    let plot_h = bottom - top;

    let mut svg = String::with_capacity(series.len() * 240 + 512);
    svg.push_str(
        r#"<svg class="chart-svg" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 720 218" role="img" aria-label="近 30 天每日上传和下载流量">"#,
    );

    // 4 horizontal gridlines (0%, 33%, 66%, 100%) with human-readable Y labels.
    for step in 0..=3 {
        let frac = (step as f64) / 3.0;
        let y = bottom - frac * plot_h;
        let tick_bytes = ((max_bytes as f64) * frac).round() as u64;
        let label = if step == 0 {
            "0".to_string()
        } else {
            format_bytes(tick_bytes)
        };
        let dash = if step == 0 {
            ""
        } else {
            r#" stroke-dasharray="3 3""#
        };
        let _ = write!(
            svg,
            r#"<line x1="{left:.1}" y1="{y:.1}" x2="{right:.1}" y2="{y:.1}" stroke="var(--border)" stroke-width="1"{dash}/><text x="{tx:.1}" y="{ty:.1}" text-anchor="end" fill="var(--muted)" font-size="10.5">{label}</text>"#,
            tx = left - 8.0,
            ty = y + 3.5,
            label = xml_escape(&label),
        );
    }

    let count = series.len();
    let slot = plot_w / (count as f64);
    let bar_w = (slot * 0.64).clamp(4.0, 22.0);

    for (idx, pt) in series.iter().enumerate() {
        let x = left + (idx as f64) * slot + (slot - bar_w) / 2.0;
        let total = pt.total_bytes();
        let down_h = ((pt.download_bytes as f64) / (max_bytes as f64)) * plot_h;
        let up_h = ((pt.upload_bytes as f64) / (max_bytes as f64)) * plot_h;
        let down_y = bottom - down_h;
        let up_y = down_y - up_h;
        let tooltip = format!(
            "{} · 上传 {} · 下载 {} · 合计 {}",
            pt.date,
            format_bytes(pt.upload_bytes),
            format_bytes(pt.download_bytes),
            format_bytes(total),
        );

        let _ = write!(
            svg,
            "<g tabindex=\"0\"><title>{}</title>",
            xml_escape(&tooltip)
        );
        if down_h > 0.2 {
            let _ = write!(
                svg,
                r#"<rect x="{x:.2}" y="{down_y:.2}" width="{bar_w:.2}" height="{down_h:.2}" rx="2" fill="var(--iris)"/>"#
            );
        }
        if up_h > 0.2 {
            let _ = write!(
                svg,
                r#"<rect x="{x:.2}" y="{up_y:.2}" width="{bar_w:.2}" height="{up_h:.2}" rx="2" fill="var(--foam)"/>"#
            );
        }
        svg.push_str("</g>");

        let show_tick = idx == 0 || idx + 1 == count || (count >= 10 && idx % 5 == 0);
        if show_tick {
            let short_date = pt.date.get(5..).unwrap_or(&pt.date);
            let cx = x + bar_w / 2.0;
            let _ = write!(
                svg,
                r#"<text x="{cx:.1}" y="206" text-anchor="middle" fill="var(--muted)" font-size="10.5">{}</text>"#,
                xml_escape(short_date),
            );
        }
    }

    svg.push_str("</svg>");
    svg
}
