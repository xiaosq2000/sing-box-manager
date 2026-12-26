//! Shared frameless list, preview, shortcuts and modal layout. No application state or I/O.
use crate::{Glyphs, SemanticRole, Spinner, display_width, pad_right_display, split_version_diff};
use ratatui::{
    Frame,
    layout::Rect,
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Clear, Paragraph},
};

pub type Row = Line<'static>;
pub type Hints = Vec<(&'static str, &'static str)>;

pub struct Ui {
    pub zh: bool,
    pub color: bool,
    pub glyphs: Glyphs,
}

pub enum Header {
    Sbc(Row),
    SbcMasked(Row),
    Sbm,
}

pub struct Screen {
    pub status: Row,
    pub banner: Option<Row>,
    pub heading: Row,
    pub rows: Vec<Row>,
    pub cursor: Option<usize>,
    pub detail: Vec<Row>,
    pub compact: [Row; 2],
    pub keys: Hints,
}

pub struct Dialog {
    pub title: &'static str,
    pub info: Vec<Row>,
    pub items: Vec<Row>,
}

impl Ui {
    pub fn style(&self, role: SemanticRole) -> Style {
        if role == SemanticRole::Muted {
            return Style::default().dim();
        }
        if !self.color {
            return Style::default();
        }
        match role {
            SemanticRole::Accent => Style::default().fg(Color::Cyan),
            SemanticRole::Ok => Style::default().fg(Color::Green),
            SemanticRole::Warn => Style::default().fg(Color::Yellow),
            SemanticRole::Error => Style::default().fg(Color::Red),
            SemanticRole::Info => Style::default().fg(Color::Blue),
            SemanticRole::Muted => Style::default().dim(),
        }
    }

    pub fn span(&self, text: impl Into<String>, role: SemanticRole) -> Span<'static> {
        Span::styled(text.into(), self.style(role))
    }

    pub fn span_bold(&self, text: impl Into<String>, role: SemanticRole) -> Span<'static> {
        self.span(text, role).bold()
    }

    pub fn version_diff(&self, old: &str, new: &str) -> Vec<Span<'static>> {
        let (prefix, tail) = split_version_diff(old, new);
        vec![
            self.span(prefix, SemanticRole::Muted),
            self.span(tail, SemanticRole::Ok),
        ]
    }

    pub fn t(&self, zh: &'static str, en: &'static str) -> &'static str {
        if self.zh { zh } else { en }
    }

    pub fn field(&self, label: &str, value: &str) -> Row {
        let width = display_width(label).saturating_add(2).max(14);
        Line::from(vec![
            self.span(pad_right_display(label, width), SemanticRole::Muted),
            value.to_owned().into(),
        ])
    }

    pub fn power(&self, enabled: bool) -> Row {
        let icon = self.glyphs.power(enabled);
        Line::from(if enabled {
            self.span_bold(
                format!("{icon} {}", self.t("已开启", "On")),
                SemanticRole::Ok,
            )
        } else {
            self.span(
                format!("{icon} {}", self.t("已关闭", "Off")),
                SemanticRole::Muted,
            )
        })
    }

    pub fn line_gutter(&self, nested: bool, current: bool, enabled: bool) -> Span<'static> {
        let indent = if nested { "  " } else { "" };
        if !current {
            return Span::raw(format!("{indent}  "));
        }
        let role = if enabled {
            SemanticRole::Ok
        } else {
            SemanticRole::Muted
        };
        self.span(format!("{indent}{} ", self.mark(enabled)), role)
    }

    pub fn latency(&self, ms: f64) -> Span<'static> {
        let rounded = ms.round().max(0.0) as u64;
        let role = if rounded <= 200 {
            SemanticRole::Ok
        } else if rounded <= 500 {
            SemanticRole::Warn
        } else {
            SemanticRole::Error
        };
        self.span(format!("{rounded} ms"), role)
    }

    pub fn mark(&self, on: bool) -> &'static str {
        if on {
            self.glyphs.active
        } else {
            self.glyphs.inactive
        }
    }
}

pub fn spinner(now: u64) -> &'static str {
    let mut animation = Spinner::new(false);
    for _ in 0..now % 10 {
        animation.advance();
    }
    animation.current()
}

fn line(f: &mut Frame, rect: Rect, y: u16, row: Row) {
    if y < rect.height && rect.width > 0 {
        f.render_widget(row, Rect::new(rect.x, rect.y + y, rect.width, 1));
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub struct ListArea {
    pub rect: Rect,
    pub first: usize,
}

impl ListArea {
    pub fn index(&self, x: u16, y: u16) -> Option<usize> {
        self.rect
            .contains((x, y).into())
            .then(|| self.first + usize::from(y - self.rect.y))
    }
}

fn list(f: &mut Frame, ui: &Ui, rect: Rect, rows: Vec<Row>, cursor: Option<usize>) -> ListArea {
    let skip = (cursor.unwrap_or_default() + 1).saturating_sub(rect.height as usize);
    let height = rows.len().saturating_sub(skip).min(rect.height as usize) as u16;
    for (i, mut row) in rows
        .into_iter()
        .enumerate()
        .skip(skip)
        .take(rect.height as usize)
    {
        let focus = cursor == Some(i);
        let pointer = if focus {
            let label = row
                .spans
                .iter()
                .position(|s| s.content.chars().any(char::is_alphanumeric))
                .unwrap_or(0);
            if let Some(name) = row.spans.get_mut(label) {
                name.style = name.style.bold();
            }
            ui.span_bold(ui.glyphs.pointer, SemanticRole::Accent)
        } else {
            Span::raw(" ")
        };
        row.spans.insert(0, "  ".into());
        row.spans.insert(0, pointer);
        line(f, rect, (i - skip) as u16, row);
    }
    ListArea {
        rect: Rect { height, ..rect },
        first: skip,
    }
}

fn footer(f: &mut Frame, ui: &Ui, rect: Rect, keys: Hints) {
    let total: usize = keys
        .iter()
        .map(|(k, v)| display_width(k) + 1 + display_width(v))
        .sum();
    let gap = (rect.width as usize).saturating_sub(total) / keys.len().saturating_sub(1).max(1);
    let gap = gap.clamp(1, 4);
    let mut spans = vec![];
    let mut used = 0;
    let last = keys.len().saturating_sub(1);
    // Keep the exit/back hint visible even when a split becomes unusually small.
    let reserve = keys
        .last()
        .map_or(0, |(k, v)| display_width(k) + 1 + display_width(v) + gap);
    for (i, (k, v)) in keys.into_iter().enumerate() {
        let size = display_width(k) + 1 + display_width(v);
        let space = if used == 0 { 0 } else { gap };
        if i != last && used + space + size + reserve > rect.width as usize {
            continue;
        }
        spans.push(Span::raw(" ".repeat(space)));
        spans.push(ui.span_bold(k, SemanticRole::Accent));
        spans.push(Span::raw(" "));
        spans.push(ui.span(v, SemanticRole::Muted));
        used += space + size;
    }
    line(f, rect, rect.height.saturating_sub(1), Line::from(spans));
}

/// Return `(content_width, inspector_width)` matching [`draw`]'s exact breakpoint geometry.
pub fn pane_widths(area: Rect, client: bool) -> (usize, usize) {
    let x = ((area.width.saturating_sub(100)) / 2).max(if area.width >= 60 { 3 } else { 1 });
    let top = u16::from(area.height >= 12);
    let main_width = usize::from(area.width.saturating_sub(2 * x));
    let main_height = area.height.saturating_sub(top * 2);
    let wide = area.width >= 76 && main_height >= 13;
    let inspector_width = if wide {
        let left_width = main_width * if client { 44 } else { 48 } / 100;
        main_width.saturating_sub(left_width + 3)
    } else {
        main_width
    };
    (main_width, inspector_width)
}

pub fn draw(
    f: &mut Frame,
    ui: &Ui,
    header: Header,
    page: Screen,
    dialog: Option<(Dialog, usize)>,
    tag: &'static str,
) -> ListArea {
    let area = f.area();
    let client = !matches!(header, Header::Sbm);
    let masked = matches!(header, Header::SbcMasked(_));
    let tag = if masked {
        ui.t("[隐私]", "[MASKED]")
    } else {
        tag
    };
    let badge = || {
        if masked {
            Line::from(ui.span_bold(tag, SemanticRole::Warn))
                .not_dim()
                .right_aligned()
        } else {
            Line::from(tag).dim().right_aligned()
        }
    };
    if area.width < 32 || area.height < 10 {
        line(f, area, 0, badge());
        line(
            f,
            area,
            1,
            ui.t("请放大终端窗口", "Enlarge terminal").into(),
        );
        return ListArea::default();
    }
    let x = ((area.width.saturating_sub(100)) / 2).max(if area.width >= 60 { 3 } else { 1 });
    let top = u16::from(area.height >= 12);
    let main = Rect::new(x, top, area.width - 2 * x, area.height - top * 2);
    let headline = Rect {
        width: main.width.saturating_sub(display_width(tag) as u16 + 1),
        ..main
    };
    let mut header_rows = 1;
    match header {
        Header::Sbc(power) | Header::SbcMasked(power) => {
            // Keep the entire switch visible; wrap the path as a unit in splits.
            let offset = power.width() as u16 + 3;
            line(f, headline, 0, power);
            if offset as usize + page.status.width() <= headline.width as usize {
                line(
                    f,
                    Rect {
                        x: x + offset,
                        width: headline.width - offset,
                        ..headline
                    },
                    0,
                    page.status,
                );
            } else {
                line(f, main, 1, page.status);
                header_rows += 1;
            }
        }
        Header::Sbm => {
            let mut status = page.status;
            while status.spans.len() > 1 && status.width() > usize::from(headline.width) {
                status.spans.pop();
            }
            line(f, headline, 0, status);
        }
    }
    // A full-height modal can cover the header. Repaint the badge last.
    if let Some((popup, focus)) = dialog {
        // Dim the header, not the modal's own footer shortcuts.
        f.buffer_mut()
            .set_style(area, Style::default().dim().remove_modifier(Modifier::BOLD));
        if main.height >= 15 {
            let mut hints = vec![];
            if !popup.items.is_empty() {
                hints.push(("↑↓", ui.t("选择", "Move")));
                hints.push(("↵", ui.t("确认", "Select")));
            }
            hints.push(("Esc", ui.t("返回", "Back")));
            footer(f, ui, main, hints);
        }
        if !masked {
            line(f, main, 0, badge());
        }
        let positions = modal(f, ui, popup, focus);
        if masked {
            // Row zero is at most the top rule, never a modal title or item.
            line(f, Rect { y: area.y, ..main }, 0, badge());
        }
        return positions;
    }
    line(f, main, 0, badge());
    if let Some(banner) = page.banner {
        line(f, main, header_rows, banner);
        header_rows += 1;
    }
    let wide = area.width >= 76 && main.height >= 13;
    // End the divider and place hints just below the taller column.
    let list_height = (page.rows.len() + 1).min(usize::from(main.height)) as u16;
    // In short splits give up the three gaps before hiding list items.
    let gap = u16::from(
        main.height >= 12 && (wide || main.height >= list_height.saturating_add(header_rows + 6)),
    );
    let start = header_rows + gap;
    let available = main.height.saturating_sub(start + gap + 1);
    let needed = if wide {
        list_height.max(page.detail.len() as u16)
    } else {
        list_height.saturating_add(gap + 2)
    };
    let height = available.min(needed);
    let body = Rect::new(x, top + start, main.width, height);
    let mut left = body;
    if wide {
        left.width = body.width * if client { 44 } else { 48 } / 100;
        let sep = body.x + left.width;
        let gutter = 3;
        let right = Rect::new(
            sep + gutter,
            body.y,
            body.width - left.width - gutter,
            body.height,
        );
        left.width -= 2;
        for dy in 0..body.height {
            line(
                f,
                Rect::new(sep, body.y, 1, body.height),
                dy,
                Line::from("│").dim(),
            );
        }
        // Sacrifice note spacing before clipping a guide or protection row.
        let mut detail = page.detail;
        if client
            && detail.len() > usize::from(height)
            && let Some(gap) = detail.iter().position(|line| line.spans.is_empty())
        {
            detail.remove(gap);
        }
        for (i, row) in detail.into_iter().enumerate() {
            line(f, right, i as u16, row);
        }
    } else {
        left.height = body.height.saturating_sub(2 + gap);
        for (i, mut row) in page.compact.into_iter().enumerate() {
            // Keep the name and transport (or exit IP) intact. Omit a trailing
            // recommendation or shortcut rather than clipping it mid-sentence.
            if client && row.spans.len() > 2 && row.width() > usize::from(body.width) {
                row.spans.pop();
            }
            line(f, body, body.height.saturating_sub(2) + i as u16, row);
        }
    }
    let heading = page.heading;
    let plain = heading.style == Style::default()
        && heading.spans.iter().all(|s| s.style == Style::default());
    line(f, left, 0, if plain { heading.dim() } else { heading });
    let list_rect = Rect::new(
        left.x,
        left.y + 1,
        left.width,
        left.height.saturating_sub(1),
    );
    let positions = list(f, ui, list_rect, page.rows, page.cursor);
    footer(
        f,
        ui,
        Rect {
            height: start + height + gap + 1,
            ..main
        },
        page.keys,
    );
    positions
}

fn modal(f: &mut Frame, ui: &Ui, popup: Dialog, focus: usize) -> ListArea {
    let area = f.area();
    let width = (popup
        .items
        .iter()
        .chain(&popup.info)
        .map(Line::width)
        .max()
        .unwrap_or(0)
        .max(display_width(popup.title))
        .min(62) as u16
        + 12)
        .clamp(38, 62)
        .min(area.width);
    let gap = u16::from(!popup.info.is_empty() && !popup.items.is_empty());
    let count = (popup.info.len() + popup.items.len()) as u16 + gap;
    let height = (count + 5).min(area.height);
    let rect = Rect::new(
        (area.width - width) / 2,
        (area.height - height) / 2,
        width,
        height,
    );
    f.render_widget(Clear, rect);
    let content = Rect::new(rect.x + 3, rect.y, rect.width - 6, rect.height);
    let rule = Line::from("─".repeat(content.width as usize)).dim();
    line(f, content, 0, rule.clone());
    line(f, content, height - 1, rule);
    line(
        f,
        content,
        1,
        Line::from(ui.span_bold(popup.title, SemanticRole::Info)),
    );
    let y = if height >= count + 5 { 3 } else { 2 };
    let item_count = popup.items.len() as u16;
    let info_len = (height - y - 1)
        .saturating_sub(item_count + gap)
        .min(popup.info.len() as u16);
    f.render_widget(
        Paragraph::new(popup.info),
        Rect::new(content.x, content.y + y, content.width, info_len),
    );
    let start = y + info_len + gap;
    list(
        f,
        ui,
        Rect::new(
            content.x,
            content.y + start,
            content.width,
            height - start - 1,
        ),
        popup.items,
        Some(focus),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn banner_shifts_visible_rows_and_mouse_targets_together() {
        let ui = Ui {
            zh: false,
            color: false,
            glyphs: Glyphs::UNICODE,
        };
        for (w, h) in [(32, 10), (76, 15)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut top = 0;
            for present in [false, true] {
                let mut area = ListArea::default();
                terminal
                    .draw(|f| {
                        area = draw(
                            f,
                            &ui,
                            Header::Sbc("On".into()),
                            Screen {
                                status: "a long status which wraps below power".into(),
                                banner: present.then(|| "Update".into()),
                                heading: "Nodes".into(),
                                rows: vec!["One".into(), "Two".into()],
                                cursor: Some(1),
                                detail: vec![],
                                compact: Default::default(),
                                keys: vec![("q", "Quit")],
                            },
                            None,
                            "sbc",
                        );
                    })
                    .unwrap();
                let Rect { x, y, .. } = area.rect;
                if present {
                    assert_eq!(y, top + 1);
                } else {
                    top = y;
                }
                assert_eq!(area.index(x, y - 1), None);
                assert_eq!(area.index(x, y), Some(0));
                assert_eq!(area.index(x, y + 1), Some(1));
                assert_eq!(area.index(x, y + 2), None);
                assert_eq!(terminal.backend().buffer()[(x + 3, y)].symbol(), "O");
            }
        }
    }

    #[test]
    fn masked_header_survives_full_height_clear_without_moving_items() {
        for height in [10, 12] {
            let ui = Ui {
                zh: false,
                color: true,
                glyphs: Glyphs::UNICODE,
            };
            let mut terminal = Terminal::new(TestBackend::new(32, height)).unwrap();
            let mut area = ListArea::default();
            terminal
                .draw(|f| {
                    area = draw(
                        f,
                        &ui,
                        Header::SbcMasked("On".into()),
                        Screen {
                            status: "Proxy".into(),
                            banner: None,
                            heading: Row::default(),
                            rows: vec![],
                            cursor: None,
                            detail: vec![],
                            compact: Default::default(),
                            keys: vec![],
                        },
                        Some((
                            Dialog {
                                title: "A full width dialog title",
                                info: vec![],
                                items: vec!["Item".into(); 6],
                            },
                            0,
                        )),
                        "sbc",
                    );
                })
                .unwrap();
            let buffer = terminal.backend().buffer();
            for (i, ch) in "[MASKED]".chars().enumerate() {
                let cell = &buffer[(23 + i as u16, 0)];
                assert_eq!(cell.symbol(), ch.to_string());
                assert_eq!(cell.fg, Color::Yellow);
                assert!(cell.modifier.contains(Modifier::BOLD));
                assert!(!cell.modifier.contains(Modifier::DIM));
            }
            let Rect { x, y, .. } = area.rect;
            assert_eq!(area.index(x, y + 5), Some(5));
            assert_eq!(buffer[(x + 3, y + 5)].symbol(), "I");
        }
    }

    #[test]
    fn semantic_styles_and_version_diff_respect_color_policy() {
        let colored = Ui {
            zh: false,
            color: true,
            glyphs: Glyphs::UNICODE,
        };
        assert_eq!(
            colored.style(SemanticRole::Accent),
            Style::default().fg(Color::Cyan)
        );
        assert_eq!(
            colored.style(SemanticRole::Ok),
            Style::default().fg(Color::Green)
        );
        assert_eq!(
            colored.style(SemanticRole::Warn),
            Style::default().fg(Color::Yellow)
        );
        assert_eq!(
            colored.style(SemanticRole::Error),
            Style::default().fg(Color::Red)
        );
        assert_eq!(
            colored.style(SemanticRole::Info),
            Style::default().fg(Color::Blue)
        );
        assert_eq!(colored.style(SemanticRole::Muted), Style::default().dim());

        let diff = colored.version_diff("1.14.9", "1.14.10");
        assert_eq!(diff.len(), 2);
        assert_eq!(diff[0].content.as_ref(), "1.14.");
        assert_eq!(diff[0].style, Style::default().dim());
        assert_eq!(diff[1].content.as_ref(), "10");
        assert_eq!(diff[1].style, Style::default().fg(Color::Green));

        let plain = Ui {
            color: false,
            ..colored
        };
        for role in [
            SemanticRole::Accent,
            SemanticRole::Ok,
            SemanticRole::Warn,
            SemanticRole::Error,
            SemanticRole::Info,
        ] {
            let st = plain.style(role);
            assert_eq!(st.fg, None);
            assert_eq!(st.bg, None);
        }
        assert_eq!(plain.style(SemanticRole::Muted), Style::default().dim());
        let plain_diff = plain.version_diff("1.14.9", "1.14.10");
        assert_eq!(plain_diff[0].style, Style::default().dim());
        assert_eq!(plain_diff[1].style, Style::default());

        // Fractional latency rounds before tiering so displayed ms always matches color.
        assert_eq!(colored.latency(200.3).content.as_ref(), "200 ms");
        assert_eq!(colored.latency(200.3).style.fg, Some(Color::Green));
        assert_eq!(colored.latency(200.6).content.as_ref(), "201 ms");
        assert_eq!(colored.latency(200.6).style.fg, Some(Color::Yellow));
        assert_eq!(colored.latency(500.3).content.as_ref(), "500 ms");
        assert_eq!(colored.latency(500.3).style.fg, Some(Color::Yellow));
        assert_eq!(colored.latency(500.6).content.as_ref(), "501 ms");
        assert_eq!(colored.latency(500.6).style.fg, Some(Color::Red));

        // Multi-span focused rows bold the label span, not a leading icon gutter.
        let mut terminal = Terminal::new(TestBackend::new(40, 12)).unwrap();
        let mut area = ListArea::default();
        terminal
            .draw(|f| {
                area = draw(
                    f,
                    &colored,
                    Header::Sbc("● On".into()),
                    Screen {
                        status: "lax-b".into(),
                        banner: None,
                        heading: "Nodes".into(),
                        rows: vec![Line::from(vec![
                            colored.span("○ ", SemanticRole::Muted),
                            Span::raw("lax-a"),
                        ])],
                        cursor: Some(0),
                        detail: vec![],
                        compact: Default::default(),
                        keys: vec![("q", "Quit")],
                    },
                    None,
                    "sbc",
                );
            })
            .unwrap();
        let buf = terminal.backend().buffer();
        let row_y = area.rect.y;
        let row_x = area.rect.x;
        // Pointer at +0, two spaces at +1..+3, gutter `○ ` at +3..+5, label `l` at +5.
        assert!(!buf[(row_x + 3, row_y)].modifier.contains(Modifier::BOLD));
        assert!(buf[(row_x + 5, row_y)].modifier.contains(Modifier::BOLD));
    }
}
