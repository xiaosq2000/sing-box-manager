//! Shared terminal UI system for `sbc` and `sbm`:
//! `safe_text`, CJK display-width helpers, Rosé Pine & terminal-default themes,
//! adaptive Nerd Font / Unicode glyphs, `NO_COLOR` policy, `clap` styles, and `Ui` formatter.

mod progress;
pub mod tui;

pub use progress::render_progress_bar;

use std::env;
use std::fmt;
use std::io::{self, IsTerminal};
use std::str::FromStr;

use anstyle::{AnsiColor, Color, RgbColor as AnsiRgb, Style};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Strip ANSI CSI/OSC escape sequences, C0/DEL/C1 controls, and BiDi override
/// runes from untrusted text before trimming surrounding whitespace.
pub fn safe_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... BEL or ST (ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Single-character ESC sequence
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }

        if is_control_or_bidi(ch) {
            continue;
        }

        out.push(ch);
    }

    out.trim().to_string()
}

fn is_control_or_bidi(ch: char) -> bool {
    let cp = ch as u32;
    let is_c0 = cp <= 0x1F && ch != ' ';
    let is_del_or_c1 = (0x7F..=0x9F).contains(&cp);
    let is_bidi = matches!(
        cp,
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    );
    is_c0 || is_del_or_c1 || is_bidi
}

/// Terminal cell display width accounting for wide CJK glyphs.
pub fn display_width(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Pad `text` on the right with ASCII spaces to at least `target_width` terminal cells.
pub fn pad_right_display(text: &str, target_width: usize) -> String {
    let width = display_width(text);
    if width >= target_width {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + (target_width - width));
    out.push_str(text);
    for _ in 0..(target_width - width) {
        out.push(' ');
    }
    out
}

/// Truncate `text` to at most `max_width` terminal cells, appending `…` when clipped.
pub fn truncate_display(text: &str, max_width: usize) -> String {
    if max_width == 0 {
        return String::new();
    }
    if display_width(text) <= max_width {
        return text.to_string();
    }
    if max_width == 1 {
        return "…".to_string();
    }
    let budget = max_width - 1;
    let mut used = 0usize;
    let mut out = String::new();
    for ch in text.chars() {
        let w = UnicodeWidthChar::width(ch).unwrap_or(0);
        if used + w > budget {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// Format a byte count into compact human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit_idx = 0usize;
    while value >= 1024.0 && unit_idx + 1 < UNITS.len() {
        value /= 1024.0;
        unit_idx += 1;
    }
    if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit_idx])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit_idx])
    } else {
        format!("{value:.2} {}", UNITS[unit_idx])
    }
}

/// 24-bit RGB color triple shared across CLI and TUI themes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RgbColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl RgbColor {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    pub const fn to_ansi(self) -> Color {
        Color::Rgb(AnsiRgb(self.r, self.g, self.b))
    }
}

/// Supported TUI/CLI theme choices (converged to terminal-default + Rosé Pine Main/Dawn).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThemeChoice {
    #[default]
    Auto,
    RosePineMain,
    RosePineDawn,
}

impl ThemeChoice {
    pub const ALL: [Self; 3] = [Self::Auto, Self::RosePineMain, Self::RosePineDawn];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::RosePineMain => "rose-pine-main",
            Self::RosePineDawn => "rose-pine-dawn",
        }
    }
}

impl fmt::Display for ThemeChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThemeChoice {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "default" => Ok(Self::Auto),
            "rose-pine-main" | "rose-pine" | "dark" => Ok(Self::RosePineMain),
            "rose-pine-dawn" | "dawn" | "light" => Ok(Self::RosePineDawn),
            other => Err(format!(
                "unsupported theme '{other}'; choose auto, rose-pine-main, or rose-pine-dawn"
            )),
        }
    }
}

/// Semantic truecolor palette matching `crates/sbm-web` Rosé Pine tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TuiTheme {
    pub choice: ThemeChoice,
    /// `None` means transparent (`Color::Reset`) so the TUI blends into the terminal canvas.
    pub bg: Option<RgbColor>,
    pub surface: RgbColor,
    pub border: RgbColor,
    pub text: RgbColor,
    pub muted: RgbColor,
    pub foam: RgbColor,
    pub iris: RgbColor,
    pub gold: RgbColor,
    pub love: RgbColor,
    pub pine: RgbColor,
}

impl TuiTheme {
    /// Resolve palette tokens for `choice`.
    pub const fn for_choice(choice: ThemeChoice) -> Self {
        match choice {
            ThemeChoice::Auto => Self {
                choice: ThemeChoice::Auto,
                bg: None,
                surface: RgbColor::new(0x1f, 0x1d, 0x2e),
                border: RgbColor::new(0x40, 0x3d, 0x52),
                text: RgbColor::new(0xe0, 0xde, 0xf4),
                muted: RgbColor::new(0x90, 0x8c, 0xaa),
                foam: RgbColor::new(0x9c, 0xcf, 0xd8),
                iris: RgbColor::new(0xc4, 0xa7, 0xe7),
                gold: RgbColor::new(0xf6, 0xc1, 0x77),
                love: RgbColor::new(0xeb, 0x6f, 0x92),
                pine: RgbColor::new(0x31, 0x74, 0x8f),
            },
            ThemeChoice::RosePineMain => Self {
                choice: ThemeChoice::RosePineMain,
                bg: Some(RgbColor::new(0x19, 0x17, 0x24)),
                surface: RgbColor::new(0x1f, 0x1d, 0x2e),
                border: RgbColor::new(0x40, 0x3d, 0x52),
                text: RgbColor::new(0xe0, 0xde, 0xf4),
                muted: RgbColor::new(0x90, 0x8c, 0xaa),
                foam: RgbColor::new(0x9c, 0xcf, 0xd8),
                iris: RgbColor::new(0xc4, 0xa7, 0xe7),
                gold: RgbColor::new(0xf6, 0xc1, 0x77),
                love: RgbColor::new(0xeb, 0x6f, 0x92),
                pine: RgbColor::new(0x31, 0x74, 0x8f),
            },
            ThemeChoice::RosePineDawn => Self {
                choice: ThemeChoice::RosePineDawn,
                bg: Some(RgbColor::new(0xfa, 0xf4, 0xed)),
                surface: RgbColor::new(0xff, 0xfa, 0xf3),
                border: RgbColor::new(0xdf, 0xda, 0xd9),
                text: RgbColor::new(0x57, 0x52, 0x79),
                muted: RgbColor::new(0x79, 0x75, 0x93),
                foam: RgbColor::new(0x28, 0x69, 0x83),
                iris: RgbColor::new(0x90, 0x7a, 0xa9),
                gold: RgbColor::new(0xea, 0x9d, 0x34),
                love: RgbColor::new(0xb4, 0x63, 0x7a),
                pine: RgbColor::new(0x28, 0x69, 0x83),
            },
        }
    }
}

/// Terminal ANSI color policy respecting `NO_COLOR` and `TERM=dumb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorPolicy {
    Enabled,
    Disabled,
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn enable_vt(stream: &impl std::os::windows::io::AsRawHandle) -> bool {
    use std::os::windows::io::RawHandle;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(handle: RawHandle, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: RawHandle, mode: u32) -> i32;
    }
    let handle = stream.as_raw_handle();
    let mut mode = 0;
    // SAFETY: the borrowed stream keeps the handle live; mode is writable.
    unsafe {
        GetConsoleMode(handle, &mut mode) != 0
            && SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_vt(_: &impl IsTerminal) -> bool {
    true
}

impl ColorPolicy {
    pub fn detect() -> Self {
        Self::for_stream(io::stdout().is_terminal(), || enable_vt(&io::stdout()))
    }

    pub fn detect_stderr() -> Self {
        Self::for_stream(io::stderr().is_terminal(), || enable_vt(&io::stderr()))
    }

    fn for_stream(tty: bool, enable: impl FnOnce() -> bool) -> Self {
        if tty && Self::detect_with(|key| env::var(key).ok()) == Self::Enabled && enable() {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    pub fn detect_with<F>(mut getenv: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        if getenv("NO_COLOR").is_some() {
            return Self::Disabled;
        }
        if matches!(getenv("TERM").as_deref(), Some("dumb")) {
            return Self::Disabled;
        }
        Self::Enabled
    }
}

/// Adaptive glyph mode (Nerd Font vs universal Unicode).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlyphMode {
    NerdFont,
    Unicode,
}

/// Consistent iconography across CLI and TUI surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Glyphs {
    pub mode: GlyphMode,
    pub brand: &'static str,
    pub ok: &'static str,
    pub warn: &'static str,
    pub err: &'static str,
    pub active: &'static str,
    pub inactive: &'static str,
    pub pointer: &'static str,
    pub arrow: &'static str,
}

pub fn locale_utf8(mut getenv: impl FnMut(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find_map(|k| getenv(k).filter(|v| !v.is_empty()))
        .is_none_or(|v| {
            let lower = v.to_ascii_lowercase();
            lower.contains("utf-8") || lower.contains("utf8")
        })
}

impl Glyphs {
    pub const UNICODE: Self = Self {
        mode: GlyphMode::Unicode,
        brand: "◈",
        ok: "✓",
        warn: "▲",
        err: "✗",
        active: "●",
        inactive: "○",
        pointer: "▸",
        arrow: "→",
    };

    pub const NERD_FONT: Self = Self {
        mode: GlyphMode::NerdFont,
        brand: "\u{f0483}",
        ok: "\u{f00c}",
        warn: "\u{f071}",
        err: "\u{f00d}",
        active: "\u{f111}",
        inactive: "\u{f10c}",
        pointer: "\u{f054}",
        arrow: "\u{f061}",
    };

    pub fn detect() -> Self {
        Self::detect_with(|key| env::var(key).ok())
    }

    pub fn detect_with<F>(mut getenv: F) -> Self
    where
        F: FnMut(&str) -> Option<String>,
    {
        if !locale_utf8(&mut getenv) {
            return Self::UNICODE;
        }

        if matches!(getenv("NERD_FONT").as_deref(), Some("1" | "true" | "TRUE"))
            || matches!(getenv("HERDR_ENV").as_deref(), Some("1"))
            || getenv("KITTY_WINDOW_ID").is_some_and(|v| !v.is_empty())
        {
            return Self::NERD_FONT;
        }

        if let Some(term_prog) = getenv("TERM_PROGRAM") {
            let lower = term_prog.to_ascii_lowercase();
            if term_prog.eq_ignore_ascii_case("iTerm.app")
                || matches!(
                    lower.as_str(),
                    "ghostty" | "wezterm" | "rio" | "alacritty" | "kitty"
                )
            {
                return Self::NERD_FONT;
            }
        }

        Self::UNICODE
    }
}

/// Reusable `anstyle::Style` tokens for `clap::builder::Styles` in `sbc` and `sbm`.
#[derive(Debug, Clone, Copy)]
pub struct ClapStyles {
    pub header: Style,
    pub usage: Style,
    pub literal: Style,
    pub placeholder: Style,
    pub valid: Style,
    pub invalid: Style,
    pub error: Style,
}

/// Return styled tokens for CLI help/usage rendering respecting `ColorPolicy`.
pub fn clap_styles(color: ColorPolicy) -> ClapStyles {
    if color == ColorPolicy::Disabled {
        let plain = Style::new();
        return ClapStyles {
            header: plain,
            usage: plain,
            literal: plain,
            placeholder: plain,
            valid: plain,
            invalid: plain,
            error: plain,
        };
    }
    ClapStyles {
        header: Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Magenta))),
        usage: Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Cyan))),
        literal: Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Cyan))),
        placeholder: Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow))),
        valid: Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green))),
        invalid: Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Red))),
        error: Style::new()
            .bold()
            .fg_color(Some(Color::Ansi(AnsiColor::Red))),
    }
}

/// Deterministic spinner frame sequence for async CLI/TUI probes.
#[derive(Debug, Clone, Copy)]
pub struct Spinner {
    frames: &'static [&'static str],
    index: usize,
}

impl Spinner {
    const UNICODE_FRAMES: &'static [&'static str] =
        &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    const ASCII_FRAMES: &'static [&'static str] = &["-", "\\", "|", "/"];

    pub const fn new(ascii_only: bool) -> Self {
        Self {
            frames: if ascii_only {
                Self::ASCII_FRAMES
            } else {
                Self::UNICODE_FRAMES
            },
            index: 0,
        }
    }

    pub fn current(&self) -> &'static str {
        self.frames[self.index % self.frames.len()]
    }

    pub fn advance(&mut self) -> &'static str {
        let frame = self.current();
        self.index = (self.index + 1) % self.frames.len();
        frame
    }
}

/// Concise terminal formatter shared by `sbc` and `sbm` CLI subcommands.
#[derive(Debug, Clone, Copy)]
pub struct Ui {
    pub theme: TuiTheme,
    pub glyphs: Glyphs,
    pub color: ColorPolicy,
}

impl Ui {
    pub fn new(theme_choice: ThemeChoice, glyphs: Glyphs, color: ColorPolicy) -> Self {
        Self {
            theme: TuiTheme::for_choice(theme_choice),
            glyphs,
            color,
        }
    }

    pub fn detect(theme_choice: ThemeChoice) -> Self {
        Self::new(theme_choice, Glyphs::detect(), ColorPolicy::detect())
    }

    pub fn detect_stderr(theme_choice: ThemeChoice) -> Self {
        Self::new(theme_choice, Glyphs::detect(), ColorPolicy::detect_stderr())
    }

    fn paint(&self, text: &str, rgb: RgbColor, bold: bool) -> String {
        if self.color == ColorPolicy::Disabled {
            return text.to_string();
        }
        let mut style = Style::new().fg_color(Some(rgb.to_ansi()));
        if bold {
            style = style.bold();
        }
        format!("{style}{text}{style:#}")
    }

    pub fn header(&self, title: &str) -> String {
        let clean = safe_text(title);
        let mark = self.paint(self.glyphs.brand, self.theme.iris, true);
        let heading = self.paint(&clean, self.theme.text, true);
        format!("{mark} {heading}")
    }

    pub fn ok(&self, message: &str) -> String {
        let icon = self.paint(self.glyphs.ok, self.theme.foam, true);
        format!("{icon} {}", safe_text(message))
    }

    pub fn warn(&self, message: &str) -> String {
        let icon = self.paint(self.glyphs.warn, self.theme.gold, true);
        format!("{icon} {}", safe_text(message))
    }

    pub fn err(&self, message: &str) -> String {
        let icon = self.paint(self.glyphs.err, self.theme.love, true);
        format!("{icon} {}", safe_text(message))
    }

    pub fn kv(&self, key: &str, value: &str, key_width: usize) -> String {
        let clean_key = pad_right_display(&safe_text(key), key_width);
        let styled_key = self.paint(&clean_key, self.theme.muted, false);
        format!("  {styled_key}  {}", safe_text(value))
    }

    /// Render a clean borderless hairline table with CJK-aware column alignment.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) -> String {
        if headers.is_empty() {
            return String::new();
        }
        let cols = headers.len();
        let clean_headers: Vec<String> = headers.iter().map(|h| safe_text(h)).collect();
        let clean_rows: Vec<Vec<String>> = rows
            .iter()
            .map(|row| {
                (0..cols)
                    .map(|idx| row.get(idx).map(|s| safe_text(s)).unwrap_or_default())
                    .collect()
            })
            .collect();

        let mut widths: Vec<usize> = clean_headers.iter().map(|h| display_width(h)).collect();
        for row in &clean_rows {
            for (idx, cell) in row.iter().enumerate() {
                widths[idx] = widths[idx].max(display_width(cell));
            }
        }

        let mut lines = Vec::with_capacity(clean_rows.len() + 2);
        let header_line = clean_headers
            .iter()
            .enumerate()
            .map(|(idx, h)| {
                let padded = pad_right_display(h, widths[idx]);
                self.paint(&padded, self.theme.muted, true)
            })
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(header_line);

        let rule_len = widths.iter().sum::<usize>() + 2 * cols.saturating_sub(1);
        let rule = "─".repeat(rule_len);
        lines.push(self.paint(&rule, self.theme.border, false));

        for row in &clean_rows {
            let rendered = row
                .iter()
                .enumerate()
                .map(|(idx, cell)| pad_right_display(cell, widths[idx]))
                .collect::<Vec<_>>()
                .join("  ");
            lines.push(rendered);
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_controls_and_bidi_before_trimming() {
        let raw = "  \x1b[31mhello\x1b[0m \x1b]0;title\x07\u{202E}world\x00\x7f\u{0085}  ";
        assert_eq!(safe_text(raw), "hello world");
    }

    #[test]
    fn preserves_cjk_and_handles_display_width() {
        assert_eq!(
            safe_text("  直连 / china-direct ✓  "),
            "直连 / china-direct ✓"
        );
        assert_eq!(display_width("直连"), 4);
        assert_eq!(display_width("abc"), 3);
        assert_eq!(truncate_display("直连分流策略", 5), "直连…");
        assert_eq!(pad_right_display("直连", 6), "直连  ");
    }

    #[test]
    fn theme_and_glyph_detection_respect_environment() {
        assert_eq!(TuiTheme::for_choice(ThemeChoice::Auto).bg, None);
        assert!(TuiTheme::for_choice(ThemeChoice::RosePineMain).bg.is_some());
        assert!(TuiTheme::for_choice(ThemeChoice::RosePineDawn).bg.is_some());
        assert_eq!(
            ThemeChoice::from_str("rose-pine-dawn"),
            Ok(ThemeChoice::RosePineDawn)
        );

        let nf = Glyphs::detect_with(|k| match k {
            "TERM_PROGRAM" => Some("ghostty".to_string()),
            "LANG" => Some("en_US.UTF-8".to_string()),
            _ => None,
        });
        assert_eq!(nf.mode, GlyphMode::NerdFont);

        let uni = Glyphs::detect_with(|k| match k {
            "TERM_PROGRAM" => Some("ghostty".to_string()),
            "LANG" => Some("C".to_string()),
            _ => None,
        });
        assert_eq!(uni.mode, GlyphMode::Unicode);

        assert_eq!(
            ColorPolicy::detect_with(|k| (k == "NO_COLOR").then(|| "1".to_string())),
            ColorPolicy::Disabled
        );
        assert_eq!(
            ColorPolicy::detect_with(|k| (k == "TERM").then(|| "dumb".to_string())),
            ColorPolicy::Disabled
        );
    }

    #[test]
    fn redirected_streams_and_legacy_consoles_are_plain() {
        assert_eq!(
            ColorPolicy::for_stream(false, || panic!("pipe")),
            ColorPolicy::Disabled
        );
        assert_eq!(
            ColorPolicy::for_stream(true, || false),
            ColorPolicy::Disabled
        );
        assert_eq!(ColorPolicy::detect_with(|_| None), ColorPolicy::Enabled);
    }

    #[test]
    fn ui_formatter_renders_plain_when_color_disabled() {
        let ui = Ui::new(ThemeChoice::Auto, Glyphs::UNICODE, ColorPolicy::Disabled);
        assert_eq!(ui.ok("ready\x1b[31m!"), "✓ ready!");
        let tbl = ui.table(
            &["Mode", "Label"],
            &[vec!["china-direct".to_string(), "直连".to_string()]],
        );
        assert!(tbl.contains("china-direct"));
        assert!(tbl.contains("直连"));
        assert!(!tbl.contains('\x1b'));
    }

    #[test]
    fn format_bytes_and_spinner_work_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024 * 1024 * 1536), "1.50 GiB");
        let mut spinner = Spinner::new(true);
        assert_eq!(spinner.advance(), "-");
        assert_eq!(spinner.advance(), "\\");
    }
}
