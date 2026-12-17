//! Single-line progress formatting, independent of clocks and terminal I/O.
use crate::{Spinner, display_width, format_bytes, safe_text, truncate_display};

fn label(text: &str, ascii: bool, width: usize) -> String {
    let text = safe_text(text);
    if ascii {
        text.chars()
            .take(width)
            .map(|c| if c.is_ascii() { c } else { '?' })
            .collect()
    } else {
        truncate_display(&text, width)
    }
}

impl Spinner {
    pub fn render(&mut self, text: &str, width: usize) -> String {
        let ascii = self.current().is_ascii();
        let frame = self.advance();
        label(&format!("{frame} {text}"), ascii, width)
    }
}

/// Prefer the percentage on narrow terminals, then the label, bar and counters.
pub fn render_progress_bar(
    text: &str,
    received: u64,
    total: u64,
    bytes_per_second: u64,
    width: usize,
    ascii: bool,
) -> String {
    let fraction = |scale: usize| {
        (u128::from(received.min(total)) * scale as u128 / u128::from(total.max(1))) as usize
    };
    let percent = format!("{:3}%", fraction(100));
    if width <= 5 {
        return label(&percent, ascii, width);
    }
    if width < 18 {
        return format!("{} {percent}", label(text, ascii, width - 5));
    }
    // Reserve two spaces, brackets, four cells of bar and four of percentage.
    let name = label(text, ascii, width - 12);
    let mut details = format!(
        " {}/{} {}/s",
        format_bytes(received),
        format_bytes(total),
        format_bytes(bytes_per_second)
    );
    let free = width.saturating_sub(display_width(&name) + 8);
    if free < details.len() + 4 {
        details.clear();
    }
    let cells = (free - details.len()).min(32);
    let filled = fraction(cells);
    let bar = if ascii {
        let head = usize::from(filled < cells);
        format!(
            "{}{}{}",
            "=".repeat(filled),
            ">".repeat(head),
            " ".repeat(cells - filled - head)
        )
    } else {
        format!("{}{}", "█".repeat(filled), "░".repeat(cells - filled))
    };
    format!("{name} [{bar}] {percent}{details}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bars_fit_and_use_binary_units() {
        for ascii in [false, true] {
            let line = render_progress_bar("core", 1 << 20, 2 << 20, 1 << 19, 80, ascii);
            assert!(line.contains("50% 1.00 MiB/2.00 MiB 512 KiB/s"));
            assert!(line.contains(if ascii { "=> " } else { "█░" }));
            for width in 0..100 {
                for total in [0, 1, u64::MAX] {
                    let text = "\x1b[31m规则\r\n (1/2)";
                    let line = render_progress_bar(text, u64::MAX, total, 0, width, ascii);
                    let spin = Spinner::new(ascii).render(text, width);
                    for frame in [line, spin] {
                        assert!(display_width(&frame) <= width, "{frame:?} > {width}");
                        assert!(!frame.contains(['\r', '\n', '\x1b']));
                        assert!(!ascii || frame.is_ascii());
                    }
                }
            }
        }
        assert!(render_progress_bar("empty", 0, 0, 0, 60, false).contains(" 0%"));
        assert_eq!(Spinner::new(false).render("loading", 12), "⠋ loading");
    }
}
