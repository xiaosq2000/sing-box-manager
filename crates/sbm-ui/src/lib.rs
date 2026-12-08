//! Shared terminal UI primitives (`safe_text`, themes, glyphs, formatting).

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_controls_and_bidi_before_trimming() {
        let raw = "  \x1b[31mhello\x1b[0m \x1b]0;title\x07\u{202E}world\x00\x7f\u{0085}  ";
        assert_eq!(safe_text(raw), "hello world");
    }

    #[test]
    fn preserves_cjk_and_normal_punctuation() {
        assert_eq!(
            safe_text("  直连 / china-direct ✓  "),
            "直连 / china-direct ✓"
        );
    }
}
