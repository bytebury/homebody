//! Log sanitizer and line formatter for container & deployment logs.
//! Strips raw ANSI escape codes and classifies log levels for clean, numbered
//! line-by-line display in the UI.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedLogLine {
    pub num: usize,
    pub level: &'static str,
    pub text: String,
}

impl FormattedLogLine {
    pub fn row_class(&self) -> &'static str {
        match self.level {
            "error" => "log-row log-row-error",
            "warn" => "log-row log-row-warn",
            "info" => "log-row log-row-info",
            _ => "log-row",
        }
    }
}

/// Removes ANSI CSI (`\x1b[...m`) and OSC escape sequences from terminal output
/// so container and build logs render cleanly in the browser.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    // CSI sequence ends with a byte in 0x40..=0x7E
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    // OSC sequence ends with BEL (\x07) or ST (\x1b\\)
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn classify_line(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains(" error")
        || lower.starts_with("error")
        || lower.contains("panicked at")
        || lower.contains("fatal")
        || lower.contains("failed:")
        || lower.contains("clone failed")
        || lower.contains("build failed")
        || lower.contains("api error (4")
        || lower.contains("api error (5")
    {
        "error"
    } else if lower.contains(" warn") || lower.starts_with("warn") || lower.contains("warning:") {
        "warn"
    } else if lower.contains(" info")
        || line.starts_with("[homebody]")
        || line.starts_with("[docker]")
        || line.starts_with("[git]")
        || line.starts_with("[cloudflare]")
    {
        "info"
    } else {
        "plain"
    }
}

/// Formats raw log output into clean, ANSI-stripped, 1-indexed numbered rows.
pub fn format_log_lines(raw: &str) -> Vec<FormattedLogLine> {
    let clean = strip_ansi(raw);
    let mut lines: Vec<FormattedLogLine> = Vec::new();
    for (idx, line) in clean.lines().enumerate() {
        lines.push(FormattedLogLine {
            num: idx + 1,
            level: classify_line(line),
            text: line.to_string(),
        });
    }
    // Trim trailing completely blank lines
    while lines.last().is_some_and(|l| l.text.trim().is_empty()) {
        lines.pop();
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_color_codes_and_classifies_levels() {
        let raw = "\x1b[2m2026-12-28T01:42:09Z\x1b[0m \x1b[32m INFO\x1b[0m homebody::db: connected\n\x1b[31mERROR\x1b[0m panic: token invalid\n\x1b[33mWARN\x1b[0m slow query\n";
        let rows = format_log_lines(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].num, 1);
        assert_eq!(rows[0].level, "info");
        assert_eq!(
            rows[0].text,
            "2026-12-28T01:42:09Z  INFO homebody::db: connected"
        );
        assert_eq!(rows[1].num, 2);
        assert_eq!(rows[1].level, "error");
        assert_eq!(rows[2].num, 3);
        assert_eq!(rows[2].level, "warn");
    }
}
