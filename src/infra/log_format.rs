//! Log sanitizer and line formatter for container & deployment logs.
//! Strips raw ANSI escape codes, extracts leading RFC3339 timestamps for
//! local-timezone gutter display, and classifies log levels cleanly.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedLogLine {
    pub num: usize,
    /// Leading RFC3339 UTC timestamp extracted from Docker `--timestamps` or
    /// structured app logs (e.g. `2026-12-29T00:58:30.651933Z`), when present.
    pub timestamp_utc: Option<String>,
    /// Compact `HH:MM:SS` fallback shown before browser JS converts to local time.
    pub timestamp_fallback: String,
    pub level: &'static str,
    pub text: String,
}

impl FormattedLogLine {
    pub fn row_class(&self) -> &'static str {
        match (self.timestamp_utc.is_some(), self.level) {
            (true, "error") => "log-row log-row-ts log-row-error",
            (true, "warn") => "log-row log-row-ts log-row-warn",
            (true, "info") => "log-row log-row-ts log-row-info",
            (true, _) => "log-row log-row-ts",
            (false, "error") => "log-row log-row-error",
            (false, "warn") => "log-row log-row-warn",
            (false, "info") => "log-row log-row-info",
            (false, _) => "log-row",
        }
    }
}

/// Attempts to split a leading RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`)
/// from the start of a log line, returning `(timestamp, remaining_text)`.
fn split_leading_rfc3339(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim_start();
    let token_end = trimmed
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(trimmed.len());
    let token = &trimmed[..token_end];
    if token.len() < 20 || token.len() > 40 {
        return None;
    }
    let bytes = token.as_bytes();
    let looks_like_iso = bytes[4] == b'-'
        && bytes[7] == b'-'
        && (bytes[10] == b'T' || bytes[10] == b't')
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[11..13].iter().all(u8::is_ascii_digit)
        && bytes[14..16].iter().all(u8::is_ascii_digit)
        && bytes[17..19].iter().all(u8::is_ascii_digit);
    if !looks_like_iso {
        return None;
    }
    // Validate with chrono so malformed tokens are never misclassified.
    if chrono::DateTime::parse_from_rfc3339(token).is_err() {
        return None;
    }
    let rest = trimmed[token_end..]
        .strip_prefix(' ')
        .unwrap_or(&trimmed[token_end..]);
    Some((token, rest))
}

fn short_hms(rfc3339: &str) -> String {
    rfc3339.get(11..19).map(str::to_string).unwrap_or_default()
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

/// Formats raw log output into clean, ANSI-stripped rows with extracted
/// leading RFC3339 timestamps (for local-timezone gutter display) when present.
pub fn format_log_lines(raw: &str) -> Vec<FormattedLogLine> {
    let clean = strip_ansi(raw);
    let mut lines: Vec<FormattedLogLine> = Vec::new();
    for (idx, line) in clean.lines().enumerate() {
        let (timestamp_utc, timestamp_fallback, display_text) =
            if let Some((ts, rest)) = split_leading_rfc3339(line) {
                // If Docker `--timestamps` AND the app logger (e.g. `tracing`) both
                // emitted a leading RFC3339 timestamp, strip the duplicate second one.
                let deduped_rest = match split_leading_rfc3339(rest) {
                    Some((_, inner)) => inner.trim_start(),
                    None => rest,
                };
                (
                    Some(ts.to_string()),
                    short_hms(ts),
                    deduped_rest.to_string(),
                )
            } else {
                (None, String::new(), line.to_string())
            };

        lines.push(FormattedLogLine {
            num: idx + 1,
            timestamp_utc,
            timestamp_fallback,
            level: classify_line(&display_text),
            text: display_text,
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
    fn strips_ansi_color_codes_extracts_timestamps_and_classifies_levels() {
        let raw = "\x1b[2m2026-12-28T01:42:09Z\x1b[0m \x1b[32m INFO\x1b[0m homebody::db: connected\n2026-12-28T01:42:10.123456Z 2026-12-28T01:42:10.123456Z  WARN slow query\n\x1b[31mERROR\x1b[0m panic: token invalid\n";
        let rows = format_log_lines(raw);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].num, 1);
        assert_eq!(
            rows[0].timestamp_utc.as_deref(),
            Some("2026-12-28T01:42:09Z")
        );
        assert_eq!(rows[0].timestamp_fallback, "01:42:09");
        assert_eq!(rows[0].level, "info");
        assert_eq!(rows[0].text, " INFO homebody::db: connected");

        assert_eq!(rows[1].num, 2);
        assert_eq!(
            rows[1].timestamp_utc.as_deref(),
            Some("2026-12-28T01:42:10.123456Z")
        );
        assert_eq!(rows[1].level, "warn");
        assert_eq!(rows[1].text, "WARN slow query");

        assert_eq!(rows[2].num, 3);
        assert_eq!(rows[2].timestamp_utc, None);
        assert_eq!(rows[2].level, "error");
    }
}
