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

/// Scrubs internal cloud provider hostnames, ECR repository URIs, EC2 instance
/// IDs, and internal runner names from user-facing deployment & build logs so
/// neither current nor older remote workers can leak AWS/ECR details.
pub fn scrub_internal_infra_refs(input: &str) -> String {
    if !input.contains("amazonaws.com")
        && !input.contains("dkr.ecr.")
        && !input.contains("aws-i-")
        && !input.contains("CodeBuild")
        && !input.contains("[fleet-agent]")
        && !input.contains("[fleet:")
    {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    for segment in input.split_inclusive('\n') {
        let (line, nl) = match segment.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (segment, ""),
        };
        out.push_str(&scrub_infra_line(line));
        out.push_str(nl);
    }
    out
}

fn scrub_infra_line(line: &str) -> String {
    let mut cleaned = line
        .replace("AWS CodeBuild", "Homebody Cloud Builds")
        .replace("[fleet-agent]", "[homebody]");

    // Rewrite legacy `[fleet:<region>:aws-i-<id>]` prefix to `[homebody:<region>]`.
    if let Some(start) = cleaned.find("[fleet:")
        && let Some(rel_end) = cleaned[start..].find(']')
    {
        let end = start + rel_end;
        let inner = &cleaned[start + "[fleet:".len()..end];
        let region = inner.split(':').next().unwrap_or("").trim();
        let replacement = if region.is_empty() {
            "[homebody]".to_string()
        } else {
            format!("[homebody:{region}]")
        };
        cleaned.replace_range(start..=end, &replacement);
    }

    if !cleaned.contains("amazonaws.com")
        && !cleaned.contains("dkr.ecr.")
        && !cleaned.contains("aws-i-")
    {
        return cleaned;
    }

    let mut result = String::with_capacity(cleaned.len());
    let mut rest = cleaned.as_str();
    while !rest.is_empty() {
        let ws_len = rest
            .find(|c: char| !c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        if ws_len > 0 {
            result.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let tok_len = rest
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let token = &rest[..tok_len];
        rest = &rest[tok_len..];

        let lower = token.to_ascii_lowercase();
        if (lower.contains(".dkr.ecr.") && lower.contains(".amazonaws.com"))
            || lower.contains("amazonaws.com")
        {
            let lead = token
                .chars()
                .take_while(|c| matches!(c, '\'' | '"' | '(' | '[' | '`'))
                .collect::<String>();
            let trail = token
                .chars()
                .rev()
                .take_while(|c| matches!(c, '\'' | '"' | ')' | ']' | '`' | ',' | ';' | ':' | '.'))
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            let replacement = if lower.contains(".dkr.ecr.") {
                "built image"
            } else {
                "cloud service"
            };
            result.push_str(&lead);
            result.push_str(replacement);
            result.push_str(&trail);
        } else if lower.contains("aws-i-") {
            result.push_str("compute-node");
        } else {
            result.push_str(token);
        }
    }
    result
}

/// Prefixes each non-empty line in `chunk` that does not already begin with an
/// RFC3339 timestamp with the current UTC timestamp so deployment & build logs
/// always carry exact per-line timestamps.
pub fn stamp_log_lines(chunk: &str) -> String {
    if chunk.is_empty() {
        return String::new();
    }
    let scrubbed = scrub_internal_infra_refs(chunk);
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut out = String::with_capacity(scrubbed.len() + 32);
    for segment in scrubbed.split_inclusive('\n') {
        let (line, nl) = match segment.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (segment, ""),
        };
        if line.trim().is_empty() || split_leading_rfc3339(line).is_some() {
            out.push_str(line);
        } else {
            out.push_str(&now);
            out.push(' ');
            out.push_str(line);
        }
        out.push_str(nl);
    }
    out
}

/// Formats raw log output into clean, ANSI-stripped rows with extracted
/// leading RFC3339 timestamps (newest first).
pub fn format_log_lines(raw: &str) -> Vec<FormattedLogLine> {
    format_log_lines_with_fallback(raw, None)
}

/// Formats raw log output newest-first, falling back to `fallback_ts` (e.g.
/// a deployment's `started_at`) for historical lines without per-line timestamps.
pub fn format_log_lines_with_fallback(
    raw: &str,
    fallback_ts: Option<chrono::DateTime<chrono::Utc>>,
) -> Vec<FormattedLogLine> {
    let clean = scrub_internal_infra_refs(&strip_ansi(raw));
    let fallback_rfc = fallback_ts.map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let mut last_ts: Option<String> = None;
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
                last_ts = Some(ts.to_string());
                (
                    Some(ts.to_string()),
                    short_hms(ts),
                    deduped_rest.to_string(),
                )
            } else if let Some(inherited) = last_ts.as_deref().or(fallback_rfc.as_deref()) {
                (
                    Some(inherited.to_string()),
                    short_hms(inherited),
                    line.to_string(),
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
    lines.reverse();
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_color_codes_extracts_timestamps_and_orders_newest_first() {
        let raw = "\x1b[2m2026-12-28T01:42:09Z\x1b[0m \x1b[32m INFO\x1b[0m homebody::db: connected\n2026-12-28T01:42:10.123456Z 2026-12-28T01:42:10.123456Z  WARN slow query\n\x1b[31mERROR\x1b[0m panic: token invalid\n";
        let rows = format_log_lines(raw);
        assert_eq!(rows.len(), 3);

        // Newest line (index 2 -> row 0) inherits the previous timestamp
        assert_eq!(rows[0].num, 3);
        assert_eq!(
            rows[0].timestamp_utc.as_deref(),
            Some("2026-12-28T01:42:10.123456Z")
        );
        assert_eq!(rows[0].level, "error");

        // Middle line
        assert_eq!(rows[1].num, 2);
        assert_eq!(
            rows[1].timestamp_utc.as_deref(),
            Some("2026-12-28T01:42:10.123456Z")
        );
        assert_eq!(rows[1].level, "warn");
        assert_eq!(rows[1].text, "WARN slow query");

        // Oldest line at bottom
        assert_eq!(rows[2].num, 1);
        assert_eq!(
            rows[2].timestamp_utc.as_deref(),
            Some("2026-12-28T01:42:09Z")
        );
        assert_eq!(rows[2].timestamp_fallback, "01:42:09");
        assert_eq!(rows[2].level, "info");
        assert_eq!(rows[2].text, " INFO homebody::db: connected");
    }

    #[test]
    fn stamps_and_falls_back_for_deployment_log_lines() {
        let fallback = chrono::DateTime::parse_from_rfc3339("2026-12-28T19:09:50Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let rows =
            format_log_lines_with_fallback("[docker] pulling\n[docker] running\n", Some(fallback));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].text, "[docker] running");
        assert_eq!(rows[0].timestamp_fallback, "19:09:50");
        assert_eq!(rows[1].text, "[docker] pulling");

        let stamped = stamp_log_lines("[homebody] starting\n2026-12-28T19:09:50Z already\n");
        let stamped_rows = format_log_lines(&stamped);
        assert_eq!(stamped_rows.len(), 2);
        assert!(stamped_rows[0].timestamp_utc.is_some());
        assert!(stamped_rows[1].timestamp_utc.is_some());
    }

    #[test]
    fn scrubs_ecr_urls_aws_hosts_and_ec2_instance_ids_from_logs() {
        let raw = concat!(
            "[worker] ✓ pushed 978355607776.dkr.ecr.us-east-2.amazonaws.com/homebody/release:app-template-s5-hb-1798684497-bf48\n",
            "[fleet:us-east:aws-i-0799100ca9e9e632] deploy failed: timeout\n",
            "AWS CodeBuild error talking to codebuild.us-east-2.amazonaws.com.\n",
        );
        let scrubbed = scrub_internal_infra_refs(raw);
        assert!(!scrubbed.contains("978355607776"));
        assert!(!scrubbed.contains("amazonaws.com"));
        assert!(!scrubbed.contains("dkr.ecr"));
        assert!(!scrubbed.contains("aws-i-"));
        assert!(!scrubbed.contains("AWS CodeBuild"));
        assert!(scrubbed.contains("[worker] ✓ pushed built image"));
        assert!(scrubbed.contains("[homebody:us-east] deploy failed: timeout"));
        assert!(scrubbed.contains("Homebody Cloud Builds error talking to cloud service."));
    }
}
