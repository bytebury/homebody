/// Renders a clean, left-aligned ASCII table without extra crate dependencies.
pub fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    if cols == 0 {
        return String::new();
    }

    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            let len = cell.chars().count().min(60);
            if len > widths[i] {
                widths[i] = len;
            }
        }
    }

    let mut out = String::new();
    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        out.push_str(&pad_cell(h, widths[i]));
    }
    out.push('\n');

    for (i, w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        for _ in 0..*w {
            out.push('-');
        }
    }
    out.push('\n');

    for row in rows {
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let cell = row.get(i).map(String::as_str).unwrap_or("");
            out.push_str(&pad_cell(cell, *w));
        }
        out.push('\n');
    }
    out
}

fn pad_cell(text: &str, width: usize) -> String {
    let single_line = text.replace(['\n', '\r'], " ");
    let char_count = single_line.chars().count();
    if char_count > 60 {
        let mut s: String = single_line.chars().take(57).collect();
        s.push_str("...");
        return s;
    }
    let mut out = single_line;
    for _ in char_count..width {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_aligned_tables() {
        let out = format_table(
            &["ID", "NAME"],
            &[
                vec!["1".into(), "api".into()],
                vec!["12".into(), "postgres-18".into()],
            ],
        );
        assert!(out.contains("ID  NAME       \n"));
        assert!(out.contains("--  -----------\n"));
        assert!(out.contains("12  postgres-18\n"));
    }
}
