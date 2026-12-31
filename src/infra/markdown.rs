use crate::domain::release_note;
use crate::infra::images;
use pulldown_cmark::{CodeBlockKind, Event, Options, Parser, Tag, TagEnd, html};
use std::sync::LazyLock;

/// Screens this narrow get an uploaded image at `NARROW_IMAGE_WIDTH`, wide
/// enough for a phone's column at 3x, instead of the full 1600px.
const NARROW_SCREEN: &str = "(max-width: 640px)";
const NARROW_IMAGE_WIDTH: u32 = 800;

/// ammonia's defaults, plus what `render` writes for uploaded media and
/// server-side syntax-highlighted code blocks (`tok-*` span classes).
static SANITIZER: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| {
    let mut builder = ammonia::Builder::default();
    builder
        .add_tags(["picture", "source", "video"])
        .add_tag_attributes("source", ["media", "srcset"])
        .add_tag_attributes("img", ["srcset"])
        .add_tag_attributes("pre", ["data-lang"])
        .add_allowed_classes(
            "span",
            [
                "tok-section",
                "tok-key",
                "tok-string",
                "tok-number",
                "tok-comment",
                "tok-punct",
            ],
        )
        .add_tag_attributes(
            "video",
            [
                "src",
                "controls",
                "playsinline",
                "preload",
                "aria-label",
                "title",
            ],
        );
    builder
});

/// Render CommonMark to a sanitized HTML fragment safe to drop into a page.
/// Author input (announcements, etc.) goes through `ammonia` so any raw HTML
/// or `javascript:` URLs in the source can't escape into the rendered output.
///
/// Uploaded images (`/releases/images/{id}`) download no more than they need:
/// - One given a size in the editor (`?w=400`, any of `images::SIZES`) is
///   shown that wide, from that file, or the double-width one on sharp
///   screens (`images::double_size`).
/// - Otherwise it shows at its own size, capped at the column, inside a
///   `<picture>` whose `<source>` serves narrow screens a smaller file. (A
///   `srcset` with widths would make the browser size it from those
///   instead, stretching a small one.)
pub fn render(source: &str) -> String {
    let mut options = Options::empty();
    options.insert(Options::ENABLE_STRIKETHROUGH);
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_TASKLISTS);
    options.insert(Options::ENABLE_SMART_PUNCTUATION);

    let mut events = Vec::new();
    let mut parser = Parser::new_ext(source, options);
    // An image's alt text can hold another image, so track which open images
    // were wrapped in a `<picture>`.
    let mut wrapped = Vec::new();
    while let Some(event) = parser.next() {
        match &event {
            Event::Start(Tag::Image {
                dest_url, title, ..
            }) => {
                if let Some(video_url) = release_note::uploaded_video_url(dest_url) {
                    let alt = alt_text(&mut parser);
                    events.push(Event::InlineHtml(
                        uploaded_video_html(video_url, &alt, title).into(),
                    ));
                } else {
                    match release_note::uploaded_image(dest_url) {
                        Some((id, Some(width))) => {
                            let alt = alt_text(&mut parser);
                            events.push(Event::InlineHtml(
                                sized_image(id, width, &alt, title).into(),
                            ));
                        }
                        Some((id, None)) => {
                            events.push(Event::InlineHtml(
                                format!(
                                    r#"<picture><source media="{NARROW_SCREEN}" srcset="{}?w={NARROW_IMAGE_WIDTH}">"#,
                                    release_note::image_path(id)
                                )
                                .into(),
                            ));
                            wrapped.push(true);
                            events.push(event);
                        }
                        None => {
                            wrapped.push(false);
                            events.push(event);
                        }
                    }
                }
            }
            Event::Start(Tag::CodeBlock(CodeBlockKind::Fenced(lang))) => {
                let lang_token = lang
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut code = String::new();
                for inner in parser.by_ref() {
                    match inner {
                        Event::Text(t) | Event::Code(t) => code.push_str(&t),
                        Event::End(TagEnd::CodeBlock) => break,
                        _ => {}
                    }
                }
                let trimmed_code = code.strip_suffix('\n').unwrap_or(&code);
                let highlighted = highlight_code_block(&lang_token, trimmed_code);
                let lang_attr = if !lang_token.is_empty()
                    && lang_token
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    format!(" data-lang=\"{lang_token}\"")
                } else {
                    String::new()
                };
                events.push(Event::Html(
                    format!("<pre{lang_attr}><code>{highlighted}</code></pre>\n").into(),
                ));
            }
            Event::End(TagEnd::Image) => {
                events.push(event);
                if wrapped.pop() == Some(true) {
                    events.push(Event::InlineHtml("</picture>".into()));
                }
            }
            _ => events.push(event),
        }
    }
    let mut unsafe_html = String::with_capacity(source.len());
    html::push_html(&mut unsafe_html, events.into_iter());

    SANITIZER.clean(&unsafe_html).to_string()
}

/// An image's alt text: the text up to its end, as `push_html` would write
/// it, consuming those events.
fn alt_text<'a>(parser: &mut impl Iterator<Item = Event<'a>>) -> String {
    let (mut alt, mut depth) = (String::new(), 0);
    for event in parser {
        match event {
            Event::Start(_) => depth += 1,
            Event::End(_) if depth == 0 => break,
            Event::End(_) => depth -= 1,
            Event::Text(text) | Event::Code(text) | Event::Html(text) | Event::InlineHtml(text) => {
                alt.push_str(&text)
            }
            Event::SoftBreak | Event::HardBreak => alt.push(' '),
            _ => {}
        }
    }
    alt
}

/// An uploaded video: rendered as a responsive HTML5 `<video controls>` player.
fn uploaded_video_html(src_url: &str, alt: &str, title: &str) -> String {
    let path = escape_html(src_url);
    let label = if alt.is_empty() {
        String::new()
    } else {
        format!(r#" aria-label="{}""#, escape_html(alt))
    };
    let title = if title.is_empty() {
        String::new()
    } else {
        format!(r#" title="{}""#, escape_html(title))
    };
    format!(r#"<video src="{path}" controls playsinline preload="metadata"{label}{title}></video>"#)
}

/// An uploaded image the author gave a width: shown that wide, from a file
/// that size, or the double-width one on sharp screens when there is one.
/// `max-w-full` in `.prose` still shrinks it to a narrow column.
fn sized_image(id: &str, width: u32, alt: &str, title: &str) -> String {
    let path = release_note::image_path(id);
    let srcset = match images::double_size(width) {
        Some(double) => format!(r#" srcset="{path}?w={double} 2x""#),
        None => String::new(),
    };
    let title = if title.is_empty() {
        String::new()
    } else {
        format!(r#" title="{}""#, escape_html(title))
    };
    format!(
        r#"<img src="{path}?w={width}"{srcset} width="{width}" alt="{alt}"{title}>"#,
        alt = escape_html(alt),
    )
}

/// Strip Markdown syntax and return just the prose. Used for previews and
/// excerpts so `**hello**` becomes `hello`, links flatten to their label
/// text, and code spans / fences keep their contents but lose the backticks.
/// Whitespace is collapsed so block boundaries don't leave double spaces.
pub fn to_plain_text(source: &str) -> String {
    let parser = Parser::new(source);
    let mut out = String::with_capacity(source.len());
    for event in parser {
        match event {
            Event::Text(t) | Event::Code(t) => out.push_str(&t),
            Event::SoftBreak | Event::HardBreak | Event::End(_) => out.push(' '),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Escapes text for HTML or XML: email bodies and the sitemap.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_escaped(value, &mut out);
    out
}

fn push_escaped(text: &str, out: &mut String) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

fn push_span(class: &str, text: &str, out: &mut String) {
    out.push_str("<span class=\"");
    out.push_str(class);
    out.push_str("\">");
    push_escaped(text, out);
    out.push_str("</span>");
}

/// Highlights fenced code blocks using Homebody's theme-aware `.tok-*` CSS
/// classes (zero JS, strict CSP safe, works in dark and light mode).
pub fn highlight_code_block(lang: &str, src: &str) -> String {
    match lang {
        "toml" => highlight_toml_html(src),
        "json" | "jsonc" => highlight_json_html(src),
        "bash" | "sh" | "shell" | "zsh" | "powershell" | "ps1" => highlight_shell_html(src),
        "sql" => highlight_sql_html(src),
        "js" | "jsx" | "ts" | "tsx" | "javascript" | "typescript" => {
            highlight_clike_html(src, CodeLang::JavaScript)
        }
        "py" | "python" => highlight_clike_html(src, CodeLang::Python),
        "rs" | "rust" => highlight_clike_html(src, CodeLang::Rust),
        _ => escape_html(src),
    }
}

/// Highlights TOML manifest source into XSS-safe HTML spans using theme-aware
/// `.tok-*` CSS classes (works in both Hearth Dark and Daylight Paper Light).
pub fn highlight_toml_html(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    for (idx, line) in src.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        highlight_toml_line(line, &mut out);
    }
    out
}

fn highlight_toml_line(line: &str, out: &mut String) {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    if indent_len > 0 {
        out.push_str(&line[..indent_len]);
    }
    if trimmed.is_empty() {
        return;
    }
    if trimmed.starts_with('#') {
        push_span("tok-comment", trimmed, out);
        return;
    }
    if trimmed.starts_with('[') {
        let (header, rest) = split_toml_comment(trimmed);
        push_span("tok-section", header, out);
        if !rest.is_empty() {
            push_span("tok-comment", rest, out);
        }
        return;
    }
    if let Some(eq_idx) = find_assignment_eq(trimmed) {
        let key_part = &trimmed[..eq_idx];
        let trimmed_key = key_part.trim_end();
        push_span("tok-key", trimmed_key, out);
        out.push_str(&key_part[trimmed_key.len()..]);
        push_span("tok-punct", "=", out);
        highlight_toml_value(&trimmed[eq_idx + 1..], out);
        return;
    }
    highlight_toml_value(trimmed, out);
}

fn split_toml_comment(s: &str) -> (&str, &str) {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return (&s[..i], &s[i..]),
            _ => {}
        }
    }
    (s, "")
}

fn find_assignment_eq(s: &str) -> Option<usize> {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return None,
            '=' => return Some(i),
            _ => {}
        }
    }
    None
}

fn highlight_toml_value(val: &str, out: &mut String) {
    let bytes = val.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = val[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if ch == '#' {
            push_span("tok-comment", &val[i..], out);
            break;
        }
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = val[i..].chars().next().unwrap();
                i += c.len_utf8();
                if quote == '"' && escaped {
                    escaped = false;
                    continue;
                }
                if quote == '"' && c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote {
                    break;
                }
            }
            push_span("tok-string", &val[start..i], out);
            continue;
        }
        if matches!(ch, '[' | ']' | '{' | '}' | ',' | '=') {
            let start = i;
            i += ch.len_utf8();
            push_span("tok-punct", &val[start..i], out);
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = val[i..].chars().next().unwrap();
            if c.is_whitespace()
                || matches!(c, '[' | ']' | '{' | '}' | ',' | '=' | '#' | '"' | '\'')
            {
                break;
            }
            i += c.len_utf8();
        }
        let token = &val[start..i];
        if token == "true"
            || token == "false"
            || token
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-' | b'+'))
        {
            push_span("tok-number", token, out);
        } else {
            push_span("tok-key", token, out);
        }
    }
}

fn highlight_json_html(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if ch == '"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == '"' {
                    break;
                }
            }
            let after = src[i..].trim_start();
            let class = if after.starts_with(':') {
                "tok-key"
            } else {
                "tok-string"
            };
            push_span(class, &src[start..i], &mut out);
            continue;
        }
        if matches!(ch, '{' | '}' | '[' | ']' | ':' | ',') {
            let start = i;
            i += ch.len_utf8();
            push_span("tok-punct", &src[start..i], &mut out);
            continue;
        }
        let start = i;
        while i < bytes.len() {
            let c = src[i..].chars().next().unwrap();
            if c.is_whitespace() || matches!(c, '{' | '}' | '[' | ']' | ':' | ',' | '"') {
                break;
            }
            i += c.len_utf8();
        }
        let token = &src[start..i];
        if matches!(token, "true" | "false" | "null")
            || token
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
        {
            push_span("tok-number", token, &mut out);
        } else {
            push_escaped(token, &mut out);
        }
    }
    out
}

fn highlight_shell_html(src: &str) -> String {
    let mut out = String::with_capacity(src.len() * 2);
    let mut in_single_quote = false;
    for (idx, line) in src.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if in_single_quote {
            if let Some(end_idx) = line.find('\'') {
                let inside = &line[..end_idx];
                if !inside.is_empty() {
                    out.push_str(&highlight_json_html(inside));
                }
                push_span("tok-string", "'", &mut out);
                in_single_quote = false;
                let rest = &line[end_idx + 1..];
                if !rest.is_empty() {
                    push_escaped(rest, &mut out);
                }
            } else {
                out.push_str(&highlight_json_html(line));
            }
            continue;
        }
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if indent > 0 {
            out.push_str(&line[..indent]);
        }
        if trimmed.starts_with('#') {
            push_span("tok-comment", trimmed, &mut out);
            continue;
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        let mut first_word = true;
        while i < bytes.len() {
            let ch = trimmed[i..].chars().next().unwrap();
            if ch.is_whitespace() {
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if ch == '#' && (i == 0 || trimmed[..i].ends_with(char::is_whitespace)) {
                push_span("tok-comment", &trimmed[i..], &mut out);
                break;
            }
            if ch == '"' || ch == '\'' {
                let quote = ch;
                let start = i;
                i += 1;
                let mut escaped = false;
                let mut closed = false;
                while i < bytes.len() {
                    let c = trimmed[i..].chars().next().unwrap();
                    i += c.len_utf8();
                    if quote == '"' && escaped {
                        escaped = false;
                        continue;
                    }
                    if quote == '"' && c == '\\' {
                        escaped = true;
                        continue;
                    }
                    if c == quote {
                        closed = true;
                        break;
                    }
                }
                if quote == '\'' && !closed {
                    push_span("tok-string", "'", &mut out);
                    let rest = &trimmed[start + 1..i];
                    if !rest.is_empty() {
                        out.push_str(&highlight_json_html(rest));
                    }
                    in_single_quote = true;
                } else {
                    push_span("tok-string", &trimmed[start..i], &mut out);
                }
                first_word = false;
                continue;
            }
            if matches!(ch, '|' | ';' | '&' | '\\') {
                let start = i;
                i += ch.len_utf8();
                push_span("tok-punct", &trimmed[start..i], &mut out);
                if ch == '|' || ch == ';' {
                    first_word = true;
                }
                continue;
            }
            let start = i;
            while i < bytes.len() {
                let c = trimmed[i..].chars().next().unwrap();
                if c.is_whitespace() || matches!(c, '|' | ';' | '"' | '\'') {
                    break;
                }
                i += c.len_utf8();
            }
            let token = &trimmed[start..i];
            if first_word {
                push_span("tok-section", token, &mut out);
                first_word = false;
            } else if token.starts_with("--") || token.starts_with('-') {
                push_span("tok-key", token, &mut out);
            } else if token.starts_with('$') {
                push_span("tok-number", token, &mut out);
            } else if let Some(eq) = token.find('=') {
                push_span("tok-key", &token[..eq], &mut out);
                push_span("tok-punct", "=", &mut out);
                push_span("tok-string", &token[eq + 1..], &mut out);
            } else {
                push_escaped(token, &mut out);
            }
        }
    }
    out
}

fn highlight_sql_html(src: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "SELECT",
        "FROM",
        "WHERE",
        "INSERT",
        "INTO",
        "VALUES",
        "UPDATE",
        "SET",
        "DELETE",
        "CREATE",
        "TABLE",
        "ALTER",
        "DROP",
        "INDEX",
        "PRIMARY",
        "KEY",
        "NOT",
        "NULL",
        "DEFAULT",
        "ORDER",
        "BY",
        "GROUP",
        "LIMIT",
        "OFFSET",
        "JOIN",
        "LEFT",
        "INNER",
        "ON",
        "AS",
        "AND",
        "OR",
        "WITH",
        "EXPLAIN",
        "RETURNING",
    ];
    let mut out = String::with_capacity(src.len() * 2);
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if src[i..].starts_with("--") {
            let end = src[i..].find('\n').map(|n| i + n).unwrap_or(bytes.len());
            push_span("tok-comment", &src[i..end], &mut out);
            i = end;
            continue;
        }
        if ch == '\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if c == '\'' {
                    if src[i..].starts_with('\'') {
                        i += 1;
                        continue;
                    }
                    break;
                }
            }
            push_span("tok-string", &src[start..i], &mut out);
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                if !(c.is_ascii_alphanumeric() || c == '_') {
                    break;
                }
                i += c.len_utf8();
            }
            let word = &src[start..i];
            if KEYWORDS.contains(&word.to_ascii_uppercase().as_str()) {
                push_span("tok-section", word, &mut out);
            } else {
                push_escaped(word, &mut out);
            }
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            push_span("tok-number", &src[start..i], &mut out);
            continue;
        }
        push_escaped(&src[i..i + ch.len_utf8()], &mut out);
        i += ch.len_utf8();
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodeLang {
    JavaScript,
    Python,
    Rust,
}

fn highlight_clike_html(src: &str, lang: CodeLang) -> String {
    const JS_KEYWORDS: &[&str] = &[
        "async",
        "await",
        "const",
        "let",
        "var",
        "function",
        "return",
        "export",
        "import",
        "from",
        "if",
        "else",
        "for",
        "of",
        "in",
        "while",
        "try",
        "catch",
        "throw",
        "new",
        "typeof",
        "interface",
        "type",
        "as",
    ];
    const JS_LITERALS: &[&str] = &["true", "false", "null", "undefined"];
    const PY_KEYWORDS: &[&str] = &[
        "import", "from", "def", "class", "return", "if", "elif", "else", "for", "in", "while",
        "with", "as", "try", "except", "raise", "assert", "and", "or", "not", "is", "pass",
        "async", "await", "lambda", "yield",
    ];
    const PY_LITERALS: &[&str] = &["True", "False", "None"];
    const RS_KEYWORDS: &[&str] = &[
        "let", "mut", "const", "fn", "pub", "async", "await", "use", "mod", "struct", "enum",
        "impl", "trait", "match", "if", "else", "for", "in", "while", "loop", "return", "move",
        "ref", "where", "as", "type",
    ];
    const RS_LITERALS: &[&str] = &["true", "false", "Some", "None", "Ok", "Err", "self", "Self"];

    let (keywords, literals) = match lang {
        CodeLang::JavaScript => (JS_KEYWORDS, JS_LITERALS),
        CodeLang::Python => (PY_KEYWORDS, PY_LITERALS),
        CodeLang::Rust => (RS_KEYWORDS, RS_LITERALS),
    };

    let mut out = String::with_capacity(src.len() * 2);
    let bytes = src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();

        if lang == CodeLang::Python && ch == '#' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_span("tok-comment", &src[start..i], &mut out);
            continue;
        }
        if lang != CodeLang::Python && src[i..].starts_with("//") {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_span("tok-comment", &src[start..i], &mut out);
            continue;
        }

        // Python f-string / r-string / b-string prefix before quote.
        if lang == CodeLang::Python
            && matches!(ch, 'f' | 'r' | 'b' | 'F' | 'R' | 'B')
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'"' | b'\'')
        {
            let quote = bytes[i + 1] as char;
            let start = i;
            i += 2;
            let mut escaped = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote || c == '\n' {
                    break;
                }
            }
            push_span("tok-string", &src[start..i], &mut out);
            continue;
        }

        if ch == '"' || ch == '\'' || (lang == CodeLang::JavaScript && ch == '`') {
            let quote = ch;
            let start = i;
            i += 1;
            let mut escaped = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote {
                    break;
                }
                if quote != '`' && c == '\n' {
                    break;
                }
            }
            push_span("tok-string", &src[start..i], &mut out);
            continue;
        }

        if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'.' | b'_'))
            {
                i += 1;
            }
            push_span("tok-number", &src[start..i], &mut out);
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let mut end = i;
            if lang == CodeLang::Rust && i < bytes.len() && bytes[i] == b'!' {
                i += 1;
                end = i;
                push_span("tok-section", &src[start..end], &mut out);
                continue;
            }
            let word = &src[start..end];
            // Check if followed by `:` (JS object key / Rust struct field / Python kwarg-style).
            let rest_trimmed = src[i..].trim_start_matches(' ');
            let is_object_key = rest_trimmed.starts_with(':') && !rest_trimmed.starts_with("::");
            let is_call = src[i..].starts_with('(');
            if keywords.contains(&word) {
                push_span("tok-section", word, &mut out);
            } else if literals.contains(&word) {
                push_span("tok-number", word, &mut out);
            } else if is_object_key || is_call {
                push_span("tok-key", word, &mut out);
            } else {
                push_escaped(word, &mut out);
            }
            continue;
        }

        if matches!(
            ch,
            '{' | '}' | '[' | ']' | '(' | ')' | ':' | ',' | ';' | '=' | '?' | '|' | '&' | '.'
        ) {
            let start = i;
            i += ch.len_utf8();
            push_span("tok-punct", &src[start..i], &mut out);
            continue;
        }

        let start = i;
        i += ch.len_utf8();
        push_escaped(&src[start..i], &mut out);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_js_python_rust_and_multiline_curl() {
        let js = highlight_code_block("ts", "await fetch(url, { method: \"POST\" });");
        assert!(js.contains("tok-section\">await</span>"));
        assert!(js.contains("tok-key\">fetch</span>"));
        assert!(js.contains("tok-string\">&quot;POST&quot;</span>"));

        let py = highlight_code_block(
            "python",
            "import requests\nresp = requests.post(f\"Bearer {t}\")",
        );
        assert!(py.contains("tok-section\">import</span>"));
        assert!(py.contains("tok-string\">f&quot;Bearer {t}&quot;</span>"));

        let rs = highlight_code_block("rust", "let body = json!({ \"ok\": true });");
        assert!(rs.contains("tok-section\">let</span>"));
        assert!(rs.contains("tok-section\">json!</span>"));
        assert!(rs.contains("tok-number\">true</span>"));

        let sh = highlight_code_block(
            "sh",
            "curl -X POST \"https://example.com\" \\\n  -d '{\n    \"event\": \"invoice.paid\"\n  }'",
        );
        assert!(sh.contains("tok-section\">curl</span>"));
        assert!(sh.contains("tok-key\">-X</span>"));
        assert!(sh.contains("tok-key\">&quot;event&quot;</span>"));
        assert!(sh.contains("tok-string\">&quot;invoice.paid&quot;</span>"));
    }

    const ID: &str = "4821";

    #[test]
    fn uploaded_images_get_a_smaller_file_on_narrow_screens() {
        assert_eq!(
            render(&format!("![A pig](/releases/images/{ID})")),
            format!(
                "<p><picture><source media=\"(max-width: 640px)\" \
                 srcset=\"/releases/images/{ID}?w=800\">\
                 <img src=\"/releases/images/{ID}\" alt=\"A pig\"></picture></p>\n"
            )
        );
    }

    #[test]
    fn fenced_code_blocks_are_syntax_highlighted_and_xss_safe() {
        let md = "```toml\n[plugin]\nslug = \"<script>alert(1)</script>\"\nport = 7700\n```\n";
        let html = render(md);
        assert!(html.contains("<pre data-lang=\"toml\"><code>"));
        assert!(html.contains("<span class=\"tok-section\">[plugin]</span>"));
        assert!(html.contains("<span class=\"tok-key\">slug</span>"));
        assert!(html.contains("<span class=\"tok-number\">7700</span>"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));

        let json_html = render("```json\n{\"url\": \"https://example.com\", \"ok\": true}\n```\n");
        assert!(json_html.contains("<span class=\"tok-key\">\"url\"</span>"));
        assert!(json_html.contains("<span class=\"tok-string\">\"https://example.com\"</span>"));
        assert!(json_html.contains("<span class=\"tok-number\">true</span>"));
    }

    #[test]
    fn a_sized_image_downloads_that_size_or_twice_it() {
        assert_eq!(
            render(&format!(
                "![A \"big\" <pig>](/releases/images/{ID}?w=400 \"Oink\")"
            )),
            format!(
                "<p><img src=\"/releases/images/{ID}?w=400\" \
                 srcset=\"/releases/images/{ID}?w=800 2x\" width=\"400\" \
                 alt=\"A “big” &lt;pig&gt;\" title=\"Oink\"></p>\n"
            )
        );
    }

    #[test]
    fn uploaded_videos_render_as_video_players() {
        let html = render(&format!("![Product demo](/releases/videos/{ID})"));
        assert!(html.contains(&format!(r#"<video src="/releases/videos/{ID}""#)));
        assert!(html.contains("controls"));
        assert!(html.contains(r#"aria-label="Product demo""#));
    }

    #[test]
    fn a_sized_image_uses_the_nearest_double_or_none() {
        let srcset = |width: u32| {
            let html = render(&format!("![x](/releases/images/{ID}?w={width})"));
            html.split("srcset=\"")
                .nth(1)
                .map(|rest| rest.split('"').next().unwrap().to_string())
        };
        assert_eq!(srcset(96), Some(format!("/releases/images/{ID}?w=256 2x")));
        assert_eq!(
            srcset(512),
            Some(format!("/releases/images/{ID}?w=1200 2x"))
        );
        assert_eq!(
            srcset(800),
            Some(format!("/releases/images/{ID}?w=1600 2x"))
        );
        assert_eq!(srcset(1200), None);
        assert_eq!(srcset(1600), None);
    }

    #[test]
    fn other_images_are_left_alone() {
        for source in [
            "![x](https://example.com/a.png)".to_string(),
            format!("![x](/releases/images/{ID}?w=401)"),
            "![x](/releases/images/not-an-id)".to_string(),
        ] {
            assert!(!render(&source).contains("<picture>"), "{source}");
        }
    }

    #[test]
    fn picture_tags_stay_sanitized() {
        let html = render(
            r#"<picture><source srcset="/a.png" onerror="alert(1)"><img src="/a.png" onerror="alert(1)"></picture>"#,
        );
        assert!(html.contains(r#"<source srcset="/a.png">"#), "{html}");
        assert!(!html.contains("onerror"), "{html}");
    }
}
