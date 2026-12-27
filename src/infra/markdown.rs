use crate::domain::blog;
use crate::infra::images;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd, html};
use std::sync::LazyLock;

/// Screens this narrow get an uploaded image at `NARROW_IMAGE_WIDTH`, wide
/// enough for a phone's column at 3x, instead of the full 1600px.
const NARROW_SCREEN: &str = "(max-width: 640px)";
const NARROW_IMAGE_WIDTH: u32 = 800;

/// ammonia's defaults, plus what `render` writes for uploaded media: a
/// `<picture>` / `<source>`, an `<img>`'s `srcset`, and `<video>` for uploaded
/// blog videos.
static SANITIZER: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| {
    let mut builder = ammonia::Builder::default();
    builder
        .add_tags(["picture", "source", "video"])
        .add_tag_attributes("source", ["media", "srcset"])
        .add_tag_attributes("img", ["srcset"])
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
                if let Some(id) = blog::uploaded_video(dest_url) {
                    let alt = alt_text(&mut parser);
                    events.push(Event::InlineHtml(
                        uploaded_video_html(id, &alt, title).into(),
                    ));
                } else {
                    match blog::uploaded_image(dest_url) {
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
                                    blog::image_path(id)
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
fn uploaded_video_html(id: &str, alt: &str, title: &str) -> String {
    let path = blog::video_path(id);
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
    let path = blog::image_path(id);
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
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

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
