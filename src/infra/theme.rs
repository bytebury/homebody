//! Per-request theme preference (`dark` = Hearth & Linen, `light` = Daylight Paper)
//! read from the `hb_theme` cookie so `<html data-theme="...">` renders server-side
//! with zero flash of wrong theme and zero inline scripts (strict CSP safe).

use axum::extract::Request;
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::Response;

pub const COOKIE_NAME: &str = "hb_theme";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

impl Theme {
    pub fn as_str(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }

    pub fn theme_color(self) -> &'static str {
        match self {
            Theme::Dark => "#12100e",
            Theme::Light => "#f7f3eb",
        }
    }
}

tokio::task_local! {
    static REQUEST_THEME: Theme;
}

/// Captures the visitor's `hb_theme` cookie for the duration of the request.
pub async fn capture_request_theme(request: Request, next: Next) -> Response {
    let theme = from_headers(request.headers());
    REQUEST_THEME.scope(theme, next.run(request)).await
}

/// The active theme for the current HTTP request (defaults to `Dark`).
pub fn current() -> Theme {
    REQUEST_THEME.try_with(|t| *t).unwrap_or_default()
}

pub fn from_headers(headers: &HeaderMap) -> Theme {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((name, val)) = pair.split_once('=') else {
                continue;
            };
            if name.trim() == COOKIE_NAME {
                return match val.trim() {
                    "light" => Theme::Light,
                    _ => Theme::Dark,
                };
            }
        }
    }
    Theme::Dark
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie_headers(cookie: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        h
    }

    #[test]
    fn defaults_to_dark_and_parses_light_cookie() {
        assert_eq!(from_headers(&HeaderMap::new()), Theme::Dark);
        assert_eq!(
            from_headers(&cookie_headers("hb_theme=light")),
            Theme::Light
        );
        assert_eq!(
            from_headers(&cookie_headers("session=abc; hb_theme=light; other=1")),
            Theme::Light
        );
        assert_eq!(from_headers(&cookie_headers("hb_theme=dark")), Theme::Dark);
        assert_eq!(from_headers(&cookie_headers("hb_theme=bogus")), Theme::Dark);
    }
}
