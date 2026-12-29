//! Infers the app's public origin (`scheme://host[:port]`) from whatever
//! signal is available:
//! 1. Explicitly configured `PUBLIC_SITE_URL` or `APP_ORIGIN` env var (takes
//!    precedence over request headers so untrusted `Host` headers cannot
//!    poison links, redirects, or sitemaps).
//! 2. The incoming HTTP request (`X-Forwarded-Proto` + `X-Forwarded-Host` / `Host`),
//!    captured once per request by [`capture_request_origin`].
//! 3. Environment fallbacks: `RAILWAY_PUBLIC_DOMAIN` (with `https://`), or
//!    `http://localhost:{PORT}`.

use crate::prelude::*;
use axum::extract::Request;
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;

tokio::task_local! {
    static REQUEST_ORIGIN: Option<String>;
}

/// Captures the request's inferred origin for the duration of the handler so
/// templates, SEO tags, auth cookies, and redirects can read it without every
/// handler threading `HeaderMap`.
pub async fn capture_request_origin(request: Request, next: Next) -> Response {
    let inferred = from_headers(request.headers());
    REQUEST_ORIGIN.scope(inferred, next.run(request)).await
}

/// The origin inferred from the current HTTP request, if running inside one.
pub fn current_request_origin() -> Option<String> {
    REQUEST_ORIGIN.try_with(Clone::clone).ok().flatten()
}

/// Whether the current HTTP request's inferred origin targets a local loopback
/// hostname (`localhost`, `127.0.0.1`, or `[::1]`).
pub fn is_current_request_local() -> bool {
    current_request_origin()
        .as_deref()
        .and_then(|origin| origin.split("://").nth(1))
        .is_some_and(is_local_host)
}

/// Explicit site origin from `PUBLIC_SITE_URL` or `APP_ORIGIN`, if configured.
pub fn configured() -> Option<String> {
    for key in ["PUBLIC_SITE_URL", "APP_ORIGIN"] {
        if let Ok(value) = env::var(key) {
            let trimmed = value.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// Infers `scheme://host` from reverse-proxy / HTTP headers.
pub fn from_headers(headers: &HeaderMap) -> Option<String> {
    // Take the rightmost value from the rightmost header line: reverse proxies
    // append the trusted hop value, whereas a client can prepend spoofed entries.
    let last = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };

    let host = last("x-forwarded-host").or_else(|| last("host"))?;
    if !is_valid_host(host) {
        return None;
    }

    let proto = match last("x-forwarded-proto").map(|p| p.to_ascii_lowercase()) {
        Some(p) if p == "https" || p == "http" => p,
        _ if is_local_host(host) => "http".to_string(),
        _ if env::var("RAILWAY_PUBLIC_DOMAIN").is_ok_and(|v| !v.trim().is_empty()) => {
            "https".to_string()
        }
        _ => "http".to_string(),
    };

    Some(format!("{proto}://{host}"))
}

/// Whether the incoming request targets a local loopback hostname
/// (`localhost`, `127.0.0.1`, or `[::1]`).
pub fn is_local_request(headers: &HeaderMap) -> bool {
    let last = |name: &str| {
        headers
            .get_all(name)
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .map(str::trim)
            .filter(|v| !v.is_empty())
    };
    let Some(host) = last("x-forwarded-host").or_else(|| last("host")) else {
        return false;
    };
    is_valid_host(host) && is_local_host(host)
}

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

pub(crate) fn is_local_host(host: &str) -> bool {
    if host == "[::1]" || host.starts_with("[::1]:") {
        return true;
    }
    let bare = host.split(':').next().unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1"
}

/// Fallback origin when there is no configured URL and no HTTP request
/// (e.g., background jobs sending emails).
pub fn from_env_or_local() -> String {
    if let Some(url) = configured() {
        return url;
    }
    if let Ok(domain) = env::var("RAILWAY_PUBLIC_DOMAIN") {
        let trimmed = domain.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                return trimmed.to_string();
            }
            return format!("https://{trimmed}");
        }
    }
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    format!("http://localhost:{port}")
}

/// Resolves the best origin available: configured `PUBLIC_SITE_URL` /
/// `APP_ORIGIN`, else the explicit or task-local request headers, else
/// `RAILWAY_PUBLIC_DOMAIN` / localhost.
pub fn resolve(headers: Option<&HeaderMap>) -> String {
    if let Some(url) = configured() {
        return url;
    }
    if let Some(inferred) = headers.and_then(from_headers) {
        return inferred;
    }
    if let Some(inferred) = current_request_origin() {
        return inferred;
    }
    from_env_or_local()
}

/// Whether the current request (or configured site) is served over HTTPS.
pub fn is_https(headers: Option<&HeaderMap>) -> bool {
    if let Some(url) = configured() {
        return url.starts_with("https://");
    }
    if let Some(inferred) = headers.and_then(from_headers) {
        return inferred.starts_with("https://");
    }
    if let Some(inferred) = current_request_origin() {
        return inferred.starts_with("https://");
    }
    from_env_or_local().starts_with("https://")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, value.parse().unwrap());
        }
        map
    }

    #[test]
    fn infers_origin_from_forwarded_and_host_headers() {
        let h = headers(&[
            ("host", "internal:8080"),
            ("x-forwarded-host", "demo.example.com"),
            ("x-forwarded-proto", "https"),
        ]);
        assert_eq!(
            from_headers(&h).as_deref(),
            Some("https://demo.example.com")
        );

        let local = headers(&[("host", "localhost:8080")]);
        assert_eq!(
            from_headers(&local).as_deref(),
            Some("http://localhost:8080")
        );
    }

    #[test]
    fn recognizes_ipv6_loopback_as_local_host() {
        assert!(is_local_host("[::1]"));
        assert!(is_local_host("[::1]:8080"));
        assert!(is_local_host("localhost:8080"));
        assert!(is_local_host("127.0.0.1:8080"));
        assert!(!is_local_host("example.com:8080"));
        assert!(is_local_request(&headers(&[("host", "localhost:8080")])));
        assert!(is_local_request(&headers(&[("host", "127.0.0.1:8090")])));
        assert!(!is_local_request(&headers(&[("host", "app.example.com")])));
    }

    #[test]
    fn uses_rightmost_forwarded_value_and_rejects_malformed_hosts() {
        let h = headers(&[
            ("x-forwarded-host", "evil.com, real.example.com"),
            ("x-forwarded-proto", "http, https"),
        ]);
        assert_eq!(
            from_headers(&h).as_deref(),
            Some("https://real.example.com")
        );

        for bad in ["user@evil.com", "evil.com?x=1", "evil.com#frag", "a\\b"] {
            let h = headers(&[("host", bad)]);
            assert_eq!(from_headers(&h), None, "should reject {bad}");
        }
    }

    #[tokio::test]
    async fn reports_whether_the_scoped_request_origin_is_local() {
        assert!(!is_current_request_local());
        assert!(
            REQUEST_ORIGIN
                .scope(Some("http://localhost:8080".to_string()), async {
                    is_current_request_local()
                })
                .await
        );
        assert!(
            REQUEST_ORIGIN
                .scope(Some("http://127.0.0.1:8090".to_string()), async {
                    is_current_request_local()
                })
                .await
        );
        assert!(
            !REQUEST_ORIGIN
                .scope(Some("https://app.example.com".to_string()), async {
                    is_current_request_local()
                })
                .await
        );
    }
}
