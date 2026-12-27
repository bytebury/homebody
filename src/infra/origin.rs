//! Infers the app's public origin (`scheme://host[:port]`) from whatever
//! signal is available:
//! 1. Admin-configured `site_url` (from `/admin/settings`), when set.
//! 2. The incoming HTTP request (`X-Forwarded-Proto` + `X-Forwarded-Host` / `Host`),
//!    captured once per request by [`capture_request_origin`].
//! 3. Environment fallbacks: `PUBLIC_SITE_URL`, `APP_ORIGIN`,
//!    `RAILWAY_PUBLIC_DOMAIN` (with `https://`), or `http://localhost:{PORT}`.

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

/// Infers `scheme://host` from reverse-proxy / HTTP headers.
pub fn from_headers(headers: &HeaderMap) -> Option<String> {
    // Take the rightmost entry on multi-value forwarded headers: reverse
    // proxies append the trusted hop value, whereas a client can prepend
    // spoofed entries to the left.
    let last = |name: &str| {
        headers
            .get(name)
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

fn is_valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

fn is_local_host(host: &str) -> bool {
    if host == "[::1]" || host.starts_with("[::1]:") {
        return true;
    }
    let bare = host.split(':').next().unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1"
}

/// Fallback origin when there is no admin-configured URL and no HTTP request
/// (e.g., background jobs sending emails).
pub fn from_env_or_local() -> String {
    for key in ["PUBLIC_SITE_URL", "APP_ORIGIN"] {
        if let Ok(value) = env::var(key) {
            let trimmed = value.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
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

/// Resolves the best origin available: admin-configured `site_url`, else the
/// explicit or task-local request headers, else env / localhost.
pub fn resolve(configured_site_url: &str, headers: Option<&HeaderMap>) -> String {
    let configured = configured_site_url.trim().trim_end_matches('/');
    if !configured.is_empty() {
        return configured.to_string();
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
pub fn is_https(configured_site_url: &str, headers: Option<&HeaderMap>) -> bool {
    let configured = configured_site_url.trim();
    if configured.starts_with("https://") {
        return true;
    }
    if let Some(inferred) = headers.and_then(from_headers) {
        return inferred.starts_with("https://");
    }
    if let Some(inferred) = current_request_origin() {
        return inferred.starts_with("https://");
    }
    resolve(configured_site_url, None).starts_with("https://")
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
    fn prefers_configured_site_url_over_request_headers() {
        let h = headers(&[("host", "internal:8080"), ("x-forwarded-proto", "http")]);
        assert_eq!(
            resolve("https://custom.example.com/", Some(&h)),
            "https://custom.example.com"
        );
        assert_eq!(resolve("", Some(&h)), "http://internal:8080");
    }

    #[test]
    fn recognizes_ipv6_loopback_as_local_host() {
        assert!(is_local_host("[::1]"));
        assert!(is_local_host("[::1]:8080"));
        assert!(is_local_host("localhost:8080"));
        assert!(is_local_host("127.0.0.1:8080"));
        assert!(!is_local_host("example.com:8080"));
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
}
