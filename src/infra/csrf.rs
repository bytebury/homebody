//! Cross-site request forgery protection for every state-changing request.
//!
//! `SameSite=Lax` keeps the session cookie off cross-site POSTs, but a
//! cross-site form can still *set* one (e.g. login CSRF on `/sign-in/code/verify`)
//! and sibling subdomains can abuse `same-site` requests. We therefore enforce
//! two independent, fail-closed layers on every non-safe request
//! (`POST`, `PUT`, `PATCH`, `DELETE`):
//!
//! 1. **Fetch Metadata + strict Origin/Referer verification**:
//!    - `Sec-Fetch-Site` (when present) must be `same-origin` or `none`
//!      (`cross-site`, `same-site`, and unknown values are refused).
//!    - `Origin` (when present) must match this site's scheme + host + port.
//!    - If `Origin` is absent, `Referer` (when present) must match this site's
//!      origin.
//!    - Requests with none of `Sec-Fetch-Site`, `Origin`, or `Referer` are
//!      refused (fail closed).
//! 2. **Double-submit CSRF token**:
//!    - An `HttpOnly`, `SameSite=Lax` (`Secure` on HTTPS) `csrf_token` cookie is
//!      issued on page loads and echoed into `<meta name="csrf-token">`.
//!    - `public/scripts/csrf.js` attaches `X-CSRF-Token` to every HTMX request
//!      and `fetch()` mutation; the header must match the cookie in constant
//!      time.
//!
//! Server-to-server endpoints that authenticate via HMAC signature or shared
//! token instead of browser cookies (`/stripe`, `/auth/test/*`) are explicitly
//! exempt.

use crate::infra::origin;
use crate::prelude::*;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cookie::{Cookie, SameSite};
use rand::RngExt;
use std::sync::LazyLock;
use url::Url;

pub const CSRF_COOKIE: &str = "csrf_token";
pub const CSRF_HEADER: &str = "x-csrf-token";
const TOKEN_BYTES: usize = 32;

tokio::task_local! {
    static REQUEST_CSRF_TOKEN: String;
}

/// The CSRF token for the current HTTP request, rendered into
/// `<meta name="csrf-token">`.
pub fn current_token() -> String {
    REQUEST_CSRF_TOKEN
        .try_with(Clone::clone)
        .unwrap_or_default()
}

pub async fn protect(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    let method = request.method().clone();
    let is_https = origin::is_https(Some(request.headers()));
    let cookie_token = extract_cookie_token(request.headers());

    let safe = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe && !is_exempt_path(&path) {
        let same_origin = is_same_origin(request.headers());
        let token_ok = has_valid_token(request.headers(), cookie_token.as_deref());
        if !same_origin || !token_ok {
            return AppError::Forbidden("Cross-site requests aren't allowed.".to_string())
                .into_response();
        }
    }

    let cacheable_media_path = path.starts_with("/assets/")
        || path.starts_with("/releases/images/")
        || path.starts_with("/releases/videos/")
        || path.starts_with("/avatars/");
    let (token, needs_cookie) = match cookie_token {
        Some(existing) => (existing, false),
        None => (generate_token(), !cacheable_media_path),
    };

    let token_for_cookie = token.clone();
    let mut response = REQUEST_CSRF_TOKEN.scope(token, next.run(request)).await;

    let is_public_cacheable = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|cc| {
            let lower = cc.to_ascii_lowercase();
            lower.contains("public") || lower.contains("immutable")
        });

    if needs_cookie && !is_public_cacheable {
        let cookie = Cookie::build((CSRF_COOKIE, token_for_cookie))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(is_https)
            .build();
        if let Ok(value) = HeaderValue::from_str(&cookie.to_string()) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }

    response
}

fn is_exempt_path(path: &str) -> bool {
    if matches!(
        path,
        "/stripe"
            | "/mcp"
            | "/auth/test/sign-in"
            | "/auth/test/sign-in-code"
            | "/api/connect/register"
            | "/api/connect/device/start"
            | "/api/connect/device/poll"
            | "/api/connect/node/resolve"
            | "/api/connect/sso/verify"
            | "/api/connect/node/routes"
            | "/api/connect/node/routes/sync"
            | "/api/connect/node/custom-domains/verify"
            | "/api/connect/node/custom-domains"
            | "/api/connect/node/subdomain"
            | "/api/connect/node/claim/start"
            | "/api/connect/node/unlink"
            | "/api/connect/node"
            | "/api/connect/node/heartbeat"
            | "/api/connect/node/failover/manifest"
            | "/api/connect/node/failover/snapshots"
            | "/api/connect/node/failover/failback/ack"
            | "/api/builds/worker/claim"
            | "/api/fleet/enroll"
            | "/api/fleet/agent/poll"
            | "/api/fleet/agent/heartbeat"
    ) {
        return true;
    }

    // Parameterized server-to-server endpoints authenticated by HMAC signature
    // or scoped bearer token rather than browser cookies.
    let Some(rest) = path.strip_prefix("/api/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let segs = [
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ];
    if parts.next().is_some() {
        return false;
    }
    matches!(
        segs,
        // /api/webhooks/github/{id} and /api/webhooks/builds/{service_id}
        [Some("webhooks"), Some("github" | "builds"), Some(id), None, None, None, None]
            if !id.is_empty()
    ) || matches!(
        segs,
        // /api/worm/{vault_slug}/events
        [Some("worm"), Some(slug), Some("events"), None, None, None, None]
            if !slug.is_empty()
    ) || matches!(
        segs,
        // /api/builds/worker/jobs/{id}/{logs|complete}
        [Some("builds"), Some("worker"), Some("jobs"), Some(id), Some("logs" | "complete"), None, None]
            if !id.is_empty()
    ) || matches!(
        segs,
        // /api/builds/worker/jobs/{id}/artifact/{part}
        [Some("builds"), Some("worker"), Some("jobs"), Some(id), Some("artifact"), Some(part), None]
            if !id.is_empty() && !part.is_empty()
    ) || matches!(
        segs,
        // /api/fleet/agent/jobs/{job_id}/{complete|blob}
        [Some("fleet"), Some("agent"), Some("jobs"), Some(id), Some("complete" | "blob"), None, None]
            if !id.is_empty()
    )
}

fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn extract_cookie_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for parsed in Cookie::split_parse(raw).flatten() {
            if parsed.name() == CSRF_COOKIE {
                let token = parsed.value();
                if is_well_formed_token(token) {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn is_well_formed_token(token: &str) -> bool {
    token.len() >= 32
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn has_valid_token(headers: &HeaderMap, cookie_token: Option<&str>) -> bool {
    let Some(cookie_token) = cookie_token else {
        return false;
    };
    let Some(header_token) = headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    constant_time_eq(cookie_token.as_bytes(), header_token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_same_origin_request(headers: &HeaderMap) -> bool {
    is_same_origin(headers)
}

fn is_same_origin(headers: &HeaderMap) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());

    let fetch_site = header("sec-fetch-site");
    if let Some(site) = fetch_site
        && !matches!(site, "same-origin" | "none")
    {
        return false;
    }

    let origin_header = header(header::ORIGIN.as_str());
    let referer_header = header(header::REFERER.as_str());

    if let Some(origin_val) = origin_header {
        let Some(parsed_origin) = normalize_origin(origin_val) else {
            // `Origin: null` (sandboxed frames, file:// pages) or malformed.
            return false;
        };
        return matches_allowed_origin(&parsed_origin, headers);
    }

    if let Some(referer_val) = referer_header {
        let Some(parsed_referer) = normalize_origin(referer_val) else {
            return false;
        };
        return matches_allowed_origin(&parsed_referer, headers);
    }

    // Fail closed when neither Origin nor Referer is present; `none` is only
    // sent on top-level GET navigations, never on same-origin mutations.
    matches!(fetch_site, Some("same-origin"))
}

fn normalize_origin(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    match url.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

fn matches_allowed_origin(candidate: &str, headers: &HeaderMap) -> bool {
    static CONFIGURED_ORIGINS: LazyLock<Vec<String>> = LazyLock::new(|| {
        let mut origins = Vec::new();
        for key in ["PUBLIC_SITE_URL", "APP_ORIGIN"] {
            if let Ok(val) = env::var(key)
                && let Some(norm) = normalize_origin(val.trim())
            {
                origins.push(norm);
            }
        }
        origins
    });

    if let Some(inferred) = origin::from_headers(headers)
        && let Some(norm) = normalize_origin(&inferred)
        && norm == candidate
    {
        return true;
    }

    // Also allow matching direct Host with the same scheme when a reverse proxy
    // sets X-Forwarded-Host differently from internal Host.
    if let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let proto = headers
            .get_all("x-forwarded-proto")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next_back())
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| p == "http" || p == "https");
        if let Some(p) = proto
            && let Some(norm) = normalize_origin(&format!("{p}://{host}"))
            && norm == candidate
        {
            return true;
        }
    }

    CONFIGURED_ORIGINS
        .iter()
        .any(|allowed| allowed == candidate)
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
    fn allows_same_origin_browser_requests() {
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("sec-fetch-site", "same-origin"),
            ("origin", "https://app.test"),
        ]);
        assert!(is_same_origin(&h));

        let h = headers(&[
            ("host", "internal:8080"),
            ("x-forwarded-host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("origin", "https://app.test"),
        ]);
        assert!(is_same_origin(&h));

        let local = headers(&[
            ("host", "localhost:8080"),
            ("origin", "http://localhost:8080"),
        ]);
        assert!(is_same_origin(&local));
    }

    #[test]
    fn allows_matching_referer_when_origin_is_absent() {
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("referer", "https://app.test/settings"),
        ]);
        assert!(is_same_origin(&h));
    }

    #[test]
    fn refuses_cross_site_same_site_and_missing_headers() {
        // Cross-site Origin
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("origin", "https://evil.test"),
        ]);
        assert!(!is_same_origin(&h));

        // Scheme downgrade (http origin against https site)
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("origin", "http://app.test"),
        ]);
        assert!(!is_same_origin(&h));

        // Sec-Fetch-Site: cross-site
        let h = headers(&[("host", "app.test"), ("sec-fetch-site", "cross-site")]);
        assert!(!is_same_origin(&h));

        // Sec-Fetch-Site: same-site (sibling subdomain)
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("sec-fetch-site", "same-site"),
            ("origin", "https://sub.app.test"),
        ]);
        assert!(!is_same_origin(&h));

        // Origin: null
        let h = headers(&[("host", "app.test"), ("origin", "null")]);
        assert!(!is_same_origin(&h));

        // Cross-site Referer without Origin
        let h = headers(&[
            ("host", "app.test"),
            ("x-forwarded-proto", "https"),
            ("referer", "https://evil.test/form"),
        ]);
        assert!(!is_same_origin(&h));

        // Fail closed when no Fetch Metadata, Origin, or Referer is present
        assert!(!is_same_origin(&headers(&[("host", "app.test")])));

        // Fail closed on Sec-Fetch-Site: none without Origin/Referer
        assert!(!is_same_origin(&headers(&[
            ("host", "app.test"),
            ("sec-fetch-site", "none"),
        ])));
    }

    #[test]
    fn validates_double_submit_csrf_token() {
        let token = generate_token();
        assert!(is_well_formed_token(&token));

        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            format!("auth_token=abc; {CSRF_COOKIE}={token}")
                .parse()
                .unwrap(),
        );
        h.insert(CSRF_HEADER, token.parse().unwrap());

        let extracted = extract_cookie_token(&h);
        assert_eq!(extracted.as_deref(), Some(token.as_str()));
        assert!(has_valid_token(&h, extracted.as_deref()));

        // Missing header fails
        let mut missing_header = HeaderMap::new();
        missing_header.insert(
            header::COOKIE,
            format!("{CSRF_COOKIE}={token}").parse().unwrap(),
        );
        assert!(!has_valid_token(&missing_header, Some(&token)));

        // Wrong header fails
        let mut wrong_header = missing_header.clone();
        wrong_header.insert(CSRF_HEADER, generate_token().parse().unwrap());
        assert!(!has_valid_token(&wrong_header, Some(&token)));

        // Missing cookie fails
        assert!(!has_valid_token(&h, None));
    }

    #[test]
    fn exempts_only_signed_server_to_server_routes() {
        assert!(is_exempt_path("/stripe"));
        assert!(is_exempt_path("/mcp"));
        assert!(is_exempt_path("/auth/test/sign-in"));
        assert!(is_exempt_path("/auth/test/sign-in-code"));
        assert!(is_exempt_path("/api/connect/register"));
        assert!(is_exempt_path("/api/connect/node/routes"));
        assert!(is_exempt_path("/api/connect/node/failover/failback/ack"));
        assert!(is_exempt_path("/api/webhooks/github/42"));
        assert!(is_exempt_path("/api/webhooks/builds/99"));
        assert!(is_exempt_path("/api/worm/legal-vault/events"));
        assert!(is_exempt_path("/api/builds/worker/claim"));
        assert!(is_exempt_path("/api/builds/worker/jobs/7/logs"));
        assert!(is_exempt_path("/api/builds/worker/jobs/7/complete"));
        assert!(is_exempt_path("/api/builds/worker/jobs/7/artifact/0"));
        assert!(is_exempt_path("/api/fleet/enroll"));
        assert!(is_exempt_path("/api/fleet/agent/poll"));
        assert!(is_exempt_path("/api/fleet/agent/heartbeat"));
        assert!(is_exempt_path("/api/fleet/agent/jobs/12/complete"));
        assert!(is_exempt_path("/api/fleet/agent/jobs/12/blob"));

        // Non-exempt paths and unenumerated siblings under exempted prefixes
        assert!(!is_exempt_path("/sign-in/code/verify"));
        assert!(!is_exempt_path("/settings"));
        assert!(!is_exempt_path("/stripe/extra"));
        assert!(!is_exempt_path("/auth/test/other"));
        assert!(!is_exempt_path("/api/connect/unknown"));
        assert!(!is_exempt_path("/api/webhooks/other/42"));
        assert!(!is_exempt_path("/api/webhooks/github/42/extra"));
        assert!(!is_exempt_path("/api/worm/legal-vault/other"));
        assert!(!is_exempt_path("/api/builds/worker/unknown"));
        assert!(!is_exempt_path("/api/fleet/enroll/extra"));
        assert!(!is_exempt_path("/api/fleet/agent/unknown"));
    }
}
