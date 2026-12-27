//! Security headers and strict Content Security Policy (CSP) for every
//! response.
//!
//! The app ships zero inline scripts, zero inline event handlers, zero inline
//! styles, and disables HTMX's `eval` features (`allowEval: false`). That lets
//! `script-src 'self'` and `style-src 'self'` run without `'unsafe-inline'` or
//! `'unsafe-eval'`.
//!
//! When the Google Analytics feature toggle is enabled for a page,
//! [`allow_google_analytics`] widens `script-src` and `connect-src` for that
//! response only, so pages with GA off stay locked down to `'self'`.

use crate::infra::origin;
use axum::extract::Request;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use std::sync::atomic::{AtomicBool, Ordering};

const CONTENT_SECURITY_POLICY: HeaderName = HeaderName::from_static("content-security-policy");
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");
const CROSS_ORIGIN_OPENER_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-opener-policy");

const BASE_CSP: &str = "default-src 'self'; \
    base-uri 'self'; \
    object-src 'none'; \
    frame-ancestors 'none'; \
    frame-src 'none'; \
    form-action 'self'; \
    script-src 'self'; \
    style-src 'self'; \
    img-src 'self' https: blob:; \
    media-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self'; \
    worker-src 'self'; \
    manifest-src 'self'";

const BASE_CSP_HTTPS: &str = "default-src 'self'; \
    base-uri 'self'; \
    object-src 'none'; \
    frame-ancestors 'none'; \
    frame-src 'none'; \
    form-action 'self'; \
    script-src 'self'; \
    style-src 'self'; \
    img-src 'self' https: blob:; \
    media-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self'; \
    worker-src 'self'; \
    manifest-src 'self'; \
    upgrade-insecure-requests";

const GA_CSP: &str = "default-src 'self'; \
    base-uri 'self'; \
    object-src 'none'; \
    frame-ancestors 'none'; \
    frame-src 'none'; \
    form-action 'self'; \
    script-src 'self' https://www.googletagmanager.com; \
    style-src 'self'; \
    img-src 'self' https: blob:; \
    media-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self' https://www.google-analytics.com https://*.google-analytics.com https://*.analytics.google.com https://www.googletagmanager.com; \
    worker-src 'self'; \
    manifest-src 'self'";

const GA_CSP_HTTPS: &str = "default-src 'self'; \
    base-uri 'self'; \
    object-src 'none'; \
    frame-ancestors 'none'; \
    frame-src 'none'; \
    form-action 'self'; \
    script-src 'self' https://www.googletagmanager.com; \
    style-src 'self'; \
    img-src 'self' https: blob:; \
    media-src 'self' https:; \
    font-src 'self'; \
    connect-src 'self' https://www.google-analytics.com https://*.google-analytics.com https://*.analytics.google.com https://www.googletagmanager.com; \
    worker-src 'self'; \
    manifest-src 'self'; \
    upgrade-insecure-requests";

tokio::task_local! {
    static GA_ENABLED: AtomicBool;
}

/// Marks the current HTTP response as loading Google Analytics so its CSP
/// permits `googletagmanager.com` and `google-analytics.com`.
pub fn allow_google_analytics() {
    let _ = GA_ENABLED.try_with(|flag| flag.store(true, Ordering::Relaxed));
}

pub async fn headers(request: Request, next: Next) -> Response {
    let is_https = origin::is_https(Some(request.headers()));
    let has_session_cookie = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| raw.contains("auth_token="));
    GA_ENABLED
        .scope(AtomicBool::new(false), async move {
            let mut response = next.run(request).await;
            let ga = GA_ENABLED
                .try_with(|flag| flag.load(Ordering::Relaxed))
                .unwrap_or(false);
            let sets_cookie = response.headers().contains_key(header::SET_COOKIE);
            apply_headers(
                response.headers_mut(),
                is_https,
                ga,
                has_session_cookie || sets_cookie,
            );
            response
        })
        .await
}

fn csp_policy(is_https: bool, google_analytics: bool) -> &'static str {
    match (is_https, google_analytics) {
        (false, false) => BASE_CSP,
        (true, false) => BASE_CSP_HTTPS,
        (false, true) => GA_CSP,
        (true, true) => GA_CSP_HTTPS,
    }
}

fn apply_headers(
    headers: &mut axum::http::HeaderMap,
    is_https: bool,
    google_analytics: bool,
    private_no_store: bool,
) {
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp_policy(is_https, google_analytics)),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        PERMISSIONS_POLICY,
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        CROSS_ORIGIN_OPENER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if !headers.contains_key(header::CACHE_CONTROL) {
        let cache_value = if private_no_store {
            "private, no-store"
        } else {
            "private, no-cache"
        };
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache_value));
    }
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use std::path::Path;

    #[test]
    fn default_csp_is_strict_and_disallows_unsafe_inline_and_eval() {
        let mut h = HeaderMap::new();
        apply_headers(&mut h, false, false, false);
        let csp = h.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(!csp.contains("unsafe-eval"));
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("script-src 'self';"));
        assert!(csp.contains("style-src 'self';"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("form-action 'self'"));
        assert!(!csp.contains("googletagmanager.com"));
        assert!(!csp.contains("upgrade-insecure-requests"));
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_none());
        assert_eq!(h.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
        assert_eq!(h.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "private, no-cache");
    }

    #[test]
    fn https_adds_hsts_and_upgrade_insecure_requests() {
        let mut h = HeaderMap::new();
        apply_headers(&mut h, true, false, true);
        let csp = h.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
        assert!(csp.contains("upgrade-insecure-requests"));
        assert_eq!(
            h.get(header::STRICT_TRANSPORT_SECURITY).unwrap(),
            "max-age=31536000; includeSubDomains"
        );
        assert_eq!(h.get(header::CACHE_CONTROL).unwrap(), "private, no-store");
    }

    #[test]
    fn google_analytics_only_widens_csp_when_enabled() {
        let mut h = HeaderMap::new();
        apply_headers(&mut h, true, true, false);
        let csp = h.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
        assert!(!csp.contains("unsafe-inline"));
        assert!(!csp.contains("unsafe-eval"));
        assert!(csp.contains("script-src 'self' https://www.googletagmanager.com;"));
        assert!(csp.contains("https://www.google-analytics.com"));
    }

    /// Strict CSP forbids inline `<script>`, inline `<style>`, inline `style=`,
    /// inline `on*=` event handlers, `javascript:` URLs, `hx-on` attributes,
    /// and `hx-trigger` filter expressions (`[...]`, which require `eval`).
    /// This test fails the build if a template ever re-introduces any of them.
    #[test]
    fn templates_have_no_inline_scripts_styles_or_eval_triggers() {
        let templates = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut offenders = Vec::new();
        visit_templates(&templates, &mut offenders);
        assert!(
            offenders.is_empty(),
            "CSP violations in templates (move to external script/CSS): {offenders:#?}"
        );
    }

    fn visit_templates(dir: &Path, offenders: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit_templates(&path, offenders);
                continue;
            }
            let contents = std::fs::read_to_string(&path).unwrap();
            for (idx, line) in contents.lines().enumerate() {
                let line_no = idx + 1;
                let lower = line.to_ascii_lowercase();

                // Inline <script> (allow external <script src=...> and non-executable JSON-LD)
                if lower.contains("<script")
                    && !lower.contains("src=")
                    && !lower.contains("application/ld+json")
                {
                    offenders.push(format!("{}:{line_no}: inline <script>", path.display()));
                }

                // Inline <style> or style="..."
                if lower.contains("<style") || lower.contains(" style=") {
                    offenders.push(format!("{}:{line_no}: inline style", path.display()));
                }

                // javascript: URLs
                if lower.contains("javascript:") {
                    offenders.push(format!("{}:{line_no}: javascript: URL", path.display()));
                }

                // HTMX hx-on* (requires eval)
                if lower.contains("hx-on") {
                    offenders.push(format!(
                        "{}:{line_no}: hx-on attribute (requires unsafe-eval)",
                        path.display()
                    ));
                }

                // HTMX hx-trigger="...[expr]" (requires eval)
                if let Some(pos) = lower.find("hx-trigger=\"") {
                    let rest = &lower[pos + "hx-trigger=\"".len()..];
                    if let Some(val) = rest.split('"').next()
                        && val.contains('[')
                    {
                        offenders.push(format!(
                            "{}:{line_no}: hx-trigger filter expression (requires unsafe-eval)",
                            path.display()
                        ));
                    }
                }

                // Inline DOM event handlers: onclick=, onsubmit=, onchange=, etc.
                for attr in [
                    " onclick=",
                    " onsubmit=",
                    " onchange=",
                    " oninput=",
                    " onload=",
                    " onerror=",
                    " onkeydown=",
                    " onkeyup=",
                    " onfocus=",
                    " onblur=",
                    " onmouseover=",
                ] {
                    if lower.contains(attr) {
                        offenders.push(format!(
                            "{}:{line_no}: inline event handler ({})",
                            path.display(),
                            attr.trim()
                        ));
                    }
                }
            }
        }
    }
}
