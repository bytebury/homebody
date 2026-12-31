//! Branded HTML error pages for full-page browser navigations.
//!
//! Handlers, extractors, and middleware return plain-text [`AppError`] bodies so
//! HTMX (`public/scripts/toast.js`), JSON/CLI callers, and MCP clients receive
//! concise error strings. When a regular browser navigation (non-HTMX,
//! `Accept: text/html`, non-API route) receives a plain-text or empty 4xx/5xx
//! response, [`render`] upgrades it into Homebody's standalone error card while
//! preserving the exact HTTP status code and response headers.

use crate::infra::theme;
use crate::prelude::*;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
const BRANDED_HEADER: HeaderName = HeaderName::from_static("x-homebody-branded");

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPageTemplate {
    theme: &'static str,
    theme_color: &'static str,
    stylesheet_url: String,
    icon_url: String,
    status_code: u16,
    pill_label: &'static str,
    is_danger: bool,
    title: &'static str,
    message: String,
    location: String,
    primary_label: &'static str,
    primary_href: String,
    secondary_label: &'static str,
    secondary_href: Option<String>,
}

struct RequestMeta {
    eligible: bool,
    method: Method,
    path: String,
    host: Option<String>,
    has_session_cookie: bool,
}

/// Middleware that wraps plain-text or empty 4xx/5xx responses in Homebody's
/// branded HTML error page for full-page browser navigations.
pub async fn render(State(state): State<SharedState>, request: Request, next: Next) -> Response {
    let meta = extract_request_meta(&request);
    let response = next.run(request).await;

    if !meta.eligible || !is_transformable_response(&response) {
        return response;
    }

    let (mut parts, body) = response.into_parts();
    let raw_message = match axum::body::to_bytes(body, MAX_ERROR_BODY_BYTES).await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).trim().to_string(),
        Err(_) => String::new(),
    };

    let stylesheet_url = state.assets.url("/assets/styles.css");
    let icon_url = state.assets.url("/assets/images/app-icon.svg");
    let html = render_error_html(
        parts.status,
        &raw_message,
        &meta,
        theme::current(),
        stylesheet_url,
        icon_url,
    );

    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    parts
        .headers
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    parts
        .headers
        .insert(BRANDED_HEADER, HeaderValue::from_static("1"));
    parts
        .headers
        .append(header::VARY, HeaderValue::from_static("Accept, HX-Request"));

    Response::from_parts(parts, Body::from(html))
}

fn extract_request_meta(request: &Request) -> RequestMeta {
    let headers = request.headers();
    let method = request.method().clone();
    let path = request.uri().path().to_string();

    let eligible = !matches!(method, Method::HEAD | Method::OPTIONS)
        && !headers.contains_key("hx-request")
        && !is_machine_or_asset_path(&path)
        && prefers_html(headers);

    let host = extract_host(headers);
    let has_session_cookie = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|raw| raw.contains("auth_token="));

    RequestMeta {
        eligible,
        method,
        path,
        host,
        has_session_cookie,
    }
}

fn is_transformable_response(response: &Response) -> bool {
    let status = response.status();
    if !status.is_client_error() && !status.is_server_error() {
        return false;
    }
    if response.headers().contains_key(&BRANDED_HEADER) {
        return false;
    }
    match response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    {
        None => true,
        Some(ct) => ct.trim().to_ascii_lowercase().starts_with("text/plain"),
    }
}

fn prefers_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|accept| {
            let lower = accept.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml+xml")
        })
}

fn is_machine_or_asset_path(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/mcp"
        || path.starts_with("/mcp/")
        || path.starts_with("/assets/")
        || path == "/stripe"
        || path == "/health"
}

fn extract_host(headers: &HeaderMap) -> Option<String> {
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
    let valid = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    valid.then(|| host.to_string())
}

fn format_location(host: Option<&str>, path: &str) -> String {
    match (host, path) {
        (Some(h), "" | "/") => h.to_string(),
        (Some(h), p) => format!("{h}{p}"),
        (None, p) => p.to_string(),
    }
}

fn sign_in_href(method: &Method, path: &str) -> String {
    if *method == Method::GET && is_safe_next_path(path) {
        let encoded: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
        format!("/sign-in?next={encoded}")
    } else {
        "/sign-in".to_string()
    }
}

fn is_safe_next_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") || path.contains('\\') {
        return false;
    }
    if path
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    !matches!(path, "/" | "/sign-in" | "/sign-up") && !path.starts_with("/auth/")
}

fn is_auth_path(path: &str) -> bool {
    path == "/sign-in" || path == "/sign-up" || path.starts_with("/auth/")
}

fn is_generic_status_message(msg: &str, generics: &[&str]) -> bool {
    msg.is_empty() || generics.iter().any(|g| msg.eq_ignore_ascii_case(g))
}

fn render_error_html(
    status: StatusCode,
    raw_message: &str,
    meta: &RequestMeta,
    active_theme: theme::Theme,
    stylesheet_url: String,
    icon_url: String,
) -> String {
    let auth_flow = is_auth_path(&meta.path);
    let can_retry = meta.method == Method::GET && !auth_flow;

    let (pill_label, is_danger, title, message, primary_label, primary_href, secondary) =
        match status {
            StatusCode::UNAUTHORIZED => (
                "unauthorized",
                false,
                "Sign in required",
                if is_generic_status_message(raw_message, &["Unauthorized"]) {
                    "You need to sign in to view this page. Sign in to continue where you left off."
                        .to_string()
                } else {
                    raw_message.to_string()
                },
                "Sign In",
                sign_in_href(&meta.method, &meta.path),
                Some(("Go Home", "/".to_string())),
            ),
            StatusCode::FORBIDDEN => {
                let message = if is_generic_status_message(raw_message, &["Forbidden"]) {
                    "You don't have permission to access this page.".to_string()
                } else {
                    raw_message.to_string()
                };
                if !meta.has_session_cookie {
                    (
                        "forbidden",
                        true,
                        "Access denied",
                        message,
                        "Sign In",
                        sign_in_href(&meta.method, &meta.path),
                        Some(("Go Home", "/".to_string())),
                    )
                } else {
                    let secondary = if meta.path != "/settings" {
                        Some(("Account Settings", "/settings".to_string()))
                    } else {
                        None
                    };
                    (
                        "forbidden",
                        true,
                        "Access denied",
                        message,
                        "Go Home",
                        "/".to_string(),
                        secondary,
                    )
                }
            }
            StatusCode::NOT_FOUND => (
                "not found",
                false,
                "Page not found",
                if is_generic_status_message(raw_message, &["Not Found", "Not found"]) {
                    "The page you're looking for doesn't exist or may have been moved.".to_string()
                } else {
                    raw_message.to_string()
                },
                "Go Home",
                "/".to_string(),
                Some(("Read Docs", "/docs".to_string())),
            ),
            StatusCode::BAD_REQUEST => {
                let title = if auth_flow {
                    "Sign-in couldn't be completed"
                } else {
                    "Request couldn't be completed"
                };
                let pill = if auth_flow {
                    "sign-in error"
                } else {
                    "bad request"
                };
                let message = if is_generic_status_message(raw_message, &["Bad Request"]) {
                    "The request was missing required information or could not be processed."
                        .to_string()
                } else {
                    raw_message.to_string()
                };
                if auth_flow {
                    (
                        pill,
                        false,
                        title,
                        message,
                        "Go to Sign In",
                        "/sign-in".to_string(),
                        Some(("Go Home", "/".to_string())),
                    )
                } else {
                    (
                        pill,
                        false,
                        title,
                        message,
                        "Go Home",
                        "/".to_string(),
                        can_retry.then(|| ("Try Again", String::new())),
                    )
                }
            }
            StatusCode::METHOD_NOT_ALLOWED => (
                "method not allowed",
                false,
                "Method not allowed",
                "This page cannot be opened with that request method.".to_string(),
                "Go Home",
                "/".to_string(),
                None,
            ),
            StatusCode::CONFLICT => (
                "conflict",
                false,
                "Action couldn't be completed",
                if is_generic_status_message(raw_message, &["Conflict"]) {
                    "This request conflicted with the current state of the resource.".to_string()
                } else {
                    raw_message.to_string()
                },
                "Go Home",
                "/".to_string(),
                can_retry.then(|| ("Try Again", String::new())),
            ),
            StatusCode::TOO_MANY_REQUESTS => (
                "rate limited",
                false,
                "Slow down a moment",
                if is_generic_status_message(raw_message, &["Too Many Requests"]) {
                    "You've made too many requests in a short time. Wait a moment and try again."
                        .to_string()
                } else {
                    raw_message.to_string()
                },
                if can_retry { "Try Again" } else { "Go Home" },
                if can_retry {
                    String::new()
                } else {
                    "/".to_string()
                },
                can_retry.then(|| ("Go Home", "/".to_string())),
            ),
            StatusCode::SERVICE_UNAVAILABLE => (
                "unavailable",
                false,
                "Service temporarily unavailable",
                if is_generic_status_message(raw_message, &["Service Unavailable"]) {
                    "This server is temporarily busy or restarting. Try again in a few seconds."
                        .to_string()
                } else {
                    raw_message.to_string()
                },
                if can_retry { "Try Again" } else { "Go Home" },
                if can_retry {
                    String::new()
                } else {
                    "/".to_string()
                },
                can_retry.then(|| ("Go Home", "/".to_string())),
            ),
            s if s.is_server_error() => (
                "server error",
                true,
                "Something went wrong",
                "An unexpected error occurred on this server. Try again in a moment, or check the server logs if the issue persists.".to_string(),
                if can_retry { "Try Again" } else { "Go Home" },
                if can_retry {
                    String::new()
                } else {
                    "/".to_string()
                },
                can_retry.then(|| ("Go Home", "/".to_string())),
            ),
            _ => (
                "error",
                false,
                "Request couldn't be completed",
                if raw_message.is_empty() {
                    "This request could not be completed.".to_string()
                } else {
                    raw_message.to_string()
                },
                "Go Home",
                "/".to_string(),
                None,
            ),
        };

    let (secondary_label, secondary_href) = match secondary {
        Some((label, href)) => (label, Some(href)),
        None => ("", None),
    };

    let tpl = ErrorPageTemplate {
        theme: active_theme.as_str(),
        theme_color: active_theme.theme_color(),
        stylesheet_url,
        icon_url,
        status_code: status.as_u16(),
        pill_label,
        is_danger,
        title,
        message,
        location: format_location(meta.host.as_deref(), &meta.path),
        primary_label,
        primary_href,
        secondary_label,
        secondary_href,
    };

    tpl.render()
        .unwrap_or_else(|_| "Something went wrong.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::theme::Theme;

    fn meta(method: Method, path: &str, host: Option<&str>, has_session: bool) -> RequestMeta {
        RequestMeta {
            eligible: true,
            method,
            path: path.to_string(),
            host: host.map(str::to_string),
            has_session_cookie: has_session,
        }
    }

    #[test]
    fn renders_branded_cloud_sso_bad_request_without_leaking_query_tokens() {
        let html = render_error_html(
            StatusCode::BAD_REQUEST,
            "This home server is not connected to Homebody Connect.",
            &meta(
                Method::GET,
                "/auth/cloud-sso",
                Some("web.homebody.nexus"),
                false,
            ),
            Theme::Dark,
            "/assets/styles.css?v=abc123".to_string(),
            "/assets/images/app-icon.svg?v=def456".to_string(),
        );

        assert!(html.contains("data-theme=\"dark\""));
        assert!(html.contains("400 &middot; sign-in error"));
        assert!(
            html.contains("Sign-in couldn&#39;t be completed")
                || html.contains("Sign-in couldn&#x27;t be completed")
        );
        assert!(html.contains("This home server is not connected to Homebody Connect."));
        assert!(html.contains("web.homebody.nexus/auth/cloud-sso"));
        assert!(html.contains("href=\"/sign-in\""));
        assert!(html.contains("/assets/styles.css?v=abc123"));
        assert!(!html.contains("<style"));
        assert!(!html.contains("<script"));
    }

    #[test]
    fn renders_branded_401_with_next_redirect_and_light_theme() {
        let html = render_error_html(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            &meta(Method::GET, "/settings", Some("homebody.cloud"), false),
            Theme::Light,
            "/assets/styles.css?v=abc123".to_string(),
            "/assets/images/app-icon.svg?v=def456".to_string(),
        );

        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("401 &middot; unauthorized"));
        assert!(html.contains("Sign in required"));
        assert!(html.contains("You need to sign in to view this page."));
        assert!(html.contains("href=\"/sign-in?next=%2Fsettings\""));
        assert!(html.contains("homebody.cloud/settings"));
    }

    #[test]
    fn renders_branded_403_with_danger_pill_and_escapes_html() {
        let html = render_error_html(
            StatusCode::FORBIDDEN,
            "Blocked <script>alert(1)</script>",
            &meta(Method::GET, "/admin", Some("homebody.cloud"), true),
            Theme::Dark,
            "/assets/styles.css?v=abc123".to_string(),
            "/assets/images/app-icon.svg?v=def456".to_string(),
        );

        assert!(html.contains("hb-err-pill-danger"));
        assert!(html.contains("403 &middot; forbidden"));
        assert!(html.contains("Access denied"));
        assert!(
            html.contains("&#60;script&#62;alert(1)") || html.contains("&lt;script&gt;alert(1)")
        );
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("href=\"/settings\""));
    }

    #[test]
    fn redacts_500_internal_error_body() {
        let html = render_error_html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "secret postgres connection string",
            &meta(Method::GET, "/projects", Some("homebody.cloud"), true),
            Theme::Dark,
            "/assets/styles.css?v=abc123".to_string(),
            "/assets/images/app-icon.svg?v=def456".to_string(),
        );

        assert!(html.contains("500 &middot; server error"));
        assert!(html.contains("Something went wrong"));
        assert!(!html.contains("secret postgres connection string"));
    }

    #[test]
    fn skips_htmx_api_mcp_and_non_html_requests() {
        let html_req = Request::builder()
            .uri("/auth/cloud-sso?token=hbsso_secret")
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .header(header::HOST, "web.homebody.nexus")
            .body(Body::empty())
            .unwrap();
        let m = extract_request_meta(&html_req);
        assert!(m.eligible);
        assert_eq!(m.path, "/auth/cloud-sso");
        assert_eq!(m.host.as_deref(), Some("web.homebody.nexus"));

        // HTMX must stay plain text so toast.js displays the real message.
        let htmx_req = Request::builder()
            .uri("/settings")
            .header(header::ACCEPT, "text/html")
            .header("hx-request", "true")
            .body(Body::empty())
            .unwrap();
        assert!(!extract_request_meta(&htmx_req).eligible);

        // API / MCP / JSON / curl must stay untouched.
        let curl_req = Request::builder()
            .uri("/settings")
            .header(header::ACCEPT, "*/*")
            .body(Body::empty())
            .unwrap();
        assert!(!extract_request_meta(&curl_req).eligible);

        let api_req = Request::builder()
            .uri("/api/version")
            .header(header::ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap();
        assert!(!extract_request_meta(&api_req).eligible);

        let mcp_req = Request::builder()
            .uri("/mcp")
            .header(header::ACCEPT, "text/html")
            .body(Body::empty())
            .unwrap();
        assert!(!extract_request_meta(&mcp_req).eligible);
    }

    #[test]
    fn only_transforms_plain_text_or_empty_error_responses() {
        let plain_err = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from("Unauthorized"))
            .unwrap();
        assert!(is_transformable_response(&plain_err));

        let empty_err = Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Body::empty())
            .unwrap();
        assert!(is_transformable_response(&empty_err));

        let html_err = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from("<h1>Already HTML</h1>"))
            .unwrap();
        assert!(!is_transformable_response(&html_err));

        let json_err = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{\"error\":\"nope\"}"))
            .unwrap();
        assert!(!is_transformable_response(&json_err));

        let ok_plain = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("ok"))
            .unwrap();
        assert!(!is_transformable_response(&ok_plain));
    }

    #[test]
    fn sign_in_next_rejects_open_redirects_and_auth_paths() {
        assert_eq!(
            sign_in_href(&Method::GET, "/projects/42"),
            "/sign-in?next=%2Fprojects%2F42"
        );
        assert_eq!(sign_in_href(&Method::POST, "/settings"), "/sign-in");
        assert_eq!(sign_in_href(&Method::GET, "//evil.com"), "/sign-in");
        assert_eq!(sign_in_href(&Method::GET, "/auth/cloud-sso"), "/sign-in");
        assert_eq!(sign_in_href(&Method::GET, "/"), "/sign-in");
    }

    #[sqlx::test]
    async fn middleware_renders_branded_error_pages_for_browsers_and_keeps_htmx_plain_text(
        pool: sqlx::PgPool,
    ) {
        use crate::AppState;
        use crate::infra::{api, csrf, origin, security, theme};
        use axum::response::IntoResponse;
        use std::sync::Arc;

        let state = Arc::new(AppState::new_for_test(Arc::new(pool)).await);
        let app = api::routes(state.clone())
            .fallback(|| async { AppError::NotFound("Not Found".into()).into_response() })
            .layer(axum::middleware::from_fn(csrf::protect))
            .layer(axum::middleware::from_fn_with_state(state.clone(), render))
            .layer(axum::middleware::from_fn(security::headers))
            .layer(axum::middleware::from_fn(origin::capture_request_origin))
            .layer(axum::middleware::from_fn(theme::capture_request_theme))
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Browser visiting `/auth/cloud-sso?token=...` on an unconnected server gets styled 400 HTML.
        let sso = client
            .get(format!("{base}/auth/cloud-sso?token=hbsso_secret_xyz"))
            .header(header::ACCEPT, "text/html,application/xhtml+xml")
            .send()
            .await
            .unwrap();
        assert_eq!(sso.status(), StatusCode::BAD_REQUEST);
        assert!(
            sso.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(
            sso.headers()
                .get("content-security-policy")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("style-src 'self'")
        );
        let sso_body = sso.text().await.unwrap();
        assert!(sso_body.contains("This home server is not connected to Homebody Connect."));
        assert!(!sso_body.contains("hbsso_secret_xyz"));
        assert!(sso_body.contains("href=\"/sign-in\""));

        // 2. Browser visiting `/settings` while signed out gets styled 401 HTML with light theme support.
        let unauth = client
            .get(format!("{base}/settings"))
            .header(header::ACCEPT, "text/html")
            .header(header::COOKIE, "hb_theme=light")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let unauth_body = unauth.text().await.unwrap();
        assert!(unauth_body.contains("data-theme=\"light\""));
        assert!(unauth_body.contains("Sign in required"));
        assert!(unauth_body.contains("href=\"/sign-in?next=%2Fsettings\""));

        // 3. Browser visiting `/admin/monitoring` while signed out gets styled 403 HTML with danger pill.
        let forbidden = client
            .get(format!("{base}/admin/monitoring"))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        let forbidden_body = forbidden.text().await.unwrap();
        assert!(forbidden_body.contains("hb-err-pill-danger"));
        assert!(forbidden_body.contains("Access denied"));

        // 4. Browser visiting an unknown path gets styled 404 HTML.
        let missing = client
            .get(format!("{base}/definitely-not-a-route"))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let missing_body = missing.text().await.unwrap();
        assert!(missing_body.contains("Page not found"));

        // 5. HTMX request still gets plain text for `toast.js`.
        let htmx = client
            .get(format!("{base}/settings"))
            .header(header::ACCEPT, "text/html")
            .header("hx-request", "true")
            .send()
            .await
            .unwrap();
        assert_eq!(htmx.status(), StatusCode::UNAUTHORIZED);
        assert!(
            htmx.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        assert_eq!(htmx.text().await.unwrap(), "Unauthorized");

        // 6. Non-HTML client (curl/API) still gets plain text.
        let api = client
            .get(format!("{base}/settings"))
            .header(header::ACCEPT, "*/*")
            .send()
            .await
            .unwrap();
        assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
        assert!(
            api.headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        assert_eq!(api.text().await.unwrap(), "Unauthorized");

        server.abort();
    }
}
