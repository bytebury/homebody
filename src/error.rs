use askama_web::__askama_web_impl::axum_core_0_5::{IntoResponse, Response};
use axum::http::StatusCode;
use std::fmt::Display;
use std::net::AddrParseError;

#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    Unauthorized,
    TooManyRequests(String),
    Internal(String),
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        if matches!(err, sqlx::Error::RowNotFound) {
            return AppError::NotFound("Not found".into());
        }
        match err.as_database_error().and_then(|e| e.code()) {
            Some(code) if code == "23505" => {
                AppError::Conflict("This record already exists.".into())
            }
            _ => AppError::Internal(err.to_string()),
        }
    }
}

impl From<reqwest::Error> for AppError {
    fn from(err: reqwest::Error) -> Self {
        // Strip the URL so pre-signed download links with auth query strings
        // never leak into stdout or `/admin/monitoring`.
        AppError::Internal(err.without_url().to_string())
    }
}

impl From<std::io::Error> for AppError {
    fn from(err: std::io::Error) -> Self {
        Self::Internal(format!("IO error: {}", err))
    }
}

impl From<AddrParseError> for AppError {
    fn from(err: AddrParseError) -> Self {
        Self::Internal(err.to_string())
    }
}

impl From<shima::Error> for AppError {
    fn from(err: shima::Error) -> Self {
        if err.is_webhook_error() {
            return AppError::BadRequest(format!("Invalid stripe webhook: {}", err));
        }
        AppError::Internal(format!("Error with stripe: {}", err))
    }
}

impl From<bibby::Error> for AppError {
    fn from(err: bibby::Error) -> Self {
        Self::Internal(scrub_url_queries(&err.to_string()))
    }
}

/// Strips query strings from any embedded `http://` or `https://` URLs so
/// signed download tokens or query params never leak into logs.
fn scrub_url_queries(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\'' | ',' | ';'))
            .unwrap_or(after.len());
        let url = &after[..end];
        if let Some(q) = url.find('?') {
            out.push_str(&url[..q]);
            out.push_str("?<redacted>");
        } else {
            out.push_str(url);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match &self {
            Self::Internal(_) => tracing::error!("{:?}", self),
            _ => tracing::debug!("{:?}", self),
        }
        match self {
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, msg).into_response(),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg).into_response(),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "Unauthorized").into_response(),
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Conflict(msg) => (StatusCode::CONFLICT, msg).into_response(),
            Self::TooManyRequests(msg) => (StatusCode::TOO_MANY_REQUESTS, msg).into_response(),
            Self::Internal(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong").into_response()
            }
        }
    }
}

impl AppError {
    /// Returns a client-safe error message suitable for JSON/MCP responses,
    /// redacting internal infrastructure details (`AppError::Internal`).
    pub fn public_message(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Internal(_) => {
                tracing::error!(error = %self, "redacted internal error in API/MCP response");
                std::borrow::Cow::Borrowed("Internal server error.")
            }
            Self::Unauthorized => std::borrow::Cow::Borrowed("Unauthorized"),
            Self::BadRequest(m)
            | Self::NotFound(m)
            | Self::Conflict(m)
            | Self::Forbidden(m)
            | Self::TooManyRequests(m) => std::borrow::Cow::Borrowed(m.as_str()),
        }
    }
}

impl Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(message) => f.write_str(message),
            Self::NotFound(message) => f.write_str(message),
            Self::Conflict(message) => f.write_str(message),
            Self::Forbidden(message) => f.write_str(message),
            Self::TooManyRequests(message) => f.write_str(message),
            Self::Internal(message) => f.write_str(message),
            Self::Unauthorized => f.write_str("Unauthorized"),
        }
    }
}

pub type Result<T> = std::result::Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::scrub_url_queries;

    #[test]
    fn scrubs_query_strings_from_embedded_urls() {
        assert_eq!(
            scrub_url_queries("GET https://cdn.example.com/file?sig=secret&exp=123 failed"),
            "GET https://cdn.example.com/file?<redacted> failed"
        );
        assert_eq!(scrub_url_queries("no urls here"), "no urls here");
        assert_eq!(
            scrub_url_queries("plain https://example.com/path ok"),
            "plain https://example.com/path ok"
        );
    }
}
