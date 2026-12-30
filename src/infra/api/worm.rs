//! External Write-Once Read-Many (WORM) audit ingest endpoint.
//!
//! Accepts `POST /api/worm/{vault_slug}/events` authenticated exclusively via a
//! scoped write-only token (`Authorization: Bearer hb_worm_w_...` or
//! `X-Worm-Token: hb_worm_w_...`). Read, update, and delete verbs are
//! intentionally not exposed on this route.

use crate::SharedState;
use crate::domain::worm_audit::{
    MAX_INGEST_PAYLOAD_BYTES, WormEvent, WormVault, parse_ingest_payload,
};
use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::rate_limit::RateLimiter;
use crate::prelude::*;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static WORM_INGEST_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(120, Duration::from_secs(60)));
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::json;

pub fn routes() -> Router<SharedState> {
    Router::new().route(
        "/api/worm/{vault_slug}/events",
        post(ingest_worm_event).layer(DefaultBodyLimit::max(MAX_INGEST_PAYLOAD_BYTES + 4096)),
    )
}

fn extract_write_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
        {
            let tok = rest.trim();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }
    headers
        .get("x-worm-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn header_str<'a>(headers: &'a HeaderMap, names: &[&str]) -> Option<&'a str> {
    for name in names {
        if let Some(val) = headers
            .get(*name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val);
        }
    }
    None
}

async fn ingest_worm_event(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    Path(vault_slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if !WORM_INGEST_LIMITER.allow(&client_ip, Instant::now()) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many WORM ingest requests. Please slow down." })),
        )
            .into_response();
    }
    if crate::infra::connect::is_relay_enabled() {
        return (
            StatusCode::FORBIDDEN,
            Json(
                json!({ "error": "WORM ingest is only available on self-hosted Homebody nodes." }),
            ),
        )
            .into_response();
    }

    let Some(token) = extract_write_token(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Missing write token. Pass Authorization: Bearer <WORM_WRITE_TOKEN> or X-Worm-Token." })),
        )
            .into_response();
    };

    let vault =
        match WormVault::authenticate_write_token(state.db.as_ref(), &vault_slug, token).await {
            Ok(Some(v)) => v,
            Ok(None) => {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "Invalid write token or vault is not running." })),
                )
                    .into_response();
            }
            Err(err) => {
                tracing::error!(error = %err, "Failed authenticating WORM write token");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "Failed to authenticate WORM vault." })),
                )
                    .into_response();
            }
        };

    let header_event = header_str(
        &headers,
        &[
            "x-worm-event",
            "x-github-event",
            "x-webhook-event",
            "x-event-type",
        ],
    );
    let header_source = header_str(&headers, &["x-worm-source"]);
    let header_idempotency = header_str(&headers, &["idempotency-key", "x-idempotency-key"]);

    let event_req =
        match parse_ingest_payload(&body, header_event, header_source, header_idempotency) {
            Ok(req) => req,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": err.to_string() })),
                )
                    .into_response();
            }
        };

    match WormEvent::append(state.db.as_ref(), vault.id, event_req).await {
        Ok((recorded, duplicate)) => {
            let status = if duplicate {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            };
            (
                status,
                Json(json!({
                    "recorded": true,
                    "duplicate": duplicate,
                    "vault_slug": vault.vault_slug,
                    "sequence_no": recorded.sequence_no,
                    "occurred_at": recorded.occurred_iso(),
                    "source": recorded.source,
                    "event_type": recorded.event_type,
                    "payload_hash": recorded.payload_hash,
                    "prev_hash": recorded.prev_hash,
                    "entry_hash": recorded.entry_hash,
                })),
            )
                .into_response()
        }
        Err(AppError::BadRequest(msg)) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        Err(err) => {
            tracing::error!(vault_id = vault.id, error = %err, "Failed appending WORM event");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to record WORM audit event." })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extracts_token_from_bearer_or_custom_header() {
        let mut h1 = HeaderMap::new();
        h1.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer hb_worm_w_abcdef1234567890"),
        );
        assert_eq!(extract_write_token(&h1), Some("hb_worm_w_abcdef1234567890"));

        let mut h2 = HeaderMap::new();
        h2.insert(
            "x-worm-token",
            HeaderValue::from_static("hb_worm_w_0011223344556677"),
        );
        assert_eq!(extract_write_token(&h2), Some("hb_worm_w_0011223344556677"));

        let h3 = HeaderMap::new();
        assert_eq!(extract_write_token(&h3), None);
    }
}
