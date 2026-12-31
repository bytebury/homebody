//! HTTP endpoints for paired regional Homebody Fleet Node Agents
//! (`homebody node-agent`).
//!
//! Authentication is per-node SHA-256 hashed Bearer token (`hb_node_...`),
//! exempt from browser CSRF cookies because agents authenticate strictly via
//! `Authorization: Bearer`, protected by per-IP rate limiting and strict body
//! size limits.

use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::fleet::{self, AgentCompleteRequest, AgentEnrollRequest, AgentPollRequest};
use crate::infra::rate_limit::RateLimiter;
use crate::prelude::*;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static FLEET_AUTH_FAIL_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(20, Duration::from_secs(600)));

static FLEET_POLL_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(120, Duration::from_secs(60)));

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/fleet/agent.sh", get(agent_install_script))
        .route(
            "/api/fleet/enroll",
            post(agent_enroll).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/fleet/agent/poll",
            post(agent_poll).layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/fleet/agent/heartbeat",
            post(agent_heartbeat).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/api/fleet/agent/tunnel", get(agent_tunnel_ws))
        .route(
            "/api/fleet/agent/jobs/{job_id}/complete",
            post(agent_complete_job).layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        .route(
            "/api/fleet/agent/jobs/{job_id}/blob",
            get(agent_download_job_blob)
                .post(agent_upload_job_blob)
                .layer(DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
}

async fn agent_install_script() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        fleet::render_agent_install_script(),
    )
}

async fn agent_enroll(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(payload): Json<AgentEnrollRequest>,
) -> Result<impl IntoResponse> {
    if !crate::infra::capabilities::current().fleet_enabled() {
        return Err(AppError::Forbidden(
            "Fleet auto-enrollment is only available on self-hosted or Cloud Compute servers."
                .into(),
        ));
    }
    let now = Instant::now();
    if !FLEET_AUTH_FAIL_LIMITER.allow(&client_ip, now) {
        return Err(AppError::TooManyRequests(
            "Too many fleet enrollment attempts. Please try again shortly.".into(),
        ));
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let enrolled = fleet::enroll_node_with_bearer(state.db.as_ref(), auth, &payload).await?;
    Ok((StatusCode::OK, Json(enrolled)))
}

async fn authenticate_agent(
    state: &SharedState,
    client_ip: &str,
    headers: &HeaderMap,
) -> Result<crate::domain::fleet::FleetNode> {
    if !crate::infra::capabilities::current().fleet_enabled() {
        return Err(AppError::Forbidden(
            "Fleet agents connect only to self-hosted or Cloud Compute Homebody servers.".into(),
        ));
    }
    let now = Instant::now();
    if FLEET_AUTH_FAIL_LIMITER.is_limited(client_ip, now) {
        return Err(AppError::TooManyRequests(
            "Too many failed fleet authentication attempts.".into(),
        ));
    }
    if !FLEET_POLL_LIMITER.allow(client_ip, now) {
        return Err(AppError::TooManyRequests(
            "Too many fleet agent requests. Slow down polling.".into(),
        ));
    }
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match fleet::authenticate_node_bearer(state.db.as_ref(), auth).await {
        Ok(node) => Ok(node),
        Err(err) => {
            if !FLEET_AUTH_FAIL_LIMITER.allow(client_ip, now) {
                return Err(AppError::TooManyRequests(
                    "Too many failed fleet authentication attempts.".into(),
                ));
            }
            Err(err)
        }
    }
}

async fn agent_poll(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(payload): Json<AgentPollRequest>,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    let node = fleet::ensure_node_tunnel(state.db.as_ref(), &node, false).await;
    let job = fleet::poll_next_job(state.db.as_ref(), &node, &payload).await?;
    let tunnel_token = fleet::decrypt_node_tunnel_token(&node);
    Ok((
        StatusCode::OK,
        Json(json!({
            "node_id": node.id,
            "region": node.region,
            "tunnel_token": tunnel_token,
            "server_version": crate::infra::self_update::current_release_version(),
            "job": job,
        })),
    ))
}

async fn agent_heartbeat(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(payload): Json<AgentPollRequest>,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    fleet::record_heartbeat(state.db.as_ref(), &node, &payload).await?;
    Ok((StatusCode::OK, Json(json!({ "ok": true }))))
}

async fn agent_complete_job(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Path(job_id): Path<PrimaryKey>,
    Json(payload): Json<AgentCompleteRequest>,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    fleet::complete_job(state.db.as_ref(), &node, job_id, &payload).await?;
    Ok((StatusCode::OK, Json(json!({ "ok": true }))))
}

async fn agent_download_job_blob(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Path(job_id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    let bytes = fleet::fetch_job_failover_blob(state.db.as_ref(), &node, job_id).await?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    ))
}

async fn agent_upload_job_blob(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Path(job_id): Path<PrimaryKey>,
    body: axum::body::Body,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    let bytes = axum::body::to_bytes(body, 128 * 1024 * 1024)
        .await
        .map_err(|_| {
            AppError::BadRequest("Job blob exceeds 128 MiB limit or failed to read.".into())
        })?;
    fleet::store_job_failback_blob(state.db.as_ref(), &node, job_id, &bytes).await?;
    Ok((StatusCode::OK, Json(json!({ "ok": true }))))
}

async fn agent_tunnel_ws(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse> {
    let node = authenticate_agent(&state, &client_ip, &headers).await?;
    let key = crate::infra::edge_tunnel::TunnelKey::Fleet(node.id);
    Ok(ws
        .max_frame_size(1024 * 1024)
        .max_message_size(1024 * 1024)
        .on_upgrade(move |socket| crate::infra::edge_tunnel::handle_hub_tunnel_ws(key, socket)))
}
