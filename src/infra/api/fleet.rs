//! HTTP endpoints for paired regional Homebody Fleet Node Agents
//! (`homebody node-agent`).
//!
//! Authentication is per-node SHA-256 hashed Bearer token (`hb_node_...`),
//! exempt from browser CSRF cookies because agents authenticate strictly via
//! `Authorization: Bearer`.

use crate::infra::fleet::{self, AgentCompleteRequest, AgentPollRequest};
use crate::prelude::*;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/fleet/agent.sh", get(agent_install_script))
        .route("/api/fleet/agent/poll", post(agent_poll))
        .route(
            "/api/fleet/agent/jobs/{job_id}/complete",
            post(agent_complete_job),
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

fn extract_auth_header(headers: &HeaderMap) -> Result<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(AppError::Unauthorized)
}

async fn agent_poll(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<AgentPollRequest>,
) -> Result<impl IntoResponse> {
    if crate::infra::connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Fleet agents connect only to self-hosted Homebody servers.".into(),
        ));
    }
    let auth = extract_auth_header(&headers)?;
    let node = fleet::authenticate_node_bearer(state.db.as_ref(), auth).await?;
    let job = fleet::poll_next_job(state.db.as_ref(), &node, &payload).await?;
    Ok((
        StatusCode::OK,
        Json(json!({
            "node_id": node.id,
            "region": node.region,
            "job": job,
        })),
    ))
}

async fn agent_complete_job(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(job_id): Path<PrimaryKey>,
    Json(payload): Json<AgentCompleteRequest>,
) -> Result<impl IntoResponse> {
    if crate::infra::connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Fleet agents connect only to self-hosted Homebody servers.".into(),
        ));
    }
    let auth = extract_auth_header(&headers)?;
    let node = fleet::authenticate_node_bearer(state.db.as_ref(), auth).await?;
    fleet::complete_job(state.db.as_ref(), &node, job_id, &payload).await?;
    Ok((StatusCode::OK, Json(json!({ "ok": true }))))
}
