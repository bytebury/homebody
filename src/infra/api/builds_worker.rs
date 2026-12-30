//! Authenticated HTTP API + 1-command installer script for paired
//! Homebody Build Machines (`./app builder-worker`).

use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::build_worker::{self, MAX_CHUNK_BYTES, WorkerHeartbeat};
use crate::infra::rate_limit::RateLimiter;
use crate::infra::{connect, origin};
use crate::prelude::*;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static WORKER_AUTH_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(240, Duration::from_secs(60)));
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use serde_json::json;

pub fn routes() -> Router<SharedState> {
    let artifact_route = Router::new()
        .route(
            "/api/builds/worker/jobs/{id}/artifact/{part}",
            put(upload_artifact_chunk),
        )
        .layer(DefaultBodyLimit::max(MAX_CHUNK_BYTES + 65_536));

    Router::new()
        .route("/api/builds/worker.sh", get(worker_install_script))
        .route("/api/builds/worker/claim", post(claim_job))
        .route("/api/builds/worker/jobs/{id}/logs", post(append_logs))
        .route("/api/builds/worker/jobs/{id}/complete", post(complete_job))
        .merge(artifact_route)
}

async fn worker_install_script(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let default_url = if let Some(hc) = connect::load_client(state.db.as_ref()).await.ok().flatten()
    {
        hc.dashboard_url
    } else {
        origin::resolve(Some(&headers))
    };
    let script = build_worker::render_worker_install_script(&default_url);
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
}

async fn require_worker(db: &sqlx::PgPool, headers: &HeaderMap) -> Option<PrimaryKey> {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?;
    build_worker::authenticate_worker(db, token).await
}

async fn claim_job(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(hb): Json<WorkerHeartbeat>,
) -> impl IntoResponse {
    if !WORKER_AUTH_LIMITER.allow(&client_ip, Instant::now()) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many build worker requests." })),
        );
    }
    let Some(worker_id) = require_worker(state.db.as_ref(), &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or revoked build worker token." })),
        );
    };

    let connect_meta = connect::load_client(state.db.as_ref()).await.ok().flatten();
    let server_url = connect_meta
        .as_ref()
        .map(|hc| hc.dashboard_url.clone())
        .unwrap_or_else(|| origin::resolve(Some(&headers)));
    let (connect_relay_url, connect_node_id, connect_lookup_key) = match connect_meta {
        Some(hc) => {
            let key = hc.lookup_key();
            (Some(hc.relay_url), Some(hc.node_id), Some(key))
        }
        None => (None, None, None),
    };

    match build_worker::heartbeat_and_claim_job(state.db.as_ref(), worker_id, &hb).await {
        Ok(outcome) => (
            StatusCode::OK,
            Json(json!({
                "job": outcome.job,
                "max_concurrent_builds": outcome.max_concurrent_builds,
                "server_url": server_url,
                "connect_relay_url": connect_relay_url,
                "connect_node_id": connect_node_id,
                "connect_lookup_key": connect_lookup_key,
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct AppendLogsPayload {
    chunk: String,
}

async fn append_logs(
    State(state): State<SharedState>,
    Path(job_id): Path<PrimaryKey>,
    headers: HeaderMap,
    Json(payload): Json<AppendLogsPayload>,
) -> impl IntoResponse {
    let Some(worker_id) = require_worker(state.db.as_ref(), &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        );
    };

    match build_worker::append_job_logs(state.db.as_ref(), worker_id, job_id, &payload.chunk).await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

async fn upload_artifact_chunk(
    State(state): State<SharedState>,
    Path((job_id, part)): Path<(PrimaryKey, u32)>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let Some(worker_id) = require_worker(state.db.as_ref(), &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        );
    };

    match build_worker::write_job_artifact_chunk(state.db.as_ref(), worker_id, job_id, part, &body)
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "part": part }))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct CompleteJobPayload {
    succeeded: bool,
    #[serde(default)]
    error: String,
}

async fn complete_job(
    State(state): State<SharedState>,
    Path(job_id): Path<PrimaryKey>,
    headers: HeaderMap,
    Json(payload): Json<CompleteJobPayload>,
) -> impl IntoResponse {
    let Some(worker_id) = require_worker(state.db.as_ref(), &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        );
    };

    match build_worker::complete_job(
        state.db.as_ref(),
        worker_id,
        job_id,
        payload.succeeded,
        &payload.error,
    )
    .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        ),
    }
}
