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
use axum::body::Body;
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

async fn authenticate_worker_request(
    db: &sqlx::PgPool,
    client_ip: &str,
    headers: &HeaderMap,
) -> std::result::Result<PrimaryKey, (StatusCode, Json<serde_json::Value>)> {
    if !crate::infra::capabilities::current().projects_enabled() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Build worker endpoints are disabled on this host." })),
        ));
    }
    if !WORKER_AUTH_LIMITER.allow(client_ip, Instant::now()) {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "Too many build worker requests." })),
        ));
    }
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let Some(token) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid or revoked build worker token." })),
        ));
    };
    build_worker::authenticate_worker(db, token)
        .await
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid or revoked build worker token." })),
            )
        })
}

fn map_worker_error(err: AppError) -> (StatusCode, Json<serde_json::Value>) {
    match err {
        AppError::BadRequest(msg) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))),
        AppError::Forbidden(msg) => (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))),
        AppError::NotFound(msg) => (StatusCode::NOT_FOUND, Json(json!({ "error": msg }))),
        AppError::Conflict(msg) => (StatusCode::CONFLICT, Json(json!({ "error": msg }))),
        AppError::TooManyRequests(msg) => {
            (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "error": msg })))
        }
        AppError::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        ),
        other => {
            warn!(error = %other, "build worker endpoint internal failure");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Internal build worker error." })),
            )
        }
    }
}

async fn claim_job(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(hb): Json<WorkerHeartbeat>,
) -> impl IntoResponse {
    let worker_id = match authenticate_worker_request(state.db.as_ref(), &client_ip, &headers).await
    {
        Ok(id) => id,
        Err(resp) => return resp,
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
                "server_version": crate::infra::self_update::current_release_version(),
                "connect_relay_url": connect_relay_url,
                "connect_node_id": connect_node_id,
                "connect_lookup_key": connect_lookup_key,
            })),
        ),
        Err(err) => map_worker_error(err),
    }
}

#[derive(Deserialize)]
struct AppendLogsPayload {
    chunk: String,
}

async fn append_logs(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    Path(job_id): Path<PrimaryKey>,
    headers: HeaderMap,
    Json(payload): Json<AppendLogsPayload>,
) -> impl IntoResponse {
    let worker_id = match authenticate_worker_request(state.db.as_ref(), &client_ip, &headers).await
    {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    match build_worker::append_job_logs(state.db.as_ref(), worker_id, job_id, &payload.chunk).await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(err) => map_worker_error(err),
    }
}

async fn upload_artifact_chunk(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    Path((job_id, part)): Path<(PrimaryKey, u32)>,
    headers: HeaderMap,
    body: Body,
) -> impl IntoResponse {
    let worker_id = match authenticate_worker_request(state.db.as_ref(), &client_ip, &headers).await
    {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let bytes = match axum::body::to_bytes(body, MAX_CHUNK_BYTES + 65_536).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(json!({ "error": "Artifact chunk exceeds size limit." })),
            );
        }
    };

    match build_worker::write_job_artifact_chunk(state.db.as_ref(), worker_id, job_id, part, &bytes)
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "part": part }))),
        Err(err) => map_worker_error(err),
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
    RealIp(client_ip): RealIp,
    Path(job_id): Path<PrimaryKey>,
    headers: HeaderMap,
    Json(payload): Json<CompleteJobPayload>,
) -> impl IntoResponse {
    let worker_id = match authenticate_worker_request(state.db.as_ref(), &client_ip, &headers).await
    {
        Ok(id) => id,
        Err(resp) => return resp,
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
        Err(err) => map_worker_error(err),
    }
}
