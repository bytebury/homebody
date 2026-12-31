//! HTTP routes for the Homebody Connect control plane (`homebody.cloud`):
//! - `/api/connect/*`: JSON endpoints called by self-hosted Homebody nodes
//!   (device code handshake + bearer-authenticated tunnel route management).
//! - `/connect` & `/connect/approve`: browser pages where signed-in users
//!   approve home servers in one click and manage their connected `*.homebody.nexus` nodes.

use crate::domain::team::Team;
use crate::domain::user::User;
use crate::infra::alerts;
use crate::infra::api::SharedContext;
use crate::infra::api::auth_test;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::connect::{self, ConnectNodeRow, ConnectNodeSummary, PendingChallengeInfo};
use crate::infra::origin;
use crate::infra::rate_limit;
use crate::infra::rate_limit::RateLimiter;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Json;
use axum::Router;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static CONNECT_NODE_API_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(240, Duration::from_secs(60)));
static CONNECT_NODE_AUTH_FAIL_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(30, Duration::from_secs(60)));

async fn limit_connect_node_api(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    use axum::extract::FromRequestParts;
    let (mut parts, body) = request.into_parts();
    let ip = match RealIp::from_request_parts(&mut parts, &()).await {
        Ok(RealIp(ip)) => ip,
        Err(err) => return json_err(err),
    };
    let now = Instant::now();
    if CONNECT_NODE_AUTH_FAIL_LIMITER.is_limited(&ip, now)
        || !CONNECT_NODE_API_LIMITER.allow(&ip, now)
    {
        return json_err(AppError::TooManyRequests(
            "Too many Homebody Connect node API requests. Please slow down.".into(),
        ));
    }
    let resp = next
        .run(axum::extract::Request::from_parts(parts, body))
        .await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        CONNECT_NODE_AUTH_FAIL_LIMITER.allow(&ip, Instant::now());
    }
    resp
}
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use serde_json::json;

pub fn routes() -> Router<SharedState> {
    let mut rate_limited = Router::new()
        .route("/api/connect/register", post(api_register_instant))
        .route("/api/connect/device/start", post(api_device_start))
        .route("/api/connect/device/poll", post(api_device_poll))
        .route("/api/connect/node/resolve", post(api_resolve_node))
        .route("/api/connect/sso/verify", post(api_verify_sso))
        .route("/connect/approve", get(approve_page).post(approve_submit))
        .route("/connect/claim", get(claim_page).post(claim_submit))
        .route(
            "/connect/nodes/{id}/open",
            get(open_node_sso_page).post(open_node_sso_submit),
        )
        .route("/link", get(claim_page));
    if !auth_test::is_enabled() {
        rate_limited = rate_limited.route_layer(axum::middleware::from_fn(rate_limit::limit_auth));
    }

    let node_api_routes = Router::new()
        .route("/api/connect/node/routes", put(api_upsert_route))
        .route("/api/connect/node/routes/sync", post(api_sync_route))
        .route("/api/connect/node/routes", delete(api_remove_route))
        .route(
            "/api/connect/node/custom-domains/verify",
            post(api_verify_custom_domain),
        )
        .route(
            "/api/connect/node/custom-domains",
            delete(api_remove_custom_domain),
        )
        .route("/api/connect/node/subdomain", put(api_rename_node))
        .route("/api/connect/node/claim/start", post(api_start_claim))
        .route("/api/connect/node/status", get(api_node_status))
        .route("/api/connect/node/teams", get(api_node_teams))
        .route("/api/connect/node/unlink", post(api_unlink_node))
        .route("/api/connect/node", delete(api_disconnect_node))
        .route("/api/connect/node/heartbeat", post(api_node_heartbeat))
        .route("/api/connect/node/tunnel", get(api_node_tunnel_ws))
        .route(
            "/api/connect/node/failover/manifest",
            put(api_upload_failover_manifest)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/connect/node/failover/snapshots",
            put(api_upload_failover_snapshot)
                .layer(axum::extract::DefaultBodyLimit::max(128 * 1024 * 1024)),
        )
        .route(
            "/api/connect/node/failover/failback/{snapshot_id}",
            get(api_download_failback_snapshot),
        )
        .route(
            "/api/connect/node/failover/failback/ack",
            post(api_ack_failback),
        )
        .route_layer(axum::middleware::from_fn(limit_connect_node_api));

    Router::new()
        .merge(rate_limited)
        .merge(node_api_routes)
        .route("/connect", get(connect_dashboard))
        .route("/connect/nodes/{id}/rename", post(rename_node_from_web))
        .route("/connect/nodes/{id}/team", post(update_node_team))
        .route(
            "/connect/nodes/{id}/failover",
            post(update_node_failover_from_web),
        )
        .route(
            "/connect/nodes/{id}/failover/activate",
            post(trigger_node_failover_from_web),
        )
        .route(
            "/connect/nodes/{id}/failover/failback",
            post(trigger_node_failback_from_web),
        )
        .route("/connect/nodes/{id}/unlink", post(unlink_node_from_web))
        .route(
            "/connect/nodes/{id}/disconnect",
            post(disconnect_node_from_web),
        )
}

fn json_err(err: AppError) -> Response {
    let status = match &err {
        AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
        AppError::Unauthorized => StatusCode::UNAUTHORIZED,
        AppError::Forbidden(_) => StatusCode::FORBIDDEN,
        AppError::NotFound(_) => StatusCode::NOT_FOUND,
        AppError::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() }))).into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(AppError::Unauthorized)
}

// ============================================================================
// Relay JSON API (/api/connect/*)
// ============================================================================

#[derive(Deserialize)]
struct DeviceStartRequest {
    #[serde(default)]
    node_name: String,
    #[serde(default = "default_local_port")]
    local_port: i32,
    #[serde(default)]
    edge_tunnel: bool,
}

fn default_local_port() -> i32 {
    8080
}

async fn api_register_instant(
    State(state): State<SharedState>,
    Json(payload): Json<DeviceStartRequest>,
) -> Response {
    match connect::relay_register_anonymous_node(
        state.db.as_ref(),
        &payload.node_name,
        payload.local_port,
        payload.edge_tunnel,
    )
    .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_node_tunnel_ws(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    let key = crate::infra::edge_tunnel::TunnelKey::Connect(node.id);
    ws.max_frame_size(1024 * 1024)
        .max_message_size(1024 * 1024)
        .on_upgrade(move |socket| crate::infra::edge_tunnel::handle_hub_tunnel_ws(key, socket))
}

async fn api_device_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<DeviceStartRequest>,
) -> Response {
    let relay_origin = origin::resolve(Some(&headers));
    match connect::relay_start_device_challenge(
        state.db.as_ref(),
        &payload.node_name,
        payload.local_port,
        &relay_origin,
    )
    .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct DevicePollRequest {
    device_code: String,
}

async fn api_device_poll(
    State(state): State<SharedState>,
    Json(payload): Json<DevicePollRequest>,
) -> Response {
    match connect::relay_poll_device_challenge(state.db.as_ref(), &payload.device_code).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct UpsertRouteRequest {
    subdomain: String,
    local_target: String,
}

async fn api_upsert_route(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<UpsertRouteRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_upsert_node_route(
        state.db.as_ref(),
        &node,
        &payload.subdomain,
        &payload.local_target,
    )
    .await
    {
        Ok(route) => (StatusCode::OK, Json(route)).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct SyncRouteRequest {
    hostname: String,
    local_target: String,
}

async fn api_sync_route(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<SyncRouteRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_sync_node_route(
        state.db.as_ref(),
        &node,
        &payload.hostname,
        &payload.local_target,
    )
    .await
    {
        Ok(synced) => (StatusCode::OK, Json(json!({ "synced": synced }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct RemoveRouteRequest {
    hostname: String,
}

async fn api_remove_route(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<RemoveRouteRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_remove_node_route(state.db.as_ref(), &node, &payload.hostname).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "removed": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct VerifyCustomDomainRequest {
    hostname: String,
    local_target: String,
    #[serde(default)]
    cname_target: String,
    #[serde(default)]
    txt_name: String,
    #[serde(default)]
    txt_value: String,
}

async fn api_verify_custom_domain(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<VerifyCustomDomainRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_verify_node_custom_domain(
        state.db.as_ref(),
        &node,
        &payload.hostname,
        &payload.local_target,
        &payload.cname_target,
        &payload.txt_name,
        &payload.txt_value,
    )
    .await
    {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_remove_custom_domain(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<RemoveRouteRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_remove_node_custom_domain(state.db.as_ref(), &node, &payload.hostname)
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "removed": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct RenameNodeRequest {
    subdomain: String,
}

async fn api_rename_node(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<RenameNodeRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_rename_node(state.db.as_ref(), &node, &payload.subdomain).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_start_claim(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    let relay_origin = origin::resolve(Some(&headers));
    match connect::relay_start_node_claim(state.db.as_ref(), &node, &relay_origin).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_node_status(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_node_linked_email(state.db.as_ref(), &node).await {
        Ok(linked_email) => (
            StatusCode::OK,
            Json(connect::NodeStatusResponse {
                linked_email,
                node_slug: Some(node.slug),
                dashboard_url: Some(format!("https://{}", node.dashboard_hostname)),
            }),
        )
            .into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct ResolveNodeRequest {
    node_id: PrimaryKey,
    lookup_key: String,
}

async fn api_resolve_node(
    State(state): State<SharedState>,
    Json(payload): Json<ResolveNodeRequest>,
) -> Response {
    match connect::relay_resolve_node_dashboard_url(
        state.db.as_ref(),
        payload.node_id,
        &payload.lookup_key,
    )
    .await
    {
        Ok(dashboard_url) => (
            StatusCode::OK,
            Json(json!({ "dashboard_url": dashboard_url })),
        )
            .into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_node_teams(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_node_teams(state.db.as_ref(), &node).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_unlink_node(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_unlink_node(state.db.as_ref(), &node).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "unlinked": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct VerifySsoRequest {
    token: String,
}

async fn api_verify_sso(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(payload): Json<VerifySsoRequest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_verify_sso_token(state.db.as_ref(), &node, &payload.token).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_disconnect_node(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match connect::relay_teardown_node(state.db.as_ref(), &node).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "disconnected": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

// ============================================================================
// Relay Browser UI (/connect & /connect/approve)
// ============================================================================

#[derive(Template, WebTemplate)]
#[template(path = "connect/index.html")]
struct ConnectDashboardTemplate {
    shared: SharedContext,
    relay_enabled: bool,
    cloud_compute_enabled: bool,
    can_use_failover: bool,
    domain: String,
    nodes: Vec<ConnectNodeSummary>,
    user_teams: Vec<Team>,
    max_nodes: i64,
    personal_builders: Vec<crate::infra::build_worker::BuildWorkerInfo>,
    node_builders: Vec<crate::infra::build_worker::BuildWorkerInfo>,
    newly_created_builder: Option<crate::infra::build_worker::CreatedWorkerPairing>,
    builder_notice: Option<String>,
    builder_error: Option<String>,
}

async fn connect_dashboard(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let relay_enabled = connect::is_relay_enabled();
    let cloud_compute_enabled = crate::infra::capabilities::current().cloud_compute_enabled;
    let domain = connect::relay_domain();
    let (shared, nodes, user_teams, max_nodes, personal_builders, node_builders) = match &user {
        Some(u) => {
            let (shared, nodes_res, teams_res, builders, node_builders) = tokio::join!(
                SharedContext::new(&state),
                connect::relay_list_user_nodes(state.db.as_ref(), u),
                Team::list_for_user(state.db.as_ref(), u),
                crate::infra::build_worker::list_workers_for_user(state.db.as_ref(), u.id),
                async {
                    if u.is_admin() {
                        crate::infra::build_worker::list_workers(state.db.as_ref()).await
                    } else {
                        Vec::new()
                    }
                },
            );
            (
                shared,
                nodes_res?,
                teams_res.unwrap_or_default(),
                connect::max_nodes_for_user(u),
                builders,
                node_builders,
            )
        }
        None => (
            SharedContext::new(&state).await,
            Vec::new(),
            Vec::new(),
            3,
            Vec::new(),
            Vec::new(),
        ),
    };

    let meta = if user.is_some() {
        PageMeta::private("My Home Servers & Builders")
    } else {
        PageMeta::new()
            .title("Self-Host Homebody In-House")
            .description(
                "Run Homebody privately on your own hardware for $0 and pair it here for instant *.homebody.nexus HTTPS.",
            )
    };

    let can_use_failover = user.as_ref().is_some_and(|u| u.is_pro() || u.is_admin());
    Ok(ConnectDashboardTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path("/connect")
            .with_meta(meta),
        relay_enabled,
        cloud_compute_enabled,
        can_use_failover,
        domain,
        nodes,
        user_teams,
        max_nodes,
        personal_builders,
        node_builders,
        newly_created_builder: None,
        builder_notice: None,
        builder_error: None,
    })
}

#[derive(Deserialize)]
struct ApproveQuery {
    #[serde(default)]
    code: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "connect/approve.html")]
struct ConnectApproveTemplate {
    shared: SharedContext,
    relay_enabled: bool,
    domain: String,
    code_input: String,
    sign_in_href: String,
    challenge: Option<PendingChallengeInfo>,
    approved_node: Option<ConnectNodeSummary>,
    error: Option<String>,
}

async fn approve_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<ApproveQuery>,
) -> Result<impl IntoResponse> {
    let relay_enabled = connect::is_relay_enabled();
    let domain = connect::relay_domain();
    let code_input = connect::normalize_user_code(&query.code);
    let next_path = if code_input.is_empty() {
        "/connect/approve".to_string()
    } else {
        format!("/connect/approve?code={code_input}")
    };
    let sign_in_href = sign_in_redirect_with_next(&next_path);
    // Do not disclose node metadata or confirm challenge validity to
    // unauthenticated callers (prevents connect-code probing/enumeration).
    let challenge = if user.is_some() && relay_enabled && !code_input.is_empty() {
        connect::relay_lookup_pending_challenge(state.db.as_ref(), &code_input).await?
    } else {
        None
    };
    let error = if user.is_some() && relay_enabled && !code_input.is_empty() && challenge.is_none()
    {
        Some(
            "That connect code is invalid or expired. Click Connect again on your home server."
                .to_string(),
        )
    } else {
        None
    };

    Ok(ConnectApproveTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/connect/approve")
            .with_meta(PageMeta::private("Approve Home Server")),
        relay_enabled,
        domain,
        code_input,
        sign_in_href,
        challenge,
        approved_node: None,
        error,
    })
}

#[derive(Deserialize)]
struct ApproveForm {
    code: String,
    #[serde(default)]
    slug: String,
}

impl Validate for ApproveForm {
    fn validate(&self) -> Result<()> {
        if self.code.trim().is_empty() {
            return Err(AppError::BadRequest("Connect code is required.".into()));
        }
        Ok(())
    }
}

async fn approve_submit(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    ValidatedForm(form): ValidatedForm<ApproveForm>,
) -> Result<impl IntoResponse> {
    let relay_enabled = connect::is_relay_enabled();
    let domain = connect::relay_domain();
    let code_input = connect::normalize_user_code(&form.code);

    match connect::relay_approve_challenge(state.db.as_ref(), &user, &code_input, &form.slug).await
    {
        Ok(node) => Ok(ConnectApproveTemplate {
            shared: SharedContext::new(&state)
                .await
                .with_user(Some(user))
                .with_canonical_path("/connect/approve")
                .with_meta(PageMeta::private("Home Server Connected")),
            relay_enabled,
            domain,
            code_input,
            sign_in_href: "/sign-in".to_string(),
            challenge: None,
            approved_node: Some(node),
            error: None,
        }),
        Err(err) => {
            let challenge = connect::relay_lookup_pending_challenge(state.db.as_ref(), &code_input)
                .await
                .ok()
                .flatten();
            Ok(ConnectApproveTemplate {
                shared: SharedContext::new(&state)
                    .await
                    .with_user(Some(user))
                    .with_canonical_path("/connect/approve")
                    .with_meta(PageMeta::private("Approve Home Server")),
                relay_enabled,
                domain,
                code_input,
                sign_in_href: "/sign-in".to_string(),
                challenge,
                approved_node: None,
                error: Some(err.to_string()),
            })
        }
    }
}

#[derive(Deserialize)]
struct ClaimQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    local_host: Option<String>,
    #[serde(default)]
    local_port: Option<u16>,
}

#[derive(Deserialize)]
struct OpenNodeQuery {
    #[serde(default)]
    local_host: Option<String>,
    #[serde(default)]
    local_port: Option<u16>,
}

fn sign_in_redirect_with_next(next_path: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(next_path.as_bytes()).collect();
    format!("/sign-in?next={encoded}")
}

#[derive(Template, WebTemplate)]
#[template(path = "connect/claim.html")]
struct ConnectClaimTemplate {
    shared: SharedContext,
    code_input: String,
    local_host: String,
    local_port: String,
    sign_in_href: String,
    node_name: Option<String>,
    dashboard_hostname: Option<String>,
    claimed_node: Option<ConnectNodeSummary>,
    error: Option<String>,
}

async fn claim_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Query(query): Query<ClaimQuery>,
) -> Result<impl IntoResponse> {
    let relay_enabled = connect::is_relay_enabled();
    let code_input = connect::normalize_user_code(&query.code);
    let local_return =
        connect::LocalReturnTarget::parse(query.local_host.as_deref(), query.local_port);
    let (local_host, local_port) = match local_return {
        Some(t) => (t.host.to_string(), t.port.to_string()),
        None => (String::new(), String::new()),
    };

    let mut next_path = format!("/connect/claim?code={code_input}");
    if let Some(t) = local_return {
        next_path.push_str(&format!("&local_host={}&local_port={}", t.host, t.port));
    }
    let sign_in_href = sign_in_redirect_with_next(&next_path);

    // Do not disclose node names/hostnames or confirm claim-code validity
    // before the user authenticates.
    let lookup = if user.is_some() && relay_enabled && !code_input.is_empty() {
        connect::relay_lookup_node_claim(state.db.as_ref(), &code_input).await?
    } else {
        None
    };
    let (node_name, dashboard_hostname) = match lookup {
        Some((node, _)) => (Some(node.name), Some(node.dashboard_hostname)),
        None => (None, None),
    };
    let error = if user.is_some()
        && relay_enabled
        && !code_input.is_empty()
        && dashboard_hostname.is_none()
    {
        Some(format!(
            "Code \"{code_input}\" was not found or expired. Check for typos (wrapped terminal URLs can clip the code) and enter the full HB-XXXX-XXXX code below."
        ))
    } else {
        None
    };

    Ok(ConnectClaimTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/connect/claim")
            .with_meta(PageMeta::private("Link Home Server")),
        code_input,
        local_host,
        local_port,
        sign_in_href,
        node_name,
        dashboard_hostname,
        claimed_node: None,
        error,
    })
}

#[derive(Deserialize)]
struct ClaimSubmitForm {
    code: String,
    #[serde(default)]
    local_host: String,
    #[serde(default)]
    local_port: String,
}

async fn claim_submit(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<ClaimSubmitForm>,
) -> Result<impl IntoResponse> {
    let code_input = connect::normalize_user_code(&form.code);
    let parsed_port = form.local_port.trim().parse::<u16>().ok();
    let local_return = connect::LocalReturnTarget::parse(Some(&form.local_host), parsed_port);
    let (local_host, local_port) = match local_return {
        Some(t) => (t.host.to_string(), t.port.to_string()),
        None => (String::new(), String::new()),
    };

    match connect::relay_complete_node_claim(state.db.as_ref(), &user, &code_input).await {
        Ok(node) => {
            if let Some(target) = local_return
                && let Ok(sso_url) = connect::relay_create_sso_handoff(
                    state.db.as_ref(),
                    &user,
                    node.id,
                    Some(target),
                )
                .await
            {
                return Ok(redirect!(&sso_url, &headers));
            }
            Ok(ConnectClaimTemplate {
                shared: SharedContext::new(&state)
                    .await
                    .with_user(Some(user))
                    .with_canonical_path("/connect/claim")
                    .with_meta(PageMeta::private("Home Server Linked")),
                code_input,
                local_host,
                local_port,
                sign_in_href: "/sign-in".to_string(),
                node_name: Some(node.name.clone()),
                dashboard_hostname: Some(node.dashboard_hostname.clone()),
                claimed_node: Some(node),
                error: None,
            }
            .into_response())
        }
        Err(err) => Ok(ConnectClaimTemplate {
            shared: SharedContext::new(&state)
                .await
                .with_user(Some(user))
                .with_canonical_path("/connect/claim")
                .with_meta(PageMeta::private("Link Home Server")),
            code_input,
            local_host,
            local_port,
            sign_in_href: "/sign-in".to_string(),
            node_name: None,
            dashboard_hostname: None,
            claimed_node: None,
            error: Some(err.to_string()),
        }
        .into_response()),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "connect/open.html")]
struct ConnectOpenTemplate {
    shared: SharedContext,
    node_id: PrimaryKey,
    node_name: String,
    target_display: String,
    local_host: String,
    local_port: String,
}

#[derive(Deserialize, Default)]
struct OpenNodeForm {
    #[serde(default)]
    local_host: String,
    #[serde(default)]
    local_port: String,
}

fn notify_unauthorized_node_attempt(
    state: &SharedState,
    node: &ConnectNodeRow,
    actor: &User,
    action: &'static str,
    ip: &str,
) {
    let Some(owner_id) = node.user_id else {
        return;
    };
    if owner_id == actor.id {
        return;
    }
    let actor_name = if actor.full_name.trim().is_empty() {
        actor.first_name.clone()
    } else {
        actor.full_name.clone()
    };
    alerts::emit_unauthorized_node_access(
        state.db.clone(),
        alerts::UnauthorizedNodeAccessAlert {
            owner_user_id: owner_id,
            node_id: node.id,
            node_name: node.name.clone(),
            actor_user_id: actor.id,
            actor_name,
            actor_email: actor.email.clone(),
            action,
            ip: ip.to_string(),
        },
    );
}

/// Renders an explicit confirmation step before minting a single-use Admin SSO
/// token so cross-site `GET` navigations can never silently exfiltrate tokens.
async fn open_node_sso_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Query(query): Query<OpenNodeQuery>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let local_return =
        connect::LocalReturnTarget::parse(query.local_host.as_deref(), query.local_port);
    let Some(user) = user else {
        let mut next_path = format!("/connect/nodes/{id}/open");
        if let Some(t) = local_return {
            next_path.push_str(&format!("?local_host={}&local_port={}", t.host, t.port));
        }
        let target = sign_in_redirect_with_next(&next_path);
        return Ok(redirect!(&target, &headers));
    };

    let node = connect::relay_find_node_by_id(state.db.as_ref(), id).await?;
    if !connect::relay_user_can_access_node(state.db.as_ref(), &user, &node).await? {
        notify_unauthorized_node_attempt(&state, &node, &user, "sign in to", &ip);
        return Err(AppError::Forbidden(
            "Only the linked owner or a member of its shared team can open this home server via homebody.cloud."
                .into(),
        ));
    }

    let valid_local = local_return.filter(|t| i32::from(t.port) == node.local_port);
    let (local_host, local_port, target_display) = match valid_local {
        Some(t) => (
            t.host.to_string(),
            t.port.to_string(),
            format!("http://{}:{}", t.host, t.port),
        ),
        None => (
            String::new(),
            String::new(),
            format!("https://{}", node.dashboard_hostname),
        ),
    };

    Ok(ConnectOpenTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(Some(user))
            .with_canonical_path(format!("/connect/nodes/{id}/open"))
            .with_meta(PageMeta::private("Confirm Home Server Sign-In")),
        node_id: node.id,
        node_name: node.name,
        target_display,
        local_host,
        local_port,
    }
    .into_response())
}

/// CSRF-protected POST that mints a single-use 60-second SSO token and redirects
/// the browser to the verified home server.
async fn open_node_sso_submit(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
    form: std::result::Result<axum::Form<OpenNodeForm>, axum::extract::rejection::FormRejection>,
) -> Result<impl IntoResponse> {
    let local_return = form.ok().and_then(|axum::Form(f)| {
        let port = f.local_port.trim().parse::<u16>().ok();
        connect::LocalReturnTarget::parse(Some(&f.local_host), port)
    });
    match connect::relay_create_sso_handoff(state.db.as_ref(), &user, id, local_return).await {
        Ok(url) => Ok(redirect!(&url, &headers)),
        Err(AppError::Forbidden(msg)) => {
            if let Ok(node) = connect::relay_find_node_by_id(state.db.as_ref(), id).await {
                notify_unauthorized_node_attempt(&state, &node, &user, "sign in to", &ip);
            }
            Err(AppError::Forbidden(msg))
        }
        Err(err) => Err(err),
    }
}

#[derive(Deserialize)]
struct RenameNodeWebForm {
    name: String,
    #[serde(default)]
    slug: String,
}

async fn rename_node_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
    axum::Form(form): axum::Form<RenameNodeWebForm>,
) -> Result<impl IntoResponse> {
    match connect::relay_rename_node_details(state.db.as_ref(), &user, id, &form.name, &form.slug)
        .await
    {
        Ok(_) => Ok(refresh!(&headers)),
        Err(AppError::Forbidden(msg)) => {
            if let Ok(node) = connect::relay_find_node_by_id(state.db.as_ref(), id).await {
                notify_unauthorized_node_attempt(&state, &node, &user, "rename", &ip);
            }
            Err(AppError::Forbidden(msg))
        }
        Err(err) => Err(err),
    }
}

#[derive(Deserialize)]
struct ShareNodeTeamForm {
    #[serde(default)]
    team_id: String,
}

async fn update_node_team(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
    axum::Form(form): axum::Form<ShareNodeTeamForm>,
) -> Result<impl IntoResponse> {
    let team_id = form.team_id.trim().parse::<PrimaryKey>().ok();
    match connect::relay_share_node_with_team(state.db.as_ref(), &user, id, team_id).await {
        Ok(()) => Ok(refresh!(&headers)),
        Err(AppError::Forbidden(msg)) => {
            if let Ok(node) = connect::relay_find_node_by_id(state.db.as_ref(), id).await
                && node.user_id != Some(user.id)
            {
                notify_unauthorized_node_attempt(
                    &state,
                    &node,
                    &user,
                    "change team sharing for",
                    &ip,
                );
            }
            Err(AppError::Forbidden(msg))
        }
        Err(err) => Err(err),
    }
}

async fn unlink_node_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let node = connect::relay_find_node_by_id(state.db.as_ref(), id).await?;
    if node.user_id != Some(user.id) && !user.is_admin() {
        notify_unauthorized_node_attempt(&state, &node, &user, "unlink", &ip);
        return Err(AppError::Forbidden(
            "You do not have permission to unlink this node.".into(),
        ));
    }
    connect::relay_unlink_node(state.db.as_ref(), &node).await?;
    Ok(refresh!(&headers))
}

async fn disconnect_node_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    RealIp(ip): RealIp,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let node = connect::relay_find_node_by_id(state.db.as_ref(), id).await?;
    if node.user_id != Some(user.id) && !user.is_admin() {
        notify_unauthorized_node_attempt(&state, &node, &user, "disconnect", &ip);
        return Err(AppError::Forbidden(
            "You do not have permission to disconnect this node.".to_string(),
        ));
    }
    connect::relay_teardown_node(state.db.as_ref(), &node).await?;
    Ok(refresh!(&headers))
}

// ============================================================================
// Cloud Failover Relay API + Pro User Controls
// ============================================================================

async fn api_node_heartbeat(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match crate::infra::failover::handle_node_heartbeat(state.db.as_ref(), node.id).await {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_upload_failover_manifest(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(manifest): Json<crate::domain::failover::FailoverManifest>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match crate::infra::failover::handle_manifest_upload(state.db.as_ref(), node.id, manifest).await
    {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct UploadFailoverSnapshotQuery {
    service_key: String,
    #[serde(default)]
    engine: String,
}

async fn api_upload_failover_snapshot(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<UploadFailoverSnapshotQuery>,
    body: axum::body::Body,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    // Buffer the snapshot body ONLY after bearer auth succeeds so unauthenticated
    // callers cannot force 128 MiB allocations into RAM.
    let bytes = match axum::body::to_bytes(body, 128 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return json_err(AppError::BadRequest(
                "Snapshot payload exceeds 128 MiB limit or failed to read.".into(),
            ));
        }
    };
    match crate::infra::failover::handle_standby_snapshot_upload(
        state.db.as_ref(),
        node.id,
        &query.service_key,
        &query.engine,
        &bytes,
    )
    .await
    {
        Ok(snap) => (
            StatusCode::OK,
            Json(json!({ "ok": true, "id": snap.id, "size_bytes": snap.size_bytes })),
        )
            .into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_download_failback_snapshot(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(snapshot_id): Path<PrimaryKey>,
) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match crate::infra::failover::handle_failback_snapshot_download(
        state.db.as_ref(),
        node.id,
        snapshot_id,
    )
    .await
    {
        Ok(bytes) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            bytes,
        )
            .into_response(),
        Err(err) => json_err(err),
    }
}

async fn api_ack_failback(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let token = match extract_bearer(&headers) {
        Ok(t) => t,
        Err(err) => return json_err(err),
    };
    let node = match connect::relay_authenticate_node(state.db.as_ref(), token).await {
        Ok(n) => n,
        Err(err) => return json_err(err),
    };
    match crate::infra::failover::handle_failback_ack(state.db.as_ref(), node.id).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(err) => json_err(err),
    }
}

#[derive(Deserialize)]
struct UpdateFailoverForm {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default = "default_grace_secs")]
    grace_secs: i32,
    #[serde(default = "default_snapshot_interval_mins")]
    snapshot_interval_mins: i32,
    #[serde(default)]
    auto_failback: Option<String>,
}

fn default_grace_secs() -> i32 {
    120
}

fn default_snapshot_interval_mins() -> i32 {
    15
}

async fn update_node_failover_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<UpdateFailoverForm>,
) -> Result<impl IntoResponse> {
    let enabled = form
        .enabled
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "on"));
    let auto_failback = form
        .auto_failback
        .as_deref()
        .is_some_and(|v| matches!(v, "1" | "true" | "on"));
    crate::infra::failover::update_node_failover_settings(
        state.db.as_ref(),
        &user,
        id,
        enabled,
        form.grace_secs,
        form.snapshot_interval_mins,
        auto_failback,
    )
    .await?;
    Ok(refresh!(&headers))
}

async fn trigger_node_failover_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::failover::trigger_manual_failover(&state.db, &user, id).await?;
    Ok(refresh!(&headers))
}

async fn trigger_node_failback_from_web(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    crate::infra::failover::trigger_manual_failback(&state.db, &user, id).await?;
    Ok(refresh!(&headers))
}
