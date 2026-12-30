use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::backups::{
    self, BackupSchedule, BackupStorageBackend, BackupsStatusView, UpdateBackupsConfig,
};
use crate::infra::builds::{self, BuildsBackend, BuildsStatusView, UpdateBuildsConfig};
use crate::infra::cloudflare::{self, CloudflareConfig};
use crate::infra::connect::{self, ConnectClientConfig};
use crate::infra::log_format::{self, FormattedLogLine};
use crate::infra::node::{
    self, ActionInput, ActionOutcome, HostTelemetry, NodeAction, NodePosture, NodeSectionDetails,
};
use crate::infra::self_update::{self, UpdateStatus};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::{get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/node", get(node_page))
        .route("/node/telemetry", get(node_telemetry_partial))
        .route("/node/builds/config", post(update_node_builds_config))
        .route(
            "/node/builds/aws-compute",
            post(update_node_builds_aws_compute),
        )
        .route("/node/builds/test-aws", post(test_node_builds_aws))
        .route("/node/backups/config", post(update_node_backups_config))
        .route("/node/backups/test", post(test_node_backups_s3))
        .route(
            "/node/backups/{backup_id}/download",
            get(download_node_backup),
        )
        .route(
            "/node/backups/{backup_id}",
            axum::routing::delete(delete_node_backup),
        )
        .route("/node/builds/github-login", post(start_builds_github_login))
        .route("/node/builds/poll-github", get(poll_builds_github_login))
        .route("/node/builds/workers", post(pair_build_worker))
        .route("/node/builds/workers/{id}/poll", get(poll_build_worker))
        .route(
            "/node/builds/workers/{id}/concurrency",
            post(update_build_worker_concurrency),
        )
        .route(
            "/node/builds/workers/{id}/delete",
            post(delete_build_worker),
        )
        .route("/node/fleet/nodes", post(pair_fleet_node))
        .route("/node/fleet/nodes/{id}/poll", get(poll_fleet_node))
        .route(
            "/node/fleet/nodes/{id}/drain",
            post(toggle_fleet_node_drain),
        )
        .route("/node/fleet/nodes/{id}/delete", post(delete_fleet_node))
        .route("/node/inspect/{section}", get(inspect_section_modal))
        .route("/node/connect/start", post(start_node_connect))
        .route("/node/connect/rename", post(rename_node_connect))
        .route("/node/connect/link", post(link_node_to_cloud))
        .route("/node/connect/unlink", post(unlink_node_from_cloud))
        .route("/node/connect/restart", post(restart_node_connect))
        .route("/node/connect/disconnect", post(disconnect_node_connect))
        .route("/node/update/check", post(check_node_update))
        .route("/node/update/install", post(install_node_update))
        .route("/node/cloudflare/connect", post(connect_node_cloudflare))
        .route(
            "/node/cloudflare/disconnect",
            post(disconnect_node_cloudflare),
        )
        .route(
            "/node/cloudflare/dashboard-domain",
            post(publish_dashboard_domain),
        )
        .route(
            "/node/cloudflare/dashboard-domain/remove",
            post(remove_dashboard_domain),
        )
        .route("/node/actions/{action}", post(run_node_action))
        .route("/node/actions/{action}/modal", get(action_modal))
        .route(
            "/node/download/homebody.service",
            get(download_systemd_unit),
        )
        .route(
            "/node/download/lockdown-firewall.sh",
            get(download_firewall_script),
        )
}

#[derive(Template, WebTemplate)]
#[template(path = "node/index.html")]
struct NodeIndexTemplate {
    shared: SharedContext,
    posture: Option<NodePosture>,
    host_telemetry: Option<HostTelemetry>,
    builds_status: Option<BuildsStatusView>,
    backups_status: Option<BackupsStatusView>,
    fleet_nodes: Vec<crate::domain::fleet::FleetNode>,
    fleet_online_count: usize,
    fleet_regions: &'static [(&'static str, &'static str)],
    fleet_error: Option<String>,
    fleet_enabled: bool,
    cloudflare: Option<CloudflareConfig>,
    connect_client: Option<ConnectClientConfig>,
    connect_domain: String,
    connect_relay_enabled: bool,
    connect_relay_url: String,
    connect_error: Option<String>,
    cloudflared_running: bool,
    update_status: UpdateStatus,
    port: String,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_update_card.html")]
struct UpdateCardTemplate {
    update_status: UpdateStatus,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_host_telemetry.html")]
struct HostTelemetryTemplate {
    t: HostTelemetry,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_builds_card.html")]
struct BuildsCardTemplate {
    b: BuildsStatusView,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_backups_card.html")]
struct BackupsCardTemplate {
    bk: BackupsStatusView,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_builds_github_login.html")]
struct BuildsGitHubLoginTemplate {
    challenge: crate::infra::source_picker::GitHubLoginChallenge,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_builds_pair_worker.html")]
struct BuildsPairWorkerTemplate {
    pairing: crate::infra::build_worker::CreatedWorkerPairing,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_fleet_card.html")]
struct FleetCardTemplate {
    fleet_nodes: Vec<crate::domain::fleet::FleetNode>,
    fleet_online_count: usize,
    fleet_regions: &'static [(&'static str, &'static str)],
    fleet_error: Option<String>,
    connect_relay_enabled: bool,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_fleet_pair.html")]
struct FleetPairTemplate {
    pairing: crate::infra::fleet::CreatedFleetPairing,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_connect_card.html")]
struct ConnectCardTemplate {
    connect_client: Option<ConnectClientConfig>,
    connect_domain: String,
    connect_relay_enabled: bool,
    connect_relay_url: String,
    connect_error: Option<String>,
    cloudflared_running: bool,
    is_admin: bool,
}

async fn node_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let port = node::configured_port();
    let is_admin = user.as_ref().is_some_and(|u| u.is_admin());
    let connect_domain = connect::relay_domain();
    let (
        shared,
        posture,
        host_telemetry,
        builds_status,
        backups_status,
        cloudflare,
        connect_client,
        meta,
    ) = match &user {
        Some(_) => {
            connect::maybe_sync_client_link_status_bg(state.db.clone());
            let (
                shared,
                posture,
                telemetry,
                builds_status,
                backups_status,
                cloudflare_cfg,
                connect_cfg,
            ) = tokio::join!(
                SharedContext::new(&state),
                node::inspect_node(),
                node::inspect_host_telemetry(),
                builds::inspect_status(state.db.as_ref(), None),
                backups::inspect_status(state.db.as_ref(), None, None),
                cloudflare::load_config(state.db.as_ref()),
                connect::load_client(state.db.as_ref()),
            );
            (
                shared,
                Some(posture),
                Some(telemetry),
                Some(builds_status),
                Some(backups_status),
                cloudflare_cfg.ok().flatten(),
                connect_cfg.ok().flatten(),
                PageMeta::private("Node & Security"),
            )
        }
        None => (
            SharedContext::new(&state).await,
            None,
            None,
            None,
            None,
            None,
            None,
            PageMeta::new().title("Home Server Setup & Security").description(
                "Zero-exposure home server defaults: loopback-only binding, UFW + DOCKER-USER firewall lockdown, systemd auto-start on boot, and $0 pluggable remote access (Homebody Connect, WireGuard QR, Cloudflare Tunnel, or Tailscale).",
            ),
        ),
    };
    let cloudflared_running = posture.as_ref().is_some_and(|p| p.cloudflared.running);

    let fleet_nodes = if is_admin && crate::infra::capabilities::current().fleet_enabled() {
        crate::domain::fleet::FleetNode::list_all(state.db.as_ref())
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let fleet_online_count = fleet_nodes.iter().filter(|n| n.is_online()).count();

    Ok(NodeIndexTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path("/node")
            .with_meta(meta),
        posture,
        host_telemetry,
        builds_status,
        backups_status,
        fleet_nodes,
        fleet_online_count,
        fleet_regions: crate::domain::fleet::COMMON_REGIONS,
        fleet_error: None,
        fleet_enabled: crate::infra::capabilities::current().fleet_enabled(),
        cloudflare,
        connect_client,
        connect_domain,
        connect_relay_enabled: connect::is_relay_enabled(),
        connect_relay_url: connect::relay_url(),
        connect_error: None,
        cloudflared_running,
        update_status: self_update::cached_status(),
        port,
        is_admin,
    })
}

async fn node_telemetry_partial(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to view host hardware telemetry.".into(),
        ));
    }
    let t = node::inspect_host_telemetry().await;
    Ok(HostTelemetryTemplate { t })
}

#[derive(Deserialize)]
struct UpdateBuildsConfigForm {
    #[serde(default)]
    backend: String,
    #[serde(default)]
    remote_builder_endpoint: String,
    #[serde(default)]
    remote_registry_prefix: String,
    #[serde(default)]
    registry_username: String,
    #[serde(default)]
    registry_token: String,
    #[serde(default)]
    aws_region: String,
    #[serde(default)]
    aws_codebuild_project: String,
    #[serde(default)]
    aws_access_key_id: String,
    #[serde(default)]
    aws_secret_access_key: String,
    #[serde(default)]
    aws_compute_type: String,
}

impl Validate for UpdateBuildsConfigForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_node_builds_config(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    ValidatedForm(form): ValidatedForm<UpdateBuildsConfigForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to configure Homebody Builds.".into(),
        ));
    }
    let (notice, err) = match builds::save_config(
        state.db.as_ref(),
        UpdateBuildsConfig {
            backend: BuildsBackend::parse(&form.backend),
            auto_offload_small_host: true,
            remote_builder_endpoint: form.remote_builder_endpoint,
            remote_registry_prefix: form.remote_registry_prefix,
            registry_username: form.registry_username,
            registry_token: (!form.registry_token.trim().is_empty()).then_some(form.registry_token),
            aws_region: form.aws_region,
            aws_codebuild_project: form.aws_codebuild_project,
            aws_access_key_id: form.aws_access_key_id,
            aws_secret_access_key: (!form.aws_secret_access_key.trim().is_empty())
                .then_some(form.aws_secret_access_key),
            aws_compute_type: form.aws_compute_type,
        },
    )
    .await
    {
        Ok(_) => (Some("Build settings saved.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let mut b = builds::inspect_status(state.db.as_ref(), err).await;
    b.notice = notice;
    Ok(BuildsCardTemplate { b, is_admin: true })
}

#[derive(Deserialize)]
struct UpdateAwsComputeForm {
    #[serde(default)]
    aws_compute_type: String,
}

impl Validate for UpdateAwsComputeForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_node_builds_aws_compute(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    ValidatedForm(form): ValidatedForm<UpdateAwsComputeForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to configure Homebody Builds.".into(),
        ));
    }
    let (notice, err) =
        match builds::update_aws_compute_type(state.db.as_ref(), &form.aws_compute_type).await {
            Ok(size) => (
                Some(format!(
                    "Default CodeBuild runner updated: {}.",
                    size.label()
                )),
                None,
            ),
            Err(e) => (None, Some(e.to_string())),
        };
    let mut b = builds::inspect_status(state.db.as_ref(), err).await;
    b.notice = notice;
    Ok(BuildsCardTemplate { b, is_admin: true })
}

async fn test_node_builds_aws(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to test AWS CodeBuild.".into(),
        ));
    }
    let (notice, err) = match builds::test_aws_codebuild_connection(state.db.as_ref()).await {
        Ok(msg) => (Some(msg), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let mut b = builds::inspect_status(state.db.as_ref(), err).await;
    b.notice = notice;
    Ok(BuildsCardTemplate { b, is_admin: true })
}

#[derive(Deserialize)]
struct UpdateBackupsConfigForm {
    #[serde(default)]
    backend: String,
    #[serde(default)]
    schedule: String,
    #[serde(default)]
    retention_count: String,
    #[serde(default)]
    pre_delete_snapshot: Option<String>,
    #[serde(default)]
    s3_endpoint: String,
    #[serde(default)]
    s3_bucket: String,
    #[serde(default)]
    s3_region: String,
    #[serde(default)]
    s3_prefix: String,
    #[serde(default)]
    s3_access_key_id: String,
    #[serde(default)]
    s3_secret_access_key: String,
}

impl Validate for UpdateBackupsConfigForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn update_node_backups_config(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    ValidatedForm(form): ValidatedForm<UpdateBackupsConfigForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to configure Homebody Backups.".into(),
        ));
    }
    let retention = form.retention_count.trim().parse::<u32>().unwrap_or(7);
    let (notice, err) = match backups::save_config(
        state.db.as_ref(),
        UpdateBackupsConfig {
            backend: BackupStorageBackend::parse(&form.backend),
            schedule: BackupSchedule::parse(&form.schedule),
            retention_count: retention,
            pre_delete_snapshot: form.pre_delete_snapshot.is_some(),
            s3_endpoint: form.s3_endpoint,
            s3_bucket: form.s3_bucket,
            s3_region: form.s3_region,
            s3_prefix: form.s3_prefix,
            s3_access_key_id: form.s3_access_key_id,
            s3_secret_access_key: (!form.s3_secret_access_key.trim().is_empty())
                .then_some(form.s3_secret_access_key),
        },
    )
    .await
    {
        Ok(_) => (Some("Backup settings saved.".to_string()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let bk = backups::inspect_status(state.db.as_ref(), notice, err).await;
    Ok(BackupsCardTemplate { bk, is_admin: true })
}

async fn test_node_backups_s3(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to test backup storage.".into(),
        ));
    }
    let cfg = backups::load_config(state.db.as_ref())
        .await
        .unwrap_or_default();
    let (notice, err) = match backups::test_s3_connection(&cfg).await {
        Ok(msg) => (Some(msg), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let bk = backups::inspect_status(state.db.as_ref(), notice, err).await;
    Ok(BackupsCardTemplate { bk, is_admin: true })
}

async fn download_node_backup(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    axum::extract::Path(backup_id): axum::extract::Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to download archived node backups.".into(),
        ));
    }
    let backup = backups::ServiceBackup::find_by_id(state.db.as_ref(), backup_id)
        .await
        .map_err(|_| AppError::NotFound("Backup not found.".into()))?;
    let (filename, bytes) = backups::download_backup_bytes(state.db.as_ref(), &backup).await?;
    let disposition = format!("attachment; filename=\"{filename}\"");
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/octet-stream".to_string(),
            ),
            (axum::http::header::CONTENT_DISPOSITION, disposition),
            (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
        ],
        bytes,
    ))
}

async fn delete_node_backup(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    axum::extract::Path(backup_id): axum::extract::Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to delete archived node backups.".into(),
        ));
    }
    let (notice, err) = match backups::ServiceBackup::find_by_id(state.db.as_ref(), backup_id).await
    {
        Ok(backup) => match backups::delete_backup(state.db.as_ref(), &backup).await {
            Ok(()) => (
                Some(format!("Archived snapshot #{} deleted.", backup.id)),
                None,
            ),
            Err(e) => (None, Some(e.to_string())),
        },
        Err(_) => (None, Some("Backup snapshot not found.".to_string())),
    };
    let bk = backups::inspect_status(state.db.as_ref(), notice, err).await;
    Ok(BackupsCardTemplate { bk, is_admin: true })
}

async fn start_builds_github_login(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to connect GitHub for Homebody Builds.".into(),
        ));
    }
    let challenge =
        crate::infra::source_picker::start_github_device_login(state.db.as_ref().clone()).await?;
    Ok(BuildsGitHubLoginTemplate { challenge })
}

async fn poll_builds_github_login(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<axum::response::Response> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to check GitHub status.".into(),
        ));
    }
    let b = builds::inspect_status(state.db.as_ref(), None).await;
    if !b.ready {
        return Ok(axum::http::StatusCode::NO_CONTENT.into_response());
    }
    Ok(BuildsCardTemplate { b, is_admin: true }.into_response())
}

#[derive(Deserialize)]
struct PairBuildWorkerForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    max_concurrent_builds: Option<i32>,
}

impl Validate for PairBuildWorkerForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Deserialize)]
struct UpdateBuildWorkerConcurrencyForm {
    max_concurrent_builds: i32,
}

impl Validate for UpdateBuildWorkerConcurrencyForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn pair_build_worker(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<PairBuildWorkerForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to pair a Build Machine.".into(),
        ));
    }
    let server_url = if let Some(hc) = connect::load_client(state.db.as_ref()).await.ok().flatten()
    {
        hc.dashboard_url
    } else {
        crate::infra::origin::resolve(Some(&headers))
    };
    let pairing = crate::infra::build_worker::create_worker_pairing(
        state.db.as_ref(),
        &form.name,
        form.max_concurrent_builds,
        &server_url,
    )
    .await?;
    Ok(BuildsPairWorkerTemplate { pairing })
}

async fn update_build_worker_concurrency(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(worker_id): Path<PrimaryKey>,
    ValidatedForm(form): ValidatedForm<UpdateBuildWorkerConcurrencyForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to configure Build Machines.".into(),
        ));
    }
    let err = match crate::infra::build_worker::update_worker_concurrency(
        state.db.as_ref(),
        worker_id,
        form.max_concurrent_builds,
    )
    .await
    {
        Ok(()) => None,
        Err(e) => Some(e.to_string()),
    };
    let b = builds::inspect_status(state.db.as_ref(), err).await;
    Ok(BuildsCardTemplate { b, is_admin: true })
}

async fn poll_build_worker(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(worker_id): Path<PrimaryKey>,
) -> Result<axum::response::Response> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to inspect Build Machines.".into(),
        ));
    }
    let workers = crate::infra::build_worker::list_workers(state.db.as_ref()).await;
    let connected = workers
        .iter()
        .any(|w| w.id == worker_id && w.last_seen_at.is_some());
    if !connected {
        return Ok(axum::http::StatusCode::NO_CONTENT.into_response());
    }
    let b = builds::inspect_status(state.db.as_ref(), None).await;
    Ok(BuildsCardTemplate { b, is_admin: true }.into_response())
}

async fn delete_build_worker(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(worker_id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to remove Build Machines.".into(),
        ));
    }
    let _ = crate::infra::build_worker::delete_worker(state.db.as_ref(), worker_id).await;
    let b = builds::inspect_status(state.db.as_ref(), None).await;
    Ok(BuildsCardTemplate { b, is_admin: true })
}

#[derive(Deserialize)]
struct PairFleetNodeForm {
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    public_url: String,
}

async fn pair_fleet_node(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<PairFleetNodeForm>,
) -> Result<axum::response::Response> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to pair a Fleet Server.".into(),
        ));
    }
    let server_url = if let Some(hc) = connect::load_client(state.db.as_ref()).await.ok().flatten()
    {
        hc.dashboard_url
    } else {
        crate::infra::origin::resolve(Some(&headers))
    };
    match crate::infra::fleet::create_node_pairing(
        state.db.as_ref(),
        &form.name,
        &form.region,
        &form.public_url,
        &server_url,
    )
    .await
    {
        Ok(pairing) => Ok(FleetPairTemplate { pairing }.into_response()),
        Err(err) => {
            let fleet_nodes = crate::domain::fleet::FleetNode::list_all(state.db.as_ref())
                .await
                .unwrap_or_default();
            let fleet_online_count = fleet_nodes.iter().filter(|n| n.is_online()).count();
            Ok((
                [
                    ("HX-Retarget", "#homebody_fleet_card"),
                    ("HX-Reswap", "outerHTML"),
                ],
                FleetCardTemplate {
                    fleet_nodes,
                    fleet_online_count,
                    fleet_regions: crate::domain::fleet::COMMON_REGIONS,
                    fleet_error: Some(err.to_string()),
                    connect_relay_enabled: connect::is_relay_enabled(),
                    is_admin: true,
                },
            )
                .into_response())
        }
    }
}

async fn poll_fleet_node(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(node_id): Path<PrimaryKey>,
) -> Result<axum::response::Response> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to inspect Fleet Servers.".into(),
        ));
    }
    let fleet_nodes = crate::domain::fleet::FleetNode::list_all(state.db.as_ref())
        .await
        .unwrap_or_default();
    let connected = fleet_nodes
        .iter()
        .any(|n| n.id == node_id && n.last_seen_at.is_some());
    if !connected {
        return Ok(axum::http::StatusCode::NO_CONTENT.into_response());
    }
    let fleet_online_count = fleet_nodes.iter().filter(|n| n.is_online()).count();
    Ok(FleetCardTemplate {
        fleet_nodes,
        fleet_online_count,
        fleet_regions: crate::domain::fleet::COMMON_REGIONS,
        fleet_error: None,
        connect_relay_enabled: connect::is_relay_enabled(),
        is_admin: true,
    }
    .into_response())
}

#[derive(Deserialize)]
struct DrainFleetNodeForm {
    accepts_workloads: bool,
}

async fn toggle_fleet_node_drain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(node_id): Path<PrimaryKey>,
    axum::Form(form): axum::Form<DrainFleetNodeForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to drain or resume Fleet Servers.".into(),
        ));
    }
    let _ = crate::domain::fleet::FleetNode::set_accepts_workloads(
        state.db.as_ref(),
        node_id,
        form.accepts_workloads,
    )
    .await?;
    let fleet_nodes = crate::domain::fleet::FleetNode::list_all(state.db.as_ref())
        .await
        .unwrap_or_default();
    let fleet_online_count = fleet_nodes.iter().filter(|n| n.is_online()).count();
    Ok(FleetCardTemplate {
        fleet_nodes,
        fleet_online_count,
        fleet_regions: crate::domain::fleet::COMMON_REGIONS,
        fleet_error: None,
        connect_relay_enabled: connect::is_relay_enabled(),
        is_admin: true,
    })
}

async fn delete_fleet_node(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(node_id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to remove Fleet Servers.".into(),
        ));
    }
    let target_urls: Vec<String> =
        crate::domain::fleet::ServiceFleetTarget::list_for_node(state.db.as_ref(), node_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|t| t.public_url)
            .filter(|u| !u.is_empty())
            .collect();
    if let Ok(Some(removed)) =
        crate::domain::fleet::FleetNode::delete_returning(state.db.as_ref(), node_id).await
    {
        crate::infra::fleet::cleanup_deleted_fleet_node(state.db.as_ref(), &removed, &target_urls)
            .await;
    }
    let fleet_nodes = crate::domain::fleet::FleetNode::list_all(state.db.as_ref())
        .await
        .unwrap_or_default();
    let fleet_online_count = fleet_nodes.iter().filter(|n| n.is_online()).count();
    Ok(FleetCardTemplate {
        fleet_nodes,
        fleet_online_count,
        fleet_regions: crate::domain::fleet::COMMON_REGIONS,
        fleet_error: None,
        connect_relay_enabled: connect::is_relay_enabled(),
        is_admin: true,
    })
}

async fn check_node_update(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to check for Homebody updates.".into(),
        ));
    }
    let update_status = self_update::check_now().await;
    Ok(UpdateCardTemplate { update_status })
}

async fn install_node_update(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to install Homebody updates.".into(),
        ));
    }
    let update_status = match self_update::trigger_self_update().await {
        Ok(status) => status,
        Err(err) => {
            let mut status = self_update::cached_status();
            status.error = Some(err.to_string());
            status
        }
    };
    Ok(UpdateCardTemplate { update_status })
}

async fn build_connect_card(
    state: &SharedState,
    is_admin: bool,
    error: Option<String>,
) -> ConnectCardTemplate {
    let (cf_status, connect_client) = tokio::join!(
        node::cloudflared_container_status(),
        connect::load_client(state.db.as_ref()),
    );
    ConnectCardTemplate {
        connect_client: connect_client.ok().flatten(),
        connect_domain: connect::relay_domain(),
        connect_relay_enabled: connect::is_relay_enabled(),
        connect_relay_url: connect::relay_url(),
        connect_error: error,
        cloudflared_running: cf_status.as_deref() == Some("running"),
        is_admin,
    }
}

async fn start_node_connect(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to connect this home server.".into(),
        ));
    }
    match connect::instant_client_connect(state.db.as_ref(), None, None, None).await {
        Ok((_, None)) => Ok(refresh!(&headers)),
        Ok((_, Some(warn))) => Ok(build_connect_card(&state, true, Some(warn))
            .await
            .into_response()),
        Err(e) => Ok(build_connect_card(&state, true, Some(e.to_string()))
            .await
            .into_response()),
    }
}

#[derive(Deserialize)]
struct RenameConnectForm {
    subdomain: String,
}

async fn rename_node_connect(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    axum::Form(form): axum::Form<RenameConnectForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to rename the Homebody Connect URL.".into(),
        ));
    }
    let err = match connect::rename_client_subdomain(state.db.as_ref(), &form.subdomain).await {
        Ok(_) => None,
        Err(e) => Some(e.to_string()),
    };
    Ok(build_connect_card(&state, true, err).await)
}

async fn link_node_to_cloud(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to link this home server.".into(),
        ));
    }
    match connect::start_client_link(state.db.as_ref()).await {
        Ok(claim) => Ok(redirect!(&claim.claim_url, &headers)),
        Err(e) => Ok(build_connect_card(&state, true, Some(e.to_string()))
            .await
            .into_response()),
    }
}

async fn unlink_node_from_cloud(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to unlink this home server.".into(),
        ));
    }
    let err = match connect::unlink_client_account(state.db.as_ref()).await {
        Ok(()) => None,
        Err(e) => Some(e.to_string()),
    };
    Ok(build_connect_card(&state, true, err).await)
}

async fn restart_node_connect(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to restart the Homebody Connect tunnel.".into(),
        ));
    }
    let err = match connect::restart_client_tunnel(state.db.as_ref()).await {
        Ok(()) => None,
        Err(e) => Some(e.to_string()),
    };
    Ok(build_connect_card(&state, true, err).await)
}

async fn disconnect_node_connect(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to disconnect Homebody Connect.".into(),
        ));
    }
    connect::disconnect_client(state.db.as_ref()).await?;
    Ok(refresh!(&headers))
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_authorize_action.html")]
struct AuthorizeActionModal {
    action_slug: &'static str,
    title: &'static str,
    description: &'static str,
    preview_command: String,
    tunnel_token: String,
    wg_host: String,
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_cloudflare_tunnel.html")]
struct CloudflareTunnelModal {
    port: String,
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_wireguard_setup.html")]
struct WireGuardSetupModal {
    error: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_tailscale_login.html")]
struct TailscaleLoginModal {
    login_url: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "node/_inspect_section.html")]
struct InspectSectionModal {
    details: NodeSectionDetails,
    preview_lines: Vec<FormattedLogLine>,
    is_admin: bool,
}

async fn inspect_section_modal(
    CurrentUser(user): CurrentUser,
    Path(section): Path<String>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to inspect host node details.".into(),
        ));
    }
    let details = node::inspect_section(&section)
        .await
        .ok_or_else(|| AppError::NotFound("Unknown node section.".to_string()))?;
    let preview_lines = details
        .preview_text
        .as_deref()
        .map(log_format::format_log_lines)
        .unwrap_or_default();
    Ok(InspectSectionModal {
        details,
        preview_lines,
        is_admin: user.is_admin(),
    })
}

#[derive(Deserialize)]
struct NodeCloudflareConnectForm {
    api_token: String,
}

impl Validate for NodeCloudflareConnectForm {
    fn validate(&self) -> Result<()> {
        if self.api_token.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Cloudflare API token is required.".into(),
            ));
        }
        Ok(())
    }
}

async fn connect_node_cloudflare(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<NodeCloudflareConnectForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to connect Cloudflare.".into(),
        ));
    }
    cloudflare::connect_with_api_token(state.db.as_ref(), &form.api_token).await?;
    Ok(refresh!(&headers))
}

async fn disconnect_node_cloudflare(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to disconnect Cloudflare.".into(),
        ));
    }
    cloudflare::disconnect_config(state.db.as_ref()).await?;
    Ok(refresh!(&headers))
}

#[derive(Deserialize)]
struct DashboardDomainForm {
    #[serde(default)]
    subdomain: String,
    zone_id: String,
}

impl Validate for DashboardDomainForm {
    fn validate(&self) -> Result<()> {
        if self.zone_id.trim().is_empty() {
            return Err(AppError::BadRequest("Select a Cloudflare domain.".into()));
        }
        Ok(())
    }
}

async fn publish_dashboard_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<DashboardDomainForm>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to publish the Homebody dashboard domain.".into(),
        ));
    }
    let cf = cloudflare::load_config(state.db.as_ref())
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect Cloudflare first.".into()))?;
    let zone_name = cf
        .zone_for_id(form.zone_id.trim())
        .map(|z| z.name.clone())
        .unwrap_or_default();
    let hostname = cloudflare::build_hostname(&form.subdomain, &zone_name)?;
    if let Some(owner_svc_id) =
        crate::domain::service::Service::find_domain_owner(state.db.as_ref(), &hostname).await?
    {
        return Err(AppError::BadRequest(format!(
            "`{hostname}` is already published by service #{owner_svc_id}. Remove it from that service or pick another subdomain."
        )));
    }
    let local_target = format!("http://127.0.0.1:{}", node::configured_port());
    let https_url =
        cloudflare::publish_hostname(&cf, form.zone_id.trim(), &hostname, &local_target).await?;
    cloudflare::save_dashboard_url(state.db.as_ref(), &https_url).await?;
    Ok(refresh!(&headers))
}

async fn remove_dashboard_domain(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to remove the Homebody dashboard domain.".into(),
        ));
    }
    if let Some(cf) = cloudflare::load_config(state.db.as_ref()).await?
        && let Some(hostname) = cloudflare::hostname_from_url(&cf.dashboard_url)
    {
        let _ = cloudflare::remove_hostname(&cf, &hostname).await;
    }
    cloudflare::save_dashboard_url(state.db.as_ref(), "").await?;
    Ok(refresh!(&headers))
}

async fn action_modal(
    CurrentUser(user): CurrentUser,
    Path(action_slug): Path<String>,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to run host actions.".to_string(),
        ));
    }
    let action = NodeAction::parse(&action_slug)
        .ok_or_else(|| AppError::NotFound("Unknown host action.".to_string()))?;
    let port = node::configured_port();

    match action {
        NodeAction::StartCloudflareTunnel => {
            Ok(CloudflareTunnelModal { port, error: None }.into_response())
        }
        NodeAction::StartWireGuard => Ok(WireGuardSetupModal { error: None }.into_response()),
        _ => {
            let os_user = node::current_os_user().await;
            Ok(AuthorizeActionModal {
                action_slug: action.slug(),
                title: action.title(),
                description: action.description(),
                preview_command: action.preview_command(&port, &os_user),
                tunnel_token: String::new(),
                wg_host: String::new(),
                error: None,
            }
            .into_response())
        }
    }
}

async fn run_node_action(
    CurrentUser(user): CurrentUser,
    Path(action_slug): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to run host actions.".to_string(),
        ));
    }
    let action = NodeAction::parse(&action_slug)
        .ok_or_else(|| AppError::NotFound("Unknown host action.".to_string()))?;

    let mut pw = None;
    let mut tunnel_token = None;
    let mut wg_host = None;
    for (k, v) in url::form_urlencoded::parse(body.as_bytes()) {
        let val = v.into_owned();
        if val.is_empty() {
            continue;
        }
        match k.as_ref() {
            "sudo_password" => pw = Some(val),
            "tunnel_token" => tunnel_token = Some(val),
            "wg_host" => wg_host = Some(val),
            _ => {}
        }
    }

    // If user clicked the quick button for Cloudflare Tunnel without a token yet, open its config modal.
    if action == NodeAction::StartCloudflareTunnel && tunnel_token.is_none() {
        let modal = CloudflareTunnelModal {
            port: node::configured_port(),
            error: None,
        };
        return Ok((
            [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
            modal,
        )
            .into_response());
    }

    let outcome = node::execute_action(
        action,
        ActionInput {
            sudo_password: pw.as_deref(),
            tunnel_token: tunnel_token.as_deref(),
            wg_host: wg_host.as_deref(),
        },
    )
    .await;

    match outcome {
        ActionOutcome::Succeeded(_) => Ok(refresh!(&headers)),
        ActionOutcome::OpenLoginUrl { url } => {
            let modal = TailscaleLoginModal { login_url: url };
            Ok((
                [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                modal,
            )
                .into_response())
        }
        ActionOutcome::NeedsPassword => {
            let os_user = node::current_os_user().await;
            let port = node::configured_port();
            let modal = AuthorizeActionModal {
                action_slug: action.slug(),
                title: action.title(),
                description: action.description(),
                preview_command: action.preview_command(&port, &os_user),
                tunnel_token: tunnel_token.unwrap_or_default(),
                wg_host: wg_host.unwrap_or_default(),
                error: None,
            };
            Ok((
                [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                modal,
            )
                .into_response())
        }
        ActionOutcome::Failed(message) => {
            if pw.is_some() {
                let os_user = node::current_os_user().await;
                let port = node::configured_port();
                let modal = AuthorizeActionModal {
                    action_slug: action.slug(),
                    title: action.title(),
                    description: action.description(),
                    preview_command: action.preview_command(&port, &os_user),
                    tunnel_token: tunnel_token.unwrap_or_default(),
                    wg_host: wg_host.unwrap_or_default(),
                    error: Some(message),
                };
                Ok((
                    [("HX-Retarget", "#modal"), ("HX-Reswap", "innerHTML")],
                    modal,
                )
                    .into_response())
            } else {
                Err(AppError::BadRequest(message))
            }
        }
    }
}

async fn download_systemd_unit(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to export host configs.".into(),
        ));
    }
    let body = node::render_systemd_unit(&node::configured_port(), &node::configured_bind_host());
    Ok((
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"homebody.service\"",
            ),
        ],
        body,
    ))
}

async fn download_firewall_script(CurrentUser(user): CurrentUser) -> Result<impl IntoResponse> {
    if !user.is_admin() {
        return Err(AppError::Forbidden(
            "Admin privileges are required to export host configs.".into(),
        ));
    }
    let body = node::render_firewall_script(&node::configured_port());
    Ok((
        [
            (CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"lockdown-firewall.sh\"",
            ),
        ],
        body,
    ))
}
