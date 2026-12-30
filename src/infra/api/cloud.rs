use crate::domain::fleet::{COMMON_REGIONS, FleetNode};
use crate::domain::service::ServiceLimits;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::builds::{self, BuildsBackend};
use crate::infra::capabilities::{self, Capabilities, CloudProviderConfig};
use crate::infra::connect;
use crate::infra::fleet::{self, AwsCloudFormationInput, FleetEnrollmentView};
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::IntoResponse;
use axum::routing::{get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/admin/cloud", get(cloud_provider_page))
        .route("/admin/cloud", post(save_cloud_provider_config))
        .route("/admin/cloud/reset", post(reset_cloud_provider_config))
        .route("/admin/cloud/enrollment", post(save_fleet_enrollment))
        .route(
            "/admin/cloud/enrollment/rotate",
            post(rotate_fleet_enrollment_token),
        )
        .route(
            "/admin/cloud/aws-cloudformation.yaml",
            get(download_aws_cloudformation_stack),
        )
}

#[derive(Deserialize, Default)]
struct CloudPageQuery {
    saved: Option<String>,
    reset: Option<String>,
    enrollment: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/cloud.html")]
struct CloudProviderTemplate {
    shared: SharedContext,
    caps: Capabilities,
    config: CloudProviderConfig,
    has_db_override: bool,
    fleet_total: usize,
    fleet_online: usize,
    fleet_regions: &'static [(&'static str, &'static str)],
    enrollment: FleetEnrollmentView,
    builds_backend_label: String,
    builds_aws_ready: bool,
    notice: Option<String>,
    error: Option<String>,
}

async fn resolve_server_url(db: &sqlx::PgPool) -> String {
    if let Ok(Some(hc)) = connect::load_client(db).await
        && !hc.dashboard_url.trim().is_empty()
    {
        return hc.dashboard_url.trim_end_matches('/').to_string();
    }
    origin::resolve(None).trim_end_matches('/').to_string()
}

async fn render_cloud_page(
    state: &SharedState,
    admin: crate::domain::user::User,
    override_form_config: Option<CloudProviderConfig>,
    notice: Option<String>,
    error: Option<String>,
) -> Result<CloudProviderTemplate> {
    let (db_cfg_res, fleet_res, builds_res, enrollment) = tokio::join!(
        capabilities::load_db_config(state.db.as_ref()),
        FleetNode::list_all(state.db.as_ref()),
        builds::load_config(state.db.as_ref()),
        fleet::load_enrollment_view(state.db.as_ref()),
    );

    let db_cfg = db_cfg_res.unwrap_or(None);
    let has_db_override = db_cfg.is_some();
    let caps = capabilities::current();
    let config = override_form_config
        .unwrap_or_else(|| db_cfg.unwrap_or_else(|| CloudProviderConfig::from_capabilities(&caps)));

    let fleet_nodes = fleet_res.unwrap_or_default();
    let fleet_total = fleet_nodes.len();
    let fleet_online = fleet_nodes.iter().filter(|n| n.is_online()).count();

    let builds_cfg = builds_res.unwrap_or_default();
    let builds_backend_label = builds_cfg.backend.label().to_string();
    let builds_aws_ready =
        builds_cfg.backend == BuildsBackend::AwsCodeBuild && builds_cfg.is_aws_configured();

    Ok(CloudProviderTemplate {
        shared: SharedContext::new(state)
            .await
            .with_user(Some(admin))
            .with_canonical_path("/admin/cloud")
            .with_meta(PageMeta::private("Cloud Provider")),
        caps,
        config,
        has_db_override,
        fleet_total,
        fleet_online,
        fleet_regions: COMMON_REGIONS,
        enrollment,
        builds_backend_label,
        builds_aws_ready,
        notice,
        error,
    })
}

async fn cloud_provider_page(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    Query(query): Query<CloudPageQuery>,
) -> Result<CloudProviderTemplate> {
    let notice = if query.saved.is_some() {
        Some("Cloud provider settings saved and applied live (no restart needed).".to_string())
    } else if query.reset.is_some() {
        Some("Cleared admin override. Server is now using environment defaults.".to_string())
    } else if query.enrollment.as_deref() == Some("rotated") {
        Some(
            "Rotated Fleet auto-enrollment token. Update your AWS Launch Template User Data with the new token."
                .to_string(),
        )
    } else if query.enrollment.is_some() {
        Some("Fleet auto-enrollment settings saved.".to_string())
    } else {
        None
    };
    render_cloud_page(&state, admin, None, notice, None).await
}

#[derive(Deserialize)]
struct UpdateCloudProviderForm {
    #[serde(default)]
    cloud_compute_enabled: Option<String>,
    #[serde(default)]
    cloud_provider: String,
    #[serde(default)]
    availability_zone: String,
    #[serde(default)]
    strict_isolation: Option<String>,
    #[serde(default)]
    require_strict_compute_nodes: Option<String>,
    #[serde(default)]
    container_runtime: String,
    #[serde(default)]
    default_cpu_cores: String,
    #[serde(default)]
    default_memory_mb: String,
    #[serde(default)]
    default_pids_limit: String,
}

impl Validate for UpdateCloudProviderForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn save_cloud_provider_config(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<UpdateCloudProviderForm>,
) -> Result<impl IntoResponse> {
    let cloud_compute_enabled = form.cloud_compute_enabled.is_some();
    let strict_isolation = form.strict_isolation.is_some();
    let require_strict_compute_nodes = form.require_strict_compute_nodes.is_some();

    let limits = match ServiceLimits::parse_inputs(
        &form.default_cpu_cores,
        &form.default_memory_mb,
        &form.default_pids_limit,
    ) {
        Ok(l) => l,
        Err(err) => {
            let attempted = CloudProviderConfig {
                cloud_compute_enabled,
                cloud_provider: form.cloud_provider,
                availability_zone: form.availability_zone,
                strict_isolation,
                require_strict_compute_nodes,
                container_runtime: form.container_runtime,
                default_cpu_limit_millicores: None,
                default_memory_limit_mb: None,
                default_pids_limit: None,
                updated_at: None,
            };
            return Ok(render_cloud_page(
                &state,
                admin,
                Some(attempted),
                None,
                Some(err.to_string()),
            )
            .await?
            .into_response());
        }
    };

    let candidate = CloudProviderConfig {
        cloud_compute_enabled,
        cloud_provider: form.cloud_provider,
        availability_zone: form.availability_zone,
        strict_isolation,
        require_strict_compute_nodes,
        container_runtime: form.container_runtime,
        default_cpu_limit_millicores: limits.cpu_limit_millicores,
        default_memory_limit_mb: limits.memory_limit_mb,
        default_pids_limit: limits.pids_limit,
        updated_at: None,
    };

    match capabilities::save_db_config(state.db.as_ref(), candidate.clone()).await {
        Ok(saved) => {
            info!(
                user_id = admin.id,
                cloud_compute_enabled = saved.cloud_compute_enabled,
                cloud_provider = %saved.cloud_provider,
                "cloud provider settings updated"
            );
            Ok(redirect!("/admin/cloud?saved=1", &headers).into_response())
        }
        Err(err) => {
            Ok(
                render_cloud_page(&state, admin, Some(candidate), None, Some(err.to_string()))
                    .await?
                    .into_response(),
            )
        }
    }
}

async fn reset_cloud_provider_config(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    capabilities::clear_db_config(state.db.as_ref()).await?;
    info!(
        user_id = admin.id,
        "cloud provider settings reset to env defaults"
    );
    Ok(redirect!("/admin/cloud?reset=1", &headers).into_response())
}

#[derive(Deserialize)]
struct SaveFleetEnrollmentForm {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    default_region: String,
    #[serde(default)]
    max_nodes: String,
    #[serde(default)]
    strict_isolation: Option<String>,
}

impl Validate for SaveFleetEnrollmentForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn save_fleet_enrollment(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SaveFleetEnrollmentForm>,
) -> Result<impl IntoResponse> {
    let enabled = form.enabled.is_some();
    let strict_isolation = form.strict_isolation.is_some();
    let max_nodes = form.max_nodes.trim().parse::<i32>().unwrap_or(20);
    fleet::save_enrollment_settings(
        state.db.as_ref(),
        enabled,
        &form.default_region,
        max_nodes,
        strict_isolation,
        false,
    )
    .await?;
    info!(
        user_id = admin.id,
        enabled, max_nodes, "fleet auto-enrollment settings updated"
    );
    Ok(redirect!("/admin/cloud?enrollment=1#auto-enrollment", &headers).into_response())
}

async fn rotate_fleet_enrollment_token(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let existing = crate::domain::fleet::FleetEnrollmentConfig::load(state.db.as_ref()).await?;
    fleet::save_enrollment_settings(
        state.db.as_ref(),
        true,
        &existing.default_region,
        existing.max_nodes,
        existing.strict_isolation,
        true,
    )
    .await?;
    info!(user_id = admin.id, "fleet auto-enrollment token rotated");
    Ok(redirect!("/admin/cloud?enrollment=rotated#auto-enrollment", &headers).into_response())
}

async fn download_aws_cloudformation_stack(
    State(state): State<SharedState>,
    Admin(_admin): Admin,
) -> Result<impl IntoResponse> {
    let server_url = resolve_server_url(state.db.as_ref()).await;
    let (enrollment, builds_cfg) = tokio::join!(
        fleet::load_enrollment_view(state.db.as_ref()),
        builds::load_config(state.db.as_ref()),
    );
    if !enrollment.enabled || enrollment.token.is_empty() {
        return Err(AppError::BadRequest(
            "Enable Fleet Auto-Enrollment first so the CloudFormation stack can embed your cluster token."
                .into(),
        ));
    }
    let builds_cfg = builds_cfg.unwrap_or_default();
    let ecr_repo_name = builds_cfg
        .remote_registry_prefix
        .trim()
        .split_once(".amazonaws.com/")
        .map(|(_, repo)| repo.trim_matches('/'))
        .filter(|r| !r.is_empty())
        .unwrap_or("homebody/release");
    let yaml = fleet::render_aws_cloudformation_template(&AwsCloudFormationInput {
        server_url: &server_url,
        enroll_token: &enrollment.token,
        default_region: &enrollment.default_region,
        ecr_repo_name,
        codebuild_project_name: &builds_cfg.aws_codebuild_project,
        codebuild_compute_type: &builds_cfg.aws_compute_type,
        max_nodes: enrollment.max_nodes,
        strict_isolation: enrollment.strict_isolation,
    });
    Ok((
        [
            (CONTENT_TYPE, "application/yaml; charset=utf-8"),
            (
                CONTENT_DISPOSITION,
                "attachment; filename=\"homebody-aws-stack.yaml\"",
            ),
        ],
        yaml,
    ))
}
