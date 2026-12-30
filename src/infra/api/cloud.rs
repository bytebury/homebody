use crate::domain::fleet::FleetNode;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::aws::{
    self, ALLOWED_EC2_INSTANCE_TYPES, AwsAsgStatus, AwsCredentials, ProvisionAwsInput,
};
use crate::infra::builds::{self, BuildsBackend, UpdateBuildsConfig};
use crate::infra::capabilities::{self, Capabilities, CloudProviderConfig};
use crate::infra::connect;
use crate::infra::fleet::{self, FleetEnrollmentView};
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/admin/cloud", get(cloud_provider_page))
        .route("/admin/cloud", post(save_workload_mode))
        .route("/admin/cloud/aws/provision", post(provision_aws_stack))
        .route("/admin/cloud/aws/scale", post(scale_aws_asg))
        .route("/admin/cloud/aws/pause", post(pause_aws_asg))
        .route("/admin/cloud/aws/disconnect", post(disconnect_aws))
        .route("/admin/cloud/pricing", post(save_billing_pricing))
        .route(
            "/admin/cloud/enrollment/rotate",
            post(rotate_fleet_enrollment_token),
        )
}

#[derive(Deserialize, Default)]
struct CloudPageQuery {
    saved: Option<String>,
    pricing_saved: Option<String>,
    enrollment: Option<String>,
    scaled: Option<String>,
    paused: Option<String>,
    disconnected: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/cloud.html")]
struct CloudProviderTemplate {
    shared: SharedContext,
    caps: Capabilities,
    config: CloudProviderConfig,
    has_aws_secret: bool,
    effective_server_url: String,
    needs_public_url_input: bool,
    aws_instance_types: &'static [&'static str],
    aws_asg: Option<AwsAsgStatus>,
    aws_asg_error: Option<String>,
    aws_required_policy_json: String,
    provision_steps: Vec<String>,
    fleet_total: usize,
    fleet_online: usize,
    enrollment: FleetEnrollmentView,
    builds_backend_label: String,
    builds_aws_ready: bool,
    pricing: crate::domain::billing::BillingPricingConfig,
    notice: Option<String>,
    error: Option<String>,
}

fn is_public_https_url(url: &str) -> bool {
    let clean = url.trim().to_ascii_lowercase();
    clean.starts_with("https://") && !clean.contains("127.0.0.1") && !clean.contains("localhost")
}

fn render_required_iam_policy(region: &str) -> String {
    let r = if region.trim().is_empty() {
        "us-east-2"
    } else {
        region.trim()
    };
    serde_json::to_string_pretty(&serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "HomebodyGlobalReadAndEcrLogin",
                "Effect": "Allow",
                "Action": [
                    "sts:GetCallerIdentity",
                    "ecr:GetAuthorizationToken",
                    "autoscaling:DescribeAutoScalingGroups",
                    "ec2:DescribeVpcs",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeLaunchTemplates",
                    "ec2:CreateSecurityGroup",
                    "ec2:CreateLaunchTemplate",
                    "ec2:CreateLaunchTemplateVersion",
                    "ec2:CreateTags",
                    "ec2:RunInstances"
                ],
                "Resource": "*"
            },
            {
                "Sid": "HomebodyUbuntuAmiLookup",
                "Effect": "Allow",
                "Action": ["ssm:GetParameter"],
                "Resource": format!("arn:aws:ssm:{r}::parameter/aws/service/canonical/ubuntu/*")
            },
            {
                "Sid": "HomebodyEcrRepos",
                "Effect": "Allow",
                "Action": ["ecr:CreateRepository", "ecr:DescribeRepositories"],
                "Resource": format!("arn:aws:ecr:{r}:*:repository/homebody/*")
            },
            {
                "Sid": "HomebodyCodeBuild",
                "Effect": "Allow",
                "Action": [
                    "codebuild:BatchGetProjects",
                    "codebuild:CreateProject",
                    "codebuild:StartBuild",
                    "codebuild:BatchGetBuilds"
                ],
                "Resource": format!("arn:aws:codebuild:{r}:*:project/homebody-*")
            },
            {
                "Sid": "HomebodyCodeBuildRoleOnly",
                "Effect": "Allow",
                "Action": ["iam:GetRole", "iam:CreateRole", "iam:PutRolePolicy", "iam:PassRole"],
                "Resource": "arn:aws:iam::*:role/homebody-cb-role-*"
            },
            {
                "Sid": "HomebodyAsgServiceLinkedRole",
                "Effect": "Allow",
                "Action": ["iam:CreateServiceLinkedRole"],
                "Resource": "arn:aws:iam::*:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"
            },
            {
                "Sid": "HomebodyAutoScalingGroup",
                "Effect": "Allow",
                "Action": [
                    "autoscaling:CreateAutoScalingGroup",
                    "autoscaling:UpdateAutoScalingGroup",
                    "autoscaling:SetDesiredCapacity",
                    "autoscaling:PutScalingPolicy"
                ],
                "Resource": format!("arn:aws:autoscaling:{r}:*:autoScalingGroup:*:autoScalingGroupName/homebody-*")
            }
        ]
    }))
    .unwrap_or_default()
}

async fn resolve_server_url(db: &sqlx::PgPool) -> String {
    if let Ok(Some(cloud)) = capabilities::load_db_config(db).await
        && !cloud.public_server_url.trim().is_empty()
    {
        return cloud
            .public_server_url
            .trim()
            .trim_end_matches('/')
            .to_string();
    }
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
    notice: Option<String>,
    error: Option<String>,
    provision_steps: Vec<String>,
) -> Result<CloudProviderTemplate> {
    let (db_cfg_res, fleet_res, builds_res, enrollment, resolved_url, pricing_res) = tokio::join!(
        capabilities::load_db_config(state.db.as_ref()),
        FleetNode::list_all(state.db.as_ref()),
        builds::load_config(state.db.as_ref()),
        fleet::load_enrollment_view(state.db.as_ref()),
        resolve_server_url(state.db.as_ref()),
        crate::domain::billing::BillingPricingConfig::load(state.db.as_ref()),
    );
    let pricing = pricing_res.unwrap_or_default();

    let db_cfg = db_cfg_res.unwrap_or(None);
    let caps = capabilities::current();
    let builds_cfg = builds_res.unwrap_or_default();

    let mut config = db_cfg.unwrap_or_else(|| CloudProviderConfig::from_capabilities(&caps));

    // Pre-fill AWS region / key from Homebody Builds if already saved there.
    if config.aws_region.trim().is_empty() && !builds_cfg.aws_region.trim().is_empty() {
        config.aws_region = builds_cfg.aws_region.clone();
    }
    if config.aws_access_key_id.trim().is_empty() && !builds_cfg.aws_access_key_id.trim().is_empty()
    {
        config.aws_access_key_id = builds_cfg.aws_access_key_id.clone();
    }
    if config.aws_secret_access_key.trim().is_empty()
        && !builds_cfg.aws_secret_access_key.trim().is_empty()
    {
        config.aws_secret_access_key = builds_cfg.aws_secret_access_key.clone();
    }
    let has_aws_secret = !config.aws_secret_access_key.trim().is_empty();
    let effective_server_url = if config.public_server_url.trim().is_empty() {
        resolved_url
    } else {
        config.public_server_url.clone()
    };
    let needs_public_url_input = !is_public_https_url(&effective_server_url);

    let (aws_asg, aws_asg_error) = if config.is_aws_connected() && !config.aws_asg_name.is_empty() {
        let creds = AwsCredentials {
            region: config.aws_region.clone(),
            access_key_id: config.aws_access_key_id.clone(),
            secret_access_key: config.aws_secret_access_key.clone(),
        };
        match aws::describe_asg(&creds, &config.aws_asg_name).await {
            Ok(status) => (status, None),
            Err(err) => (None, Some(err.to_string())),
        }
    } else {
        (None, None)
    };

    let aws_required_policy_json = render_required_iam_policy(&config.aws_region);

    let fleet_nodes = fleet_res.unwrap_or_default();
    let fleet_total = fleet_nodes.len();
    let fleet_online = fleet_nodes.iter().filter(|n| n.is_online()).count();

    let builds_backend_label = builds_cfg.backend.label().to_string();
    let builds_aws_ready =
        builds_cfg.backend == BuildsBackend::AwsCodeBuild && builds_cfg.is_aws_configured();

    Ok(CloudProviderTemplate {
        shared: SharedContext::new(state)
            .await
            .with_user(Some(admin))
            .with_canonical_path("/admin/cloud")
            .with_meta(PageMeta::private("Cloud Providers")),
        caps,
        config,
        has_aws_secret,
        effective_server_url,
        needs_public_url_input,
        aws_instance_types: ALLOWED_EC2_INSTANCE_TYPES,
        aws_asg,
        aws_asg_error,
        aws_required_policy_json,
        provision_steps,
        fleet_total,
        fleet_online,
        enrollment,
        builds_backend_label,
        builds_aws_ready,
        pricing,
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
        Some("Workload placement updated live (no restart needed).".to_string())
    } else if query.pricing_saved.is_some() {
        Some("Cloud pricing rates, trial credits, and anti-abuse quotas updated live.".to_string())
    } else if query.paused.is_some() {
        Some(
            "Paused AWS EC2 compute: scaled Auto Scaling Group to 0 (AWS is terminating running EC2 instances so hourly EC2 billing stops). Hosted projects continue running on any paired bare-metal or Fleet servers. Click +1 Server anytime to resume AWS."
                .to_string(),
        )
    } else if query.disconnected.as_deref() == Some("torn_down") {
        Some(
            "Disconnected AWS and scaled EC2 Auto Scaling servers to 0. Hosted projects remain active on your bare-metal / Fleet servers."
                .to_string(),
        )
    } else if query.disconnected.as_deref() == Some("warn") {
        Some(
            "Disconnected AWS (hosted projects remain active on your bare-metal / Fleet servers). Could not reach AWS to scale the Auto Scaling Group to 0, so verify your EC2 instances in AWS Console."
                .to_string(),
        )
    } else if query.disconnected.is_some() {
        Some(
            "Disconnected AWS. Hosted projects remain active on your bare-metal / Fleet servers."
                .to_string(),
        )
    } else if let Some(cap) = query.scaled {
        if cap == "0" {
            Some(
                "Scaled AWS Auto Scaling Group to 0 servers. AWS is terminating running EC2 instances and auto-scaling is paused until you scale back up."
                    .to_string(),
            )
        } else {
            Some(format!(
                "Updated AWS Auto Scaling desired capacity to {cap} server(s). New EC2 nodes enroll into Fleet within ~60 seconds."
            ))
        }
    } else if query.enrollment.as_deref() == Some("rotated") {
        Some(
            "Rotated Fleet auto-enrollment token. Click Sync AWS Stack to update your Launch Template."
                .to_string(),
        )
    } else {
        None
    };
    render_cloud_page(&state, admin, notice, None, Vec::new()).await
}

#[derive(Deserialize)]
struct SaveWorkloadModeForm {
    #[serde(default)]
    workload_mode: String,
}

impl Validate for SaveWorkloadModeForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// Switches live between `cloud_only` (strict multi-tenant Fleet scheduling,
/// zero containers on the control plane) and `home_with_backup` (home server
/// local Docker primary, with connected cloud Fleet servers available for
/// extra regions and failover).
async fn save_workload_mode(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SaveWorkloadModeForm>,
) -> Result<impl IntoResponse> {
    let existing = capabilities::load_db_config(state.db.as_ref())
        .await
        .unwrap_or(None)
        .unwrap_or_else(|| CloudProviderConfig::from_capabilities(&capabilities::current()));

    let cloud_only = form.workload_mode.trim() == "cloud_only";
    let provider = if !existing.cloud_provider.trim().is_empty() {
        existing.cloud_provider.clone()
    } else if existing.is_aws_connected() {
        "aws".to_string()
    } else {
        "bare-metal".to_string()
    };

    // Preserve AWS auto-scaling state (so enabling Hosted Projects for bare metal
    // doesn't unexpectedly unpause a paused AWS Auto Scaling Group).
    let aws_auto_scale_enabled = existing.aws_auto_scale_enabled;

    let candidate = CloudProviderConfig {
        cloud_compute_enabled: cloud_only,
        cloud_provider: provider,
        strict_isolation: true,
        require_strict_compute_nodes: cloud_only,
        aws_auto_scale_enabled,
        ..existing
    };

    capabilities::save_db_config(state.db.as_ref(), candidate).await?;
    info!(
        user_id = admin.id,
        cloud_only, "cloud workload placement mode updated"
    );
    Ok(redirect!("/admin/cloud?saved=1", &headers).into_response())
}

#[derive(Deserialize)]
struct ProvisionAwsForm {
    #[serde(default)]
    aws_region: String,
    #[serde(default)]
    aws_access_key_id: String,
    #[serde(default)]
    aws_secret_access_key: String,
    #[serde(default)]
    public_server_url: String,
    #[serde(default)]
    aws_instance_type: String,
    #[serde(default)]
    aws_min_nodes: String,
    #[serde(default)]
    aws_max_nodes: String,
}

impl Validate for ProvisionAwsForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

/// 1-click automatic AWS infrastructure setup with smart defaults:
/// saves credentials, enables Fleet Auto-Enrollment, idempotently creates or
/// reuses ECR (`homebody/release`), CodeBuild (`homebody-cloud-builder`) + IAM
/// Role, Zero-Inbound SG, Ubuntu 24.04 Launch Template, and EC2 Auto Scaling
/// Group (`homebody-fleet-asg`), and wires Homebody Builds automatically.
async fn provision_aws_stack(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    ValidatedForm(form): ValidatedForm<ProvisionAwsForm>,
) -> Result<impl IntoResponse> {
    let existing_cloud = capabilities::load_db_config(state.db.as_ref())
        .await
        .unwrap_or(None)
        .unwrap_or_else(|| CloudProviderConfig::from_capabilities(&capabilities::current()));
    let existing_builds = builds::load_config(state.db.as_ref())
        .await
        .unwrap_or_default();

    let region = if form.aws_region.trim().is_empty() {
        "us-east-2".to_string()
    } else {
        form.aws_region.trim().to_ascii_lowercase()
    };
    let access_key = if form.aws_access_key_id.trim().is_empty() {
        if !existing_cloud.aws_access_key_id.is_empty() {
            existing_cloud.aws_access_key_id.clone()
        } else {
            existing_builds.aws_access_key_id.clone()
        }
    } else {
        form.aws_access_key_id.trim().to_string()
    };
    let secret_key = if form.aws_secret_access_key.trim().is_empty() {
        if !existing_cloud.aws_secret_access_key.is_empty() {
            existing_cloud.aws_secret_access_key.clone()
        } else {
            existing_builds.aws_secret_access_key.clone()
        }
    } else {
        form.aws_secret_access_key.trim().to_string()
    };

    if access_key.is_empty() || secret_key.is_empty() {
        return Ok(render_cloud_page(
            &state,
            admin,
            None,
            Some("Enter your AWS Access Key ID and Secret Access Key first.".to_string()),
            Vec::new(),
        )
        .await?
        .into_response());
    }

    let min_nodes = form
        .aws_min_nodes
        .trim()
        .parse::<i32>()
        .unwrap_or(existing_cloud.aws_min_nodes)
        .clamp(0, 32);
    let max_nodes = form
        .aws_max_nodes
        .trim()
        .parse::<i32>()
        .unwrap_or(existing_cloud.aws_max_nodes)
        .clamp(min_nodes.max(1), 32);
    let asg_name = if existing_cloud.aws_asg_name.trim().is_empty() {
        "homebody-fleet-asg".to_string()
    } else {
        existing_cloud.aws_asg_name.clone()
    };
    let instance_type = if form.aws_instance_type.trim().is_empty() {
        existing_cloud.aws_instance_type.clone()
    } else {
        form.aws_instance_type.trim().to_string()
    };
    let server_url = if form.public_server_url.trim().is_empty() {
        resolve_server_url(state.db.as_ref()).await
    } else {
        form.public_server_url
            .trim()
            .trim_end_matches('/')
            .to_string()
    };

    // Persist credentials & sizing first WITHOUT flipping `cloud_compute_enabled`
    // to `true` yet: only activate Cloud Compute mode after AWS provisioning succeeds.
    let staged_cloud = CloudProviderConfig {
        cloud_compute_enabled: existing_cloud.cloud_compute_enabled,
        cloud_provider: "aws".to_string(),
        strict_isolation: true,
        require_strict_compute_nodes: existing_cloud.require_strict_compute_nodes,
        aws_region: region.clone(),
        aws_access_key_id: access_key.clone(),
        aws_secret_access_key: secret_key.clone(),
        aws_asg_name: asg_name.clone(),
        aws_instance_type: instance_type.clone(),
        aws_min_nodes: min_nodes,
        aws_max_nodes: max_nodes,
        aws_auto_scale_enabled: existing_cloud.aws_auto_scale_enabled,
        public_server_url: server_url.clone(),
        ..existing_cloud.clone()
    };
    if let Err(err) = capabilities::save_db_config(state.db.as_ref(), staged_cloud.clone()).await {
        return Ok(
            render_cloud_page(&state, admin, None, Some(err.to_string()), Vec::new())
                .await?
                .into_response(),
        );
    }

    let region_tag = crate::domain::fleet::infer_homebody_region(&region, "", "us-east");
    let _ = fleet::save_enrollment_settings(
        state.db.as_ref(),
        true,
        &region_tag,
        max_nodes,
        true,
        false,
    )
    .await?;
    let enrollment = fleet::load_enrollment_view(state.db.as_ref()).await;

    let ecr_repo_name = existing_builds
        .remote_registry_prefix
        .trim()
        .split_once(".amazonaws.com/")
        .map(|(_, repo)| repo.trim_matches('/').to_string())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "homebody/release".to_string());
    let cb_project_name = if existing_builds.aws_codebuild_project.trim().is_empty() {
        "homebody-cloud-builder".to_string()
    } else {
        existing_builds.aws_codebuild_project.trim().to_string()
    };

    let report = match aws::provision_aws_infrastructure(&ProvisionAwsInput {
        creds: AwsCredentials {
            region: region.clone(),
            access_key_id: access_key.clone(),
            secret_access_key: secret_key.clone(),
        },
        server_url,
        enroll_token: enrollment.token,
        region_tag,
        ecr_repo_name,
        codebuild_project_name: cb_project_name,
        asg_name,
        instance_type,
        min_nodes,
        max_nodes,
        strict_isolation: true,
    })
    .await
    {
        Ok(r) => r,
        Err(err) => {
            return Ok(
                render_cloud_page(&state, admin, None, Some(err.to_string()), Vec::new())
                    .await?
                    .into_response(),
            );
        }
    };

    // Provisioning succeeded: now activate Cloud Compute mode and auto-scaling.
    let active_cloud = CloudProviderConfig {
        cloud_compute_enabled: true,
        require_strict_compute_nodes: true,
        aws_auto_scale_enabled: true,
        ..staged_cloud
    };
    let _ = capabilities::save_db_config(state.db.as_ref(), active_cloud).await;

    let _ = builds::save_config(
        state.db.as_ref(),
        UpdateBuildsConfig {
            backend: BuildsBackend::AwsCodeBuild,
            auto_offload_small_host: true,
            remote_builder_endpoint: existing_builds.remote_builder_endpoint,
            remote_registry_prefix: report.ecr_repo_uri.clone(),
            registry_username: existing_builds.registry_username,
            registry_token: None,
            aws_region: region.clone(),
            aws_codebuild_project: report.codebuild_project.clone(),
            aws_access_key_id: access_key,
            aws_secret_access_key: Some(secret_key),
            aws_compute_type: existing_builds.aws_compute_type,
        },
    )
    .await;

    info!(
        user_id = admin.id,
        account_id = %report.account_id,
        asg_name = %report.asg_name,
        "auto-provisioned AWS Cloud PaaS infrastructure"
    );

    render_cloud_page(
        &state,
        admin,
        Some(format!(
            "AWS is ready in {region} (Account {}). Builds, ECR, and auto-scaling Fleet are wired automatically.",
            report.account_id
        )),
        None,
        report.steps,
    )
    .await
    .map(IntoResponse::into_response)
}

#[derive(Deserialize)]
struct ScaleAwsAsgForm {
    desired: i32,
}

impl Validate for ScaleAwsAsgForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn scale_aws_asg(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<ScaleAwsAsgForm>,
) -> Result<impl IntoResponse> {
    let cfg = capabilities::load_db_config(state.db.as_ref())
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect AWS first.".into()))?;
    if !cfg.is_aws_connected() || cfg.aws_asg_name.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Connect AWS and run Auto-Setup before scaling.".into(),
        ));
    }
    let creds = AwsCredentials {
        region: cfg.aws_region.clone(),
        access_key_id: cfg.aws_access_key_id.clone(),
        secret_access_key: cfg.aws_secret_access_key.clone(),
    };
    let clamped = form.desired.clamp(0, cfg.aws_max_nodes.max(1));
    aws::set_asg_desired_capacity(&creds, &cfg.aws_asg_name, clamped).await?;

    if clamped == 0 {
        let updated = CloudProviderConfig {
            aws_min_nodes: 0,
            aws_auto_scale_enabled: false,
            ..cfg.clone()
        };
        let _ = capabilities::save_db_config(state.db.as_ref(), updated).await;
    } else if !cfg.aws_auto_scale_enabled {
        let updated = CloudProviderConfig {
            aws_auto_scale_enabled: true,
            ..cfg.clone()
        };
        let _ = capabilities::save_db_config(state.db.as_ref(), updated).await;
    }

    info!(
        user_id = admin.id,
        asg_name = %cfg.aws_asg_name,
        desired = clamped,
        "scaled AWS Auto Scaling Group from admin panel"
    );
    let dest = format!("/admin/cloud?scaled={clamped}");
    Ok(redirect!(dest.as_str(), &headers).into_response())
}

/// Pauses AWS EC2 compute: sets Auto Scaling Group `MinSize=0, DesiredCapacity=0`
/// so AWS immediately terminates all running EC2 instances ($0/hr EC2 cost) and
/// pauses background AWS auto-scaling while keeping AWS credentials connected
/// for 1-click resume AND keeping hosted projects active on any paired bare-metal
/// or Fleet servers.
async fn pause_aws_asg(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let cfg = capabilities::load_db_config(state.db.as_ref())
        .await?
        .ok_or_else(|| AppError::BadRequest("Connect AWS first.".into()))?;
    if !cfg.is_aws_connected() || cfg.aws_asg_name.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Connect AWS and run Auto-Setup before pausing.".into(),
        ));
    }
    let creds = AwsCredentials {
        region: cfg.aws_region.clone(),
        access_key_id: cfg.aws_access_key_id.clone(),
        secret_access_key: cfg.aws_secret_access_key.clone(),
    };
    aws::pause_asg(&creds, &cfg.aws_asg_name).await?;

    let updated = CloudProviderConfig {
        aws_min_nodes: 0,
        aws_auto_scale_enabled: false,
        ..cfg.clone()
    };
    capabilities::save_db_config(state.db.as_ref(), updated).await?;

    info!(
        user_id = admin.id,
        asg_name = %cfg.aws_asg_name,
        cloud_compute_enabled = cfg.cloud_compute_enabled,
        "paused AWS Auto Scaling Group (scaled to 0); preserved hosted Cloud Compute mode for bare-metal/Fleet"
    );
    Ok(redirect!("/admin/cloud?paused=1", &headers).into_response())
}

/// Disconnects AWS from Homebody: scales the AWS EC2 Auto Scaling Group down to
/// 0 (terminating running EC2 instances so hourly compute billing stops) and
/// clears stored AWS keys from Cloud Provider and Homebody Builds. Preserves
/// `cloud_compute_enabled` (switching the primary provider tag to `bare-metal`)
/// so hosted projects keep running on bare-metal / Hetzner / DigitalOcean Fleet
/// servers unless the admin explicitly switches to Relay Hub Only.
async fn disconnect_aws(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let mut teardown_status = "1";
    let existing_cfg = capabilities::load_db_config(state.db.as_ref())
        .await
        .ok()
        .flatten();
    if let Some(cfg) = existing_cfg.as_ref()
        && cfg.is_aws_connected()
        && !cfg.aws_asg_name.trim().is_empty()
    {
        let creds = AwsCredentials {
            region: cfg.aws_region.clone(),
            access_key_id: cfg.aws_access_key_id.clone(),
            secret_access_key: cfg.aws_secret_access_key.clone(),
        };
        match aws::pause_asg(&creds, &cfg.aws_asg_name).await {
            Ok(true) => teardown_status = "torn_down",
            Ok(false) => {}
            Err(err) => {
                warn!(
                    user_id = admin.id,
                    asg_name = %cfg.aws_asg_name,
                    error = %err,
                    "failed to scale AWS ASG to 0 during disconnect"
                );
                teardown_status = "warn";
            }
        }
    }

    aws::clear_ecr_token_cache();
    if let Some(cfg) = existing_cfg
        && cfg.cloud_compute_enabled
    {
        let bare_metal_cfg = CloudProviderConfig {
            cloud_compute_enabled: true,
            cloud_provider: "bare-metal".to_string(),
            aws_region: String::new(),
            aws_access_key_id: String::new(),
            aws_secret_access_key: String::new(),
            aws_asg_name: String::new(),
            aws_min_nodes: 0,
            aws_auto_scale_enabled: false,
            ..cfg
        };
        capabilities::save_db_config(state.db.as_ref(), bare_metal_cfg).await?;
    } else {
        capabilities::clear_db_config(state.db.as_ref()).await?;
        if let Ok(existing_enroll) =
            crate::domain::fleet::FleetEnrollmentConfig::load(state.db.as_ref()).await
            && existing_enroll.enabled
        {
            let _ = fleet::save_enrollment_settings(
                state.db.as_ref(),
                false,
                &existing_enroll.default_region,
                existing_enroll.max_nodes,
                existing_enroll.strict_isolation,
                false,
            )
            .await;
        }
    }

    if let Ok(existing_builds) = builds::load_config(state.db.as_ref()).await {
        let next_backend = if existing_builds.backend == BuildsBackend::AwsCodeBuild {
            BuildsBackend::GithubActions
        } else {
            existing_builds.backend
        };
        let next_prefix = if existing_builds
            .remote_registry_prefix
            .contains(".amazonaws.com")
        {
            String::new()
        } else {
            existing_builds.remote_registry_prefix
        };
        let _ = builds::save_config(
            state.db.as_ref(),
            UpdateBuildsConfig {
                backend: next_backend,
                auto_offload_small_host: existing_builds.auto_offload_small_host,
                remote_builder_endpoint: existing_builds.remote_builder_endpoint,
                remote_registry_prefix: next_prefix,
                registry_username: existing_builds.registry_username,
                registry_token: None,
                aws_region: String::new(),
                aws_codebuild_project: String::new(),
                aws_access_key_id: String::new(),
                aws_secret_access_key: None,
                aws_compute_type: String::new(),
            },
        )
        .await;
        let _ = sqlx::query!(
            "UPDATE homebody_builds_config SET aws_secret_access_key_encrypted = '' WHERE id = 1"
        )
        .execute(state.db.as_ref())
        .await;
    }

    info!(
        user_id = admin.id,
        teardown_status, "disconnected AWS and returned to Home Server mode"
    );
    let dest = format!("/admin/cloud?disconnected={teardown_status}");
    Ok(redirect!(dest.as_str(), &headers).into_response())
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
        true,
        true,
    )
    .await?;
    info!(user_id = admin.id, "fleet auto-enrollment token rotated");
    Ok(redirect!("/admin/cloud?enrollment=rotated", &headers).into_response())
}

#[derive(Deserialize)]
struct SaveBillingPricingForm {
    vcpu_dollars_per_hr: f64,
    memory_dollars_per_gib_hr: f64,
    disk_dollars_per_gib_hr: f64,
    egress_dollars_per_gib: f64,
    build_dollars_per_min: f64,
    free_trial_credit_dollars: i64,
    default_soft_limit_dollars: i64,
    default_hard_limit_dollars: i64,
    #[serde(default)]
    require_payment_method_for_cloud: Option<String>,
    max_cloud_services_free: i32,
    max_cloud_services_pro: i32,
    max_builds_per_hour_free: i32,
    max_builds_per_hour_pro: i32,
    #[serde(default)]
    stripe_meter_event_name: String,
}

impl Validate for SaveBillingPricingForm {
    fn validate(&self) -> Result<()> {
        Ok(())
    }
}

async fn save_billing_pricing(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<SaveBillingPricingForm>,
) -> Result<impl IntoResponse> {
    let to_micro = |dollars: f64| -> i64 {
        if !dollars.is_finite() || dollars < 0.0 {
            0
        } else {
            (dollars * 1_000_000.0).round() as i64
        }
    };
    let soft_cents = form.default_soft_limit_dollars.clamp(1, 100_000) * 100;
    let hard_cents = form
        .default_hard_limit_dollars
        .clamp(1, 100_000)
        .max(form.default_soft_limit_dollars.clamp(1, 100_000))
        * 100;
    let cfg = crate::domain::billing::BillingPricingConfig {
        vcpu_microdollars_per_hr: to_micro(form.vcpu_dollars_per_hr),
        memory_microdollars_per_gib_hr: to_micro(form.memory_dollars_per_gib_hr),
        disk_microdollars_per_gib_hr: to_micro(form.disk_dollars_per_gib_hr),
        egress_microdollars_per_gib: to_micro(form.egress_dollars_per_gib),
        build_microdollars_per_min: to_micro(form.build_dollars_per_min),
        free_trial_credit_cents: form.free_trial_credit_dollars.clamp(0, 10_000) * 100,
        default_soft_limit_cents: soft_cents,
        default_hard_limit_cents: hard_cents,
        require_payment_method_for_cloud: form.require_payment_method_for_cloud.is_some(),
        max_cloud_services_free: form.max_cloud_services_free.clamp(0, 500),
        max_cloud_services_pro: form.max_cloud_services_pro.clamp(1, 5000),
        max_builds_per_hour_free: form.max_builds_per_hour_free.clamp(1, 500),
        max_builds_per_hour_pro: form.max_builds_per_hour_pro.clamp(1, 5000),
        stripe_meter_event_name: form.stripe_meter_event_name.trim().to_string(),
    };
    cfg.save(state.db.as_ref()).await?;
    info!(
        user_id = admin.id,
        require_payment = cfg.require_payment_method_for_cloud,
        "updated cloud billing pricing and anti-abuse guardrails"
    );
    Ok(redirect!("/admin/cloud?pricing_saved=1", &headers).into_response())
}
