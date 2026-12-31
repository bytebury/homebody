use crate::domain::fleet::FleetNode;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::aws::{self, ALLOWED_EC2_INSTANCE_TYPES, AwsAsgStatus, AwsCredentials};
use crate::infra::builds::{self, BuildsBackend};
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
        .route("/admin/cloud/aws/refresh", post(refresh_aws_asg))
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
    refreshed: Option<String>,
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
                    "codebuild:UpdateProject",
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
                    "autoscaling:PutScalingPolicy",
                    "autoscaling:StartInstanceRefresh",
                    "autoscaling:TerminateInstanceInAutoScalingGroup"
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
    } else if query.refreshed.is_some() {
        Some(
            "Started rolling AWS EC2 refresh. AWS is replacing existing EC2 servers with fresh instances booted onto the latest Homebody agent image (~60-90s)."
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
    let fallback_server_url = resolve_server_url(state.db.as_ref()).await;
    let outcome = match state
        .cloud_use_cases
        .provision_aws
        .execute(
            &admin,
            crate::use_cases::cloud::provision_aws_stack_use_case::ProvisionAwsStackInput {
                aws_region: &form.aws_region,
                aws_access_key_id: &form.aws_access_key_id,
                aws_secret_access_key: &form.aws_secret_access_key,
                aws_instance_type: &form.aws_instance_type,
                aws_min_nodes: &form.aws_min_nodes,
                aws_max_nodes: &form.aws_max_nodes,
                public_server_url: &form.public_server_url,
            },
            &fallback_server_url,
        )
        .await
    {
        Ok(o) => o,
        Err(err) => {
            return Ok(
                render_cloud_page(&state, admin, None, Some(err.to_string()), Vec::new())
                    .await?
                    .into_response(),
            );
        }
    };

    render_cloud_page(
        &state,
        admin,
        Some(format!(
            "AWS is ready in {} (Account {}). Builds, ECR, and auto-scaling Fleet are wired automatically.",
            outcome.region, outcome.report.account_id
        )),
        None,
        outcome.report.steps,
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
    let clamped = state
        .cloud_use_cases
        .scale_aws
        .scale(&admin, form.desired)
        .await?;
    let dest = format!("/admin/cloud?scaled={clamped}");
    Ok(redirect!(dest.as_str(), &headers).into_response())
}

async fn pause_aws_asg(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.cloud_use_cases.scale_aws.pause(&admin).await?;
    Ok(redirect!("/admin/cloud?paused=1", &headers).into_response())
}

async fn refresh_aws_asg(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.cloud_use_cases.scale_aws.refresh(&admin).await?;
    Ok(redirect!("/admin/cloud?refreshed=1", &headers).into_response())
}

async fn disconnect_aws(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let teardown_status = state.cloud_use_cases.disconnect_aws.execute(&admin).await?;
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
    pro_monthly_credit_dollars: i64,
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
    state
        .cloud_use_cases
        .save_pricing
        .execute(
            &admin,
            crate::use_cases::cloud::save_billing_pricing_use_case::SaveBillingPricingInput {
                vcpu_dollars_per_hr: form.vcpu_dollars_per_hr,
                memory_dollars_per_gib_hr: form.memory_dollars_per_gib_hr,
                disk_dollars_per_gib_hr: form.disk_dollars_per_gib_hr,
                egress_dollars_per_gib: form.egress_dollars_per_gib,
                build_dollars_per_min: form.build_dollars_per_min,
                free_trial_credit_dollars: form.free_trial_credit_dollars,
                pro_monthly_credit_dollars: form.pro_monthly_credit_dollars,
                default_soft_limit_dollars: form.default_soft_limit_dollars,
                default_hard_limit_dollars: form.default_hard_limit_dollars,
                require_payment_method_for_cloud: form.require_payment_method_for_cloud.is_some(),
                max_cloud_services_free: form.max_cloud_services_free,
                max_cloud_services_pro: form.max_cloud_services_pro,
                max_builds_per_hour_free: form.max_builds_per_hour_free,
                max_builds_per_hour_pro: form.max_builds_per_hour_pro,
                stripe_meter_event_name: &form.stripe_meter_event_name,
            },
        )
        .await?;
    Ok(redirect!("/admin/cloud?pricing_saved=1", &headers).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_iam_policy_includes_instance_refresh_termination_and_codebuild_update() {
        let json_str = render_required_iam_policy("us-east-2");
        let parsed: serde_json::Value =
            serde_json::from_str(&json_str).expect("policy must be valid json");
        let statements = parsed["Statement"]
            .as_array()
            .expect("policy must contain Statement array");

        let find_actions = |sid: &str| -> Vec<String> {
            statements
                .iter()
                .find(|s| s["Sid"].as_str() == Some(sid))
                .expect("statement missing")["Action"]
                .as_array()
                .expect("Action must be array")
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        };

        let asg_actions = find_actions("HomebodyAutoScalingGroup");
        assert!(
            asg_actions
                .iter()
                .any(|a| a == "autoscaling:StartInstanceRefresh")
        );
        assert!(
            asg_actions
                .iter()
                .any(|a| a == "autoscaling:TerminateInstanceInAutoScalingGroup")
        );

        let cb_actions = find_actions("HomebodyCodeBuild");
        assert!(cb_actions.iter().any(|a| a == "codebuild:UpdateProject"));
    }
}
