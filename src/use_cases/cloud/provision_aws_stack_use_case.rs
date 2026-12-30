use crate::domain::user::User;
use crate::infra::aws::{self, AwsCredentials, ProvisionAwsInput, ProvisionAwsReport};
use crate::infra::builds::{self, BuildsBackend, UpdateBuildsConfig};
use crate::infra::capabilities::{self, CloudProviderConfig};
use crate::infra::db::SharedDatabase;
use crate::infra::fleet;
use crate::prelude::*;

pub struct ProvisionAwsStackInput<'a> {
    pub aws_region: &'a str,
    pub aws_access_key_id: &'a str,
    pub aws_secret_access_key: &'a str,
    pub aws_instance_type: &'a str,
    pub aws_min_nodes: &'a str,
    pub aws_max_nodes: &'a str,
    pub public_server_url: &'a str,
}

pub struct ProvisionAwsStackOutcome {
    pub region: String,
    pub report: ProvisionAwsReport,
}

pub struct ProvisionAwsStackUseCase {
    db: SharedDatabase,
}

impl ProvisionAwsStackUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        admin: &User,
        input: ProvisionAwsStackInput<'_>,
        fallback_server_url: &str,
    ) -> Result<ProvisionAwsStackOutcome> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;

        let db = self.db.as_ref();
        let existing_cloud = capabilities::load_db_config(db)
            .await?
            .unwrap_or_else(|| CloudProviderConfig::from_capabilities(&capabilities::current()));
        let existing_builds = builds::load_config(db).await.unwrap_or_default();

        let region = if input.aws_region.trim().is_empty() {
            if !existing_cloud.aws_region.is_empty() {
                existing_cloud.aws_region.clone()
            } else if !existing_builds.aws_region.is_empty() {
                existing_builds.aws_region.clone()
            } else {
                "us-east-2".to_string()
            }
        } else {
            input.aws_region.trim().to_ascii_lowercase()
        };
        aws::validate_aws_region(&region)?;

        let access_key = if input.aws_access_key_id.trim().is_empty() {
            if !existing_cloud.aws_access_key_id.is_empty() {
                existing_cloud.aws_access_key_id.clone()
            } else {
                existing_builds.aws_access_key_id.clone()
            }
        } else {
            input.aws_access_key_id.trim().to_string()
        };
        let secret_key = if input.aws_secret_access_key.trim().is_empty() {
            if !existing_cloud.aws_secret_access_key.is_empty() {
                existing_cloud.aws_secret_access_key.clone()
            } else {
                existing_builds.aws_secret_access_key.clone()
            }
        } else {
            input.aws_secret_access_key.trim().to_string()
        };
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(AppError::BadRequest(
                "Enter your AWS Access Key ID and Secret Access Key first.".to_string(),
            ));
        }

        let min_nodes = input
            .aws_min_nodes
            .trim()
            .parse::<i32>()
            .unwrap_or(existing_cloud.aws_min_nodes)
            .clamp(0, 32);
        let max_nodes = input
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
        let instance_type = if input.aws_instance_type.trim().is_empty() {
            existing_cloud.aws_instance_type.clone()
        } else {
            aws::validate_ec2_instance_type(input.aws_instance_type)?
        };
        let server_url = if input.public_server_url.trim().is_empty() {
            fallback_server_url.trim().trim_end_matches('/').to_string()
        } else {
            input
                .public_server_url
                .trim()
                .trim_end_matches('/')
                .to_string()
        };

        let region_tag = crate::domain::fleet::infer_homebody_region(&region, "", "us-east");
        fleet::save_enrollment_settings(db, true, &region_tag, max_nodes, true, false).await?;
        let enrollment = fleet::load_enrollment_view(db).await;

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

        // Provision & verify AWS credentials BEFORE committing credentials or
        // flipping `cloud_provider` in Postgres so failed setups never leave
        // broken keys or half-configured state behind.
        let report = aws::provision_aws_infrastructure(&ProvisionAwsInput {
            creds: AwsCredentials {
                region: region.clone(),
                access_key_id: access_key.clone(),
                secret_access_key: secret_key.clone(),
            },
            server_url: server_url.clone(),
            enroll_token: enrollment.token,
            region_tag,
            ecr_repo_name,
            codebuild_project_name: cb_project_name,
            asg_name: asg_name.clone(),
            instance_type: instance_type.clone(),
            min_nodes,
            max_nodes,
            strict_isolation: true,
        })
        .await?;

        let active_cloud = CloudProviderConfig {
            cloud_compute_enabled: true,
            cloud_provider: "aws".to_string(),
            strict_isolation: true,
            require_strict_compute_nodes: true,
            aws_region: region.clone(),
            aws_access_key_id: access_key.clone(),
            aws_secret_access_key: secret_key.clone(),
            aws_asg_name: asg_name,
            aws_instance_type: instance_type,
            aws_min_nodes: min_nodes,
            aws_max_nodes: max_nodes,
            aws_auto_scale_enabled: true,
            public_server_url: server_url,
            ..existing_cloud
        };
        capabilities::save_db_config(db, active_cloud).await?;

        builds::save_config(
            db,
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
        .await?;

        info!(
            user_id = admin.id,
            account_id = %report.account_id,
            asg_name = %report.asg_name,
            "auto-provisioned AWS Cloud PaaS infrastructure"
        );
        Ok(ProvisionAwsStackOutcome { region, report })
    }
}
