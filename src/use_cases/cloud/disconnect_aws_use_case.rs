use crate::domain::user::User;
use crate::infra::aws::{self, AwsCredentials};
use crate::infra::builds::{self, BuildsBackend, UpdateBuildsConfig};
use crate::infra::capabilities;
use crate::infra::db::SharedDatabase;
use crate::infra::fleet;
use crate::prelude::*;

pub struct DisconnectAwsUseCase {
    db: SharedDatabase,
}

impl DisconnectAwsUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    /// Scales any connected AWS ASG down to 0, wipes stored AWS credentials
    /// from both `cloud_provider_config` and `homebody_builds_config`, and
    /// returns the teardown status tag (`"ok"`, `"torn_down"`, or `"warn"`).
    pub async fn execute(&self, admin: &User) -> Result<&'static str> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let db = self.db.as_ref();
        let mut teardown_status = "ok";

        let existing_cfg = capabilities::load_db_config(db).await.ok().flatten();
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
            capabilities::clear_aws_credentials(db).await?;
        } else {
            capabilities::clear_db_config(db).await?;
            if let Ok(existing_enroll) = crate::domain::fleet::FleetEnrollmentConfig::load(db).await
                && existing_enroll.enabled
            {
                let _ = fleet::save_enrollment_settings(
                    db,
                    false,
                    &existing_enroll.default_region,
                    existing_enroll.max_nodes,
                    existing_enroll.strict_isolation,
                    false,
                )
                .await;
            }
        }

        if let Ok(existing_builds) = builds::load_config(db).await {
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
            builds::save_config(
                db,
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
            .await?;
            sqlx::query!(
                "UPDATE homebody_builds_config SET aws_secret_access_key_encrypted = '' WHERE id = 1"
            )
            .execute(db)
            .await?;
        }

        info!(
            user_id = admin.id,
            teardown_status, "disconnected AWS and cleared stored AWS credentials"
        );
        Ok(teardown_status)
    }
}
