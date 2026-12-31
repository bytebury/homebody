use crate::domain::user::User;
use crate::infra::aws::{self, AwsCredentials};
use crate::infra::capabilities::{self, CloudProviderConfig};
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct ScaleAwsAsgUseCase {
    db: SharedDatabase,
}

impl ScaleAwsAsgUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn scale(&self, admin: &User, desired: i32) -> Result<i32> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let db = self.db.as_ref();
        let cfg = capabilities::load_db_config(db)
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
        let clamped = desired.clamp(0, cfg.aws_max_nodes.max(1));
        aws::set_asg_desired_capacity(&creds, &cfg.aws_asg_name, clamped).await?;

        if clamped == 0 {
            let updated = CloudProviderConfig {
                aws_min_nodes: 0,
                aws_auto_scale_enabled: false,
                ..cfg.clone()
            };
            capabilities::save_db_config(db, updated).await?;
        } else if !cfg.aws_auto_scale_enabled {
            let updated = CloudProviderConfig {
                aws_auto_scale_enabled: true,
                ..cfg.clone()
            };
            capabilities::save_db_config(db, updated).await?;
        }

        info!(
            user_id = admin.id,
            asg_name = %cfg.aws_asg_name,
            desired = clamped,
            "scaled AWS Auto Scaling Group from admin panel"
        );
        Ok(clamped)
    }

    pub async fn pause(&self, admin: &User) -> Result<()> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let db = self.db.as_ref();
        let cfg = capabilities::load_db_config(db)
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
        capabilities::save_db_config(db, updated).await?;

        info!(
            user_id = admin.id,
            asg_name = %cfg.aws_asg_name,
            cloud_compute_enabled = cfg.cloud_compute_enabled,
            "paused AWS Auto Scaling Group (scaled to 0); preserved hosted Cloud Compute mode for bare-metal/Fleet"
        );
        Ok(())
    }

    pub async fn refresh(&self, admin: &User) -> Result<()> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let db = self.db.as_ref();
        let cfg = capabilities::load_db_config(db)
            .await?
            .ok_or_else(|| AppError::BadRequest("Connect AWS first.".into()))?;
        if !cfg.is_aws_connected() || cfg.aws_asg_name.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Connect AWS and run Auto-Setup before refreshing nodes.".into(),
            ));
        }
        let creds = AwsCredentials {
            region: cfg.aws_region.clone(),
            access_key_id: cfg.aws_access_key_id.clone(),
            secret_access_key: cfg.aws_secret_access_key.clone(),
        };
        aws::start_asg_instance_refresh(&creds, &cfg.aws_asg_name).await?;
        info!(
            user_id = admin.id,
            asg_name = %cfg.aws_asg_name,
            "started AWS Auto Scaling Group instance refresh from admin panel"
        );
        Ok(())
    }
}
