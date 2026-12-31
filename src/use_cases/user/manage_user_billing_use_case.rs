use crate::domain::billing::{UserBillingAccount, stop_all_user_cloud_services};
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct ManageUserBillingUseCase {
    db: SharedDatabase,
}

impl ManageUserBillingUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn suspend_cloud(
        &self,
        admin: &User,
        target_user_id: PrimaryKey,
        reason: &str,
    ) -> Result<usize> {
        let db = self.db.as_ref();
        let target = User::find_by_id(db, target_user_id).await?;
        admin.ensure_can_write(&target)?;
        if target.is_admin() {
            return Err(AppError::Forbidden(
                "Admin accounts cannot be suspended via the Cloud Compute kill switch.".into(),
            ));
        }
        UserBillingAccount::set_suspended(db, target.id, true, reason).await?;
        let stopped = stop_all_user_cloud_services(db, target.id).await?;
        info!(
            admin_id = admin.id,
            target_user_id = target.id,
            stopped_services = stopped,
            "admin suspended tenant Cloud Compute workloads"
        );
        Ok(stopped)
    }

    pub async fn resume_cloud(&self, admin: &User, target_user_id: PrimaryKey) -> Result<()> {
        let db = self.db.as_ref();
        let target = User::find_by_id(db, target_user_id).await?;
        admin.ensure_can_write(&target)?;
        UserBillingAccount::set_suspended(db, target.id, false, "").await?;
        info!(
            admin_id = admin.id,
            target_user_id = target.id,
            "admin resumed tenant Cloud Compute access"
        );
        Ok(())
    }

    pub async fn adjust_credits(
        &self,
        admin: &User,
        target_user_id: PrimaryKey,
        delta_dollars: i64,
        reason: &str,
    ) -> Result<()> {
        if delta_dollars == 0 {
            return Err(AppError::BadRequest(
                "Enter a non-zero dollar amount to adjust credits.".into(),
            ));
        }
        let db = self.db.as_ref();
        let target = User::find_by_id(db, target_user_id).await?;
        admin.ensure_can_write(&target)?;
        let delta_cents = delta_dollars.clamp(-10_000, 10_000) * 100;
        let desc = if reason.trim().is_empty() {
            format!("Admin credit adjustment by user #{}", admin.id)
        } else {
            reason.trim().chars().take(180).collect()
        };
        UserBillingAccount::adjust_credits(db, target.id, delta_cents, &desc).await?;
        info!(
            admin_id = admin.id,
            target_user_id = target.id,
            delta_cents,
            "admin adjusted tenant Cloud Compute credits"
        );
        Ok(())
    }
}
