use crate::domain::user::{Role, User, UserUpdate};
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct UpdateUserOutcome {
    pub existing: User,
    pub updated: User,
}

pub struct UpdateUserUseCase {
    db: SharedDatabase,
}

impl UpdateUserUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        admin: &User,
        target_user_id: PrimaryKey,
        update: &UserUpdate,
    ) -> Result<UpdateUserOutcome> {
        if admin.id == target_user_id && update.locked {
            return Err(AppError::BadRequest(
                "You cannot lock your own account.".into(),
            ));
        }

        let mut tx = self.db.begin().await?;
        let existing = User::find_by_id(&mut *tx, target_user_id).await?;
        admin.ensure_can_write(&existing)?;

        // Never allow demoting or locking the last active admin — recovery would
        // otherwise require direct SQL access.
        if existing.is_admin() && (!matches!(update.role, Role::Admin) || update.locked) {
            let active_admins: Vec<PrimaryKey> = sqlx::query_scalar(
                "SELECT id FROM users WHERE role = 'admin' AND locked = false FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await?;
            if active_admins.len() <= 1 && active_admins.contains(&existing.id) {
                return Err(AppError::BadRequest(
                    "Cannot demote or lock the last active admin.".into(),
                ));
            }
        }

        User::update_row(&mut *tx, existing.id, update).await?;
        if !existing.email.eq_ignore_ascii_case(update.email.as_str()) {
            crate::domain::team::Team::update_member_email_for_user(
                &mut *tx,
                existing.id,
                update.email.as_str(),
            )
            .await?;
        }
        let updated = User::find_by_id(&mut *tx, existing.id).await?;
        tx.commit().await?;

        Ok(UpdateUserOutcome { existing, updated })
    }
}
