use crate::domain::avatar;
use crate::domain::release_note::ReleaseNote;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;
use crate::use_cases::payments::PaymentsUseCases;

pub struct DeleteUserUseCase {
    db: SharedDatabase,
    images: Images,
}

impl DeleteUserUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    pub async fn execute(
        &self,
        admin: &User,
        target_user_id: PrimaryKey,
        payments: Option<&PaymentsUseCases>,
    ) -> Result<bool> {
        // Stop any running Cloud Compute / Fleet workloads owned by this user
        // before cascading DB deletion so containers never become orphans.
        if let Ok(existing) = User::find_by_id(self.db.as_ref(), target_user_id).await
            && !existing.is_admin()
            && admin.ensure_can_write(&existing).is_ok()
            && let Err(err) =
                crate::domain::billing::stop_all_user_cloud_services(self.db.as_ref(), existing.id)
                    .await
        {
            warn!(
                user_id = existing.id,
                %err,
                "failed stopping user's active workloads before deletion"
            );
        }

        // Lock the user row inside a transaction so a concurrent admin promotion,
        // avatar upload, or duplicate delete cannot race with deletion.
        let mut tx = self.db.begin().await?;
        let locked_row: Option<(String, String)> =
            sqlx::query_as("SELECT role, image_url FROM users WHERE id = $1 FOR UPDATE")
                .bind(target_user_id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((role, encrypted_image_url)) = locked_row else {
            return Ok(false);
        };
        if role == "admin" {
            return Err(AppError::Forbidden("Admins cannot be deleted.".into()));
        }

        let user = User::find_by_id(&mut *tx, target_user_id).await?;
        admin.ensure_can_write(&user)?;

        let mut image_ids = ReleaseNote::image_ids_by_user(&mut *tx, user.id).await?;
        let decrypted_image_url = crate::infra::encryption::decrypt(&encrypted_image_url)?;
        image_ids.extend(avatar::uploaded_id(&decrypted_image_url).map(str::to_string));

        let deleted = sqlx::query("DELETE FROM users WHERE id = $1 AND role <> 'admin'")
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(AppError::Forbidden("Admins cannot be deleted.".into()));
        }
        tx.commit().await?;

        crate::infra::webhooks::user_deleted(&user);
        for id in &image_ids {
            self.images.delete_or_log(id).await;
        }
        if let (Some(customer_id), Some(payments)) = (&user.stripe_customer_id, payments)
            && let Err(error) = payments.delete_customer.execute(customer_id).await
        {
            error!(
                %error,
                user_id = user.id,
                customer = customer_id.as_str(),
                "could not delete a deleted user's Stripe customer"
            );
        }
        Ok(true)
    }
}
