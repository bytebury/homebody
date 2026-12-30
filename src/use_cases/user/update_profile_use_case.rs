use crate::domain::avatar;
use crate::domain::user::{NameUpdate, User};
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;

pub struct UpdateProfileUseCase {
    db: SharedDatabase,
    images: Images,
}

impl UpdateProfileUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    pub async fn choose_pixel_avatar(&self, user: &User, slug: &str) -> Result<()> {
        if !connect::is_relay_enabled() || !user.signs_in_with_email() {
            return Err(AppError::Forbidden(
                "Profile avatars are managed through your homebody.cloud / Google account.".into(),
            ));
        }
        let url = avatar::preset_url(slug)
            .ok_or_else(|| AppError::BadRequest("Unknown pixel avatar.".into()))?;
        let previous_url = User::set_image_url(self.db.as_ref(), user.id, &url).await?;
        if let Some(old) = avatar::uploaded_id(&previous_url) {
            self.images.delete_or_log(old).await;
        }
        Ok(())
    }

    pub async fn update_name(&self, user: &User, update: &NameUpdate) -> Result<()> {
        if !connect::is_relay_enabled() || !user.signs_in_with_email() {
            return Err(AppError::Forbidden(
                "Profile names are managed through your homebody.cloud / Google account.".into(),
            ));
        }
        User::update_name(self.db.as_ref(), user.id, update).await
    }
}
