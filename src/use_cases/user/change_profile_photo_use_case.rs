use crate::domain::avatar;
use crate::domain::feature_toggle::{Feature, FeatureToggle};
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;

/// Uploads or removes an email account's own profile photo, while the
/// "Profile photo uploads" toggle is on. Google accounts always show their
/// Google photo, so they are refused.
pub struct ChangeProfilePhotoUseCase {
    db: SharedDatabase,
    images: Images,
}

impl ChangeProfilePhotoUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// `Some(bytes)` uploads a new photo, `None` resets to a Homebody pixel avatar.
    /// The photo it replaces is deleted once the account no longer shows it,
    /// and a new upload is deleted again if the account can't be updated.
    pub async fn execute(&self, user: &User, photo: Option<Vec<u8>>) -> Result<()> {
        if !user.signs_in_with_email() {
            let provider = match user.auth_provider {
                crate::domain::user::AuthProvider::Github => "GitHub",
                _ => "Google",
            };
            return Err(AppError::Forbidden(format!(
                "Your photo comes from your {provider} account."
            )));
        }
        if !FeatureToggle::is_on(self.db.as_ref(), Feature::ProfilePhotoUploads).await? {
            return Err(AppError::Forbidden(
                "Photo uploads are switched off.".into(),
            ));
        }

        let new_photo = match photo {
            Some(bytes) => Some(self.images.upload_avatar(bytes, user.id).await?),
            None => None,
        };
        let image_url = match &new_photo {
            Some(id) => avatar::uploaded_url(id),
            None => avatar::random(),
        };
        let previous_url = match User::set_image_url(self.db.as_ref(), user.id, &image_url).await {
            Ok(previous) => previous,
            Err(error) => {
                if let Some(id) = &new_photo {
                    self.images.delete_or_log(id).await;
                }
                return Err(error);
            }
        };
        if let Some(old) = avatar::uploaded_id(&previous_url)
            && Some(old) != new_photo.as_deref()
        {
            self.images.delete_or_log(old).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::domain::user::{AuthProvider, CreateUser, Role};
    use crate::domain::value_objects::admin_emails::AdminEmails;
    use crate::test_support::{FakeBytebury, insert_user};
    use crate::use_cases::user::register_user_use_case::RegisterUserUseCase;
    use sqlx::PgPool;
    use std::sync::Arc;

    async fn switch(db: &PgPool, on: bool) {
        sqlx::query("UPDATE feature_toggles SET enabled = $1 WHERE key = $2")
            .bind(on)
            .bind(Feature::ProfilePhotoUploads.key())
            .execute(db)
            .await
            .unwrap();
    }

    fn use_case(db: &PgPool) -> ChangeProfilePhotoUseCase {
        ChangeProfilePhotoUseCase::new(Arc::new(db.clone()), FakeBytebury::get().images(db))
    }

    async fn reload(db: &PgPool, user: &User) -> User {
        User::find_by_id(db, user.id).await.unwrap()
    }

    #[sqlx::test]
    async fn an_email_account_uploads_replaces_and_removes_its_photo(db: PgPool) {
        let bytebury = FakeBytebury::get();
        switch(&db, true).await;
        let user = insert_user(&db, "a@example.com", Role::Free, "10.0.0.1").await;
        let first = b"image for photo (first)".to_vec();
        let second = b"image for photo (second)".to_vec();

        use_case(&db)
            .execute(&user, Some(first.clone()))
            .await
            .unwrap();
        let user = reload(&db, &user).await;
        let first_id = user.uploaded_photo_id().unwrap().to_string();

        // A new photo replaces the old one, which is deleted.
        use_case(&db)
            .execute(&user, Some(second.clone()))
            .await
            .unwrap();
        let user = reload(&db, &user).await;
        assert_ne!(user.uploaded_photo_id(), Some(first_id.as_str()));
        assert_eq!(bytebury.deleted(&first), vec![first_id]);

        // Removing it resets back to a Homebody pixel avatar and deletes it.
        let second_id = user.uploaded_photo_id().unwrap().to_string();
        use_case(&db).execute(&user, None).await.unwrap();
        let user = reload(&db, &user).await;
        assert!(user.image_url.starts_with("/assets/images/avatars/"));
        assert_eq!(bytebury.deleted(&second), vec![second_id]);
    }

    #[sqlx::test]
    async fn google_accounts_and_a_switched_off_toggle_are_refused(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let bytes = b"image for photo refused".to_vec();
        let user = insert_user(&db, "a@example.com", Role::Free, "10.0.0.1").await;
        let refused = |r: Result<()>| matches!(r, Err(AppError::Forbidden(_)));

        // Ships off.
        assert!(refused(
            use_case(&db).execute(&user, Some(bytes.clone())).await
        ));

        switch(&db, true).await;
        let google = User {
            auth_provider: AuthProvider::Google,
            ..user.clone()
        };
        assert!(refused(
            use_case(&db).execute(&google, Some(bytes.clone())).await
        ));
        assert!(refused(use_case(&db).execute(&google, None).await));
        assert!(bytebury.requests_for(&bytes).is_empty());
        assert_eq!(reload(&db, &user).await.image_url, user.image_url);
    }

    #[sqlx::test]
    async fn signing_in_with_google_replaces_and_deletes_an_uploaded_photo(db: PgPool) {
        let bytebury = FakeBytebury::get();
        switch(&db, true).await;
        let bytes = b"image for photo replaced by google".to_vec();
        let user = insert_user(&db, "a@example.com", Role::Free, "10.0.0.1").await;
        use_case(&db)
            .execute(&user, Some(bytes.clone()))
            .await
            .unwrap();
        let user = reload(&db, &user).await;
        let id = user.uploaded_photo_id().unwrap().to_string();

        let register = RegisterUserUseCase::new(
            Arc::new(db.clone()),
            Arc::new(AdminEmails::parse("boss@example.com").unwrap()),
            bytebury.images(&db),
        );
        let mut google = CreateUser {
            auth_provider: AuthProvider::Google,
            verified: true,
            image_url: "https://lh3.googleusercontent.com/a/photo".to_string(),
            ..CreateUser::from_existing(&user, "10.0.0.1".to_string())
        };
        register.sign_in(Some(user), &mut google).await.unwrap();

        let user = User::find_by_email(&db, "a@example.com").await.unwrap();
        assert_eq!(user.image_url, "https://lh3.googleusercontent.com/a/photo");
        assert_eq!(bytebury.deleted(&bytes), vec![id]);
    }
}
