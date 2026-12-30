use crate::domain::project_template::ProjectTemplate;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct DeleteTemplateUseCase {
    db: SharedDatabase,
}

impl DeleteTemplateUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(&self, user: &User, slug: &str) -> Result<()> {
        let allowed = crate::infra::api::ensure_cloud_hub_admin(user).is_ok()
            || crate::infra::api::ensure_local_host_admin(user).is_ok();
        if !allowed {
            return Err(AppError::Forbidden(
                "Only administrators can delete templates.".into(),
            ));
        }
        ProjectTemplate::delete(self.db.as_ref(), slug).await?;
        crate::infra::api::templates::invalidate_registry_cache();
        Ok(())
    }
}
