use crate::domain::project_template::ProjectTemplate;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct ReviewTemplateUseCase {
    db: SharedDatabase,
}

impl ReviewTemplateUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn approve(&self, admin: &User, slug: &str) -> Result<ProjectTemplate> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let updated = ProjectTemplate::approve(self.db.as_ref(), slug, admin.id).await?;
        crate::infra::api::templates::invalidate_registry_cache();
        Ok(updated)
    }

    pub async fn reject(&self, admin: &User, slug: &str, reason: &str) -> Result<ProjectTemplate> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let updated = ProjectTemplate::reject(self.db.as_ref(), slug, reason).await?;
        crate::infra::api::templates::invalidate_registry_cache();
        Ok(updated)
    }
}
