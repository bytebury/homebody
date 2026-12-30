use crate::domain::project_template::ProjectTemplate;
use crate::domain::user::User;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct SubmitTemplateUseCase {
    db: SharedDatabase,
}

impl SubmitTemplateUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(&self, user: &User, manifest_toml: &str) -> Result<ProjectTemplate> {
        if !connect::is_relay_enabled() {
            crate::infra::api::ensure_local_host_admin(user)?;
        }
        let auto_approve = !connect::is_relay_enabled() || user.is_admin();
        let template =
            ProjectTemplate::submit(self.db.as_ref(), manifest_toml, user.id, auto_approve).await?;
        crate::infra::api::templates::invalidate_registry_cache();
        Ok(template)
    }
}
