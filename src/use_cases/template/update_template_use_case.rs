use crate::domain::project_template::ProjectTemplate;
use crate::domain::user::User;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub fn ensure_can_edit_template(user: &User, template: &ProjectTemplate) -> Result<()> {
    if template.is_official() {
        return Err(AppError::BadRequest(
            "Official built-in templates cannot be edited directly.".into(),
        ));
    }
    let is_hub_admin = crate::infra::api::ensure_cloud_hub_admin(user).is_ok();
    let is_local_admin = crate::infra::api::ensure_local_host_admin(user).is_ok();
    let is_owner = template.submitted_by_user_id == Some(user.id);
    if !(is_hub_admin || is_local_admin || is_owner) {
        return Err(AppError::Forbidden(
            "Only the template author or an administrator can edit this template.".into(),
        ));
    }
    Ok(())
}

pub struct UpdateTemplateUseCase {
    db: SharedDatabase,
}

impl UpdateTemplateUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        user: &User,
        slug: &str,
        manifest_toml: &str,
    ) -> Result<ProjectTemplate> {
        let existing = ProjectTemplate::find_by_slug(self.db.as_ref(), slug).await?;
        ensure_can_edit_template(user, &existing)?;
        // On homebody.cloud, non-admin edits re-enter the approval queue so an
        // author cannot bypass moderation after initial approval.
        let reset_approval =
            connect::is_relay_enabled() && crate::infra::api::ensure_cloud_hub_admin(user).is_err();
        let updated =
            ProjectTemplate::update(self.db.as_ref(), slug, manifest_toml, reset_approval).await?;
        crate::infra::api::templates::invalidate_registry_cache();
        Ok(updated)
    }
}
