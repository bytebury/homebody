use crate::domain::plugin::Plugin;
use crate::domain::project_template::{
    ProjectTemplate, TEMPLATE_CATEGORIES, normalize_template_category,
};
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;
use std::collections::HashSet;

pub struct PendingTemplateAudit {
    pub template: ProjectTemplate,
    pub warnings: Vec<String>,
}

pub struct ListTemplatesResult {
    pub templates: Vec<ProjectTemplate>,
    pub pending_templates: Vec<PendingTemplateAudit>,
    pub active_category: String,
    pub search_query: String,
}

pub fn is_template_visible_to_user(template: &ProjectTemplate, user: Option<&User>) -> bool {
    let is_private_local =
        !crate::infra::connect::is_relay_enabled() && template.submitted_by_user_id.is_some();
    if template.is_approved() && template.enabled && !is_private_local {
        return true;
    }
    let Some(u) = user else {
        return false;
    };
    crate::infra::api::ensure_cloud_hub_admin(u).is_ok()
        || crate::infra::api::ensure_local_host_admin(u).is_ok()
        || template.submitted_by_user_id == Some(u.id)
}

pub struct ListTemplatesUseCase {
    db: SharedDatabase,
}

impl ListTemplatesUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        user: Option<&User>,
        category: Option<&str>,
        search: Option<&str>,
        include_pending: bool,
    ) -> Result<ListTemplatesResult> {
        let is_hub_admin = include_pending
            && user.is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());

        let (approved_res, pending_res) =
            tokio::join!(ProjectTemplate::list_approved(self.db.as_ref()), async {
                if is_hub_admin {
                    ProjectTemplate::list_pending(self.db.as_ref()).await
                } else {
                    Ok(Vec::new())
                }
            },);
        let mut templates = approved_res?;
        templates.retain(|t| is_template_visible_to_user(t, user));
        let pending_raw = pending_res?;

        let pending_templates = if !pending_raw.is_empty() {
            let known_plugins: HashSet<String> = Plugin::list_enabled(self.db.as_ref())
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.is_approved())
                .map(|p| p.slug.to_string())
                .collect();
            pending_raw
                .into_iter()
                .map(|template| {
                    let warnings = template
                        .parsed_manifest()
                        .map(|m| m.audit_warnings(&known_plugins))
                        .unwrap_or_else(|e| vec![e.to_string()]);
                    PendingTemplateAudit { template, warnings }
                })
                .collect()
        } else {
            Vec::new()
        };

        let active_category = category.unwrap_or_default().trim().to_ascii_lowercase();
        if !active_category.is_empty() {
            let normalized = normalize_template_category(&active_category);
            if TEMPLATE_CATEGORIES
                .iter()
                .any(|(slug, _)| *slug == normalized)
            {
                templates.retain(|t| normalize_template_category(&t.category) == normalized);
            }
        }

        let search_query = search.unwrap_or_default().trim().to_string();
        if !search_query.is_empty() {
            let terms: Vec<String> = search_query
                .to_ascii_lowercase()
                .split_whitespace()
                .map(str::to_string)
                .collect();
            templates.retain(|t| {
                let haystack = format!(
                    "{} {} {} {} {}",
                    t.name, t.slug, t.category, t.author, t.description
                )
                .to_ascii_lowercase();
                terms.iter().all(|term| haystack.contains(term))
            });
        }

        Ok(ListTemplatesResult {
            templates,
            pending_templates,
            active_category,
            search_query,
        })
    }
}
