use crate::domain::plugin::Plugin;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::infra::db::SharedDatabase;
use crate::infra::plugins::audit::PluginAuditReport;
use crate::prelude::*;

pub struct PendingPluginAudit {
    pub plugin: Plugin,
    pub audit: PluginAuditReport,
}

pub struct ListPluginsResult {
    pub plugins: Vec<Plugin>,
    pub pending_plugins: Vec<PendingPluginAudit>,
    pub active_category: String,
    pub search_query: String,
}

pub struct ListPluginsUseCase {
    db: SharedDatabase,
}

impl ListPluginsUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        user: Option<&User>,
        category: Option<&str>,
        search: Option<&str>,
        include_disabled: bool,
        include_pending: bool,
    ) -> Result<ListPluginsResult> {
        let is_hub_admin = include_pending
            && user.is_some_and(|u| crate::infra::api::ensure_cloud_hub_admin(u).is_ok());

        let all_plugins = Plugin::list_all(self.db.as_ref()).await?;
        let mut plugins = Vec::new();
        let mut pending_raw = Vec::new();

        for plugin in all_plugins {
            if plugin.is_approved() {
                if include_disabled || plugin.enabled {
                    plugins.push(plugin);
                }
            } else if is_hub_admin && plugin.is_pending() {
                pending_raw.push(plugin);
            }
        }
        pending_raw.sort_by_key(|p| (p.created_at, p.id));
        let pending_plugins = pending_raw
            .into_iter()
            .map(|plugin| {
                let audit = plugin.audit_report();
                PendingPluginAudit { plugin, audit }
            })
            .collect();

        let active_category = category.unwrap_or_default().trim().to_ascii_lowercase();
        if let Ok(cat) = PluginCategory::parse(&active_category) {
            plugins.retain(|p| p.category == cat);
        }

        let search_query = search.unwrap_or_default().trim().to_string();
        if !search_query.is_empty() {
            let terms: Vec<String> = search_query
                .to_ascii_lowercase()
                .split_whitespace()
                .map(str::to_string)
                .collect();
            plugins.retain(|p| {
                let haystack = format!(
                    "{} {} {} {} {}",
                    p.name,
                    p.slug,
                    p.category.as_str(),
                    p.runtime_image(),
                    p.description
                )
                .to_ascii_lowercase();
                terms.iter().all(|t| haystack.contains(t))
            });
        }

        Ok(ListPluginsResult {
            plugins,
            pending_plugins,
            active_category,
            search_query,
        })
    }
}
