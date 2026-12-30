//! Official and community-driven Project Templates (`homebody-template.toml`).
//!
//! Templates describe reusable multi-service blueprints (databases, caches,
//! native monitors like `status-page` and `telemetry`, encrypted backups,
//! custom plugins, Docker images, or public Git starter repos). Community
//! submissions go through duplicate checks, strict manifest/SSRF validation,
//! and the Admin Approval Bucket on `homebody.cloud` (mirroring the Plugin Hub).

use crate::domain::plugin::Plugin;
use crate::domain::project::normalize_logo;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::ServiceSourceKind;
use crate::domain::value_objects::slug::Slug;
use crate::infra::plugins::hooks;
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

pub const MAX_TEMPLATE_SERVICES: usize = 15;
pub const MAX_TEMPLATE_TOML_BYTES: usize = 64 * 1024;
pub const MAX_TEMPLATE_ENV_VARS: usize = 50;
pub const MAX_TEMPLATE_ENV_VALUE_LEN: usize = 1024;
pub const MAX_TEMPLATE_START_COMMAND_LEN: usize = 512;
pub const MAX_PENDING_TEMPLATES_PER_USER: i64 = 10;

/// Non-secret environment variable keys whose literal values may be preserved
/// when exporting an environment into a shareable template. All other literal
/// values are blanked automatically to prevent leaking credentials.
const SAFE_EXPORT_ENV_KEYS: &[&str] = &[
    "PORT",
    "HOST",
    "BIND_ADDR",
    "NODE_ENV",
    "APP_ENV",
    "RAILS_ENV",
    "MIX_ENV",
    "GIN_MODE",
    "RUST_LOG",
    "LOG_LEVEL",
    "TZ",
    "LANG",
    "PYTHONUNBUFFERED",
];

pub const TEMPLATE_CATEGORIES: &[(&str, &str)] = &[
    ("fullstack", "Fullstack"),
    ("api", "API & Data"),
    ("storage", "Storage"),
    ("observability", "Observability"),
    ("networking", "Networking"),
    ("custom", "Community"),
];

pub fn normalize_template_category(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fullstack" | "web" | "app" => "fullstack",
        "api" | "backend" | "data" | "database" => "api",
        "storage" | "backups" | "s3" => "storage",
        "observability" | "monitoring" | "status" => "observability",
        "networking" | "mesh" | "proxy" => "networking",
        _ => "custom",
    }
}

pub fn template_category_label(cat: &str) -> &'static str {
    TEMPLATE_CATEGORIES
        .iter()
        .find(|(k, _)| *k == cat)
        .map(|(_, label)| *label)
        .unwrap_or("Community")
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TemplateManifest {
    pub template: TemplateMetadata,
    #[serde(default)]
    pub services: Vec<TemplateServiceSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TemplateMetadata {
    pub slug: String,
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_logo")]
    pub logo: String,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

fn default_author() -> String {
    "community".to_string()
}

fn default_category() -> String {
    "fullstack".to_string()
}

fn default_logo() -> String {
    "rocket".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TemplateServiceSpec {
    pub name: String,
    #[serde(default)]
    pub plugin: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub git_repo: String,
    #[serde(default = "default_branch")]
    pub git_branch: String,
    #[serde(default)]
    pub start_command: String,
    #[serde(default = "default_port")]
    pub internal_port: i32,
    #[serde(default)]
    pub serverless: bool,
    #[serde(default)]
    pub build_only: bool,
    #[serde(default)]
    pub attach_to: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub config: BTreeMap<String, String>,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_port() -> i32 {
    8080
}

impl TemplateServiceSpec {
    pub fn kind_label(&self) -> &'static str {
        if !self.plugin.trim().is_empty() {
            "Plugin"
        } else if !self.git_repo.trim().is_empty() {
            "Git Repo"
        } else {
            "Docker Image"
        }
    }

    pub fn source_summary(&self) -> String {
        if !self.plugin.trim().is_empty() {
            format!("plugin:{}", self.plugin.trim())
        } else if !self.git_repo.trim().is_empty() {
            format!("{}@{}", self.git_repo.trim(), self.git_branch.trim())
        } else {
            self.image.trim().to_string()
        }
    }
}

impl TemplateManifest {
    pub fn parse(raw_toml: &str) -> Result<Self> {
        if raw_toml.len() > MAX_TEMPLATE_TOML_BYTES {
            return Err(AppError::BadRequest(format!(
                "Template manifest is too large (max {} KiB).",
                MAX_TEMPLATE_TOML_BYTES / 1024
            )));
        }
        let mut manifest: Self = toml::from_str(raw_toml)
            .map_err(|e| AppError::BadRequest(format!("Invalid template manifest TOML: {e}")))?;
        manifest.validate_and_normalize()?;
        Ok(manifest)
    }

    pub fn validate_and_normalize(&mut self) -> Result<()> {
        let slug = Slug::parse(&self.template.slug)?;
        self.template.slug = slug.to_string();

        self.template.name = self.template.name.trim().to_string();
        if self.template.name.is_empty() || self.template.name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Template name must be between 1 and 80 characters.".into(),
            ));
        }
        self.template.description = self.template.description.trim().to_string();
        if self.template.description.chars().count() > 400 {
            return Err(AppError::BadRequest(
                "Template description must be 400 characters or fewer.".into(),
            ));
        }
        self.template.author = self.template.author.trim().to_string();
        if self.template.author.is_empty() || self.template.author.chars().count() > 64 {
            self.template.author = "community".to_string();
        }
        self.template.version = self.template.version.trim().to_string();
        if self.template.version.is_empty() || self.template.version.chars().count() > 32 {
            self.template.version = "1.0.0".to_string();
        }
        self.template.category = normalize_template_category(&self.template.category).to_string();
        self.template.logo = normalize_logo(&self.template.logo, "rocket").to_string();

        if self.services.is_empty() {
            return Err(AppError::BadRequest(
                "A project template must include at least one [[services]] entry.".into(),
            ));
        }
        if self.services.len() > MAX_TEMPLATE_SERVICES {
            return Err(AppError::BadRequest(format!(
                "A project template can include at most {MAX_TEMPLATE_SERVICES} services."
            )));
        }

        let mut seen_names = HashSet::new();
        let mut seen_slugs = HashSet::new();
        for svc in &mut self.services {
            svc.name = svc.name.trim().to_string();
            if svc.name.is_empty() || svc.name.chars().count() > 80 {
                return Err(AppError::BadRequest(
                    "Each template service name must be between 1 and 80 characters.".into(),
                ));
            }
            let svc_slug = Slug::from_name(&svc.name).map_err(|_| {
                AppError::BadRequest(format!(
                    "Service name '{}' cannot produce a valid slug (use at least 2 letters or digits).",
                    svc.name
                ))
            })?;
            let name_key = svc.name.to_ascii_lowercase();
            if !seen_names.insert(name_key) || !seen_slugs.insert(svc_slug.to_string()) {
                return Err(AppError::BadRequest(format!(
                    "Duplicate service name or slug '{}' in template manifest.",
                    svc.name
                )));
            }

            svc.plugin = svc.plugin.trim().to_string();
            svc.image = svc.image.trim().to_string();
            svc.git_repo = svc.git_repo.trim().to_string();
            svc.git_branch = svc.git_branch.trim().to_string();
            if svc.git_branch.is_empty() {
                svc.git_branch = "main".to_string();
            }
            svc.start_command = svc.start_command.trim().to_string();
            if svc.start_command.len() > MAX_TEMPLATE_START_COMMAND_LEN
                || svc
                    .start_command
                    .bytes()
                    .any(|b| matches!(b, b'\r' | b'\n' | 0))
            {
                return Err(AppError::BadRequest(format!(
                    "Service '{}' has an invalid start_command (max {} bytes, single line).",
                    svc.name, MAX_TEMPLATE_START_COMMAND_LEN
                )));
            }

            let source_count = usize::from(!svc.plugin.is_empty())
                + usize::from(!svc.image.is_empty())
                + usize::from(!svc.git_repo.is_empty());
            if source_count != 1 {
                return Err(AppError::BadRequest(format!(
                    "Service '{}' must specify exactly one of `plugin`, `image`, or `git_repo`.",
                    svc.name
                )));
            }

            if !svc.plugin.is_empty() {
                let pslug = Slug::parse(&svc.plugin)?;
                svc.plugin = pslug.to_string();
            }
            if !svc.image.is_empty() {
                crate::infra::docker::validate_container_image(&svc.image).map_err(|msg| {
                    AppError::BadRequest(format!("Service '{}' image invalid: {msg}", svc.name))
                })?;
            }
            if !svc.git_repo.is_empty() {
                hooks::validate_webhook_url(&svc.git_repo).map_err(|_| {
                    AppError::BadRequest(format!(
                        "Service '{}' git_repo must be a public https:// repository URL (private/local URLs and embedded credentials are blocked).",
                        svc.name
                    ))
                })?;
                crate::infra::docker::validate_git_branch(&svc.git_branch).map_err(|msg| {
                    AppError::BadRequest(format!(
                        "Service '{}' git_branch invalid: {msg}",
                        svc.name
                    ))
                })?;
            }
            if !(1..=65535).contains(&svc.internal_port) {
                return Err(AppError::BadRequest(format!(
                    "Service '{}' internal_port must be between 1 and 65535.",
                    svc.name
                )));
            }
            if svc.env.len() > MAX_TEMPLATE_ENV_VARS {
                return Err(AppError::BadRequest(format!(
                    "Service '{}' exceeds maximum of {MAX_TEMPLATE_ENV_VARS} environment variables.",
                    svc.name
                )));
            }
            for (k, v) in &svc.env {
                if k.trim().is_empty()
                    || k.len() > 128
                    || !k
                        .trim()
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(AppError::BadRequest(format!(
                        "Service '{}' has invalid env var name '{k}'.",
                        svc.name
                    )));
                }
                if v.len() > MAX_TEMPLATE_ENV_VALUE_LEN
                    || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
                {
                    return Err(AppError::BadRequest(format!(
                        "Service '{}' env var '{k}' must be a single line of at most {MAX_TEMPLATE_ENV_VALUE_LEN} bytes.",
                        svc.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns `(service_name, env_key)` pairs for blanked secret/config keys
    /// so the "Use This Template" form can prompt users to supply them.
    pub fn blank_env_keys(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for svc in &self.services {
            for (k, v) in &svc.env {
                if v.trim().is_empty() {
                    out.push((svc.name.clone(), k.clone()));
                }
            }
        }
        out
    }

    /// Lightweight quality & security warnings shown in the Admin Approval
    /// Bucket and template review panel.
    pub fn audit_warnings(&self, known_approved_plugins: &HashSet<String>) -> Vec<String> {
        let mut warnings = Vec::new();
        for svc in &self.services {
            if !svc.plugin.is_empty() && !known_approved_plugins.contains(&svc.plugin) {
                warnings.push(format!(
                    "Service '{}' references unknown or unapproved plugin '{}'.",
                    svc.name, svc.plugin
                ));
            }
            if !svc.image.is_empty() {
                warnings.push(format!(
                    "Service '{}' pulls custom Docker image '{}'. Verify image trust before approving.",
                    svc.name, svc.image
                ));
            }
            if !svc.git_repo.is_empty() {
                warnings.push(format!(
                    "Service '{}' builds from Git repo '{}'. Verify repository contents.",
                    svc.name, svc.git_repo
                ));
            }
            if !svc.start_command.is_empty() {
                warnings.push(format!(
                    "Service '{}' specifies a custom start_command.",
                    svc.name
                ));
            }
            if !svc.plugin.is_empty()
                && svc
                    .env
                    .iter()
                    .any(|(k, v)| !v.is_empty() && is_sensitive_env_key(k))
            {
                warnings.push(format!(
                    "Service '{}' sets non-empty sensitive env vars on a plugin service.",
                    svc.name
                ));
            }
        }
        warnings
    }

    /// Exports an existing environment's services and plugin attachments into a
    /// clean, shareable `homebody-template.toml`, automatically blanking out
    /// literal secrets so credentials are never leaked into templates.
    pub fn export_from_environment(
        meta: TemplateMetadata,
        services: &[Service],
        plugins_by_id: &HashMap<PrimaryKey, Plugin>,
    ) -> Result<String> {
        let name_by_id: HashMap<PrimaryKey, String> =
            services.iter().map(|s| (s.id, s.name.clone())).collect();

        let mut specs = Vec::new();
        for svc in services {
            if svc.is_scheduled_for_deletion() {
                continue;
            }
            let plugin_obj = svc.plugin_id.and_then(|pid| plugins_by_id.get(&pid));
            let plugin_slug = plugin_obj.map(|p| p.slug.to_string()).unwrap_or_else(|| {
                if svc.is_telemetry_plugin() {
                    "telemetry".to_string()
                } else if svc.is_builds_plugin() {
                    "homebody-builds".to_string()
                } else if svc.is_backups_plugin() {
                    "homebody-backups".to_string()
                } else if svc.is_status_page_plugin() {
                    "status-page".to_string()
                } else if svc.is_load_balancer_plugin() {
                    "load-balancer".to_string()
                } else if svc.is_cron_plugin() {
                    "cron-runner".to_string()
                } else if svc.is_worm_audit_plugin() {
                    "worm-audit".to_string()
                } else {
                    String::new()
                }
            });

            let (plugin, image, git_repo) = if !plugin_slug.is_empty() {
                (plugin_slug, String::new(), String::new())
            } else if svc.source_kind == ServiceSourceKind::Git {
                if !svc.git_repo.starts_with("https://") {
                    continue;
                }
                (String::new(), String::new(), svc.git_repo.clone())
            } else if !svc.image.trim().is_empty() {
                (String::new(), svc.image.clone(), String::new())
            } else {
                continue;
            };

            let attach_to: Vec<String> = if svc.is_native_builtin_plugin() {
                let ids = if svc.is_telemetry_plugin() {
                    svc.telemetry_attached_ids()
                } else if svc.is_builds_plugin() {
                    svc.builds_attached_ids()
                } else if svc.is_backups_plugin() {
                    svc.backups_attached_ids()
                } else if svc.is_load_balancer_plugin() {
                    svc.load_balancer_attached_ids()
                } else if svc.is_cron_plugin() {
                    Vec::new()
                } else if svc.is_worm_audit_plugin() {
                    svc.worm_audit_attached_ids()
                } else {
                    svc.status_page_attached_ids()
                };
                ids.into_iter()
                    .filter_map(|id| name_by_id.get(&id).cloned())
                    .collect()
            } else {
                Vec::new()
            };

            let mut plugin_managed_keys: HashSet<String> = HashSet::new();
            if let Some(p) = plugin_obj
                && let Ok(pm) = p.parsed_manifest()
            {
                if let Some(rt) = pm.runtime {
                    plugin_managed_keys.extend(rt.default_env.keys().cloned());
                }
                for exp in pm.exports {
                    plugin_managed_keys.insert(exp.key);
                }
                for cfg in pm.config {
                    plugin_managed_keys.insert(cfg.key);
                }
            }

            let mut sanitized_env = BTreeMap::new();
            for (k, v) in &svc.env_vars {
                if !plugin.is_empty()
                    && (plugin_managed_keys.contains(k) || is_sensitive_env_key(k))
                {
                    continue;
                }
                if is_pure_sibling_ref_expression(v) || is_safe_export_env_key(k) {
                    sanitized_env.insert(k.clone(), v.clone());
                } else {
                    sanitized_env.insert(k.clone(), String::new());
                }
            }

            let safe_start_cmd = if !plugin.is_empty() {
                String::new()
            } else {
                redact_start_command_secrets(&svc.start_command)
            };

            specs.push(TemplateServiceSpec {
                name: svc.name.clone(),
                plugin,
                image,
                git_repo,
                git_branch: if svc.git_branch.is_empty() {
                    "main".to_string()
                } else {
                    svc.git_branch.clone()
                },
                start_command: safe_start_cmd,
                internal_port: svc.internal_port,
                serverless: svc.serverless,
                build_only: svc.build_only,
                attach_to,
                env: sanitized_env,
                config: BTreeMap::new(),
            });
        }

        if specs.is_empty() {
            return Err(AppError::BadRequest(
                "No exportable plugins, Docker images, or public HTTPS Git services found in this environment."
                    .into(),
            ));
        }

        let mut manifest = TemplateManifest {
            template: meta,
            services: specs,
        };
        manifest.validate_and_normalize()?;
        toml::to_string_pretty(&manifest)
            .map_err(|e| AppError::Internal(format!("Failed to serialize template TOML: {e}")))
    }
}

/// True only when the entire value is composed solely of `${{service.KEY}}`
/// references (no embedded literal passwords or tokens mixed in).
pub(crate) fn is_pure_sibling_ref_expression(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.contains("${{") {
        return false;
    }
    let mut rest = trimmed;
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix("${{") else {
            return false;
        };
        let Some(close_idx) = after_open.find("}}") else {
            return false;
        };
        let inner = after_open[..close_idx].trim();
        if inner.is_empty() || !inner.contains('.') {
            return false;
        }
        rest = &after_open[close_idx + 2..];
    }
    true
}

fn is_safe_export_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    SAFE_EXPORT_ENV_KEYS.contains(&upper.as_str())
}

/// Redacts argument values following common CLI secret flags in `start_command`
/// so exported templates never leak inline passwords/tokens.
fn redact_start_command_secrets(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let secret_flags = [
        "--requirepass",
        "--password",
        "--passwd",
        "--token",
        "--api-key",
        "--apikey",
        "--secret",
        "--auth",
        "-a",
    ];
    let mut out = Vec::new();
    let mut redact_next = false;
    for tok in trimmed.split_whitespace() {
        if redact_next {
            out.push("<REDACTED>".to_string());
            redact_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if secret_flags.iter().any(|f| lower == *f) {
            out.push(tok.to_string());
            redact_next = true;
            continue;
        }
        if let Some((flag, _)) = tok.split_once('=')
            && secret_flags.iter().any(|f| flag.eq_ignore_ascii_case(f))
        {
            out.push(format!("{flag}=<REDACTED>"));
            continue;
        }
        out.push(tok.to_string());
    }
    out.join(" ")
}

pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PASS",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTH",
        "BEARER",
        "CREDENTIAL",
        "ENCRYPTION",
        "SIGNING",
        "DATABASE_URL",
        "POSTGRES_URL",
        "MYSQL_URL",
        "MONGODB_URI",
        "AMQP_URL",
        "REDIS_URL",
        "WEBHOOK",
        "DSN",
        "COOKIE",
        "CERT",
        "PEM",
        "LICENSE",
        "_KEY",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectTemplate {
    pub id: PrimaryKey,
    pub slug: Slug,
    pub name: String,
    pub description: String,
    pub category: String,
    pub logo: String,
    pub version: String,
    pub author: String,
    pub source_kind: String,
    pub approval_status: String,
    pub rejection_reason: String,
    pub submitted_by_user_id: Option<PrimaryKey>,
    pub approved_by_user_id: Option<PrimaryKey>,
    pub approved_at: Option<DateTime<Utc>>,
    pub manifest_toml: String,
    pub enabled: bool,
    pub use_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryTemplateEntry {
    pub slug: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub logo: String,
    pub version: String,
    pub author: String,
    pub source_kind: String,
    pub manifest_toml: String,
}

struct CachedTemplateSummary {
    service_names: Vec<String>,
}

type TemplateSummaryCacheMap = HashMap<(PrimaryKey, i64), Arc<CachedTemplateSummary>>;

static TEMPLATE_SUMMARY_CACHE: std::sync::LazyLock<std::sync::Mutex<TemplateSummaryCacheMap>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

impl ProjectTemplate {
    pub fn is_official(&self) -> bool {
        self.source_kind == "official"
    }

    pub fn is_approved(&self) -> bool {
        self.approval_status == "approved"
    }

    pub fn is_pending(&self) -> bool {
        self.approval_status == "pending"
    }

    pub fn category_label(&self) -> &'static str {
        template_category_label(&self.category)
    }

    pub fn parsed_manifest(&self) -> Result<TemplateManifest> {
        TemplateManifest::parse(&self.manifest_toml)
    }

    fn cached_summary(&self) -> Arc<CachedTemplateSummary> {
        let key = (self.id, self.updated_at.timestamp_micros());
        {
            let guard = TEMPLATE_SUMMARY_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.get(&key) {
                return Arc::clone(cached);
            }
        }
        let service_names = self
            .parsed_manifest()
            .map(|m| m.services.into_iter().map(|s| s.name).collect())
            .unwrap_or_default();
        let summary = Arc::new(CachedTemplateSummary { service_names });
        let mut guard = TEMPLATE_SUMMARY_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(key, Arc::clone(&summary));
        summary
    }

    pub fn service_count(&self) -> usize {
        self.cached_summary().service_names.len()
    }

    pub fn service_badges(&self) -> Vec<String> {
        self.cached_summary().service_names.clone()
    }

    pub fn to_registry_entry(&self) -> RegistryTemplateEntry {
        RegistryTemplateEntry {
            slug: self.slug.to_string(),
            name: self.name.clone(),
            description: self.description.clone(),
            category: self.category.clone(),
            logo: self.logo.clone(),
            version: self.version.clone(),
            author: self.author.clone(),
            source_kind: self.source_kind.clone(),
            manifest_toml: self.manifest_toml.clone(),
        }
    }

    pub async fn find_by_slug(db: &PgPool, slug: &str) -> Result<Self> {
        let parsed = Slug::parse(slug)?;
        let row = sqlx::query_as!(
            ProjectTemplate,
            r#"
            SELECT id, slug as "slug: Slug", name, description, category, logo,
                   version, author, source_kind, approval_status, rejection_reason,
                   submitted_by_user_id, approved_by_user_id, approved_at,
                   manifest_toml, enabled, use_count, created_at, updated_at
              FROM project_templates
             WHERE slug = $1
            "#,
            parsed.as_str()
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Project template not found.".into()))?;
        Ok(row)
    }

    pub async fn list_approved(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ProjectTemplate,
            r#"
            SELECT id, slug as "slug: Slug", name, description, category, logo,
                   version, author, source_kind, approval_status, rejection_reason,
                   submitted_by_user_id, approved_by_user_id, approved_at,
                   manifest_toml, enabled, use_count, created_at, updated_at
              FROM project_templates
             WHERE approval_status = 'approved'
               AND enabled = TRUE
             ORDER BY (source_kind = 'official') DESC, use_count DESC, name ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_pending(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            ProjectTemplate,
            r#"
            SELECT id, slug as "slug: Slug", name, description, category, logo,
                   version, author, source_kind, approval_status, rejection_reason,
                   submitted_by_user_id, approved_by_user_id, approved_at,
                   manifest_toml, enabled, use_count, created_at, updated_at
              FROM project_templates
             WHERE approval_status = 'pending'
             ORDER BY created_at DESC, id DESC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find_duplicate(db: &PgPool, slug: &str, name: &str) -> Result<Option<String>> {
        let clean_slug = slug.trim().to_ascii_lowercase();
        let clean_name = name.trim().to_ascii_lowercase();
        let existing = sqlx::query!(
            r#"
            SELECT slug, name, approval_status
              FROM project_templates
             WHERE approval_status != 'rejected'
               AND (slug = $1 OR LOWER(name) = $2)
             LIMIT 1
            "#,
            clean_slug,
            clean_name,
        )
        .fetch_optional(db)
        .await?;

        Ok(existing.map(|r| {
            format!(
                "A template named '{}' (slug '{}', status: {}) already exists.",
                r.name, r.slug, r.approval_status
            )
        }))
    }

    pub async fn count_pending_by_user(db: &PgPool, user_id: PrimaryKey) -> Result<i64> {
        let count = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM project_templates WHERE submitted_by_user_id = $1 AND approval_status = 'pending'",
            user_id
        )
        .fetch_one(db)
        .await?;
        Ok(count.unwrap_or(0))
    }

    pub async fn submit(
        db: &PgPool,
        raw_toml: &str,
        submitted_by_user_id: PrimaryKey,
        auto_approve: bool,
    ) -> Result<Self> {
        let manifest = TemplateManifest::parse(raw_toml)?;
        if !auto_approve
            && Self::count_pending_by_user(db, submitted_by_user_id).await?
                >= MAX_PENDING_TEMPLATES_PER_USER
        {
            return Err(AppError::BadRequest(format!(
                "You already have {MAX_PENDING_TEMPLATES_PER_USER} templates waiting for review. Wait for review before submitting another."
            )));
        }
        if let Some(reason) =
            Self::find_duplicate(db, &manifest.template.slug, &manifest.template.name).await?
        {
            return Err(AppError::BadRequest(reason));
        }

        sqlx::query!(
            "DELETE FROM project_templates WHERE slug = $1 AND approval_status = 'rejected'",
            manifest.template.slug
        )
        .execute(db)
        .await?;

        let clean_toml = toml::to_string_pretty(&manifest)
            .map_err(|e| AppError::Internal(format!("Failed to format template TOML: {e}")))?;
        let approval_status = if auto_approve { "approved" } else { "pending" };
        let approved_by = auto_approve.then_some(submitted_by_user_id);
        let approved_at = auto_approve.then(Utc::now);

        let row = sqlx::query_as!(
            ProjectTemplate,
            r#"
            INSERT INTO project_templates (
                slug, name, description, category, logo, version, author,
                source_kind, approval_status, submitted_by_user_id,
                approved_by_user_id, approved_at, manifest_toml
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, 'community', $8, $9, $10, $11, $12)
            RETURNING id, slug as "slug: Slug", name, description, category, logo,
                      version, author, source_kind, approval_status, rejection_reason,
                      submitted_by_user_id, approved_by_user_id, approved_at,
                      manifest_toml, enabled, use_count, created_at, updated_at
            "#,
            manifest.template.slug,
            manifest.template.name,
            manifest.template.description,
            manifest.template.category,
            manifest.template.logo,
            manifest.template.version,
            manifest.template.author,
            approval_status,
            submitted_by_user_id,
            approved_by,
            approved_at,
            clean_toml,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn update(
        db: &PgPool,
        slug: &str,
        raw_toml: &str,
        reset_approval: bool,
    ) -> Result<Self> {
        let parsed_slug = Slug::parse(slug)?;
        let manifest = TemplateManifest::parse(raw_toml)?;
        if manifest.template.slug != parsed_slug.as_str() {
            return Err(AppError::BadRequest(format!(
                "Template slug in TOML ('{}') must match '{}'.",
                manifest.template.slug,
                parsed_slug.as_str()
            )));
        }

        let clean_name = manifest.template.name.trim().to_ascii_lowercase();
        let conflict = sqlx::query!(
            r#"
            SELECT slug, name
              FROM project_templates
             WHERE slug != $1
               AND approval_status != 'rejected'
               AND LOWER(name) = $2
             LIMIT 1
            "#,
            parsed_slug.as_str(),
            clean_name,
        )
        .fetch_optional(db)
        .await?;
        if let Some(existing) = conflict {
            return Err(AppError::BadRequest(format!(
                "Another template named '{}' (slug '{}') already exists.",
                existing.name, existing.slug
            )));
        }

        if reset_approval {
            let current = sqlx::query!(
                "SELECT approval_status, submitted_by_user_id FROM project_templates WHERE slug = $1",
                parsed_slug.as_str(),
            )
            .fetch_optional(db)
            .await?;
            if let Some(curr) = current
                && curr.approval_status != "pending"
                && let Some(uid) = curr.submitted_by_user_id
            {
                let pending_count = Self::count_pending_by_user(db, uid).await?;
                if pending_count >= MAX_PENDING_TEMPLATES_PER_USER {
                    return Err(AppError::BadRequest(format!(
                        "You already have {MAX_PENDING_TEMPLATES_PER_USER} templates awaiting approval. Wait for a review before resubmitting another."
                    )));
                }
            }
        }

        let clean_toml = toml::to_string_pretty(&manifest)
            .map_err(|e| AppError::Internal(format!("Failed to format template TOML: {e}")))?;

        let row = sqlx::query_as!(
            ProjectTemplate,
            r#"
            UPDATE project_templates
               SET name = $2,
                   description = $3,
                   category = $4,
                   logo = $5,
                   version = $6,
                   author = $7,
                   manifest_toml = $8,
                   approval_status = CASE WHEN $9 THEN 'pending' ELSE approval_status END,
                   enabled = CASE WHEN $9 THEN FALSE ELSE enabled END,
                   rejection_reason = CASE WHEN $9 THEN '' ELSE rejection_reason END,
                   approved_by_user_id = CASE WHEN $9 THEN NULL ELSE approved_by_user_id END,
                   approved_at = CASE WHEN $9 THEN NULL ELSE approved_at END,
                   updated_at = NOW()
             WHERE slug = $1
               AND source_kind = 'community'
            RETURNING id, slug as "slug: Slug", name, description, category, logo,
                      version, author, source_kind, approval_status, rejection_reason,
                      submitted_by_user_id, approved_by_user_id, approved_at,
                      manifest_toml, enabled, use_count, created_at, updated_at
            "#,
            parsed_slug.as_str(),
            manifest.template.name,
            manifest.template.description,
            manifest.template.category,
            manifest.template.logo,
            manifest.template.version,
            manifest.template.author,
            clean_toml,
            reset_approval,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| {
            AppError::NotFound(
                "Community template not found (official templates are built-in).".into(),
            )
        })?;
        Ok(row)
    }

    pub async fn approve(db: &PgPool, slug: &str, admin_id: PrimaryKey) -> Result<Self> {
        let parsed = Slug::parse(slug)?;
        let row = sqlx::query_as!(
            ProjectTemplate,
            r#"
            UPDATE project_templates
               SET approval_status = 'approved',
                   rejection_reason = '',
                   approved_by_user_id = $2,
                   approved_at = NOW(),
                   enabled = TRUE,
                   updated_at = NOW()
             WHERE slug = $1
            RETURNING id, slug as "slug: Slug", name, description, category, logo,
                      version, author, source_kind, approval_status, rejection_reason,
                      submitted_by_user_id, approved_by_user_id, approved_at,
                      manifest_toml, enabled, use_count, created_at, updated_at
            "#,
            parsed.as_str(),
            admin_id,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Project template not found.".into()))?;
        Ok(row)
    }

    pub async fn reject(db: &PgPool, slug: &str, reason: &str) -> Result<Self> {
        let parsed = Slug::parse(slug)?;
        let clean_reason = reason.trim();
        let row = sqlx::query_as!(
            ProjectTemplate,
            r#"
            UPDATE project_templates
               SET approval_status = 'rejected',
                   rejection_reason = $2,
                   enabled = FALSE,
                   updated_at = NOW()
             WHERE slug = $1
               AND source_kind = 'community'
            RETURNING id, slug as "slug: Slug", name, description, category, logo,
                      version, author, source_kind, approval_status, rejection_reason,
                      submitted_by_user_id, approved_by_user_id, approved_at,
                      manifest_toml, enabled, use_count, created_at, updated_at
            "#,
            parsed.as_str(),
            clean_reason,
        )
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::BadRequest("Only community templates can be rejected.".into()))?;
        Ok(row)
    }

    pub async fn delete(db: &PgPool, slug: &str) -> Result<()> {
        let parsed = Slug::parse(slug)?;
        let res = sqlx::query!(
            "DELETE FROM project_templates WHERE slug = $1 AND source_kind = 'community'",
            parsed.as_str()
        )
        .execute(db)
        .await?;
        if res.rows_affected() == 0 {
            return Err(AppError::BadRequest(
                "Only community templates can be deleted.".into(),
            ));
        }
        Ok(())
    }

    pub async fn increment_uses(db: &PgPool, id: PrimaryKey) -> Result<()> {
        sqlx::query!(
            "UPDATE project_templates SET use_count = use_count + 1 WHERE id = $1",
            id
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Idempotently seeds official built-in starter templates on startup.
    pub async fn seed_builtin_templates(db: &PgPool) -> Result<()> {
        for raw in BUILTIN_TEMPLATES {
            let manifest = TemplateManifest::parse(raw)?;
            sqlx::query!(
                r#"
                INSERT INTO project_templates (
                    slug, name, description, category, logo, version, author,
                    source_kind, approval_status, approved_at, manifest_toml, enabled
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, 'official', 'approved', NOW(), $8, TRUE)
                ON CONFLICT (slug) DO UPDATE
                   SET name = EXCLUDED.name,
                       description = EXCLUDED.description,
                       category = EXCLUDED.category,
                       logo = EXCLUDED.logo,
                       version = EXCLUDED.version,
                       manifest_toml = EXCLUDED.manifest_toml,
                       updated_at = NOW()
                 WHERE project_templates.source_kind = 'official'
                "#,
                manifest.template.slug,
                manifest.template.name,
                manifest.template.description,
                manifest.template.category,
                manifest.template.logo,
                manifest.template.version,
                manifest.template.author,
                raw.trim(),
            )
            .execute(db)
            .await?;
        }
        Ok(())
    }

    /// Upserts approved community/official templates synced from `homebody.cloud`.
    /// Never overwrites locally owned templates (`submitted_by_user_id IS NOT NULL`)
    /// and never lets a community entry overwrite an official built-in template.
    /// Returns `true` only when a row was inserted or actually modified.
    pub async fn upsert_from_registry(db: &PgPool, entry: &RegistryTemplateEntry) -> Result<bool> {
        let manifest = TemplateManifest::parse(&entry.manifest_toml)?;
        let source_kind = if entry.source_kind == "official" {
            "official"
        } else {
            "community"
        };
        let clean_toml = entry.manifest_toml.trim();
        let res = sqlx::query!(
            r#"
            INSERT INTO project_templates (
                slug, name, description, category, logo, version, author,
                source_kind, approval_status, approved_at, manifest_toml, enabled
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'approved', NOW(), $9, TRUE)
            ON CONFLICT (slug) DO UPDATE
               SET name = EXCLUDED.name,
                   description = EXCLUDED.description,
                   category = EXCLUDED.category,
                   logo = EXCLUDED.logo,
                   version = EXCLUDED.version,
                   author = EXCLUDED.author,
                   source_kind = EXCLUDED.source_kind,
                   manifest_toml = EXCLUDED.manifest_toml,
                   approval_status = 'approved',
                   enabled = TRUE,
                   updated_at = NOW()
             WHERE project_templates.submitted_by_user_id IS NULL
               AND (project_templates.source_kind != 'official' OR EXCLUDED.source_kind = 'official')
               AND (
                   project_templates.manifest_toml IS DISTINCT FROM EXCLUDED.manifest_toml
                   OR project_templates.version IS DISTINCT FROM EXCLUDED.version
                   OR project_templates.name IS DISTINCT FROM EXCLUDED.name
                   OR project_templates.description IS DISTINCT FROM EXCLUDED.description
               )
            "#,
            manifest.template.slug,
            manifest.template.name,
            manifest.template.description,
            manifest.template.category,
            manifest.template.logo,
            manifest.template.version,
            manifest.template.author,
            source_kind,
            clean_toml,
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected() > 0)
    }
}

const BUILTIN_TEMPLATES: &[&str] = &[
    r#"[template]
slug = "cozy-postgres-stack"
name = "Postgres 18 + Backups + Status Page"
version = "1.0.0"
author = "homebody"
description = "Production starter with PostgreSQL 18, automated AES-256-GCM encrypted backups, HTTP latency telemetry, and a live Status Page ready for your app."
category = "fullstack"
logo = "rocket"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Homebody Backups"
plugin = "homebody-backups"
attach_to = ["PostgreSQL 18"]

[[services]]
name = "Traffic & Latency Telemetry"
plugin = "telemetry"

[[services]]
name = "Status Page & Uptime"
plugin = "status-page"
"#,
    r#"[template]
slug = "realtime-api-stack"
name = "API Stack (Postgres 18 + Redis + Telemetry)"
version = "1.0.0"
author = "homebody"
description = "High-throughput backend foundation pairing PostgreSQL 18, Redis 7 caching/queues, encrypted backups, real-user HTTP telemetry, and uptime monitoring."
category = "api"
logo = "bolt"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Redis 7"
plugin = "redis"

[[services]]
name = "Homebody Backups"
plugin = "homebody-backups"
attach_to = ["PostgreSQL 18", "Redis 7"]

[[services]]
name = "Traffic & Latency Telemetry"
plugin = "telemetry"

[[services]]
name = "Status Page & Uptime"
plugin = "status-page"
"#,
    r#"[template]
slug = "sqlite-edge-stack"
name = "Lightweight SQLite + Backups + Status"
version = "1.0.0"
author = "homebody"
description = "Ultra-low-RAM stack ideal for Raspberry Pis and tiny VPSes: embedded SQLite with Litestream, encrypted snapshots, and a zero-container Status Page."
category = "fullstack"
logo = "coffee"

[[services]]
name = "SQLite"
plugin = "sqlite"

[[services]]
name = "Homebody Backups"
plugin = "homebody-backups"
attach_to = ["SQLite"]

[[services]]
name = "Status Page & Uptime"
plugin = "status-page"
"#,
    r#"[template]
slug = "self-hosted-storage-stack"
name = "MinIO S3 + Postgres 18 + Backups"
version = "1.0.0"
author = "homebody"
description = "Self-hosted S3-compatible object storage alongside PostgreSQL 18 and automated encrypted snapshots."
category = "storage"
logo = "cube"

[[services]]
name = "MinIO Object Storage"
plugin = "minio"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Homebody Backups"
plugin = "homebody-backups"
attach_to = ["PostgreSQL 18", "MinIO Object Storage"]
"#,
    r#"[template]
slug = "observability-starter"
name = "Observability & Uptime Suite"
version = "1.0.0"
author = "homebody"
description = "Drop-in monitoring foundation with real-user HTTP latency telemetry, a public Status Page with dark/light badges, and automated cron checks."
category = "observability"
logo = "shield"

[[services]]
name = "Traffic & Latency Telemetry"
plugin = "telemetry"

[[services]]
name = "Status Page & Uptime"
plugin = "status-page"

[[services]]
name = "Cron Scheduler"
plugin = "cron-runner"
"#,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_templates_parse_cleanly() {
        assert_eq!(BUILTIN_TEMPLATES.len(), 5);
        for raw in BUILTIN_TEMPLATES {
            let parsed = TemplateManifest::parse(raw).expect("builtin template valid");
            assert!(!parsed.services.is_empty());
        }
    }

    #[test]
    fn rejects_ssrf_git_repos_and_invalid_sources() {
        let bad_git = r#"
[template]
slug = "bad-ssrf"
name = "Bad SSRF"

[[services]]
name = "Evil"
git_repo = "http://127.0.0.1/repo.git"
"#;
        assert!(TemplateManifest::parse(bad_git).is_err());

        let dual_source = r#"
[template]
slug = "bad-dual"
name = "Bad Dual"

[[services]]
name = "App"
plugin = "postgres-18"
image = "nginx:alpine"
"#;
        assert!(TemplateManifest::parse(dual_source).is_err());
    }

    #[test]
    fn detects_sensitive_env_keys_when_exporting() {
        assert!(is_sensitive_env_key("STRIPE_SECRET_KEY"));
        assert!(is_sensitive_env_key("DATABASE_URL"));
        assert!(is_sensitive_env_key("JWT_TOKEN"));
        assert!(!is_sensitive_env_key("RUST_LOG"));
        assert!(!is_sensitive_env_key("APP_ENV"));
    }

    #[sqlx::test]
    async fn seeds_submits_approves_and_deduplicates_templates(db: PgPool) {
        use crate::domain::user::Role;
        use crate::test_support::insert_user;

        ProjectTemplate::seed_builtin_templates(&db).await.unwrap();
        let approved = ProjectTemplate::list_approved(&db).await.unwrap();
        assert_eq!(approved.len(), 5);

        let user = insert_user(&db, "tpl-user@example.com", Role::Free, "127.0.0.1").await;
        let admin = insert_user(&db, "tpl-admin@example.com", Role::Admin, "127.0.0.1").await;

        let raw = r#"
[template]
slug = "my-custom-stack"
name = "My Custom Stack"
description = "Postgres + Redis + Status Page"
category = "api"
logo = "bolt"

[[services]]
name = "PostgreSQL 18"
plugin = "postgres-18"

[[services]]
name = "Status Page"
plugin = "status-page"
"#;
        let pending = ProjectTemplate::submit(&db, raw, user.id, false)
            .await
            .unwrap();
        assert!(pending.is_pending());
        // Hidden from public approved list until admin approves.
        assert_eq!(ProjectTemplate::list_approved(&db).await.unwrap().len(), 5);
        assert_eq!(ProjectTemplate::list_pending(&db).await.unwrap().len(), 1);
        // Duplicate check blocks re-submission.
        assert!(
            ProjectTemplate::submit(&db, raw, user.id, false)
                .await
                .is_err()
        );

        let approved_tpl = ProjectTemplate::approve(&db, "my-custom-stack", admin.id)
            .await
            .unwrap();
        assert!(approved_tpl.is_approved());
        assert_eq!(ProjectTemplate::list_approved(&db).await.unwrap().len(), 6);

        // Non-admin edits on relay mode reset approval back to pending so
        // post-approval tampering cannot bypass moderation.
        let edited_raw = raw.replace("Postgres + Redis + Status Page", "Updated Description");
        let re_pending = ProjectTemplate::update(&db, "my-custom-stack", &edited_raw, true)
            .await
            .unwrap();
        assert!(re_pending.is_pending());
        assert!(!re_pending.enabled);
        assert_eq!(ProjectTemplate::list_approved(&db).await.unwrap().len(), 5);

        // Official built-in templates cannot be rejected or disabled.
        assert!(
            ProjectTemplate::reject(&db, "postgres-redis-monitor", "nope")
                .await
                .is_err()
        );
    }
}
