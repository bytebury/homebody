use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::domain::value_objects::slug::Slug;
use crate::prelude::*;
use std::collections::BTreeMap;

/// Declarative + hybrid plugin specification (`homebody-plugin.toml`).
///
/// Plugins are first-class citizens in Homebody:
/// - `[runtime]` describes a runnable container blueprint (for databases, caches,
///   proxies, storage, cron runners, or community add-ons).
/// - `[[config]]` defines typed UI inputs collected when installing the plugin.
/// - `[[exports]]` declares environment variables automatically wired into
///   sibling services in the same environment.
/// - `[[hooks]]` wires hybrid lifecycle extensions via webhooks or WASM modules
///   (`on_provision`, `pre_deploy`, `post_deploy`, `health_check`, `on_teardown`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginManifest {
    pub plugin: PluginMetadata,
    #[serde(default)]
    pub runtime: Option<PluginRuntime>,
    #[serde(default)]
    pub config: Vec<PluginConfigField>,
    #[serde(default)]
    pub exports: Vec<PluginExport>,
    #[serde(default)]
    pub hooks: Vec<PluginHook>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginMetadata {
    pub slug: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub category: PluginCategory,
    #[serde(default = "default_icon")]
    pub icon: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub deprecated: bool,
    #[serde(default)]
    pub deprecated_by: String,
}

fn default_icon() -> String {
    "cube".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginRuntime {
    pub image: String,
    #[serde(default = "default_port")]
    pub internal_port: i32,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub healthcheck: Option<String>,
    #[serde(default)]
    pub default_env: BTreeMap<String, String>,
}

fn default_port() -> i32 {
    8080
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginConfigField {
    pub key: String,
    pub label: String,
    #[serde(default = "default_field_type")]
    pub field_type: String,
    #[serde(default)]
    pub default: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub options: Vec<String>,
}

fn default_field_type() -> String {
    "string".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginExport {
    pub key: String,
    pub template: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PluginHook {
    pub event: HookEvent,
    pub runtime: HookRuntime,
    pub target: String,
    #[serde(default = "default_hook_timeout")]
    pub timeout_secs: u64,
}

fn default_hook_timeout() -> u64 {
    15
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    OnProvision,
    PreDeploy,
    PostDeploy,
    HealthCheck,
    OnTeardown,
}

impl Display for HookEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::OnProvision => "on_provision",
            Self::PreDeploy => "pre_deploy",
            Self::PostDeploy => "post_deploy",
            Self::HealthCheck => "health_check",
            Self::OnTeardown => "on_teardown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HookRuntime {
    Webhook,
    Wasm,
}

impl Display for HookRuntime {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Webhook => "webhook",
            Self::Wasm => "wasm",
        };
        f.write_str(s)
    }
}

pub const MAX_PLUGIN_MANIFEST_BYTES: usize = 64 * 1024;

impl PluginManifest {
    pub fn parse(raw_toml: &str) -> Result<Self> {
        if raw_toml.len() > MAX_PLUGIN_MANIFEST_BYTES {
            return Err(AppError::BadRequest(format!(
                "Plugin manifest is too large (max {} KiB).",
                MAX_PLUGIN_MANIFEST_BYTES / 1024
            )));
        }
        let manifest: Self = toml::from_str(raw_toml)
            .map_err(|e| AppError::BadRequest(format!("Invalid plugin manifest TOML: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        Slug::parse(&self.plugin.slug)?;
        if self.plugin.name.trim().is_empty() || self.plugin.name.chars().count() > 80 {
            return Err(AppError::BadRequest(
                "Plugin name must be between 1 and 80 characters.".to_string(),
            ));
        }
        if self.plugin.version.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Plugin version is required (e.g. 1.0.0).".to_string(),
            ));
        }
        if self.plugin.author.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Plugin author is required.".to_string(),
            ));
        }
        if self.plugin.description.trim().is_empty() {
            return Err(AppError::BadRequest(
                "Plugin description is required.".to_string(),
            ));
        }
        if self.runtime.is_none() && self.hooks.is_empty() {
            return Err(AppError::BadRequest(
                "A plugin must declare a [runtime] container blueprint, at least one [[hooks]] entry, or both.".to_string(),
            ));
        }
        if !self.plugin.repository.trim().is_empty()
            && !self.plugin.repository.trim().starts_with("https://")
        {
            return Err(AppError::BadRequest(
                "Plugin repository URL must start with https://.".to_string(),
            ));
        }
        if self.config.len() > 50 || self.exports.len() > 50 || self.hooks.len() > 10 {
            return Err(AppError::BadRequest(
                "Plugin manifest exceeds maximum config/export/hook limits.".to_string(),
            ));
        }
        for field in &self.config {
            if !crate::infra::docker::is_valid_env_key(&field.key) {
                return Err(AppError::BadRequest(format!(
                    "Invalid [[config]] key '{}'.",
                    field.key
                )));
            }
            if matches!(field.key.as_str(), "INTERNAL_HOST" | "PORT") {
                return Err(AppError::BadRequest(format!(
                    "[[config]] key '{}' is reserved.",
                    field.key
                )));
            }
        }
        if let Some(rt) = &self.runtime {
            if rt.default_env.len() > 50 || rt.volumes.len() > 20 {
                return Err(AppError::BadRequest(
                    "Plugin [runtime] exceeds maximum default_env (50) or volumes (20) limit."
                        .to_string(),
                ));
            }
            crate::infra::docker::validate_container_image(&rt.image)
                .map_err(AppError::BadRequest)?;
            if !(1..=65535).contains(&rt.internal_port) {
                return Err(AppError::BadRequest(
                    "Plugin [runtime] internal_port must be between 1 and 65535.".to_string(),
                ));
            }
            for (k, v) in &rt.default_env {
                if !crate::infra::docker::is_valid_env_key(k) {
                    return Err(AppError::BadRequest(format!(
                        "Invalid [runtime.default_env] key '{k}'."
                    )));
                }
                if v.contains('\0') {
                    return Err(AppError::BadRequest(format!(
                        "Invalid NUL byte in [runtime.default_env] value for '{k}'."
                    )));
                }
            }
            for mount in &rt.volumes {
                let m = mount.trim();
                if !m.starts_with('/')
                    || m.trim_matches('/').is_empty()
                    || m.contains("..")
                    || m.contains(':')
                    || m.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(AppError::BadRequest(format!(
                        "Invalid [runtime] volume mount path '{mount}'."
                    )));
                }
            }
        }
        for exp in &self.exports {
            if !crate::infra::docker::is_valid_env_key(&exp.key) {
                return Err(AppError::BadRequest(format!(
                    "Invalid [[exports]] key '{}'.",
                    exp.key
                )));
            }
            if exp.template.contains('\0') {
                return Err(AppError::BadRequest(format!(
                    "Invalid NUL byte in [[exports]] template for '{}'.",
                    exp.key
                )));
            }
        }
        for hook in &self.hooks {
            if hook.target.trim().is_empty() {
                return Err(AppError::BadRequest(
                    "Plugin hook target cannot be empty.".to_string(),
                ));
            }
            if hook.runtime == HookRuntime::Webhook {
                crate::infra::plugins::hooks::validate_webhook_url(hook.target.trim())?;
            }
        }
        Ok(())
    }

    /// Computes initial environment variables for a new service instance created
    /// from this plugin, substituting `{{KEY}}` placeholders from defaults + overrides.
    pub fn render_initial_env(
        &self,
        service_slug: &str,
        overrides: &BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut ctx = BTreeMap::new();
        ctx.insert(
            "INTERNAL_HOST".to_string(),
            format!("{service_slug}.homebody.internal"),
        );
        if let Some(rt) = &self.runtime {
            ctx.insert("PORT".to_string(), rt.internal_port.to_string());
        }
        for field in &self.config {
            let val = overrides
                .get(&field.key)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| {
                    if field.field_type == "secret" && field.default.is_empty() {
                        format!("hb_{}", uuid::Uuid::new_v4().simple())
                    } else {
                        field.default.clone()
                    }
                });
            ctx.insert(field.key.clone(), val);
        }

        let mut env = BTreeMap::new();
        if let Some(rt) = &self.runtime {
            for (k, v) in &rt.default_env {
                env.insert(k.clone(), interpolate(v, &ctx));
            }
        }
        for exp in &self.exports {
            env.insert(exp.key.clone(), interpolate(&exp.template, &ctx));
        }
        env
    }
}

/// Single-pass `{{KEY}}` substitution so user-controlled config values
/// containing `{{OTHER_SECRET}}` are never re-interpolated on later iterations.
fn interpolate(template: &str, ctx: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        if let Some(end) = after_open.find("}}") {
            let key = &after_open[..end];
            if let Some(val) = ctx.get(key) {
                out.push_str(val);
            } else {
                out.push_str("{{");
                out.push_str(key);
                out.push_str("}}");
            }
            rest = &after_open[end + 2..];
        } else {
            out.push_str("{{");
            rest = after_open;
            break;
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declarative_and_hybrid_plugin_manifest() {
        let raw = r#"
[plugin]
slug = "postgres"
name = "PostgreSQL 17"
version = "17.2.0"
author = "homebody"
description = "Managed Postgres container for self-hosted and cloud stacks."
category = "database"
icon = "database"

[runtime]
image = "postgres:17-alpine"
internal_port = 5432
volumes = ["/var/lib/postgresql/data"]
healthcheck = "pg_isready -U homebody"

[runtime.default_env]
POSTGRES_DB = "{{DB_NAME}}"
POSTGRES_USER = "homebody"
POSTGRES_PASSWORD = "{{DB_PASSWORD}}"

[[config]]
key = "DB_NAME"
label = "Database Name"
default = "app"

[[config]]
key = "DB_PASSWORD"
label = "Password"
field_type = "secret"

[[exports]]
key = "DATABASE_URL"
template = "postgres://homebody:{{DB_PASSWORD}}@{{INTERNAL_HOST}}:{{PORT}}/{{DB_NAME}}"

[[hooks]]
event = "post_deploy"
runtime = "wasm"
target = "oci://ghcr.io/homebody-plugins/pg-backup-hook:0.1.0"
"#;
        let manifest = PluginManifest::parse(raw).unwrap();
        assert_eq!(manifest.plugin.slug, "postgres");
        assert_eq!(manifest.hooks.len(), 1);
        let env = manifest.render_initial_env("main-db", &BTreeMap::new());
        assert_eq!(env.get("POSTGRES_DB").map(String::as_str), Some("app"));
        assert!(
            env.get("DATABASE_URL")
                .unwrap()
                .contains("@main-db.homebody.internal:5432/app")
        );
    }

    #[test]
    fn rejects_http_webhook_hooks() {
        let raw = r#"
[plugin]
slug = "bad-hook"
name = "Bad Hook"
version = "0.1.0"
author = "tester"
description = "Uses insecure webhook."
category = "community"

[[hooks]]
event = "pre_deploy"
runtime = "webhook"
target = "http://insecure.example.com/hook"
"#;
        assert!(PluginManifest::parse(raw).is_err());
    }
}
