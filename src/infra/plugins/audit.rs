//! Automated security & quality audit for community plugin submissions.
//!
//! Runs before admin approval so reviewers immediately see pinned-image status,
//! secret hygiene, hook safety, volume/healthcheck completeness, and pixel-logo
//! verification in both the web UI and MCP `review_plugin`.

use crate::domain::value_objects::orchestrator::PluginCategory;
use crate::domain::value_objects::plugin_manifest::{HookRuntime, PluginManifest};
use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Pass,
    Warn,
    Fail,
}

impl AuditSeverity {
    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Pass => "badge-success",
            Self::Warn => "badge-warning",
            Self::Fail => "badge-danger",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditCheck {
    pub id: &'static str,
    pub status: AuditSeverity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginAuditReport {
    pub passed: usize,
    pub warnings: usize,
    pub failures: usize,
    pub summary: String,
    pub checks: Vec<AuditCheck>,
}

pub fn audit_plugin_manifest(
    manifest: &PluginManifest,
    source_url: &str,
    has_pixel_logo: bool,
) -> PluginAuditReport {
    let mut checks = Vec::new();

    // 1. Manifest schema & metadata check
    checks.push(AuditCheck {
        id: "manifest",
        status: AuditSeverity::Pass,
        message: format!(
            "Valid TOML manifest ({} v{}, category: {}).",
            manifest.plugin.slug,
            manifest.plugin.version,
            manifest.plugin.category.as_str()
        ),
    });

    // 2. Runtime image pinning & safety
    if let Some(rt) = &manifest.runtime {
        let img = rt.image.trim();
        let has_tag_or_digest = img.contains('@')
            || img
                .rsplit('/')
                .next()
                .is_some_and(|last| last.contains(':') && !last.ends_with(":latest"));
        if has_tag_or_digest {
            checks.push(AuditCheck {
                id: "image_pin",
                status: AuditSeverity::Pass,
                message: format!("Container image `{img}` is pinned to an explicit version tag."),
            });
        } else {
            checks.push(AuditCheck {
                id: "image_pin",
                status: AuditSeverity::Warn,
                message: format!(
                    "Container image `{img}` uses `:latest` or an untagged ref; pin to a version tag for reproducible upgrades."
                ),
            });
        }

        // 3. Hardcoded secret scan in default_env
        let mut hardcoded_secrets = Vec::new();
        for (k, v) in &rt.default_env {
            let key_up = k.to_ascii_uppercase();
            let looks_secret = key_up.contains("PASSWORD")
                || key_up.contains("SECRET")
                || key_up.contains("TOKEN")
                || key_up.contains("API_KEY")
                || key_up.contains("MASTER_KEY")
                || key_up.contains("PRIVATE_KEY");
            let is_placeholder = {
                let t = v.trim();
                t.starts_with("{{")
                    && t.ends_with("}}")
                    && t.len() > 4
                    && !t[2..t.len() - 2].contains("{{")
                    && !t[2..t.len() - 2].contains("}}")
            };
            if looks_secret && !v.trim().is_empty() && !is_placeholder {
                hardcoded_secrets.push(k.as_str());
            }
        }
        for field in &manifest.config {
            let key_up = field.key.to_ascii_uppercase();
            let looks_secret = field.field_type == "secret"
                || key_up.contains("PASSWORD")
                || key_up.contains("SECRET")
                || key_up.contains("TOKEN")
                || key_up.contains("API_KEY")
                || key_up.contains("MASTER_KEY")
                || key_up.contains("PRIVATE_KEY");
            if looks_secret && !field.default.trim().is_empty() {
                hardcoded_secrets.push(field.key.as_str());
            }
        }
        if hardcoded_secrets.is_empty() {
            checks.push(AuditCheck {
                id: "secrets",
                status: AuditSeverity::Pass,
                message: "No hardcoded credentials detected in [runtime.default_env].".to_string(),
            });
        } else {
            checks.push(AuditCheck {
                id: "secrets",
                status: AuditSeverity::Fail,
                message: format!(
                    "Hardcoded secret-like default_env value(s): {}. Use {{{{VAR}}}} with field_type = \"secret\" instead.",
                    hardcoded_secrets.join(", ")
                ),
            });
        }

        // 4. Persistence & healthcheck
        let is_stateful = matches!(
            manifest.plugin.category,
            PluginCategory::Database | PluginCategory::Cache | PluginCategory::Storage
        );
        if is_stateful && rt.volumes.is_empty() {
            checks.push(AuditCheck {
                id: "persistence",
                status: AuditSeverity::Warn,
                message: "Stateful category plugin declares no persistent volumes.".to_string(),
            });
        } else if rt
            .healthcheck
            .as_deref()
            .is_none_or(|h| h.trim().is_empty())
        {
            checks.push(AuditCheck {
                id: "persistence",
                status: AuditSeverity::Warn,
                message: "No container healthcheck command declared.".to_string(),
            });
        } else {
            checks.push(AuditCheck {
                id: "persistence",
                status: AuditSeverity::Pass,
                message: format!("{} volume(s) and healthcheck configured.", rt.volumes.len()),
            });
        }
    }

    // 5. Lifecycle hooks safety
    if !manifest.hooks.is_empty() {
        let mut bad_hooks = Vec::new();
        for h in &manifest.hooks {
            if h.runtime == HookRuntime::Webhook
                && crate::infra::plugins::hooks::validate_webhook_url(h.target.trim()).is_err()
            {
                bad_hooks.push(h.target.as_str());
            }
            if h.runtime == HookRuntime::Wasm && !h.target.trim().starts_with("oci://") {
                bad_hooks.push(h.target.as_str());
            }
        }
        if bad_hooks.is_empty() {
            checks.push(AuditCheck {
                id: "hooks",
                status: AuditSeverity::Pass,
                message: format!(
                    "{} lifecycle hook(s) passed URL/OCI validation.",
                    manifest.hooks.len()
                ),
            });
        } else {
            checks.push(AuditCheck {
                id: "hooks",
                status: AuditSeverity::Fail,
                message: format!("Invalid hook target(s): {}", bad_hooks.join(", ")),
            });
        }
    }

    // 6. Source URL / repository transparency
    if !source_url.trim().is_empty() || !manifest.plugin.repository.trim().is_empty() {
        checks.push(AuditCheck {
            id: "source",
            status: AuditSeverity::Pass,
            message: "Public source/repository URL provided.".to_string(),
        });
    } else {
        checks.push(AuditCheck {
            id: "source",
            status: AuditSeverity::Warn,
            message: "No repository or source URL provided.".to_string(),
        });
    }

    // 7. Pixelated logo check
    checks.push(AuditCheck {
        id: "pixel_logo",
        status: if has_pixel_logo {
            AuditSeverity::Pass
        } else {
            AuditSeverity::Warn
        },
        message: if has_pixel_logo {
            "Verified 16x16 crispEdges pixel-art logo attached.".to_string()
        } else {
            "Using fallback category pixel logo.".to_string()
        },
    });

    let passed = checks
        .iter()
        .filter(|c| c.status == AuditSeverity::Pass)
        .count();
    let warnings = checks
        .iter()
        .filter(|c| c.status == AuditSeverity::Warn)
        .count();
    let failures = checks
        .iter()
        .filter(|c| c.status == AuditSeverity::Fail)
        .count();
    let summary = format!("{passed} pass, {warnings} warn, {failures} fail");

    PluginAuditReport {
        passed,
        warnings,
        failures,
        summary,
        checks,
    }
}

/// Extracts the normalized base image repository (stripping `:tag` and `@digest`)
/// for duplicate plugin detection (e.g. `docker.io/library/postgres:18-alpine` -> `postgres`).
pub fn normalize_image_repo(image: &str) -> String {
    let trimmed = image.trim().to_ascii_lowercase();
    let without_digest = trimmed.split('@').next().unwrap_or(&trimmed);
    // Strip tag only if `:` appears after the last `/` (so `registry:5000/org/app` stays intact).
    let without_tag = match (without_digest.rfind('/'), without_digest.rfind(':')) {
        (Some(slash), Some(colon)) if colon > slash => &without_digest[..colon],
        (None, Some(colon)) => &without_digest[..colon],
        _ => without_digest,
    };
    without_tag
        .strip_prefix("docker.io/library/")
        .or_else(|| without_tag.strip_prefix("docker.io/"))
        .or_else(|| without_tag.strip_prefix("index.docker.io/library/"))
        .or_else(|| without_tag.strip_prefix("index.docker.io/"))
        .or_else(|| without_tag.strip_prefix("registry-1.docker.io/library/"))
        .or_else(|| without_tag.strip_prefix("registry-1.docker.io/"))
        .or_else(|| without_tag.strip_prefix("registry.hub.docker.com/library/"))
        .or_else(|| without_tag.strip_prefix("registry.hub.docker.com/"))
        .or_else(|| without_tag.strip_prefix("library/"))
        .unwrap_or(without_tag)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_image_repos_across_tags_and_registries() {
        assert_eq!(normalize_image_repo("postgres:18-alpine"), "postgres");
        assert_eq!(
            normalize_image_repo("docker.io/library/postgres:17"),
            "postgres"
        );
        assert_eq!(
            normalize_image_repo("getmeili/meilisearch:v1.12"),
            "getmeili/meilisearch"
        );
        assert_eq!(
            normalize_image_repo("ghcr.io/org/app@sha256:abcdef"),
            "ghcr.io/org/app"
        );
    }

    #[test]
    fn flags_hardcoded_secrets_and_latest_tags() {
        let raw = r#"
[plugin]
slug = "test-app"
name = "Test App"
version = "1.0.0"
author = "tester"
description = "Test"
category = "database"

[runtime]
image = "example/db:latest"
internal_port = 5432

[runtime.default_env]
DB_PASSWORD = "hardcoded-bad-password"
"#;
        let m = PluginManifest::parse(raw).unwrap();
        let report = audit_plugin_manifest(&m, "", true);
        assert_eq!(report.failures, 1);
        assert!(report.warnings >= 2);
    }
}
