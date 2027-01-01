//! Core Bytebury platform integration, powered by the official `bibby` Rust SDK
//! ([`bibby::Bibby`]).
//!
//! One token (`BYTEBURY_API_TOKEN`, from https://bytebury.com/api-keys) powers
//! every Bytebury service out of the box: Vault (application configuration —
//! no local `.env` files), Geo, Mailer, Uploader, Images, PDF, Cron, Forms,
//! Webhooks, Monitors, and Vault.

use crate::prelude::*;
use bibby::pagination::PageParams;
use std::collections::BTreeMap;
use std::sync::{LazyLock, OnceLock};
use std::time::Duration as StdDuration;

pub use bibby::Bibby;

/// Default Bytebury Vault project name holding this app's secrets.
/// Overridable via `BYTEBURY_VAULT_PROJECT` (accepts a project name or numeric ID).
pub const DEFAULT_VAULT_PROJECT: &str = "homebody";

/// Signed download links from Bytebury Uploader are fetched directly (without
/// the API token) up to the 5 MB image limit.
const DOWNLOAD_TIMEOUT: StdDuration = StdDuration::from_secs(30);

/// Builds a [`Bibby`] client directly from process environment variables
/// (`BYTEBURY_API_TOKEN`, with `BYTEBURY_API_KEY` accepted as a fallback, and
/// optional `BYTEBURY_API_URL`) without touching any local `.env` file.
fn build_from_env() -> Option<Bibby> {
    let token = env::var("BYTEBURY_API_TOKEN")
        .or_else(|_| env::var("BYTEBURY_API_KEY"))
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())?;

    let mut builder = Bibby::builder().api_token(token);
    if let Ok(url) = env::var("BYTEBURY_API_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            builder = builder.base_url(trimmed);
        }
    }
    builder.build().ok()
}

/// Returns the shared [`Bibby`] SDK client configured from `BYTEBURY_API_TOKEN`.
///
/// Always `None` in unit/integration test builds (`cfg!(test)`) so `cargo test`
/// never sends real emails, webhooks, or Geo requests when a developer has
/// `BYTEBURY_API_TOKEN` exported in their shell.
pub fn from_env() -> Option<&'static Bibby> {
    if cfg!(test) {
        return None;
    }
    static CLIENT: OnceLock<Option<Bibby>> = OnceLock::new();
    CLIENT.get_or_init(build_from_env).as_ref()
}

/// Initializes and returns the core [`Bibby`] client configured from
/// `BYTEBURY_API_TOKEN`, or a disabled standalone client when running
/// self-hosted without a Bytebury API token.
pub fn init() -> Bibby {
    from_env().cloned().unwrap_or_else(|| {
        tracing::info!(
            "BYTEBURY_API_TOKEN is not set; running in self-hosted mode (sign in via homebody.cloud)."
        );
        Bibby::builder()
            .api_token("homebody-standalone-disabled")
            .build()
            .expect("Failed to construct standalone Bibby placeholder")
    })
}

/// Loads all secrets from Bytebury Vault into the process environment before
/// the multi-threaded Tokio runtime starts.
///
/// - Project: `BYTEBURY_VAULT_PROJECT` (defaults to [`DEFAULT_VAULT_PROJECT`]).
/// - Environment: `BYTEBURY_VAULT_ENV`, or `"development"` on localhost /
///   debug builds and `"production"` otherwise.
/// - Existing process environment variables are preserved so explicit overrides
///   (e.g. `PORT=8081`) always win.
/// - Set `BYTEBURY_VAULT_ENABLED=false` to skip Vault (used by CI / e2e).
///
/// # Safety
/// Must be called from the main thread before spawning worker threads so
/// `std::env::set_var` cannot race with concurrent environment reads.
pub fn load_vault_env() {
    if matches!(
        env::var("BYTEBURY_VAULT_ENABLED")
            .ok()
            .as_deref()
            .map(str::trim),
        Some("false" | "0" | "no")
    ) {
        return;
    }

    let explicit_project = env::var("BYTEBURY_VAULT_PROJECT")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let project = explicit_project
        .clone()
        .unwrap_or_else(|| DEFAULT_VAULT_PROJECT.to_string());
    let environment = vault_environment(
        env::var("BYTEBURY_VAULT_ENV").ok().as_deref(),
        env::var("APP_ORIGIN").ok().as_deref(),
        env::var("PUBLIC_SITE_URL").ok().as_deref(),
        cfg!(debug_assertions),
    );

    // Use a throwaway Bibby client inside this temporary runtime — never the
    // global `CLIENT` from `init()`/`from_env()`. `reqwest::Client` pools
    // HTTP/2 connections whose hyper driver tasks belong to the runtime that
    // opened them; dropping `rt` kills those tasks and would poison the global
    // client for every later Bytebury call (Mailer, Geo, Images, Webhooks).
    let secrets = {
        let Some(client) = build_from_env() else {
            if explicit_project.is_some() {
                panic!("BYTEBURY_API_TOKEN must be set when BYTEBURY_VAULT_PROJECT is configured.");
            }
            info!(
                "Skipping Bytebury Vault bootstrap (BYTEBURY_API_TOKEN not set; running standalone)."
            );
            return;
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to create Vault bootstrap runtime");

        match rt.block_on(fetch_vault_secrets(&client, &project, &environment)) {
            Ok(secrets) => secrets,
            Err(error) if explicit_project.is_none() => {
                // Fresh apps only need BYTEBURY_API_TOKEN and ADMIN_EMAILS; if no
                // Vault project has been set up yet, continue with env + admin panel.
                info!(
                    project = %project,
                    environment = %environment,
                    %error,
                    "Skipping Bytebury Vault bootstrap (default project not found or unreachable)."
                );
                return;
            }
            Err(error) => {
                panic!(
                    "Failed to load secrets from Bytebury Vault (project={project:?}, env={environment:?}): {error}"
                );
            }
        }
        // Both `client` and `rt` drop here before mutating env vars or
        // initializing the global `CLIENT` on the real Tokio runtime.
    };

    let mut applied = 0usize;
    for (key, value) in &secrets {
        let already_set = env::var_os(key).is_some_and(|v| !v.is_empty());
        if !already_set {
            // SAFETY: called on the main thread before Tokio spawns any worker threads.
            unsafe {
                env::set_var(key, value);
            }
            applied += 1;
        }
    }

    info!(
        project = %project,
        environment = %environment,
        loaded = applied,
        total = secrets.len(),
        "Loaded configuration from Bytebury Vault."
    );
}

async fn fetch_vault_secrets(
    client: &Bibby,
    project: &str,
    environment: &str,
) -> bibby::Result<BTreeMap<String, String>> {
    let project_id = resolve_vault_project_id(client, project).await?;
    let exported = client
        .vault()
        .export_json(project_id, Some(environment))
        .await?;
    Ok(exported.secrets)
}

async fn resolve_vault_project_id(client: &Bibby, project: &str) -> bibby::Result<i64> {
    if let Ok(id) = project.parse::<i64>() {
        return Ok(id);
    }

    let mut page = 1;
    loop {
        let listing = client
            .vault()
            .list_projects(&PageParams::new(page, 100))
            .await?;
        if let Some(found) = listing
            .data
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(project))
        {
            return Ok(found.id);
        }
        match listing.next_page() {
            Some(next) => page = next,
            None => {
                return Err(bibby::Error::InvalidConfig(format!(
                    "Bytebury Vault project {project:?} was not found"
                )));
            }
        }
    }
}

/// Determines which Vault environment to pull:
/// 1. Explicit `BYTEBURY_VAULT_ENV` if set.
/// 2. `"development"` if `APP_ORIGIN` or `PUBLIC_SITE_URL` points to localhost,
///    or `"production"` if it points to any non-loopback host.
/// 3. `"development"` in debug builds and `"production"` in release builds
///    when neither URL is set yet.
fn vault_environment(
    explicit: Option<&str>,
    app_origin: Option<&str>,
    public_site_url: Option<&str>,
    is_debug: bool,
) -> String {
    if let Some(env_name) = explicit.map(str::trim).filter(|v| !v.is_empty()) {
        return env_name.to_string();
    }

    if let Some(origin) = app_origin
        .or(public_site_url)
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return if is_localhost_url(origin) {
            "development".to_string()
        } else {
            "production".to_string()
        };
    }

    if is_debug {
        "development".to_string()
    } else {
        "production".to_string()
    }
}

fn is_localhost_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
    )
}

/// Downloads a pre-signed URL returned by [`bibby::uploader::UploaderClient::get`].
/// Signed links carry their own auth, so they are fetched without the API token.
pub async fn download_signed_url(url: &str) -> Result<Vec<u8>> {
    static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(DOWNLOAD_TIMEOUT)
            .build()
            .expect("HTTP client")
    });

    let response = HTTP.get(url).send().await?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(AppError::NotFound("No such image.".into()));
    }
    if !status.is_success() {
        return Err(AppError::Internal(format!(
            "Signed download link returned {status}"
        )));
    }
    Ok(response.bytes().await?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localhost_uses_development_and_remote_uses_production() {
        assert_eq!(
            vault_environment(None, Some("http://localhost:8080"), None, false),
            "development"
        );
        assert_eq!(
            vault_environment(None, Some("http://127.0.0.1:8080"), None, false),
            "development"
        );
        assert_eq!(
            vault_environment(None, Some("http://[::1]:8080"), None, false),
            "development"
        );
        assert_eq!(
            vault_environment(None, Some("https://app.bytebury.com"), None, true),
            "production"
        );
        assert_eq!(
            vault_environment(None, None, Some("https://example.com"), true),
            "production"
        );
    }

    #[test]
    fn falls_back_to_build_profile_and_honors_explicit_override() {
        assert_eq!(vault_environment(None, None, None, true), "development");
        assert_eq!(vault_environment(None, None, None, false), "production");
        assert_eq!(
            vault_environment(Some("staging"), Some("http://localhost:8080"), None, true),
            "staging"
        );
    }

    #[test]
    fn from_env_is_disabled_in_tests() {
        assert!(from_env().is_none());
    }
}
