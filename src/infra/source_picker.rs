//! Guided source pickers for Homebody services:
//! - Native desktop folder picker (`zenity` / `kdialog`) when a local GUI session is active
//! - Built-in server directory browser with automatic project-stack detection
//! - Guided GitHub sign-in (OAuth device flow via `gh`) and clickable repository picker
//!
//! All host-filesystem and `gh` CLI endpoints must be gated to authenticated admins.

use crate::infra::encryption;
use crate::prelude::*;
use sqlx::PgPool;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{LazyLock, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

static GITHUB_TOKEN_CACHE: LazyLock<RwLock<Option<String>>> = LazyLock::new(|| RwLock::new(None));

/// Hydrates the in-memory decrypted GitHub OAuth token from Postgres on startup
/// so private-repo deploys and the repo picker stay authenticated across
/// container restarts and upgrades.
pub async fn init_github_auth(db: &PgPool) {
    if let Some((_, token)) = load_github_auth(db).await {
        *GITHUB_TOKEN_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(token);
    }
}

/// Returns the decrypted persisted GitHub OAuth token if connected.
pub fn cached_github_token() -> Option<String> {
    GITHUB_TOKEN_CACHE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Returns the connected GitHub `@login` for `user_id` if present.
pub async fn user_github_account(db: &PgPool, user_id: PrimaryKey) -> Option<String> {
    sqlx::query_scalar!(
        "SELECT account FROM user_github_connections WHERE user_id = $1",
        user_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .map(|a| a.trim().to_string())
    .filter(|a| !a.is_empty())
}

/// Returns `true` when `user_id` already has a GitHub connection (their own
/// encrypted connection, or host-level `github_auth` when `allow_host_fallback`
/// is permitted on a self-hosted admin server). Never spawns a subprocess.
pub async fn is_github_connected_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
    allow_host_fallback: bool,
) -> bool {
    if user_github_account(db, user_id).await.is_some() {
        return true;
    }
    if allow_host_fallback {
        if cached_github_token().is_some() {
            return true;
        }
        return load_github_auth(db).await.is_some();
    }
    false
}

/// Loads a user's own encrypted GitHub connection `(account, token)`.
pub async fn load_user_github_auth(db: &PgPool, user_id: PrimaryKey) -> Option<(String, String)> {
    let row = sqlx::query!(
        "SELECT account, token_encrypted FROM user_github_connections WHERE user_id = $1",
        user_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()?;
    let token = encryption::decrypt(&row.token_encrypted).ok()?;
    if token.trim().is_empty() {
        return None;
    }
    Some((row.account, token))
}

/// Encrypts and persists a user's own GitHub OAuth or PAT token.
pub async fn save_user_github_auth(
    db: &PgPool,
    user_id: PrimaryKey,
    account: &str,
    token: &str,
) -> Result<()> {
    let clean = token.trim();
    if clean.is_empty() || clean.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(AppError::BadRequest(
            "Enter a valid GitHub access token.".to_string(),
        ));
    }
    let encrypted = encryption::encrypt(clean)?;
    sqlx::query!(
        r#"
        INSERT INTO user_github_connections (user_id, account, token_encrypted, updated_at)
        VALUES ($1, $2, $3, NOW())
        ON CONFLICT (user_id) DO UPDATE SET
            account = EXCLUDED.account,
            token_encrypted = EXCLUDED.token_encrypted,
            updated_at = NOW()
        "#,
        user_id,
        account.trim(),
        encrypted,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Validates a user-supplied GitHub Personal Access Token against GitHub's
/// `/user` API and stores it encrypted for `user_id`.
pub async fn connect_user_github_pat(
    db: &PgPool,
    user_id: PrimaryKey,
    raw_token: &str,
) -> Result<String> {
    let token = raw_token.trim();
    if token.len() < 16
        || token.len() > 255
        || token.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(AppError::BadRequest(
            "Paste a valid GitHub Personal Access Token (ghp_... or github_pat_...).".to_string(),
        ));
    }
    let resp = GITHUB_HTTP_CLIENT
        .get("https://api.github.com/user")
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| {
            AppError::BadRequest("Could not reach GitHub to verify your token.".to_string())
        })?;
    if !resp.status().is_success() {
        return Err(AppError::BadRequest(
            "GitHub rejected that token. Make sure it is active and has repo access.".to_string(),
        ));
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|_| AppError::BadRequest("GitHub returned an unexpected response.".to_string()))?;
    let login = body
        .get("login")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AppError::BadRequest("Could not read GitHub username for that token.".to_string())
        })?;
    save_user_github_auth(db, user_id, login, token).await?;
    Ok(login.to_string())
}

/// Disconnects a user's personal GitHub connection. Only clears the host-wide
/// `github_auth` / `gh` CLI credentials when `also_clear_host` is true (self-hosted admin).
pub async fn disconnect_user_github(
    db: &PgPool,
    user_id: PrimaryKey,
    also_clear_host: bool,
) -> Result<()> {
    sqlx::query!(
        "DELETE FROM user_github_connections WHERE user_id = $1",
        user_id
    )
    .execute(db)
    .await?;
    if also_clear_host {
        disconnect_github(db).await?;
    }
    Ok(())
}

/// Resolves the best GitHub token for a specific user (their own encrypted
/// connection first, falling back to host credentials ONLY when allowed).
pub async fn resolve_github_token_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
    allow_host_fallback: bool,
) -> Option<String> {
    if let Some((_, tok)) = load_user_github_auth(db, user_id).await {
        return Some(tok);
    }
    if allow_host_fallback {
        return resolve_github_token(db).await;
    }
    None
}

/// Resolves the best GitHub token for a project deploy or webhook sync:
/// acting user's connection first, then project owner's connection, then host
/// credentials only when `allow_host_fallback` is true.
pub async fn resolve_github_token_for_project(
    db: &PgPool,
    actor_user_id: Option<PrimaryKey>,
    project_owner_id: PrimaryKey,
    allow_host_fallback: bool,
) -> Option<String> {
    if let Some(uid) = actor_user_id
        && let Some((_, tok)) = load_user_github_auth(db, uid).await
    {
        return Some(tok);
    }
    if actor_user_id != Some(project_owner_id)
        && let Some((_, tok)) = load_user_github_auth(db, project_owner_id).await
    {
        return Some(tok);
    }
    if allow_host_fallback {
        return resolve_github_token(db).await;
    }
    None
}

/// Resolves the best available GitHub OAuth token from the in-memory cache,
/// Postgres `github_auth`, or host `gh` CLI (hydrating the cache if found).
pub async fn resolve_github_token(db: &PgPool) -> Option<String> {
    if let Some(tok) = cached_github_token() {
        return Some(tok);
    }
    if let Some((_, tok)) = load_github_auth(db).await {
        *GITHUB_TOKEN_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(tok.clone());
        return Some(tok);
    }
    if let Some(tok) = read_gh_cli_token().await {
        *GITHUB_TOKEN_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(tok.clone());
        return Some(tok);
    }
    None
}

#[derive(Debug, Clone, Default)]
pub struct GitHubAuthScopes {
    pub authenticated: bool,
    pub account: Option<String>,
    pub has_workflow_scope: bool,
    pub has_packages_scope: bool,
    pub has_write_packages_scope: bool,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GhcrPushTokenCheck {
    pub valid: bool,
    pub can_push_packages: bool,
    pub login: Option<String>,
}

type GhcrCheckCache = std::collections::HashMap<[u8; 32], (std::time::Instant, GhcrPushTokenCheck)>;

static GITHUB_GHCR_CHECK_CACHE: LazyLock<tokio::sync::Mutex<GhcrCheckCache>> =
    LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

fn parse_oauth_scopes_header(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn scopes_allow_ghcr_push(raw_scopes_header: Option<&str>) -> bool {
    match raw_scopes_header {
        // Fine-grained PATs and GitHub App tokens omit `X-OAuth-Scopes`; allow attempt.
        None => true,
        Some(raw) => parse_oauth_scopes_header(raw)
            .iter()
            .any(|s| s == "write:packages"),
    }
}

/// Verifies whether `token` is accepted by GitHub and includes the
/// `write:packages` scope required to `docker push` to `ghcr.io`.
/// Cached for 120s keyed by SHA-256(token).
pub async fn inspect_token_for_ghcr_push(token: &str) -> GhcrPushTokenCheck {
    use sha2::{Digest, Sha256};

    let token = token.trim();
    if token.is_empty() {
        return GhcrPushTokenCheck {
            valid: false,
            can_push_packages: false,
            login: None,
        };
    }

    let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    {
        let cache = GITHUB_GHCR_CHECK_CACHE.lock().await;
        if let Some((at, info)) = cache.get(&key)
            && at.elapsed() < GITHUB_SCOPES_TTL
        {
            return info.clone();
        }
    }

    let optimistic = GhcrPushTokenCheck {
        valid: true,
        can_push_packages: true,
        login: None,
    };

    let Ok(resp) = GITHUB_HTTP_CLIENT
        .get("https://api.github.com/user")
        .timeout(Duration::from_secs(4))
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    else {
        return optimistic;
    };

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        let info = GhcrPushTokenCheck {
            valid: false,
            can_push_packages: false,
            login: None,
        };
        let mut cache = GITHUB_GHCR_CHECK_CACHE.lock().await;
        if cache.len() >= 128 {
            cache.clear();
        }
        cache.insert(key, (std::time::Instant::now(), info.clone()));
        return info;
    }

    if !resp.status().is_success() {
        return optimistic;
    }

    let raw_scopes = resp
        .headers()
        .get("x-oauth-scopes")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let can_push_packages = scopes_allow_ghcr_push(raw_scopes.as_deref());
    let login = resp.json::<serde_json::Value>().await.ok().and_then(|v| {
        v.get("login")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });

    let info = GhcrPushTokenCheck {
        valid: true,
        can_push_packages,
        login,
    };
    let mut cache = GITHUB_GHCR_CHECK_CACHE.lock().await;
    if cache.len() >= 128 {
        cache.clear();
    }
    cache.insert(key, (std::time::Instant::now(), info.clone()));
    info
}

static GITHUB_HTTP_CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("homebody/0.1")
        .build()
        .expect("GitHub HTTP client init")
});

static GITHUB_SCOPES_CACHE: std::sync::LazyLock<
    tokio::sync::Mutex<Option<(String, std::time::Instant, GitHubAuthScopes)>>,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(None));
const GITHUB_SCOPES_TTL: Duration = Duration::from_secs(120);

/// Queries GitHub's `/user` endpoint (cached 120s per token) to verify the
/// active account and inspect `X-OAuth-Scopes`.
pub async fn inspect_github_scopes(db: &PgPool) -> GitHubAuthScopes {
    let mut info = GitHubAuthScopes::default();
    let Some(token) = resolve_github_token(db).await else {
        return info;
    };

    {
        let cache = GITHUB_SCOPES_CACHE.lock().await;
        if let Some((ref cached_tok, at, ref cached_info)) = *cache
            && cached_tok == &token
            && at.elapsed() < GITHUB_SCOPES_TTL
        {
            return cached_info.clone();
        }
    }

    info.authenticated = true;
    if let Some((acct, _)) = load_github_auth(db).await
        && !acct.trim().is_empty()
    {
        info.account = Some(acct);
    }

    if let Ok(resp) = GITHUB_HTTP_CLIENT
        .get("https://api.github.com/user")
        .timeout(Duration::from_secs(4))
        .bearer_auth(&token)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
    {
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            info.authenticated = false;
            return info;
        }
        if let Some(raw_scopes) = resp
            .headers()
            .get("x-oauth-scopes")
            .and_then(|v| v.to_str().ok())
        {
            let scopes = parse_oauth_scopes_header(raw_scopes);
            info.has_workflow_scope = scopes.iter().any(|s| s == "workflow");
            info.has_write_packages_scope = scopes.iter().any(|s| s == "write:packages");
            info.has_packages_scope =
                info.has_write_packages_scope || scopes.iter().any(|s| s == "read:packages");
            info.scopes = scopes;
        } else {
            // Fine-grained PATs omit X-OAuth-Scopes; optimistically allow attempt.
            info.has_workflow_scope = true;
            info.has_packages_scope = true;
            info.has_write_packages_scope = true;
        }
        if info.account.is_none()
            && let Ok(v) = resp.json::<serde_json::Value>().await
            && let Some(login) = v.get("login").and_then(|s| s.as_str())
            && !login.is_empty()
        {
            info.account = Some(login.to_string());
        }
    }

    *GITHUB_SCOPES_CACHE.lock().await = Some((token, std::time::Instant::now(), info.clone()));
    info
}

async fn load_github_auth(db: &PgPool) -> Option<(String, String)> {
    let row = sqlx::query!("SELECT account, token_encrypted FROM github_auth WHERE id = 1")
        .fetch_optional(db)
        .await
        .ok()
        .flatten()?;
    let token = encryption::decrypt(&row.token_encrypted).ok()?;
    if token.trim().is_empty() {
        return None;
    }
    Some((row.account, token))
}

async fn save_github_auth(db: &PgPool, account: &str, token: &str) {
    let clean = token.trim();
    if clean.is_empty() {
        return;
    }
    let Ok(encrypted) = encryption::encrypt(clean) else {
        return;
    };
    let _ = sqlx::query!(
        r#"
        INSERT INTO github_auth (id, account, token_encrypted, updated_at)
        VALUES (1, $1, $2, NOW())
        ON CONFLICT (id) DO UPDATE SET
            account = EXCLUDED.account,
            token_encrypted = EXCLUDED.token_encrypted,
            updated_at = NOW()
        "#,
        account.trim(),
        encrypted,
    )
    .execute(db)
    .await;
    *GITHUB_TOKEN_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some(clean.to_string());
    *GITHUB_SCOPES_CACHE.lock().await = None;
}

/// Signs out of GitHub by clearing the persisted encrypted token and best-effort
/// logging out of host `gh` CLI.
pub async fn disconnect_github(db: &PgPool) -> Result<()> {
    sqlx::query!("DELETE FROM github_auth WHERE id = 1")
        .execute(db)
        .await?;
    *GITHUB_TOKEN_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
    *GITHUB_SCOPES_CACHE.lock().await = None;
    let _ = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("gh")
            .args(["auth", "logout", "--hostname", "github.com"])
            .env("GH_PROMPT_DISABLED", "1")
            .stdin(Stdio::null())
            .output(),
    )
    .await;
    Ok(())
}

async fn read_gh_cli_token() -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new("gh").args(["auth", "token"]).output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!tok.is_empty()).then_some(tok)
}

#[derive(Debug, Clone)]
pub struct DirEntryItem {
    pub name: String,
    pub path: String,
    pub encoded_path: String,
    pub stack_tags: Vec<&'static str>,
    pub is_project: bool,
}

#[derive(Debug, Clone)]
pub struct DirListing {
    pub current_path: String,
    pub current_name: String,
    pub current_tags: Vec<&'static str>,
    pub parent_path: Option<String>,
    pub encoded_parent_path: Option<String>,
    pub home_path: String,
    pub encoded_home_path: String,
    pub entries: Vec<DirEntryItem>,
}

fn encode_query_value(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NativePickOutcome {
    Selected {
        path: String,
        name: String,
        tags: Vec<&'static str>,
    },
    Cancelled,
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct GitHubRepo {
    pub name: String,
    pub full_name: String,
    pub url: String,
    pub default_branch: String,
    pub is_private: bool,
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct GitHubReposState {
    pub oauth_configured: bool,
    pub can_use_gh_cli: bool,
    pub gh_installed: bool,
    pub authenticated: bool,
    pub account: Option<String>,
    pub repos: Vec<GitHubRepo>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GitHubConnectionStatus {
    pub oauth_configured: bool,
    pub can_use_gh_cli: bool,
    pub gh_installed: bool,
    pub authenticated: bool,
    pub account: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GitHubLoginChallenge {
    pub user_code: String,
    pub verification_uri: String,
}

pub fn home_directory() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Detects common application stack markers inside a folder so users can spot
/// deployable projects at a glance.
pub fn detect_project_tags(dir: &Path) -> Vec<&'static str> {
    let mut tags = Vec::new();
    if dir.join("Dockerfile").is_file() {
        tags.push("Dockerfile");
    }
    if dir.join("Cargo.toml").is_file() {
        tags.push("Rust");
    }
    if dir.join("package.json").is_file() {
        tags.push("Node");
    }
    if dir.join("go.mod").is_file() {
        tags.push("Go");
    }
    if dir.join("pyproject.toml").is_file() || dir.join("requirements.txt").is_file() {
        tags.push("Python");
    }
    if dir.join("index.html").is_file() && tags.is_empty() {
        tags.push("Static");
    }
    if dir.join(".git").exists() && tags.len() < 3 {
        tags.push("Git");
    }
    tags
}

pub fn folder_basename(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("app")
        .to_string()
}

/// Lists subdirectories of `requested` (defaulting to `$HOME`), sorting detected
/// code projects first.
pub fn list_directory(requested: Option<&str>) -> Result<DirListing> {
    let home = home_directory();
    let raw = requested
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.clone());

    let canonical = std::fs::canonicalize(&raw)
        .map_err(|_| AppError::BadRequest(format!("Folder '{}' does not exist.", raw.display())))?;
    if !canonical.is_dir() {
        return Err(AppError::BadRequest(format!(
            "'{}' is not a folder.",
            canonical.display()
        )));
    }

    let read_dir = std::fs::read_dir(&canonical).map_err(|err| {
        AppError::BadRequest(format!(
            "Cannot read folder '{}': {err}",
            canonical.display()
        ))
    })?;

    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let Ok(file_type) = item.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = item.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = item.path();
        let path_str = path.to_string_lossy().to_string();
        let stack_tags = detect_project_tags(&path);
        let is_project = !stack_tags.is_empty();
        entries.push(DirEntryItem {
            name,
            encoded_path: encode_query_value(&path_str),
            path: path_str,
            stack_tags,
            is_project,
        });
    }

    entries.sort_by(|a, b| {
        b.is_project
            .cmp(&a.is_project)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    entries.truncate(120);

    let current_tags = detect_project_tags(&canonical);
    let parent_path = canonical
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| !p.is_empty());
    let encoded_parent_path = parent_path.as_deref().map(encode_query_value);
    let home_path = home.to_string_lossy().to_string();
    let encoded_home_path = encode_query_value(&home_path);

    Ok(DirListing {
        current_path: canonical.to_string_lossy().to_string(),
        current_name: folder_basename(&canonical),
        current_tags,
        parent_path,
        encoded_parent_path,
        home_path,
        encoded_home_path,
        entries,
    })
}

/// Attempts to open the host OS's native folder picker (`zenity` or `kdialog`)
/// when a desktop display session is present.
pub async fn pick_native_folder(start_dir: Option<&str>) -> NativePickOutcome {
    let has_display = env::var_os("DISPLAY").is_some() || env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_display {
        return NativePickOutcome::Unavailable;
    }

    let start = start_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(home_directory);

    let mut start_with_slash = start.to_string_lossy().to_string();
    if !start_with_slash.ends_with('/') {
        start_with_slash.push('/');
    }

    // Try zenity first (GTK / GNOME / Hyprland / Omarchy)
    if let Ok(fut) = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("zenity")
            .args([
                "--file-selection",
                "--directory",
                "--title=Choose Project Folder — Homebody",
                &format!("--filename={start_with_slash}"),
            ])
            .output(),
    )
    .await
    {
        match fut {
            Ok(out) if out.status.success() => {
                let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !chosen.is_empty() {
                    let path = PathBuf::from(&chosen);
                    return NativePickOutcome::Selected {
                        name: folder_basename(&path),
                        tags: detect_project_tags(&path),
                        path: chosen,
                    };
                }
                return NativePickOutcome::Cancelled;
            }
            Ok(out) if out.status.code() == Some(1) => return NativePickOutcome::Cancelled,
            _ => {}
        }
    }

    // Fallback to kdialog (KDE)
    if let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("kdialog")
            .args([
                "--getexistingdirectory",
                &start.to_string_lossy(),
                "--title",
                "Choose Project Folder — Homebody",
            ])
            .output(),
    )
    .await
    {
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !chosen.is_empty() {
                let path = PathBuf::from(&chosen);
                return NativePickOutcome::Selected {
                    name: folder_basename(&path),
                    tags: detect_project_tags(&path),
                    path: chosen,
                };
            }
            return NativePickOutcome::Cancelled;
        }
        if out.status.code() == Some(1) {
            return NativePickOutcome::Cancelled;
        }
    }

    NativePickOutcome::Unavailable
}

/// Lists GitHub repositories for a specific signed-in user. Always checks the
/// user's own `user_github_connections` row first, and only falls back to host
/// `gh` CLI / `github_auth` when `allow_host_fallback` is true (self-hosted admin).
/// Lightweight GitHub connection status for Settings -> Integrations without
/// fetching the user's repository list from GitHub.
pub async fn github_connection_status(
    db: &PgPool,
    user_id: PrimaryKey,
    allow_host_fallback: bool,
) -> GitHubConnectionStatus {
    let mut status = GitHubConnectionStatus {
        oauth_configured: crate::infra::auth::github::is_configured(),
        can_use_gh_cli: allow_host_fallback,
        ..Default::default()
    };

    if let Some((acct, _)) = load_user_github_auth(db, user_id).await {
        status.authenticated = true;
        status.account = (!acct.trim().is_empty()).then_some(acct);
        return status;
    }

    if !allow_host_fallback {
        return status;
    }

    if let Some((acct, tok)) = load_github_auth(db).await {
        status.authenticated = true;
        status.account = (!acct.trim().is_empty()).then_some(acct);
        *GITHUB_TOKEN_CACHE
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(tok);
        return status;
    }

    if let Some(status_out) = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("gh").args(["auth", "status"]).output(),
    )
    .await
    .ok()
    .and_then(|r| r.ok())
    {
        status.gh_installed = true;
        if status_out.status.success() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&status_out.stdout),
                String::from_utf8_lossy(&status_out.stderr)
            );
            status.authenticated = true;
            status.account = parse_gh_active_account(&combined);
            if let Some(tok) = read_gh_cli_token().await {
                save_github_auth(db, status.account.as_deref().unwrap_or_default(), &tok).await;
            }
        }
    }

    status
}

pub async fn fetch_github_repos_for_user(
    db: &PgPool,
    user_id: PrimaryKey,
    allow_host_fallback: bool,
) -> GitHubReposState {
    let mut state = GitHubReposState {
        oauth_configured: crate::infra::auth::github::is_configured(),
        can_use_gh_cli: allow_host_fallback,
        ..Default::default()
    };

    let mut persist_to_user = false;
    let token = if let Some((acct, tok)) = load_user_github_auth(db, user_id).await {
        state.authenticated = true;
        state.account = (!acct.trim().is_empty()).then_some(acct);
        persist_to_user = true;
        Some(tok)
    } else if allow_host_fallback {
        let status_out = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new("gh").args(["auth", "status"]).output(),
        )
        .await
        .ok()
        .and_then(|r| r.ok());

        if let Some(status_out) = status_out {
            state.gh_installed = true;
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&status_out.stdout),
                String::from_utf8_lossy(&status_out.stderr)
            );
            if status_out.status.success() {
                state.authenticated = true;
                state.account = parse_gh_active_account(&combined);
                if let Some(tok) = read_gh_cli_token().await {
                    save_github_auth(db, state.account.as_deref().unwrap_or_default(), &tok).await;
                    Some(tok)
                } else {
                    load_github_auth(db).await.map(|(_, t)| t)
                }
            } else if let Some((acct, tok)) = load_github_auth(db).await {
                state.authenticated = true;
                state.account = (!acct.trim().is_empty()).then_some(acct);
                *GITHUB_TOKEN_CACHE
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(tok.clone());
                Some(tok)
            } else {
                return state;
            }
        } else if let Some((acct, tok)) = load_github_auth(db).await {
            state.authenticated = true;
            state.account = (!acct.trim().is_empty()).then_some(acct);
            *GITHUB_TOKEN_CACHE
                .write()
                .unwrap_or_else(|e| e.into_inner()) = Some(tok.clone());
            Some(tok)
        } else {
            return state;
        }
    } else {
        return state;
    };

    let Some(token) = token else {
        state.error =
            Some("GitHub token unavailable: disconnect and connect again to refresh.".to_string());
        return state;
    };

    let client = &*GITHUB_HTTP_CLIENT;

    // Resolve GitHub username if we didn't have it stored yet.
    if state.account.is_none()
        && let Ok(resp) = client
            .get("https://api.github.com/user")
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
        && resp.status().is_success()
        && let Ok(user_json) = resp.json::<serde_json::Value>().await
        && let Some(login) = user_json.get("login").and_then(|v| v.as_str())
        && !login.is_empty()
    {
        state.account = Some(login.to_string());
        if persist_to_user {
            let _ = save_user_github_auth(db, user_id, login, &token).await;
        } else {
            save_github_auth(db, login, &token).await;
        }
    }

    // Fetch personal + organization + collaborator repos (public AND private),
    // sorted by most recently updated (up to 2 pages = 200 repos).
    for page in 1..=2 {
        let url = format!(
            "https://api.github.com/user/repos?visibility=all&affiliation=owner,collaborator,organization_member&sort=updated&direction=desc&per_page=100&page={page}"
        );
        let resp = match client
            .get(&url)
            .bearer_auth(&token)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                state.error = Some(format!("Could not reach GitHub API: {err}"));
                break;
            }
        };

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
            state.error = Some(
                "GitHub token expired or was revoked. Disconnect and connect again.".to_string(),
            );
            break;
        }
        if !resp.status().is_success() {
            state.error = Some(format!(
                "GitHub API returned HTTP {} while listing repositories.",
                resp.status().as_u16()
            ));
            break;
        }

        let items: Vec<serde_json::Value> = match resp.json().await {
            Ok(v) => v,
            Err(_) => {
                state.error = Some("Failed to parse GitHub repositories response.".to_string());
                break;
            }
        };

        let count = items.len();
        for item in items {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let full_name = item
                .get("full_name")
                .and_then(|v| v.as_str())
                .unwrap_or(&name)
                .to_string();
            let html_url = item
                .get("html_url")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let default_branch = item
                .get("default_branch")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("main")
                .to_string();
            let is_private = item
                .get("private")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let description = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            if !html_url.is_empty() {
                state.repos.push(GitHubRepo {
                    name,
                    full_name,
                    url: html_url,
                    default_branch,
                    is_private,
                    description,
                });
            }
        }

        if count < 100 {
            break;
        }
    }

    state
}

fn parse_gh_active_account(output: &str) -> Option<String> {
    let mut current: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        let rest = trimmed
            .split("account ")
            .nth(1)
            .or_else(|| trimmed.split("Logged in to github.com as ").nth(1));
        if let Some(rest) = rest {
            let acct = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .to_string();
            if !acct.is_empty() {
                current = Some(acct);
            }
        }
        if trimmed.contains("Active account: true") && current.is_some() {
            return current;
        }
    }
    current
}

#[derive(Debug, Clone)]
enum DeviceLoginOutcome {
    Pending,
    Succeeded,
    Failed(String),
}

static GITHUB_DEVICE_LOGIN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static GITHUB_DEVICE_LOGIN_STATE: LazyLock<std::sync::Mutex<Option<(u64, DeviceLoginOutcome)>>> =
    LazyLock::new(|| std::sync::Mutex::new(None));

/// Consumes any failure from the most recent GitHub device-code login attempt
/// so polling UI can stop spinning and display an actionable message.
pub fn take_github_device_login_error() -> Option<String> {
    let mut guard = GITHUB_DEVICE_LOGIN_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some((_, DeviceLoginOutcome::Failed(_))) = guard.as_ref()
        && let Some((_, DeviceLoginOutcome::Failed(msg))) = guard.take()
    {
        return Some(msg);
    }
    None
}

/// Returns `true` if the most recent GitHub device-code login finished
/// successfully (clears the marker once consumed).
pub fn take_github_device_login_succeeded() -> bool {
    let mut guard = GITHUB_DEVICE_LOGIN_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if matches!(guard.as_ref(), Some((_, DeviceLoginOutcome::Succeeded))) {
        guard.take();
        return true;
    }
    false
}

/// Starts a GitHub OAuth device-code login via `gh auth login --web` in an
/// isolated ephemeral `GH_CONFIG_DIR`, returning the one-time code and
/// verification URL while draining `stderr` in the background until login
/// completes, then persisting the encrypted OAuth token into Postgres.
pub async fn start_github_device_login(db: PgPool) -> Result<GitHubLoginChallenge> {
    let run_id = GITHUB_DEVICE_LOGIN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_config_dir =
        std::env::temp_dir().join(format!("hb-gh-login-{}-{nonce}", std::process::id()));
    tokio::fs::create_dir_all(&tmp_config_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Could not prepare temp GitHub dir: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tokio::fs::set_permissions(&tmp_config_dir, std::fs::Permissions::from_mode(0o700))
            .await;
    }

    let mut child = match Command::new("gh")
        .args([
            "auth",
            "login",
            "--hostname",
            "github.com",
            "--git-protocol",
            "https",
            "--web",
            "--insecure-storage",
            "--scopes",
            "repo,admin:repo_hook,read:org,read:packages,write:packages,workflow",
        ])
        .env("GH_CONFIG_DIR", &tmp_config_dir)
        .env("BROWSER", "true")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => {
            let _ = tokio::fs::remove_dir_all(&tmp_config_dir).await;
            return Err(AppError::BadRequest(
                "GitHub CLI (`gh`) is not installed on this host. You can still paste any public Git URL directly."
                    .to_string(),
            ));
        }
    };

    // Send a newline so `gh` proceeds past "Press Enter to open github.com in your browser..."
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"\n").await;
    }

    let stderr = match child.stderr.take() {
        Some(s) => s,
        None => {
            let _ = child.kill().await;
            let _ = tokio::fs::remove_dir_all(&tmp_config_dir).await;
            return Err(AppError::Internal(
                "Could not read GitHub login output.".into(),
            ));
        }
    };
    let mut lines = BufReader::new(stderr).lines();

    let mut user_code: Option<String> = None;
    let mut verification_uri = "https://github.com/login/device".to_string();

    let read_result = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(code) = extract_device_code(&line) {
                user_code = Some(code);
            }
            if let Some(url) = line
                .split_whitespace()
                .find(|t| t.starts_with("https://github.com/login/device"))
            {
                verification_uri = url.trim_end_matches(&['.', ',', ')'][..]).to_string();
            }
            if user_code.is_some() {
                break;
            }
        }
    })
    .await;

    if read_result.is_err() || user_code.is_none() {
        let _ = child.kill().await;
        let _ = tokio::fs::remove_dir_all(&tmp_config_dir).await;
        return Err(AppError::BadRequest(
            "Could not start GitHub device login. Try pasting a public Git URL or signing in with `gh auth login`."
                .to_string(),
        ));
    }

    *GITHUB_DEVICE_LOGIN_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some((run_id, DeviceLoginOutcome::Pending));

    // Keep `gh auth login` AND its `stderr` reader alive in the background (max
    // 5 minutes). Closing `stderr` early causes `SIGPIPE` when `gh` prints
    // "Authentication complete." right after browser approval.
    tokio::spawn(async move {
        let drain_stderr = tokio::spawn(async move {
            let mut last_line = String::new();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    last_line = trimmed.to_string();
                }
            }
            last_line
        });

        let outcome = match tokio::time::timeout(Duration::from_secs(300), child.wait()).await {
            Ok(Ok(status)) if status.success() => {
                let _ = drain_stderr.await;
                let tok = tokio::time::timeout(
                    Duration::from_secs(4),
                    Command::new("gh")
                        .args(["auth", "token", "--hostname", "github.com"])
                        .env("GH_CONFIG_DIR", &tmp_config_dir)
                        .env_remove("GH_TOKEN")
                        .env_remove("GITHUB_TOKEN")
                        .output(),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|t| !t.is_empty());

                if let Some(tok) = tok {
                    let account = match tokio::time::timeout(
                        Duration::from_secs(4),
                        Command::new("gh")
                            .args(["auth", "status"])
                            .env("GH_CONFIG_DIR", &tmp_config_dir)
                            .env_remove("GH_TOKEN")
                            .env_remove("GITHUB_TOKEN")
                            .output(),
                    )
                    .await
                    {
                        Ok(Ok(out)) => {
                            let combined = format!(
                                "{}\n{}",
                                String::from_utf8_lossy(&out.stdout),
                                String::from_utf8_lossy(&out.stderr)
                            );
                            parse_gh_active_account(&combined).unwrap_or_default()
                        }
                        _ => String::new(),
                    };
                    save_github_auth(&db, &account, &tok).await;
                    DeviceLoginOutcome::Succeeded
                } else {
                    DeviceLoginOutcome::Failed(
                        "GitHub authorization finished, but no OAuth token was returned. Try again."
                            .to_string(),
                    )
                }
            }
            Ok(Ok(_)) => {
                let last_err = drain_stderr.await.unwrap_or_default();
                let detail = if last_err.is_empty() {
                    "GitHub authorization did not complete. Click Enable Cloud Builds to try again."
                        .to_string()
                } else {
                    format!("GitHub authorization failed: {last_err}")
                };
                DeviceLoginOutcome::Failed(detail)
            }
            Ok(Err(e)) => {
                let _ = drain_stderr.await;
                DeviceLoginOutcome::Failed(format!("GitHub login process error: {e}"))
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = drain_stderr.await;
                DeviceLoginOutcome::Failed(
                    "GitHub device code expired after 5 minutes. Click Enable Cloud Builds for a fresh code."
                        .to_string(),
                )
            }
        };

        let _ = tokio::fs::remove_dir_all(&tmp_config_dir).await;
        let mut guard = GITHUB_DEVICE_LOGIN_STATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_none_or(|(id, _)| *id == run_id) {
            *guard = Some((run_id, outcome));
        }
    });

    Ok(GitHubLoginChallenge {
        user_code: user_code.unwrap_or_default(),
        verification_uri,
    })
}

fn extract_device_code(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        if clean.len() == 9 {
            let bytes = clean.as_bytes();
            if bytes[4] == b'-'
                && bytes[0..4]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && bytes[5..9]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(clean.to_string());
            }
        }
    }
    None
}

/// Extracts `(owner, repo)` from a GitHub HTTPS, SSH, or `owner/repo` reference.
pub fn parse_github_owner_repo(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let path = if let Some(rest) = trimmed.strip_prefix("git@github.com:") {
        rest
    } else if let Some(rest) = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("http://github.com/"))
        .or_else(|| trimmed.strip_prefix("https://www.github.com/"))
        .or_else(|| trimmed.strip_prefix("ssh://git@github.com/"))
    {
        rest
    } else if !trimmed.contains("://") && !trimmed.contains('@') && trimmed.contains('/') {
        trimmed
    } else {
        return None;
    };

    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or(path)
        .trim_matches('/')
        .strip_suffix(".git")
        .unwrap_or(path.trim_matches('/'));

    let mut parts = path.split('/');
    let owner = parts.next()?.trim();
    let repo = parts.next()?.trim();
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let valid_seg = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

#[derive(Debug, Clone)]
pub struct RepoWebhookSyncStatus {
    pub repo: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProjectWebhookSyncReport {
    pub github_connected: bool,
    pub webhook_url_public: bool,
    pub results: Vec<RepoWebhookSyncStatus>,
}

impl ProjectWebhookSyncReport {
    pub fn all_synced(&self) -> bool {
        !self.results.is_empty() && self.results.iter().all(|r| r.ok)
    }

    pub fn any_failed(&self) -> bool {
        self.results.iter().any(|r| !r.ok)
    }
}

async fn sync_single_repo_webhook(
    client: &reqwest::Client,
    token: &str,
    owner: &str,
    repo: &str,
    webhook_url: &str,
    webhook_secret: &str,
    force_update: bool,
) -> RepoWebhookSyncStatus {
    let full = format!("{owner}/{repo}");
    let list_url = format!("https://api.github.com/repos/{owner}/{repo}/hooks?per_page=100");
    let list_resp = match client
        .get(&list_url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return RepoWebhookSyncStatus {
                repo: full,
                ok: false,
                detail: format!("Could not reach GitHub API ({err})"),
            };
        }
    };

    if list_resp.status() == reqwest::StatusCode::FORBIDDEN
        || list_resp.status() == reqwest::StatusCode::NOT_FOUND
    {
        return RepoWebhookSyncStatus {
            repo: full,
            ok: false,
            detail: "Needs repo admin/webhook permission — reconnect GitHub in Settings or add manually."
                .into(),
        };
    }
    if !list_resp.status().is_success() {
        return RepoWebhookSyncStatus {
            repo: full,
            ok: false,
            detail: format!("GitHub API returned HTTP {}", list_resp.status().as_u16()),
        };
    }

    let hooks: Vec<serde_json::Value> = list_resp.json().await.unwrap_or_default();
    let existing = hooks.iter().find(|h| {
        h.get("config")
            .and_then(|c| c.get("url"))
            .and_then(|u| u.as_str())
            .is_some_and(|u| u.trim_end_matches('/') == webhook_url.trim_end_matches('/'))
    });

    if let Some(hook) = existing {
        let hook_id = hook.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let active = hook
            .get("active")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let events: Vec<&str> = hook
            .get("events")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|e| e.as_str()).collect())
            .unwrap_or_default();
        let has_push = events.contains(&"push") || events.contains(&"*");
        let has_pr = events.contains(&"pull_request") || events.contains(&"*");

        if !force_update && active && has_push && has_pr {
            return RepoWebhookSyncStatus {
                repo: full,
                ok: true,
                detail: "Synced automatically".into(),
            };
        }

        if hook_id > 0 {
            let patch_url = format!("https://api.github.com/repos/{owner}/{repo}/hooks/{hook_id}");
            let body = serde_json::json!({
                "active": true,
                "events": ["push", "pull_request"],
                "config": {
                    "url": webhook_url,
                    "content_type": "json",
                    "secret": webhook_secret,
                    "insecure_ssl": "0"
                }
            });
            match client
                .patch(&patch_url)
                .bearer_auth(token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    return RepoWebhookSyncStatus {
                        repo: full,
                        ok: true,
                        detail: "Updated automatically".into(),
                    };
                }
                Ok(resp) => {
                    return RepoWebhookSyncStatus {
                        repo: full,
                        ok: false,
                        detail: format!(
                            "Could not update webhook (HTTP {}) — reconnect GitHub or update manually.",
                            resp.status().as_u16()
                        ),
                    };
                }
                Err(err) => {
                    return RepoWebhookSyncStatus {
                        repo: full,
                        ok: false,
                        detail: format!("Webhook update failed ({err})"),
                    };
                }
            }
        }
    }

    let create_url = format!("https://api.github.com/repos/{owner}/{repo}/hooks");
    let body = serde_json::json!({
        "name": "web",
        "active": true,
        "events": ["push", "pull_request"],
        "config": {
            "url": webhook_url,
            "content_type": "json",
            "secret": webhook_secret,
            "insecure_ssl": "0"
        }
    });
    match client
        .post(&create_url)
        .bearer_auth(token)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .json(&body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => RepoWebhookSyncStatus {
            repo: full,
            ok: true,
            detail: "Installed automatically".into(),
        },
        Ok(resp) if resp.status() == reqwest::StatusCode::UNPROCESSABLE_ENTITY => {
            RepoWebhookSyncStatus {
                repo: full,
                ok: true,
                detail: "Synced automatically".into(),
            }
        }
        Ok(resp) if resp.status() == reqwest::StatusCode::FORBIDDEN || resp.status() == reqwest::StatusCode::NOT_FOUND => {
            RepoWebhookSyncStatus {
                repo: full,
                ok: false,
                detail: "Needs repo admin/webhook permission — reconnect GitHub in Settings or add manually."
                    .into(),
            }
        }
        Ok(resp) => RepoWebhookSyncStatus {
            repo: full,
            ok: false,
            detail: format!("GitHub webhook install failed (HTTP {})", resp.status().as_u16()),
        },
        Err(err) => RepoWebhookSyncStatus {
            repo: full,
            ok: false,
            detail: format!("Could not reach GitHub API ({err})"),
        },
    }
}

/// Parameters for syncing GitHub webhooks across a project's Git repositories.
pub struct ProjectWebhookSyncInput<'a> {
    pub project_id: PrimaryKey,
    pub actor_user_id: Option<PrimaryKey>,
    pub project_owner_id: PrimaryKey,
    pub webhook_url: &'a str,
    pub webhook_secret: &'a str,
    pub force_update: bool,
    pub allow_host_github_token: bool,
}

/// Automatically ensures the project's GitHub webhook (`push` + `pull_request`
/// with HMAC-SHA256 secret) is installed on every GitHub repository attached to
/// active services in `input.project_id`.
pub async fn sync_project_github_webhooks(
    db: &PgPool,
    input: ProjectWebhookSyncInput<'_>,
) -> ProjectWebhookSyncReport {
    let ProjectWebhookSyncInput {
        project_id,
        actor_user_id,
        project_owner_id,
        webhook_url,
        webhook_secret,
        force_update,
        allow_host_github_token,
    } = input;
    let mut report = ProjectWebhookSyncReport {
        github_connected: false,
        webhook_url_public: webhook_url.starts_with("https://"),
        results: Vec::new(),
    };

    let git_urls: Vec<String> = sqlx::query_scalar!(
        r#"
        SELECT DISTINCT git_repo
          FROM services
         WHERE project_id = $1
           AND source_kind = 'git'
           AND scheduled_delete_at IS NULL
           AND git_repo <> ''
        "#,
        project_id
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let mut repos: Vec<(String, String)> = Vec::new();
    for raw in git_urls {
        if let Some(pair) = parse_github_owner_repo(&raw)
            && !repos
                .iter()
                .any(|(o, r)| o.eq_ignore_ascii_case(&pair.0) && r.eq_ignore_ascii_case(&pair.1))
        {
            repos.push(pair);
        }
    }

    let token = resolve_github_token_for_project(
        db,
        actor_user_id,
        project_owner_id,
        allow_host_github_token,
    )
    .await;
    report.github_connected = token.is_some();

    if repos.is_empty() || !report.webhook_url_public {
        return report;
    }
    let Some(token) = token else {
        return report;
    };

    let client = &*GITHUB_HTTP_CLIENT;
    let mut set = tokio::task::JoinSet::new();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(4));

    for (owner, repo) in repos {
        let token = token.clone();
        let webhook_url = webhook_url.to_string();
        let webhook_secret = webhook_secret.to_string();
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await;
            sync_single_repo_webhook(
                client,
                &token,
                &owner,
                &repo,
                &webhook_url,
                &webhook_secret,
                force_update,
            )
            .await
        });
    }

    while let Some(Ok(status)) = set.join_next().await {
        report.results.push(status);
    }
    report.results.sort_by(|a, b| a.repo.cmp(&b.repo));

    report
}

/// Fast local-only webhook status snapshot for `GET` settings page renders
/// (zero outbound GitHub API calls).
pub async fn project_webhook_status_preview(
    db: &PgPool,
    project_id: PrimaryKey,
    actor_user_id: Option<PrimaryKey>,
    project_owner_id: PrimaryKey,
    webhook_url: &str,
    allow_host_github_token: bool,
) -> ProjectWebhookSyncReport {
    let is_public = webhook_url.starts_with("https://")
        && !webhook_url.contains("localhost")
        && !webhook_url.contains("127.0.0.1");
    let user_has_conn = {
        let ids: Vec<PrimaryKey> = match actor_user_id {
            Some(uid) if uid != project_owner_id => vec![uid, project_owner_id],
            _ => vec![project_owner_id],
        };
        sqlx::query_scalar!(
            "SELECT COUNT(*)::BIGINT FROM user_github_connections WHERE user_id = ANY($1)",
            &ids,
        )
        .fetch_one(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0)
            > 0
    };
    let host_has_conn = allow_host_github_token
        && (cached_github_token().is_some()
            || sqlx::query_scalar!("SELECT COUNT(*)::BIGINT FROM github_auth WHERE id = 1")
                .fetch_one(db)
                .await
                .ok()
                .flatten()
                .unwrap_or(0)
                > 0);
    let github_connected = user_has_conn || host_has_conn;

    let git_urls: Vec<String> = sqlx::query_scalar!(
        r#"
        SELECT DISTINCT git_repo
          FROM services
         WHERE project_id = $1
           AND source_kind = 'git'
           AND scheduled_delete_at IS NULL
           AND git_repo <> ''
        "#,
        project_id
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let mut results = Vec::new();
    for raw in git_urls {
        if let Some((owner, repo)) = parse_github_owner_repo(&raw) {
            let full = format!("{owner}/{repo}");
            if !results
                .iter()
                .any(|r: &RepoWebhookSyncStatus| r.repo.eq_ignore_ascii_case(&full))
            {
                results.push(RepoWebhookSyncStatus {
                    repo: full,
                    ok: is_public && github_connected,
                    detail: if is_public && github_connected {
                        "Click Sync Now to verify on GitHub".to_string()
                    } else if !is_public {
                        "Requires public HTTPS dashboard URL".to_string()
                    } else {
                        "Connect GitHub in Settings".to_string()
                    },
                });
            }
        }
    }

    ProjectWebhookSyncReport {
        github_connected,
        webhook_url_public: is_public,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_owner_repo_variants() {
        assert_eq!(
            parse_github_owner_repo("https://github.com/bytebury/homebody"),
            Some(("bytebury".into(), "homebody".into()))
        );
        assert_eq!(
            parse_github_owner_repo("https://github.com/bytebury/homebody.git"),
            Some(("bytebury".into(), "homebody".into()))
        );
        assert_eq!(
            parse_github_owner_repo("git@github.com:bytebury/bibby.git"),
            Some(("bytebury".into(), "bibby".into()))
        );
        assert_eq!(
            parse_github_owner_repo("bytebury/bibby"),
            Some(("bytebury".into(), "bibby".into()))
        );
        assert_eq!(parse_github_owner_repo("https://gitlab.com/a/b"), None);
        assert_eq!(
            parse_github_owner_repo("https://github.com/a/b/tree/main"),
            None
        );
    }

    #[test]
    fn extracts_github_device_code() {
        assert_eq!(
            extract_device_code("! First copy your one-time code: A1B2-C3D4"),
            Some("A1B2-C3D4".to_string())
        );
        assert_eq!(extract_device_code("Press Enter to open github.com"), None);
    }

    #[test]
    fn parses_active_gh_account() {
        let sample = "\
github.com
  ✓ Logged in to github.com account marchsabino (keyring)
  - Active account: false
  ✓ Logged in to github.com account rustpls (keyring)
  - Active account: true
";
        assert_eq!(parse_gh_active_account(sample), Some("rustpls".to_string()));

        let legacy_gh_223 = "\
github.com
  ✓ Logged in to github.com as marchsabino (/home/app/.config/gh/hosts.yml)
  ✓ Git operations for github.com configured to use https protocol.
";
        assert_eq!(
            parse_gh_active_account(legacy_gh_223),
            Some("marchsabino".to_string())
        );
    }

    #[test]
    fn detects_rust_project_in_workspace() {
        let tags = detect_project_tags(Path::new(env!("CARGO_MANIFEST_DIR")));
        assert!(tags.contains(&"Rust"));
    }

    #[test]
    fn scopes_allow_ghcr_push_requires_write_packages_when_header_present() {
        assert!(!scopes_allow_ghcr_push(Some(
            "repo, admin:repo_hook, read:org, read:packages"
        )));
        assert!(scopes_allow_ghcr_push(Some(
            "repo, admin:repo_hook, read:org, read:packages, write:packages"
        )));
        assert!(scopes_allow_ghcr_push(Some("WRITE:PACKAGES")));
        // Fine-grained PATs omit X-OAuth-Scopes; optimistically allow attempt.
        assert!(scopes_allow_ghcr_push(None));
    }

    #[sqlx::test]
    async fn per_user_github_connections_are_encrypted_and_strictly_isolated(pool: PgPool) {
        use crate::domain::user::Role;
        use crate::test_support::insert_user;

        let alice = insert_user(&pool, "alice-gh@example.com", Role::Free, "127.0.0.1").await;
        let bob = insert_user(&pool, "bob-gh@example.com", Role::Free, "127.0.0.1").await;

        // Save Alice's token and verify ciphertext at rest
        save_user_github_auth(&pool, alice.id, "alice-gh", "ghp_alice_secret_token_123456")
            .await
            .unwrap();
        let stored_cipher: String = sqlx::query_scalar!(
            "SELECT token_encrypted FROM user_github_connections WHERE user_id = $1",
            alice.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(encryption::is_encrypted(&stored_cipher));
        assert!(!stored_cipher.contains("ghp_alice_secret_token_123456"));

        // Alice resolves her own token; Bob gets None when host fallback is false
        assert_eq!(
            resolve_github_token_for_user(&pool, alice.id, false).await,
            Some("ghp_alice_secret_token_123456".to_string())
        );
        assert_eq!(
            resolve_github_token_for_user(&pool, bob.id, false).await,
            None
        );
        assert_eq!(
            user_github_account(&pool, alice.id).await,
            Some("alice-gh".to_string())
        );
        assert_eq!(user_github_account(&pool, bob.id).await, None);

        // Disconnecting Bob does not affect Alice; disconnecting Alice clears only Alice
        disconnect_user_github(&pool, bob.id, false).await.unwrap();
        assert!(load_user_github_auth(&pool, alice.id).await.is_some());
        disconnect_user_github(&pool, alice.id, false)
            .await
            .unwrap();
        assert!(load_user_github_auth(&pool, alice.id).await.is_none());
    }
}
