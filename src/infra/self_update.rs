//! Automatic update detection (against GHCR manifest digests & GitHub commits)
//! and 1-click zero-SSH self-upgrade for Docker Compose Homebody installations.
//!
//! Safety guarantees:
//! - Only active on self-hosted installations (`!connect::is_relay_enabled()`).
//! - Pulls and verifies the new image BEFORE launching the detached 3-second
//!   `homebody-updater` helper container so a failed pull never disrupts service.
//! - Mounts the host Compose directory read-only at its exact path so Compose
//!   labels (`working_dir`, `config_files`, `environment_file`) stay identical
//!   across upgrades, and runs `up -d --no-deps --force-recreate` so Postgres is
//!   never restarted.

use crate::infra::providers::docker;
use crate::infra::{connect, node};
use crate::prelude::*;
use reqwest::Client;
use std::sync::{LazyLock, RwLock};
use std::time::Duration;
use tokio::process::Command;

const DEFAULT_IMAGE: &str = "ghcr.io/bytebury/homebody:latest";
const GHCR_REPO: &str = "bytebury/homebody";
const GITHUB_MAIN_COMMIT_URL: &str = "https://api.github.com/repos/bytebury/homebody/commits/main";
const CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
pub struct UpdateStatus {
    pub current_version: String,
    pub current_digest: Option<String>,
    pub latest_digest: Option<String>,
    pub latest_commit: Option<String>,
    pub latest_summary: Option<String>,
    pub update_available: bool,
    pub can_self_update: bool,
    pub image: String,
    pub checked_at: Option<DateTime<Utc>>,
    pub upgrading: bool,
    pub error: Option<String>,
}

impl UpdateStatus {
    pub fn short_digest(digest: &str) -> String {
        digest
            .strip_prefix("sha256:")
            .unwrap_or(digest)
            .chars()
            .take(12)
            .collect()
    }

    pub fn current_digest_short(&self) -> Option<String> {
        self.current_digest.as_deref().map(Self::short_digest)
    }

    pub fn latest_digest_short(&self) -> Option<String> {
        self.latest_digest.as_deref().map(Self::short_digest)
    }
}

#[derive(Debug, Clone)]
struct ComposeRuntimeMeta {
    project: String,
    working_dir: String,
    config_file: String,
    env_file: String,
    service: String,
    image: String,
    current_digest: Option<String>,
}

static UPDATE_STATUS: LazyLock<RwLock<UpdateStatus>> = LazyLock::new(|| {
    RwLock::new(UpdateStatus {
        current_version: current_short_version(),
        current_digest: None,
        latest_digest: None,
        latest_commit: None,
        latest_summary: None,
        update_available: false,
        can_self_update: false,
        image: DEFAULT_IMAGE.to_string(),
        checked_at: None,
        upgrading: false,
        error: None,
    })
});

/// Short baked-in commit hash (`GIT_HASH` build arg) or `"dev"` locally.
pub fn current_short_version() -> String {
    option_env!("GIT_HASH")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(7).collect())
        .unwrap_or_else(|| "dev".to_string())
}

/// Fast in-memory snapshot for layout banners and `/node` initial render.
pub fn cached_status() -> UpdateStatus {
    UPDATE_STATUS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Spawns the background update checker on self-hosted installations.
pub fn start_checker() {
    if connect::is_relay_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let _ = check_now().await;
        }
    });
}

/// Performs a live check against GHCR (manifest digest) and GitHub (`main`
/// commit summary) and updates the cached status.
pub async fn check_now() -> UpdateStatus {
    let mut status = cached_status();
    if status.upgrading {
        return status;
    }

    let meta = inspect_compose_runtime().await;
    let image = meta
        .as_ref()
        .map(|m| m.image.clone())
        .unwrap_or_else(|| DEFAULT_IMAGE.to_string());
    let current_digest = meta.as_ref().and_then(|m| m.current_digest.clone());
    let can_self_update = meta.is_some();

    let (ghcr_res, commit_res) = tokio::join!(
        fetch_ghcr_manifest_digest(&image),
        fetch_latest_github_commit(),
    );

    let mut error = None;
    let latest_digest = match ghcr_res {
        Ok(d) => Some(d),
        Err(err) => {
            error = Some(err);
            status.latest_digest.clone()
        }
    };
    let (latest_commit, latest_summary) = match commit_res {
        Some((sha, msg)) => (Some(sha), Some(msg)),
        None => (status.latest_commit.clone(), status.latest_summary.clone()),
    };

    let current_version = current_short_version();
    let update_available = compute_update_available(
        node::is_container_mode(),
        &current_version,
        current_digest.as_deref(),
        latest_digest.as_deref(),
        latest_commit.as_deref(),
    );

    status = UpdateStatus {
        current_version,
        current_digest,
        latest_digest,
        latest_commit,
        latest_summary,
        update_available,
        can_self_update,
        image,
        checked_at: Some(Utc::now()),
        upgrading: false,
        error,
    };

    *UPDATE_STATUS.write().unwrap_or_else(|e| e.into_inner()) = status.clone();
    status
}

/// Pulls the latest Homebody Docker image and launches a detached one-shot
/// `homebody-updater` container that recreates only the `homebody` service via
/// Docker Compose (`--no-deps --force-recreate`), leaving Postgres untouched.
pub async fn trigger_self_update() -> Result<UpdateStatus> {
    if connect::is_relay_enabled() {
        return Err(AppError::Forbidden(
            "Self-update is only available on self-hosted Homebody installations.".into(),
        ));
    }
    if !node::is_container_mode() {
        return Err(AppError::BadRequest(
            "One-click self-update requires running Homebody via Docker Compose. Run `curl -fsSL https://homebody.cloud/install.sh | sh` on your host to update."
                .into(),
        ));
    }

    let meta = inspect_compose_runtime().await.ok_or_else(|| {
        AppError::BadRequest(
            "Could not detect Docker Compose metadata for this Homebody container. Run `curl -fsSL https://homebody.cloud/install.sh | sh` on your host to upgrade."
                .into(),
        )
    })?;

    docker::validate_container_image(&meta.image).map_err(AppError::BadRequest)?;
    if !is_safe_compose_ident(&meta.project)
        || !is_safe_compose_ident(&meta.service)
        || !is_safe_abs_path(&meta.working_dir)
        || !is_safe_abs_path(&meta.config_file)
        || !is_safe_abs_path(&meta.env_file)
    {
        return Err(AppError::BadRequest(
            "Invalid Docker Compose runtime paths detected; aborting self-update for safety."
                .into(),
        ));
    }

    // 1. Pull the latest image BEFORE stopping or recreating anything.
    let pull_out = tokio::time::timeout(
        Duration::from_secs(180),
        Command::new("docker")
            .args(["pull", "--", &meta.image])
            .output(),
    )
    .await
    .map_err(|_| AppError::BadRequest("Timed out pulling the latest Homebody image.".into()))?
    .map_err(|e| AppError::BadRequest(format!("Failed to invoke docker pull: {e}")))?;

    if !pull_out.status.success() {
        let stderr = String::from_utf8_lossy(&pull_out.stderr);
        let first = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("docker pull failed");
        return Err(AppError::BadRequest(format!(
            "Failed to pull {}: {first}",
            meta.image
        )));
    }

    // 2. Remove any leftover updater container from a prior upgrade.
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["rm", "-f", "homebody-updater"])
            .output(),
    )
    .await;

    // 3. Launch detached one-shot helper container using the newly pulled image
    //    (which bundles docker + docker-compose) to recreate ONLY the homebody service.
    let mount_dir = format!("{}:{}:ro", meta.working_dir, meta.working_dir);
    let updater_cmd = r#"sleep 2 && docker compose -p "$1" --env-file "$2" -f "$3" up -d --no-deps --force-recreate "$4""#;
    let run_out = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                "homebody-updater",
                "--user",
                "0:0",
                "--entrypoint",
                "/bin/sh",
                "-v",
                "/var/run/docker.sock:/var/run/docker.sock",
                "-v",
                &mount_dir,
                &meta.image,
                "-c",
                updater_cmd,
                "--",
                &meta.project,
                &meta.env_file,
                &meta.config_file,
                &meta.service,
            ])
            .output(),
    )
    .await
    .map_err(|_| {
        AppError::BadRequest("Timed out launching the Homebody updater container.".into())
    })?
    .map_err(|e| AppError::BadRequest(format!("Failed to launch updater container: {e}")))?;

    if !run_out.status.success() {
        let stderr = String::from_utf8_lossy(&run_out.stderr);
        let first = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("failed to start homebody-updater");
        return Err(AppError::BadRequest(format!(
            "Pulled the new image, but failed to launch updater: {first}"
        )));
    }

    let mut guard = UPDATE_STATUS.write().unwrap_or_else(|e| e.into_inner());
    guard.upgrading = true;
    guard.error = None;
    Ok(guard.clone())
}

fn compute_update_available(
    in_container: bool,
    current_version: &str,
    current_digest: Option<&str>,
    latest_digest: Option<&str>,
    latest_commit: Option<&str>,
) -> bool {
    if in_container {
        if let (Some(cur), Some(lat)) = (current_digest, latest_digest) {
            return !cur.is_empty() && !lat.is_empty() && !cur.eq_ignore_ascii_case(lat);
        }
        return false;
    }
    if current_version.is_empty() || current_version == "dev" {
        return false;
    }
    latest_commit.is_some_and(|lat| !lat.is_empty() && !lat.eq_ignore_ascii_case(current_version))
}

fn is_safe_compose_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && !raw.starts_with('-')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_safe_abs_path(raw: &str) -> bool {
    raw.starts_with('/')
        && raw.len() <= 512
        && !raw.contains("..")
        && !raw.contains(':')
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b' '))
}

fn self_container_id() -> Option<String> {
    if !node::is_container_mode() {
        return None;
    }
    let raw = std::fs::read_to_string("/etc/hostname").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

async fn inspect_compose_runtime() -> Option<ComposeRuntimeMeta> {
    let self_id = self_container_id()?;
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{.Image}}|{{.Config.Image}}|{{json .Config.Labels}}",
                &self_id,
            ])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut parts = stdout.trim().splitn(3, '|');
    let image_id = parts.next()?.trim();
    let image_ref = parts.next()?.trim();
    let labels_json = parts.next()?.trim();

    let labels: serde_json::Value = serde_json::from_str(labels_json).ok()?;
    let working_dir = labels
        .get("com.docker.compose.project.working_dir")
        .and_then(|v| v.as_str())?
        .trim()
        .to_string();
    let config_file = labels
        .get("com.docker.compose.project.config_files")
        .and_then(|v| v.as_str())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("{working_dir}/docker-compose.yml"));
    let env_file = labels
        .get("com.docker.compose.project.environment_file")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("{working_dir}/.env"));
    let project = labels
        .get("com.docker.compose.project")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("homebody")
        .to_string();
    let service = labels
        .get("com.docker.compose.service")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("homebody")
        .to_string();

    let current_digest = inspect_image_repo_digest(image_id).await;

    Some(ComposeRuntimeMeta {
        project,
        working_dir,
        config_file,
        env_file,
        service,
        image: if image_ref.is_empty() {
            DEFAULT_IMAGE.to_string()
        } else {
            image_ref.to_string()
        },
        current_digest,
    })
}

async fn inspect_image_repo_digest(image_id: &str) -> Option<String> {
    if image_id.is_empty() {
        return None;
    }
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args([
                "image",
                "inspect",
                "--format",
                "{{json .RepoDigests}}",
                image_id,
            ])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    extract_repo_digest(&raw)
}

fn extract_repo_digest(repo_digests_json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(repo_digests_json.trim()).ok()?;
    let arr = parsed.as_array()?;
    for item in arr {
        if let Some(s) = item.as_str()
            && let Some((_, digest)) = s.rsplit_once('@')
            && digest.starts_with("sha256:")
        {
            return Some(digest.to_string());
        }
    }
    None
}

fn parse_ghcr_repo_and_tag(image: &str) -> (String, String) {
    let trimmed = image.trim();
    let without_registry = trimmed.strip_prefix("ghcr.io/").unwrap_or(GHCR_REPO);
    let without_digest = without_registry
        .split('@')
        .next()
        .unwrap_or(without_registry);
    match without_digest.rsplit_once(':') {
        Some((repo, tag)) if !repo.is_empty() && !tag.is_empty() => {
            (repo.to_string(), tag.to_string())
        }
        _ => (GHCR_REPO.to_string(), "latest".to_string()),
    }
}

fn http_client() -> std::result::Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("homebody-updater/0.1")
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

async fn fetch_ghcr_manifest_digest(image: &str) -> std::result::Result<String, String> {
    let (repo, tag) = parse_ghcr_repo_and_tag(image);
    let client = http_client()?;

    let token_url = format!("https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}:pull");
    let token_resp = client
        .get(&token_url)
        .send()
        .await
        .map_err(|e| format!("Could not reach GHCR: {e}"))?;
    let token_json: serde_json::Value = token_resp
        .json()
        .await
        .map_err(|e| format!("Invalid GHCR token response: {e}"))?;
    let token = token_json
        .get("token")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GHCR did not return a pull token.".to_string())?;

    let manifest_url = format!("https://ghcr.io/v2/{repo}/manifests/{tag}");
    let head_resp = client
        .head(&manifest_url)
        .bearer_auth(token)
        .header(
            "Accept",
            "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json",
        )
        .send()
        .await
        .map_err(|e| format!("Could not check latest Homebody image: {e}"))?;

    if !head_resp.status().is_success() {
        return Err(format!(
            "GHCR returned HTTP {} while checking for updates.",
            head_resp.status().as_u16()
        ));
    }

    head_resp
        .headers()
        .get("docker-content-digest")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("sha256:"))
        .ok_or_else(|| "GHCR response missing docker-content-digest header.".to_string())
}

async fn fetch_latest_github_commit() -> Option<(String, String)> {
    let client = http_client().ok()?;
    let resp = client.get(GITHUB_MAIN_COMMIT_URL).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    let sha: String = body
        .get("sha")
        .and_then(|v| v.as_str())?
        .chars()
        .take(7)
        .collect();
    let msg = body
        .get("commit")
        .and_then(|c| c.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(96)
        .collect::<String>();
    (!sha.is_empty()).then_some((sha, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_digest_and_detects_container_updates() {
        let local = extract_repo_digest(
            r#"["ghcr.io/bytebury/homebody@sha256:89dbfe3a5b8765210cf100980c7245ffa330f235d271d26d643d78cfd84c7db2"]"#,
        )
        .unwrap();
        assert_eq!(
            local,
            "sha256:89dbfe3a5b8765210cf100980c7245ffa330f235d271d26d643d78cfd84c7db2"
        );
        assert!(compute_update_available(
            true,
            "dcdffeb",
            Some(&local),
            Some("sha256:bc5a1059429cb33e092f96264c4331333c16f625e85ece8d312aea16b77cf85a"),
            Some("4deb0d7"),
        ));
        assert!(!compute_update_available(
            true,
            "4deb0d7",
            Some(&local),
            Some(&local),
            Some("4deb0d7"),
        ));
        assert!(!compute_update_available(
            false,
            "dev",
            None,
            Some(&local),
            Some("4deb0d7"),
        ));
    }

    #[test]
    fn validates_compose_paths_and_identifiers() {
        assert!(is_safe_compose_ident("homebody"));
        assert!(is_safe_compose_ident("my_home-1"));
        assert!(!is_safe_compose_ident("--evil"));
        assert!(!is_safe_compose_ident("bad;cmd"));

        assert!(is_safe_abs_path("/home/homebody/.homebody"));
        assert!(is_safe_abs_path("/root/.homebody/docker-compose.yml"));
        assert!(!is_safe_abs_path("relative/path"));
        assert!(!is_safe_abs_path("/home/../etc/passwd"));
        assert!(!is_safe_abs_path("/home/foo:bar"));
    }

    #[test]
    fn parses_ghcr_image_repo_and_tag() {
        assert_eq!(
            parse_ghcr_repo_and_tag("ghcr.io/bytebury/homebody:latest"),
            ("bytebury/homebody".to_string(), "latest".to_string())
        );
        assert_eq!(
            parse_ghcr_repo_and_tag("ghcr.io/bytebury/homebody:sha-4deb0d7"),
            ("bytebury/homebody".to_string(), "sha-4deb0d7".to_string())
        );
    }
}
