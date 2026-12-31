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

use crate::infra::docker;
use crate::infra::{connect, node};
use crate::prelude::*;
use reqwest::Client;
use std::sync::{LazyLock, RwLock};
use std::time::Duration;
use tokio::process::Command;

const DEFAULT_IMAGE: &str = "ghcr.io/bytebury/homebody:latest";
const GHCR_REPO: &str = "bytebury/homebody";
const GITHUB_MAIN_COMMIT_URL: &str = "https://api.github.com/repos/bytebury/homebody/commits/main";
const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/bytebury/homebody/releases/latest";
const GITHUB_TAGS_URL: &str = "https://api.github.com/repos/bytebury/homebody/tags?per_page=30";
const CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

#[derive(Debug, Clone)]
pub struct UpdateStatus {
    pub current_version: String,
    pub current_release: String,
    pub current_digest: Option<String>,
    pub latest_digest: Option<String>,
    pub latest_commit: Option<String>,
    pub latest_release: Option<String>,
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

    /// Clean human-facing version label for the running build (e.g. `v0.1.0`).
    /// Includes the short commit hash only when an update shares the exact same
    /// version number so the diff remains obvious.
    pub fn running_label(&self) -> String {
        let same_release = self
            .latest_release
            .as_deref()
            .is_some_and(|lat| lat.eq_ignore_ascii_case(&self.current_release));
        if self.update_available && same_release && self.current_version != "dev" {
            format!("{} ({})", self.current_release, self.current_version)
        } else {
            self.current_release.clone()
        }
    }

    /// Clean human-facing version label for the available update (prefers the
    /// release version number like `v0.2.0` over a raw commit hash).
    pub fn latest_label(&self) -> Option<String> {
        if let Some(lat_rel) = self.latest_release.as_deref() {
            if lat_rel.eq_ignore_ascii_case(&self.current_release)
                && let Some(sha) = self.latest_commit.as_deref()
            {
                return Some(format!("{lat_rel} ({sha})"));
            }
            return Some(lat_rel.to_string());
        }
        self.latest_commit
            .clone()
            .or_else(|| self.latest_digest_short())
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
}

#[derive(Debug, Clone)]
struct ContainerRuntimeInfo {
    image: String,
    current_digest: Option<String>,
    compose: Option<ComposeRuntimeMeta>,
}

static UPDATE_STATUS: LazyLock<RwLock<UpdateStatus>> = LazyLock::new(|| {
    RwLock::new(UpdateStatus {
        current_version: current_short_version(),
        current_release: current_release_version(),
        current_digest: None,
        latest_digest: None,
        latest_commit: None,
        latest_release: None,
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

/// Extracts a normalized semver tag (e.g. `v0.0.7`) from the start of a
/// release title like `"v0.0.7"` or `"v0.0.7: Status Page"`.
pub fn extract_release_version_tag(title: &str) -> Option<String> {
    let first = title
        .split(|c: char| c.is_whitespace() || c == ':' || c == ',')
        .find(|s| !s.is_empty())?;
    let norm = normalize_release_tag(first)?;
    parse_semver_tuple(&norm)?;
    Some(norm)
}

/// Normalizes a release tag or semver string into lowercase `vX.Y.Z` form.
fn normalize_release_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty() {
        return None;
    }
    Some(format!("v{stripped}"))
}

/// Human-facing version string for this build (`APP_VERSION` build arg when set,
/// then Git tag baked by `build.rs`, then runtime `APP_VERSION` env var, then
/// `v{CARGO_PKG_VERSION}`).
pub fn current_release_version() -> String {
    let from_build_arg = option_env!("APP_VERSION").and_then(normalize_release_tag);
    let from_git_tag = option_env!("HOMEBODY_GIT_TAG").and_then(normalize_release_tag);
    let from_runtime_env = std::env::var("APP_VERSION")
        .ok()
        .as_deref()
        .and_then(normalize_release_tag);

    from_build_arg
        .or(from_git_tag)
        .or(from_runtime_env)
        .or_else(|| normalize_release_tag(env!("CARGO_PKG_VERSION")))
        .unwrap_or_else(|| format!("v{}", env!("CARGO_PKG_VERSION")))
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

static UPGRADING_STARTED_AT: LazyLock<std::sync::Mutex<Option<std::time::Instant>>> =
    LazyLock::new(|| std::sync::Mutex::new(None));
const UPGRADING_STUCK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

fn is_upgrading_stale() -> bool {
    UPGRADING_STARTED_AT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_none_or(|started| started.elapsed() >= UPGRADING_STUCK_TIMEOUT)
}

/// Performs a live check against GHCR (manifest digest) and GitHub (`main`
/// commit summary) and updates the cached status.
pub async fn check_now() -> UpdateStatus {
    let mut status = cached_status();
    if status.upgrading && !is_upgrading_stale() {
        return status;
    }

    let runtime = inspect_container_runtime().await;
    let image = runtime
        .as_ref()
        .map(|r| r.image.clone())
        .unwrap_or_else(|| DEFAULT_IMAGE.to_string());
    let current_digest = runtime.as_ref().and_then(|r| r.current_digest.clone());
    let can_self_update = runtime.as_ref().and_then(|r| r.compose.as_ref()).is_some();

    let (ghcr_res, commit_res, release_res) = tokio::join!(
        fetch_ghcr_manifest_digest(&image),
        fetch_latest_github_commit(),
        fetch_latest_github_version(),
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
    let latest_release = release_res.or_else(|| status.latest_release.clone());

    let current_version = current_short_version();
    let current_release = current_release_version();
    let update_available = compute_update_available(&UpdateCheckInput {
        in_container: node::is_container_mode(),
        is_debug: cfg!(debug_assertions),
        current_version: &current_version,
        current_release: &current_release,
        current_digest: current_digest.as_deref(),
        latest_digest: latest_digest.as_deref(),
        latest_release: latest_release.as_deref(),
        latest_commit: latest_commit.as_deref(),
    });

    status = UpdateStatus {
        current_version,
        current_release,
        current_digest,
        latest_digest,
        latest_commit,
        latest_release,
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

    // Atomically claim the in-flight upgrade slot so concurrent clicks/requests
    // cannot spawn a second `homebody-updater` and kill the first mid-recreate.
    {
        let mut guard = UPDATE_STATUS.write().unwrap_or_else(|e| e.into_inner());
        if guard.upgrading && !is_upgrading_stale() {
            return Err(AppError::Conflict(
                "A Homebody self-update is already in progress.".into(),
            ));
        }
        guard.upgrading = true;
        guard.error = None;
        *UPGRADING_STARTED_AT
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
    }

    struct UpgradingGuard(bool);
    impl Drop for UpgradingGuard {
        fn drop(&mut self) {
            if self.0 {
                let mut guard = UPDATE_STATUS.write().unwrap_or_else(|e| e.into_inner());
                guard.upgrading = false;
            }
        }
    }
    let mut reset_guard = UpgradingGuard(true);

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
    //    (which bundles docker + docker-compose) to recreate ONLY the homebody service,
    //    with automatic rollback to the previous working image if the new container
    //    panics or crash-loops during startup.
    let mount_dir = format!("{}:{}:ro", meta.working_dir, meta.working_dir);
    let updater_cmd = r#"set -u
PROJECT="$1"
ENV_FILE="$2"
COMPOSE_FILE="$3"
SERVICE="$4"
IMAGE="$5"
ROLLBACK_TAG="homebody-rollback:prev"

sleep 2

OLD_CID="$(docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps -q "$SERVICE" 2>/dev/null | head -n1)"
OLD_IMG=""
if [ -n "$OLD_CID" ]; then
  OLD_IMG="$(docker inspect -f '{{.Image}}' "$OLD_CID" 2>/dev/null || true)"
  if [ -n "$OLD_IMG" ]; then
    docker tag "$OLD_IMG" "$ROLLBACK_TAG" >/dev/null 2>&1 || true
  fi
fi

if ! docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --no-deps --force-recreate "$SERVICE"; then
  if [ -n "$OLD_IMG" ]; then
    docker tag "$ROLLBACK_TAG" "$IMAGE" >/dev/null 2>&1 || true
    docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --no-deps --force-recreate "$SERVICE" >/dev/null 2>&1 || true
  fi
  exit 1
fi

# Verify the newly recreated container stays healthy for 16s with zero restarts.
# If it panics (e.g. migration/config error), automatically roll back to the
# previous working image so the server never stays stranded offline.
CRASHED=0
for _ in 1 2 3 4 5 6 7 8; do
  sleep 2
  NEW_CID="$(docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" ps -q "$SERVICE" 2>/dev/null | head -n1)"
  if [ -z "$NEW_CID" ]; then
    CRASHED=1
    break
  fi
  STATE="$(docker inspect -f '{{.State.Status}}|{{.State.Restarting}}|{{.RestartCount}}' "$NEW_CID" 2>/dev/null || echo 'dead|false|1')"
  STATUS="${STATE%%|*}"
  REST="${STATE#*|}"
  RESTARTING="${REST%%|*}"
  RESTARTS="${REST#*|}"
  if [ "$STATUS" != "running" ] || [ "$RESTARTING" = "true" ] || [ "${RESTARTS:-0}" != "0" ]; then
    CRASHED=1
    break
  fi
done

if [ "$CRASHED" = "1" ] && [ -n "$OLD_IMG" ]; then
  echo "[homebody-updater] New image crashed during startup; rolling back to previous working image..." >&2
  docker tag "$ROLLBACK_TAG" "$IMAGE" >/dev/null 2>&1 || true
  docker compose -p "$PROJECT" --env-file "$ENV_FILE" -f "$COMPOSE_FILE" up -d --no-deps --force-recreate "$SERVICE" >/dev/null 2>&1 || true
  docker rmi "$ROLLBACK_TAG" >/dev/null 2>&1 || true
  exit 1
fi

docker rmi "$ROLLBACK_TAG" >/dev/null 2>&1 || true
"#;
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
                &meta.image,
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

    reset_guard.0 = false;
    let mut guard = UPDATE_STATUS.write().unwrap_or_else(|e| e.into_inner());
    guard.upgrading = true;
    guard.error = None;
    Ok(guard.clone())
}

struct UpdateCheckInput<'a> {
    in_container: bool,
    is_debug: bool,
    current_version: &'a str,
    current_release: &'a str,
    current_digest: Option<&'a str>,
    latest_digest: Option<&'a str>,
    latest_release: Option<&'a str>,
    latest_commit: Option<&'a str>,
}

fn compute_update_available(input: &UpdateCheckInput<'_>) -> bool {
    if input.in_container {
        if let (Some(cur), Some(lat)) = (input.current_digest, input.latest_digest)
            && !cur.is_empty()
            && !lat.is_empty()
        {
            return !cur.eq_ignore_ascii_case(lat);
        }
        // Fall back to semver when digest comparison is unavailable (non-Compose
        // containers, local builds without RepoDigests, or transient GHCR errors).
        if let (Some(cur_ver), Some(lat_ver)) = (
            parse_semver_tuple(input.current_release),
            input.latest_release.and_then(parse_semver_tuple),
        ) {
            return lat_ver > cur_ver;
        }
        if input.is_debug || input.current_version.is_empty() || input.current_version == "dev" {
            return false;
        }
        return input.latest_commit.is_some_and(|lat| {
            !lat.is_empty() && !lat.eq_ignore_ascii_case(input.current_version)
        });
    }
    if input.current_version.is_empty() || input.current_version == "dev" {
        return false;
    }
    // Prefer semver comparison for non-container builds so local branch commits
    // on the same or newer release never trigger false-positive update banners.
    if let (Some(cur_ver), Some(lat_ver)) = (
        parse_semver_tuple(input.current_release),
        input.latest_release.and_then(parse_semver_tuple),
    ) {
        return lat_ver > cur_ver;
    }
    if input.is_debug {
        return false;
    }
    input
        .latest_commit
        .is_some_and(|lat| !lat.is_empty() && !lat.eq_ignore_ascii_case(input.current_version))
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

async fn inspect_compose_runtime() -> Option<ComposeRuntimeMeta> {
    inspect_container_runtime().await.and_then(|r| r.compose)
}

async fn inspect_container_runtime() -> Option<ContainerRuntimeInfo> {
    let self_id = node::self_container_id()?;
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args([
                "inspect",
                "--format",
                "{{.Image}}|{{.Config.Image}}|{{json .Config.Labels}}",
                self_id,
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

    let image = if image_ref.is_empty() {
        DEFAULT_IMAGE.to_string()
    } else {
        image_ref.to_string()
    };
    let current_digest = inspect_image_repo_digest(image_id).await;

    let compose = serde_json::from_str::<serde_json::Value>(labels_json)
        .ok()
        .and_then(|labels| {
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

            Some(ComposeRuntimeMeta {
                project,
                working_dir,
                config_file,
                env_file,
                service,
                image: image.clone(),
            })
        });

    Some(ContainerRuntimeInfo {
        image,
        current_digest,
        compose,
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
    static CLIENT: LazyLock<Client> = LazyLock::new(|| {
        Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("homebody-updater/0.1")
            .build()
            .expect("failed to build self-update HTTP client")
    });
    Ok(CLIENT.clone())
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

async fn fetch_latest_github_version() -> Option<String> {
    let client = http_client().ok()?;

    if let Ok(resp) = client.get(GITHUB_LATEST_RELEASE_URL).send().await
        && resp.status().is_success()
        && let Ok(body) = resp.json::<serde_json::Value>().await
        && let Some(tag) = body
            .get("tag_name")
            .and_then(|v| v.as_str())
            .and_then(normalize_release_tag)
    {
        return Some(tag);
    }

    if let Ok(resp) = client.get(GITHUB_TAGS_URL).send().await
        && resp.status().is_success()
        && let Ok(arr) = resp.json::<Vec<serde_json::Value>>().await
    {
        let names = arr
            .iter()
            .filter_map(|t| t.get("name").and_then(|v| v.as_str()));
        if let Some(best) = pick_highest_semver_tag(names) {
            return Some(best);
        }
    }

    None
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let core = cleaned.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn pick_highest_semver_tag<'a>(tags: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let mut best_semver: Option<((u64, u64, u64), String)> = None;
    let mut first_raw: Option<String> = None;

    for raw in tags {
        let Some(norm) = normalize_release_tag(raw) else {
            continue;
        };
        if first_raw.is_none() {
            first_raw = Some(norm.clone());
        }
        if let Some(ver) = parse_semver_tuple(&norm)
            && best_semver.as_ref().is_none_or(|(cur, _)| ver > *cur)
        {
            best_semver = Some((ver, norm));
        }
    }

    best_semver.map(|(_, tag)| tag).or(first_raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_version_labels_preferring_release_versions() {
        let base = UpdateStatus {
            current_version: "812517f".into(),
            current_release: "v0.1.0".into(),
            current_digest: None,
            latest_digest: None,
            latest_commit: Some("57f8a7f".into()),
            latest_release: Some("v0.2.0".into()),
            latest_summary: None,
            update_available: true,
            can_self_update: true,
            image: DEFAULT_IMAGE.into(),
            checked_at: None,
            upgrading: false,
            error: None,
        };
        assert_eq!(base.running_label(), "v0.1.0");
        assert_eq!(base.latest_label().as_deref(), Some("v0.2.0"));

        let same_ver = UpdateStatus {
            latest_release: Some("v0.1.0".into()),
            ..base
        };
        assert_eq!(same_ver.running_label(), "v0.1.0 (812517f)");
        assert_eq!(same_ver.latest_label().as_deref(), Some("v0.1.0 (57f8a7f)"));
    }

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
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "dcdffeb",
            current_release: "v0.5.0",
            current_digest: Some(&local),
            latest_digest: Some(
                "sha256:bc5a1059429cb33e092f96264c4331333c16f625e85ece8d312aea16b77cf85a"
            ),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("4deb0d7"),
        }));
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "4deb0d7",
            current_release: "v0.5.1",
            current_digest: Some(&local),
            latest_digest: Some(&local),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("4deb0d7"),
        }));
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: true,
            current_version: "dev",
            current_release: "v0.5.0",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("4deb0d7"),
        }));
        // Same release with a different local commit hash must not flag an update.
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: true,
            current_version: "663086b",
            current_release: "v0.5.1",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("e5252d7"),
        }));
        // Newer local release than published release must not flag an update.
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: false,
            current_version: "663086b",
            current_release: "v0.5.2",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("e5252d7"),
        }));
        // Older release than published release flags an update.
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: true,
            current_version: "663086b",
            current_release: "v0.5.0",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.5.1"),
            latest_commit: Some("e5252d7"),
        }));
        // Debug build without semver release metadata does not fall back to commit SHA diff.
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: true,
            current_version: "663086b",
            current_release: "v0.5.1",
            current_digest: None,
            latest_digest: None,
            latest_release: None,
            latest_commit: Some("e5252d7"),
        }));
        // Release binary without semver metadata still falls back to commit SHA comparison.
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: false,
            is_debug: false,
            current_version: "663086b",
            current_release: "v0.5.1",
            current_digest: None,
            latest_digest: None,
            latest_release: None,
            latest_commit: Some("e5252d7"),
        }));
        // Container missing local digest (e.g., non-Compose or locally built image)
        // falls back to semver comparison so older containers still detect updates.
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "3a70224",
            current_release: "v0.13.0",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.19.0"),
            latest_commit: Some("89c4ff1"),
        }));
        // Container missing both digests still detects newer releases via semver.
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "dev",
            current_release: "v0.13.0",
            current_digest: None,
            latest_digest: None,
            latest_release: Some("v0.19.0"),
            latest_commit: None,
        }));
        // Container missing local digest on the same or newer release must not flag an update.
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "89c4ff1",
            current_release: "v0.19.0",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.19.0"),
            latest_commit: Some("89c4ff1"),
        }));
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "89c4ff1",
            current_release: "v0.20.0",
            current_digest: None,
            latest_digest: Some(&local),
            latest_release: Some("v0.19.0"),
            latest_commit: Some("89c4ff1"),
        }));
        // Container with matching GHCR digests stays up to date even if GitHub
        // just tagged a newer release whose Docker image is still building.
        assert!(!compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "8ae9d8f",
            current_release: "v0.18.1",
            current_digest: Some(&local),
            latest_digest: Some(&local),
            latest_release: Some("v0.19.0"),
            latest_commit: Some("89c4ff1"),
        }));
        // Container whose GHCR digest fetch failed falls back to semver.
        assert!(compute_update_available(&UpdateCheckInput {
            in_container: true,
            is_debug: false,
            current_version: "3a70224",
            current_release: "v0.13.0",
            current_digest: Some(&local),
            latest_digest: None,
            latest_release: Some("v0.19.0"),
            latest_commit: Some("89c4ff1"),
        }));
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

    #[test]
    fn normalizes_and_picks_highest_semver_tag() {
        assert_eq!(normalize_release_tag("V0.0.4").as_deref(), Some("v0.0.4"));
        assert_eq!(normalize_release_tag("0.0.5").as_deref(), Some("v0.0.5"));
        assert_eq!(normalize_release_tag("  ").as_deref(), None);

        assert_eq!(
            pick_highest_semver_tag(["v0.0.9", "v0.0.10", "V0.0.4", "v0.0.5"]).as_deref(),
            Some("v0.0.10")
        );
        assert_eq!(
            pick_highest_semver_tag(["V0.0.4", "v0.0.5"]).as_deref(),
            Some("v0.0.5")
        );
        assert_eq!(
            extract_release_version_tag("v0.0.7: Status Page").as_deref(),
            Some("v0.0.7")
        );
        assert_eq!(
            extract_release_version_tag("V0.0.4").as_deref(),
            Some("v0.0.4")
        );
        assert_eq!(extract_release_version_tag("Spring Update"), None);
    }
}
