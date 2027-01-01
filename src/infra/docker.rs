use std::collections::BTreeMap;

/// Short-lived container registry pull credentials (for example, a 12-hour AWS
/// ECR `GetAuthorizationToken` password minted on the control plane via SigV4)
/// so Fleet compute nodes pull private images without `aws` CLI or IMDS access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryPullAuth {
    pub host: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone)]
pub struct DeploySpec {
    pub service_id: PrimaryKey,
    pub project_slug: String,
    pub environment_slug: String,
    pub service_slug: String,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    /// Optional GitHub OAuth / PAT token used strictly for `git clone` and
    /// `ghcr.io` image pull on remote fleet agents. Never written to container
    /// runtime environment files.
    pub git_auth_token: Option<String>,
    /// Optional short-lived private registry pull credentials (e.g. AWS ECR).
    pub registry_auth: Option<RegistryPullAuth>,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub expose_loopback: bool,
    pub reuse_cached_image: bool,
    pub build_only: bool,
    pub cdn_caching: bool,
    pub replicas: i32,
    pub cpu_limit_millicores: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub pids_limit: Option<i32>,
    pub env_vars: BTreeMap<String, String>,
    pub volumes: Vec<String>,
}

/// Builds deterministic `docker run` resource cap flags for a container.
/// Clamps values defensively even if callers already validated via `ServiceLimits`.
pub fn resource_limit_docker_args(
    cpu_limit_millicores: Option<i32>,
    memory_limit_mb: Option<i32>,
    pids_limit: Option<i32>,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(cpu) = cpu_limit_millicores
        && cpu > 0
    {
        let clamped = cpu.clamp(
            crate::domain::service::MIN_CPU_MILLICORES,
            crate::domain::service::MAX_CPU_MILLICORES,
        );
        args.push("--cpus".to_string());
        args.push(format!("{:.2}", clamped as f64 / 1000.0));
    }
    if let Some(mem) = memory_limit_mb
        && mem > 0
    {
        let clamped = mem.clamp(
            crate::domain::service::MIN_MEMORY_LIMIT_MB,
            crate::domain::service::MAX_MEMORY_LIMIT_MB,
        );
        let spec = format!("{clamped}m");
        args.push("--memory".to_string());
        args.push(spec.clone());
        args.push("--memory-swap".to_string());
        args.push(spec);
    }
    if let Some(pids) = pids_limit
        && pids > 0
    {
        let clamped = pids.clamp(
            crate::domain::service::MIN_PIDS_LIMIT,
            crate::domain::service::MAX_PIDS_LIMIT,
        );
        args.push("--pids-limit".to_string());
        args.push(clamped.to_string());
    }
    args
}

/// Minimal Linux capability allowlist retained after `--cap-drop=ALL` in strict
/// multi-tenant isolation mode. Drops privileged/network-sniffing caps
/// (`SYS_ADMIN`, `NET_RAW`, `NET_ADMIN`, `SYS_PTRACE`, `MKNOD`, etc.) while
/// still letting standard app and database images (`nginx`, `postgres`, `redis`)
/// drop privileges and bind ports cleanly.
const STRICT_SAFE_CAPS: &[&str] = &[
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETGID",
    "SETUID",
    "NET_BIND_SERVICE",
];

/// Default writable-layer disk quota (GiB) enforced via Docker `--storage-opt`
/// in strict multi-tenant mode whenever the host uses `overlay2` on XFS with
/// project quotas (`pquota`/`prjquota`).
pub const DEFAULT_STRICT_DISK_LIMIT_GB: i32 = 5;

/// Deterministic log rotation flags applied to every long-running container so
/// chatty stdout/stderr loops can never exhaust a bare-metal node's root disk.
pub fn container_log_rotation_docker_args() -> &'static [&'static str] {
    &[
        "--log-driver",
        "json-file",
        "--log-opt",
        "max-size=10m",
        "--log-opt",
        "max-file=3",
    ]
}

/// Parses `/proc/mounts` contents to check whether `docker_root_dir` resides on
/// an XFS filesystem mounted with project quotas (`pquota` or `prjquota`),
/// which Docker requires before accepting `--storage-opt size=...` on `overlay2`.
pub fn parse_mounts_has_xfs_pquota(mounts: &str, docker_root_dir: &str) -> bool {
    let target = docker_root_dir.trim().trim_end_matches('/');
    let target = if target.is_empty() { "/" } else { target };
    let mut best_match: Option<(usize, &str, &str)> = None;
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(_dev) = parts.next() else { continue };
        let Some(mount_point) = parts.next() else {
            continue;
        };
        let Some(fs_type) = parts.next() else {
            continue;
        };
        let Some(opts) = parts.next() else { continue };
        let mp = mount_point.trim_end_matches('/');
        let mp_norm = if mp.is_empty() { "/" } else { mp };
        let matches_prefix = mp_norm == "/"
            || target == mp_norm
            || target
                .strip_prefix(mp_norm)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches_prefix {
            let len = mp_norm.len();
            if best_match.is_none_or(|(best_len, _, _)| len > best_len) {
                best_match = Some((len, fs_type, opts));
            }
        }
    }
    let Some((_, fs_type, opts)) = best_match else {
        return false;
    };
    if !fs_type.eq_ignore_ascii_case("xfs") {
        return false;
    }
    let opt_list: Vec<&str> = opts.split(',').collect();
    let has_pquota = opt_list.iter().any(|o| matches!(*o, "pquota" | "prjquota"));
    let disabled = opt_list
        .iter()
        .any(|o| matches!(*o, "noquota" | "nopquota"));
    has_pquota && !disabled
}

static OVERLAY2_SIZE_QUOTA_SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// Probes the local Docker daemon once per process to see if `--storage-opt
/// size=...` is supported (`overlay2` driver on XFS with `pquota`).
pub fn host_supports_overlay2_size_quota() -> bool {
    *OVERLAY2_SIZE_QUOTA_SUPPORTED.get_or_init(|| {
        let Ok(out) = std::process::Command::new("docker")
            .args(["info", "--format", "{{.Driver}}|{{.DockerRootDir}}"])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let Some((driver, root_dir)) = text.trim().split_once('|') else {
            return false;
        };
        if driver.trim() != "overlay2" {
            return false;
        }
        let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
            return false;
        };
        parse_mounts_has_xfs_pquota(&mounts, root_dir)
    })
}

fn configured_strict_disk_limit_gb() -> i32 {
    std::env::var("HOMEBODY_DEFAULT_DISK_GB")
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(DEFAULT_STRICT_DISK_LIMIT_GB)
        .clamp(1, 50)
}

/// Builds runtime, capability-drop, writable-layer disk quota (when supported),
/// and effective resource-limit flags for `docker run` based on the service's
/// requested limits and host `Capabilities`.
pub fn isolation_and_limit_docker_args(
    requested: crate::domain::service::ServiceLimits,
    caps: &crate::infra::capabilities::Capabilities,
) -> Vec<String> {
    isolation_and_limit_docker_args_with_storage(
        requested,
        caps,
        caps.strict_isolation && host_supports_overlay2_size_quota(),
    )
}

pub fn isolation_and_limit_docker_args_with_storage(
    requested: crate::domain::service::ServiceLimits,
    caps: &crate::infra::capabilities::Capabilities,
    apply_storage_quota: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(rt) = &caps.container_runtime
        && let Some(clean_rt) = crate::infra::capabilities::normalize_container_runtime(rt)
        && clean_rt != "runc"
    {
        args.push("--runtime".to_string());
        args.push(clean_rt);
    }
    if caps.strict_isolation {
        args.push("--cap-drop".to_string());
        args.push("ALL".to_string());
        for cap in STRICT_SAFE_CAPS {
            args.push("--cap-add".to_string());
            args.push((*cap).to_string());
        }
        if apply_storage_quota {
            args.push("--storage-opt".to_string());
            args.push(format!("size={}G", configured_strict_disk_limit_gb()));
        }
    }
    let effective = caps.effective_limits(requested);
    args.extend(resource_limit_docker_args(
        effective.cpu_limit_millicores,
        effective.memory_limit_mb,
        effective.pids_limit,
    ));
    args
}

#[derive(Debug, Clone)]
pub struct DeployOutcome {
    pub succeeded: bool,
    pub runtime_ref: String,
    pub summary: String,
    pub logs: String,
    pub access_url: Option<String>,
    /// All live replica loopback URLs (`r1..=rN`) for horizontally scaled services.
    pub access_urls: Vec<String>,
    /// Previous healthy container(s) to gracefully drain and remove AFTER live
    /// traffic has atomically switched to the new deployment.
    pub retiring_runtime_ids: Vec<String>,
    /// True when a blue/green rollout failed its readiness check and rolled
    /// back automatically, leaving the previously running slot healthy & live.
    pub preserve_existing_on_failure: bool,
}

impl DeployOutcome {
    fn failed(summary: impl Into<String>, logs: String, preserve_existing: bool) -> Self {
        Self {
            succeeded: false,
            runtime_ref: String::new(),
            summary: summary.into(),
            logs,
            access_url: None,
            access_urls: Vec::new(),
            retiring_runtime_ids: Vec::new(),
            preserve_existing_on_failure: preserve_existing,
        }
    }
}

pub type LogSender = tokio::sync::mpsc::UnboundedSender<String>;

use crate::prelude::*;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const GIT_CLONE_TIMEOUT: Duration = Duration::from_secs(90);
const DOCKER_BUILD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_BUILD_LOG_LINES: usize = 80;

#[derive(Debug, Clone, Copy, Default)]
pub struct DockerDriver;

struct TempBuildDir(PathBuf);

impl TempBuildDir {
    fn create(prefix: &str) -> std::io::Result<Self> {
        let base = std::env::temp_dir().join("homebody-builds");
        std::fs::create_dir_all(&base)?;
        let dir = base.join(format!("{prefix}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBuildDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn emit(logs: &mut String, log_tx: &Option<LogSender>, line: &str) {
    logs.push_str(line);
    if !line.ends_with('\n') {
        logs.push('\n');
    }
    if let Some(tx) = log_tx {
        let msg = if line.ends_with('\n') {
            line.to_string()
        } else {
            format!("{line}\n")
        };
        let _ = tx.send(msg);
    }
}

fn is_host_sensitive_env_key(key: &str) -> bool {
    let u = key.to_ascii_uppercase();
    u.starts_with("DOCKER_")
        || u.starts_with("BUILDX_")
        || u.starts_with("AWS_")
        || u.starts_with("LD_")
        || u.starts_with("XDG_")
        || u.starts_with("CURL_")
        || u.starts_with("GIT_")
        || u.starts_with("MALLOC_")
        || u.starts_with("PYTHON")
        || u.starts_with("PERL")
        || u.starts_with("RUBY")
        || matches!(
            u.as_str(),
            "PATH"
                | "HOME"
                | "TMPDIR"
                | "USER"
                | "SHELL"
                | "ENV"
                | "BASH_ENV"
                | "IFS"
                | "CDPATH"
                | "NODE_OPTIONS"
                | "GCONV_PATH"
                | "GLIBC_TUNABLES"
                | "HOSTALIASES"
                | "LOCPATH"
                | "NLSPATH"
                | "RES_OPTIONS"
                | "TZDIR"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "NO_PROXY"
                | "ALL_PROXY"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "OPENSSL_CONF"
                | "OPENSSL_MODULES"
                | "OPENSSL_ENGINES"
                | "SSH_AUTH_SOCK"
                | "SSH_AGENT_PID"
                | "SSH_ASKPASS"
                | "GODEBUG"
                | "GOMAXPROCS"
                | "GOMEMLIMIT"
                | "GOTRACEBACK"
                | "GOPATH"
                | "GOROOT"
        )
}

#[derive(Debug, Clone)]
pub struct OneshotJobSpec {
    pub container_name: String,
    pub service_id: PrimaryKey,
    pub project_slug: String,
    pub environment_slug: String,
    pub service_slug: String,
    pub is_git_source: bool,
    pub image: String,
    pub command: String,
    pub env_vars: BTreeMap<String, String>,
    pub volumes: Vec<String>,
    pub timeout_secs: u64,
    pub cpu_limit_millicores: Option<i32>,
    pub memory_limit_mb: Option<i32>,
    pub pids_limit: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct OneshotJobOutcome {
    pub succeeded: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub output: String,
}

impl DockerDriver {
    /// Runs a one-shot ephemeral container (`docker run --rm`) on the service's
    /// environment bridge network, streaming stdout/stderr live to `log_tx` when
    /// provided and enforcing a strict timeout with forced container removal on expiry.
    pub async fn run_oneshot_job(
        &self,
        spec: &OneshotJobSpec,
        log_tx: Option<LogSender>,
    ) -> OneshotJobOutcome {
        let network = format!("homebody-{}-{}", spec.project_slug, spec.environment_slug);
        let _ = Self::command()
            .args(["network", "create", "--driver", "bridge", &network])
            .output()
            .await;

        let image_to_run = if spec.is_git_source {
            let built_tag = format!(
                "hb-build/{}-{}-{}:latest",
                spec.project_slug, spec.environment_slug, spec.service_slug
            );
            if !Self::image_exists_locally(&built_tag).await {
                return OneshotJobOutcome {
                    succeeded: false,
                    timed_out: false,
                    exit_code: None,
                    output: format!(
                        "Image '{built_tag}' is not built yet. Deploy '{}' once so Homebody builds its image, then Cron can run it on schedule.",
                        spec.service_slug
                    ),
                };
            }
            built_tag
        } else {
            let img = spec.image.trim();
            if let Err(err) = validate_container_image(img) {
                return OneshotJobOutcome {
                    succeeded: false,
                    timed_out: false,
                    exit_code: None,
                    output: format!("Invalid container image: {err}"),
                };
            }
            if !Self::image_exists_locally(img).await {
                ensure_ecr_docker_login_if_needed(img, None).await;
                let pull = tokio::time::timeout(
                    Duration::from_secs(120),
                    Self::command()
                        .args(["pull", "--", img])
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
                match pull {
                    Ok(Ok(out)) if out.status.success() => {}
                    Ok(Ok(out)) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        return OneshotJobOutcome {
                            succeeded: false,
                            timed_out: false,
                            exit_code: out.status.code(),
                            output: format!("Failed to pull '{img}': {}", stderr.trim()),
                        };
                    }
                    Ok(Err(err)) => {
                        return OneshotJobOutcome {
                            succeeded: false,
                            timed_out: false,
                            exit_code: None,
                            output: format!("Docker pull error for '{img}': {err}"),
                        };
                    }
                    Err(_) => {
                        return OneshotJobOutcome {
                            succeeded: false,
                            timed_out: true,
                            exit_code: None,
                            output: format!("Timed out pulling image '{img}'."),
                        };
                    }
                }
            }
            img.to_string()
        };

        struct TempJobEnvFile(std::path::PathBuf);
        impl Drop for TempJobEnvFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let mut env_file_guard: Option<TempJobEnvFile> = None;
        let mut multiline_envs: Vec<(&str, &str)> = Vec::new();
        if !spec.env_vars.is_empty() {
            let env_path =
                std::env::temp_dir().join(format!("hb-cron-env-{}.env", uuid::Uuid::new_v4()));
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let Ok(mut file) = open_opts.open(&env_path) else {
                return OneshotJobOutcome {
                    succeeded: false,
                    timed_out: false,
                    exit_code: None,
                    output: "Failed to create temporary env file for cron job.".to_string(),
                };
            };
            let guard = TempJobEnvFile(env_path);
            let mut wrote_any = false;
            for (k, v) in &spec.env_vars {
                if !is_valid_env_key(k) || v.contains('\0') {
                    continue;
                }
                if !v.contains(['\n', '\r']) {
                    use std::io::Write;
                    let _ = writeln!(file, "{k}={v}");
                    wrote_any = true;
                } else if !is_host_sensitive_env_key(k) {
                    multiline_envs.push((k.as_str(), v.as_str()));
                }
            }
            drop(file);
            if wrote_any {
                env_file_guard = Some(guard);
            }
        }

        let mut run = Self::command();
        run.args([
            "run",
            "--rm",
            "--security-opt",
            "no-new-privileges:true",
            "--name",
            &spec.container_name,
            "--network",
            &network,
            "--label",
            "managed-by=homebody",
            "--label",
            "homebody.cron=true",
            "--label",
            &format!("homebody.project={}", spec.project_slug),
            "--label",
            &format!("homebody.environment={}", spec.environment_slug),
            "--label",
            &format!("homebody.service={}", spec.service_slug),
        ]);
        let host_caps = crate::infra::capabilities::current();
        run.args(isolation_and_limit_docker_args(
            crate::domain::service::ServiceLimits {
                cpu_limit_millicores: spec.cpu_limit_millicores,
                memory_limit_mb: spec.memory_limit_mb,
                pids_limit: spec.pids_limit,
            },
            &host_caps,
        ));

        for (idx, mount) in spec.volumes.iter().enumerate() {
            let m = mount.trim();
            if m.starts_with('/')
                && !m.trim_matches('/').is_empty()
                && !m.contains("..")
                && !m.contains(':')
                && !m.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                run.arg("-v")
                    .arg(format!("hb-vol-s{}-{idx}:{m}", spec.service_id));
            }
        }

        if let Some(ref guard) = env_file_guard {
            run.arg("--env-file").arg(&guard.0);
        }
        for (k, v) in &multiline_envs {
            run.arg("-e").arg(k).env(k, v);
        }

        run.arg("--").arg(&image_to_run);
        if !spec.command.trim().is_empty() {
            for part in split_command_args(&spec.command) {
                run.arg(part);
            }
        }

        run.stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = match run.spawn() {
            Ok(child) => child,
            Err(err) => {
                return OneshotJobOutcome {
                    succeeded: false,
                    timed_out: false,
                    exit_code: None,
                    output: format!("Failed to launch cron container: {err}"),
                };
            }
        };

        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        if let Some(stdout) = child.stdout.take() {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }
        drop(line_tx);

        let timeout = Duration::from_secs(spec.timeout_secs.clamp(5, 1800));
        let mut combined = String::new();
        let max_buf_bytes = crate::domain::cron_job::MAX_CRON_OUTPUT_BYTES * 2;

        let wait_res = tokio::time::timeout(timeout, async {
            while let Some(line) = line_rx.recv().await {
                if combined.len() < max_buf_bytes {
                    combined.push_str(&line);
                    combined.push('\n');
                }
                if let Some(ref tx) = log_tx {
                    let mut chunk = line;
                    chunk.push('\n');
                    let _ = tx.send(chunk);
                }
            }
            child.wait().await
        })
        .await;

        match wait_res {
            Ok(Ok(status)) => OneshotJobOutcome {
                succeeded: status.success(),
                timed_out: false,
                exit_code: status.code(),
                output: combined,
            },
            Ok(Err(err)) => OneshotJobOutcome {
                succeeded: false,
                timed_out: false,
                exit_code: None,
                output: if combined.is_empty() {
                    format!("Failed waiting for cron container: {err}")
                } else {
                    format!("{combined}\nFailed waiting for cron container: {err}")
                },
            },
            Err(_) => {
                let _ = child.kill().await;
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    Self::command()
                        .args(["rm", "-f", "--", &spec.container_name])
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
                let timeout_note = format!(
                    "Cron job exceeded timeout ({}s) and container '{}' was terminated.",
                    spec.timeout_secs, spec.container_name
                );
                OneshotJobOutcome {
                    succeeded: false,
                    timed_out: true,
                    exit_code: None,
                    output: if combined.is_empty() {
                        timeout_note
                    } else {
                        format!("{combined}\n{timeout_note}")
                    },
                }
            }
        }
    }

    fn command() -> Command {
        Command::new("docker")
    }

    fn container_name(spec: &DeploySpec) -> String {
        format!(
            "hb-{}-{}-{}",
            spec.project_slug, spec.environment_slug, spec.service_slug
        )
    }

    fn slot_names(project_slug: &str, env_slug: &str, service_slug: &str) -> Vec<String> {
        let base = format!("hb-{project_slug}-{env_slug}-{service_slug}");
        let mut names = vec![
            format!("{base}-blue"),
            format!("{base}-green"),
            base.clone(),
        ];
        for idx in 2..=crate::domain::service::MAX_SERVICE_REPLICAS {
            names.push(format!("{base}-r{idx}-blue"));
            names.push(format!("{base}-r{idx}-green"));
        }
        names
    }

    fn replica_slot_name(base: &str, replica_idx: i32, color: &str) -> String {
        if replica_idx <= 1 {
            format!("{base}-{color}")
        } else {
            format!("{base}-r{replica_idx}-{color}")
        }
    }

    fn pick_next_color(active_slots: &[String]) -> &'static str {
        if active_slots.iter().any(|name| name.ends_with("-blue")) {
            "green"
        } else {
            "blue"
        }
    }

    #[cfg(test)]
    fn pick_next_slot(base: &str, active: Option<&str>) -> String {
        let slice: Vec<String> = active.map(|s| vec![s.to_string()]).unwrap_or_default();
        Self::replica_slot_name(base, 1, Self::pick_next_color(&slice))
    }

    async fn find_running_service_containers(
        project_slug: &str,
        env_slug: &str,
        service_slug: &str,
    ) -> Vec<String> {
        let mut found = Vec::new();
        let candidates = Self::slot_names(project_slug, env_slug, service_slug);
        if let Some(running) = list_running_container_refs().await {
            for candidate in candidates {
                if running.contains(&candidate) {
                    found.push(candidate);
                }
            }
            return found;
        }
        for candidate in candidates {
            if let Ok(Ok(out)) = tokio::time::timeout(
                Duration::from_secs(3),
                Self::command()
                    .args(["inspect", "--format", "{{.State.Running}}", &candidate])
                    .output(),
            )
            .await
                && out.status.success()
                && String::from_utf8_lossy(&out.stdout).trim() == "true"
            {
                found.push(candidate);
            }
        }
        found
    }

    /// Waits for a newly launched blue/green app container to bind its listening
    /// TCP port and remain healthy for a brief stability window before switching
    /// live traffic over. Fails fast if the container crashes on startup.
    async fn wait_until_container_ready(
        container: &str,
        network: &str,
        container_port: i32,
        loopback_url: Option<&str>,
    ) -> std::result::Result<(), String> {
        let parse_loopback = || {
            loopback_url
                .and_then(|u| {
                    u.trim()
                        .trim_end_matches('/')
                        .strip_prefix("http://127.0.0.1:")
                })
                .and_then(|p| p.parse::<u16>().ok())
                .map(|port| ("127.0.0.1".to_string(), port))
        };
        let use_bridge_dns =
            crate::infra::node::is_container_mode() && !is_host_network_container().await;
        let mut attached_for_fleet_probe = false;
        let probe_addr = if use_bridge_dns && attach_self_to_network(network).await {
            attached_for_fleet_probe = std::env::var("HOMEBODY_NODE_TOKEN")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            Some((container.to_string(), container_port as u16))
        } else {
            parse_loopback()
        };

        let res = Self::poll_container_ready_loop(container, container_port, probe_addr).await;
        if attached_for_fleet_probe {
            detach_self_from_network(network).await;
        }
        res
    }

    async fn poll_container_ready_loop(
        container: &str,
        container_port: i32,
        probe_addr: Option<(String, u16)>,
    ) -> std::result::Result<(), String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            let state = tokio::time::timeout(
                Duration::from_secs(3),
                Self::command()
                    .args([
                        "inspect",
                        "--format",
                        "{{.State.Running}}|{{.State.Restarting}}|{{.RestartCount}}",
                        container,
                    ])
                    .output(),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string());

            let Some(state_str) = state else {
                return Err("Container exited during startup before becoming ready.".to_string());
            };
            let mut parts = state_str.split('|');
            let running = parts.next() == Some("true");
            let restarting = parts.next() == Some("true");
            let restart_count: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);

            if !running || restarting || restart_count > 0 {
                return Err("Container crashed during startup before becoming ready.".to_string());
            }

            if let Some((ref host, port)) = probe_addr {
                let target = format!("{host}:{port}");
                let via_loopback_proxy = host == "127.0.0.1";
                let ready = match tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::net::TcpStream::connect(&target),
                )
                .await
                {
                    Ok(Ok(mut stream)) if via_loopback_proxy => {
                        // On Linux bare-metal, `docker-proxy` binds the published loopback port
                        // before the container process starts listening, accepting TCP and
                        // immediately closing with EOF/RST. Send a lightweight protocol-aware
                        // probe to verify the actual process inside the container is serving.
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let probe_req = readiness_probe_bytes(container_port);
                        let wrote = tokio::time::timeout(
                            Duration::from_millis(500),
                            stream.write_all(probe_req),
                        )
                        .await;
                        if matches!(wrote, Ok(Ok(()))) {
                            let mut buf = [0u8; 64];
                            match tokio::time::timeout(
                                Duration::from_millis(1500),
                                stream.read(&mut buf),
                            )
                            .await
                            {
                                Ok(Ok(1..)) => true,
                                // Slow `/` route or non-HTTP TCP listener keeping socket open
                                // (`docker-proxy` without a backend closes immediately with EOF/RST).
                                Err(_) => true,
                                Ok(Ok(0)) | Ok(Err(_)) => false,
                            }
                        } else {
                            false
                        }
                    }
                    // Direct bridge-network TCP connect (`is_container_mode()`) bypasses
                    // `docker-proxy`, so an established socket already proves the container
                    // process is listening without sending HTTP bytes to binary protocols.
                    Ok(Ok(_)) => true,
                    _ => false,
                };
                if ready {
                    // Brief stability check to catch apps that bind then immediately crash.
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    let still_running = tokio::time::timeout(
                        Duration::from_secs(3),
                        Self::command()
                            .args(["inspect", "--format", "{{.State.Running}}", container])
                            .output(),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some_and(|out| {
                        out.status.success()
                            && String::from_utf8_lossy(&out.stdout).trim() == "true"
                    });
                    if still_running {
                        return Ok(());
                    }
                    return Err("Container crashed immediately after opening its port.".to_string());
                }
            } else {
                // No probeable address available; confirm container stays up briefly.
                tokio::time::sleep(Duration::from_millis(600)).await;
                return Ok(());
            }

            tokio::time::sleep(Duration::from_millis(350)).await;
        }

        Err("Timed out after 30s waiting for the new container to accept connections.".to_string())
    }

    fn network_name(spec: &DeploySpec) -> String {
        format!("homebody-{}-{}", spec.project_slug, spec.environment_slug)
    }

    fn volume_name(spec: &DeploySpec, idx: usize) -> String {
        // Key persistent volumes on immutable `service_id` so renaming a
        // database/plugin never detaches its stored data, and deleting +
        // recreating a service with the same slug never inherits stale PGDATA.
        format!("hb-vol-s{}-{idx}", spec.service_id)
    }

    fn latest_image_tag(spec: &DeploySpec) -> String {
        format!(
            "hb-build/{}-{}-{}:latest",
            spec.project_slug, spec.environment_slug, spec.service_slug
        )
    }

    async fn image_exists_locally(image: &str) -> bool {
        if image.trim().is_empty() {
            return false;
        }
        tokio::time::timeout(
            Duration::from_secs(3),
            Self::command().args(["image", "inspect", image]).output(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|out| out.status.success())
    }

    /// Resolves an already-built local image for this service so env-only updates
    /// can recreate the container immediately without cloning or rebuilding.
    async fn find_cached_image(container: &str, latest_tag: &str) -> Option<String> {
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(3),
            Self::command()
                .args(["inspect", "--format", "{{.Config.Image}}", container])
                .output(),
        )
        .await
            && out.status.success()
        {
            let existing = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !existing.is_empty() && Self::image_exists_locally(&existing).await {
                return Some(existing);
            }
        }

        if Self::image_exists_locally(latest_tag).await {
            return Some(latest_tag.to_string());
        }
        None
    }

    async fn build_from_git(
        spec: &DeploySpec,
        logs: &mut String,
        log_tx: &Option<LogSender>,
    ) -> std::result::Result<String, String> {
        let repo = spec.git_repo.trim();
        let branch = if spec.git_branch.trim().is_empty() {
            "main"
        } else {
            spec.git_branch.trim()
        };
        validate_git_source(repo, branch)?;

        let build_dir = TempBuildDir::create(&Self::container_name(spec))
            .map_err(|e| format!("Failed to create temporary build directory: {e}"))?;

        let is_local_dir = repo.starts_with('/') && Path::new(repo).is_dir();
        let (context_dir, short_sha) = if is_local_dir {
            let local_path = PathBuf::from(repo);
            emit(
                logs,
                log_tx,
                &format!("[local] building directly from {repo}"),
            );
            let sha = match Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(&local_path)
                .output()
                .await
            {
                Ok(out) if out.status.success() => {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if s.is_empty() { "local".to_string() } else { s }
                }
                _ => "local".to_string(),
            };
            (local_path, sha)
        } else {
            let safe_repo = scrub_git_url(repo);
            emit(
                logs,
                log_tx,
                &format!("[git] cloning {safe_repo} (branch '{branch}')..."),
            );

            let mut git_cmd = Command::new("git");
            git_cmd.env("GIT_TERMINAL_PROMPT", "0").kill_on_drop(true);

            let resolved_git_token = match spec
                .git_auth_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                Some(t) => Some(t.to_string()),
                None => resolve_github_token(&spec.env_vars).await,
            };
            if repo.starts_with("https://github.com/")
                && !repo.contains('@')
                && let Some(token) = resolved_git_token
            {
                use base64::Engine;
                let basic = base64::engine::general_purpose::STANDARD
                    .encode(format!("x-access-token:{token}"));
                git_cmd
                    .env("GIT_CONFIG_COUNT", "1")
                    .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader")
                    .env(
                        "GIT_CONFIG_VALUE_0",
                        format!("AUTHORIZATION: basic {basic}"),
                    );
                emit(logs, log_tx, "[git] using authenticated GitHub credentials");
            }

            // Pre-resolve the Git URL host and reject loopback, RFC1918, and
            // IMDS addresses before cloning. Note: `git` re-resolves the host
            // via libcurl on connect (inherent DNS-rebinding TOCTOU limitation
            // because git cannot pin resolved IPs without breaking HTTPS SNI /
            // certificate verification), so redirects are also disabled below.
            if (repo.starts_with("https://") || repo.starts_with("http://"))
                && let Ok(parsed) = url::Url::parse(repo)
                && let Some(host_str) = parsed.host_str()
            {
                let port = parsed.port_or_known_default().unwrap_or(443);
                match tokio::net::lookup_host((host_str, port)).await {
                    Ok(addrs) => {
                        let mut any = false;
                        for addr in addrs {
                            any = true;
                            if !crate::infra::plugins::hooks::is_public_ip(addr.ip()) {
                                emit(
                                    logs,
                                    log_tx,
                                    "[git] blocked: repository host resolved to a private or non-public IP address",
                                );
                                return Err(
                                    "Git repository host resolved to a private or internal IP address."
                                        .to_string(),
                                );
                            }
                        }
                        if !any {
                            return Err("Could not resolve Git repository hostname.".to_string());
                        }
                    }
                    Err(_) => {
                        return Err("Could not resolve Git repository hostname.".to_string());
                    }
                }
            }

            let clone_child = git_cmd
                .args([
                    "-c",
                    "protocol.file.allow=never",
                    "-c",
                    "protocol.ext.allow=never",
                    "-c",
                    "http.followRedirects=false",
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    branch,
                    "--single-branch",
                    "--",
                    repo,
                ])
                .arg(build_dir.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn();

            let clone_out = match clone_child {
                Ok(child) => {
                    match tokio::time::timeout(GIT_CLONE_TIMEOUT, child.wait_with_output()).await {
                        Ok(Ok(out)) => out,
                        Ok(Err(err)) => {
                            emit(
                                logs,
                                log_tx,
                                &format!("[git] failed to invoke git CLI: {err}"),
                            );
                            return Err("Git CLI unavailable on host".to_string());
                        }
                        Err(_) => {
                            emit(logs, log_tx, "[git] clone timed out after 90s");
                            return Err("Git clone timed out".to_string());
                        }
                    }
                }
                Err(err) => {
                    emit(
                        logs,
                        log_tx,
                        &format!("[git] failed to invoke git CLI: {err}"),
                    );
                    return Err("Git CLI unavailable on host".to_string());
                }
            };

            if !clone_out.status.success() {
                let stderr = scrub_git_output(&String::from_utf8_lossy(&clone_out.stderr));
                emit(
                    logs,
                    log_tx,
                    &format!("[git] clone failed:\n{}", stderr.trim()),
                );
                let lower = stderr.to_ascii_lowercase();
                if lower.contains("could not read username")
                    || lower.contains("authentication failed")
                    || lower.contains("repository not found")
                {
                    emit(
                        logs,
                        log_tx,
                        "[git] tip: for private repos, include a read-only personal access token in the HTTPS URL (https://<token>@github.com/org/repo) or make the repo public.",
                    );
                    return Err(
                        "Git clone failed (check repo URL, branch, or access token)".to_string()
                    );
                }
                return Err("Git clone failed".to_string());
            }

            let sha = match Command::new("git")
                .args(["rev-parse", "--short", "HEAD"])
                .current_dir(build_dir.path())
                .output()
                .await
            {
                Ok(out) if out.status.success() => {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if s.is_empty() {
                        "latest".to_string()
                    } else {
                        s
                    }
                }
                _ => "latest".to_string(),
            };
            emit(logs, log_tx, &format!("[git] checked out commit {sha}"));
            (build_dir.path().to_path_buf(), sha)
        };

        let image_tag = format!(
            "hb-build/{}-{}-{}:{}",
            spec.project_slug, spec.environment_slug, spec.service_slug, short_sha
        );
        let latest_tag = Self::latest_image_tag(spec);

        let dockerfile_path = match detect_or_generate_dockerfile(
            &context_dir,
            build_dir.path(),
            spec.internal_port,
            spec.cdn_caching,
        ) {
            Ok((path, strategy)) => {
                emit(logs, log_tx, &format!("[build] {strategy}"));
                path
            }
            Err(err) => {
                emit(logs, log_tx, &format!("[build] {err}"));
                return Err(err);
            }
        };

        emit(
            logs,
            log_tx,
            &format!("[docker] building image '{image_tag}'..."),
        );
        if let Some((avail_mb, used_pct)) = disk_usage_root().await
            && (avail_mb < 2560 || used_pct >= 85)
        {
            emit(
                logs,
                log_tx,
                &format!(
                    "[docker] low disk space ({avail_mb} MiB free, {used_pct}% used) — automatically reclaiming old build cache..."
                ),
            );
            let _ = auto_reclaim_disk_if_needed(true).await;
        }
        let has_buildx = tokio::time::timeout(
            Duration::from_secs(3),
            Self::command().args(["buildx", "version"]).output(),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|out| out.status.success());

        let mut build_cmd = Self::command();
        build_cmd.arg("build");
        if has_buildx {
            build_cmd
                .env("DOCKER_BUILDKIT", "1")
                .arg("--progress=plain");
        }
        if host_total_memory_mb().is_some_and(|mb| mb < 2048) {
            build_cmd
                .arg("--build-arg")
                .arg("CARGO_BUILD_JOBS=1")
                .arg("--build-arg")
                .arg("NODE_OPTIONS=--max-old-space-size=1024");
        }
        build_cmd
            .arg("-t")
            .arg(&image_tag)
            .arg("-t")
            .arg(&latest_tag)
            .arg("-f")
            .arg(&dockerfile_path)
            .arg(&context_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = build_cmd.spawn().map_err(|err| {
            emit(
                logs,
                log_tx,
                &format!("[docker] build invocation failed: {err}"),
            );
            "Docker build invocation failed".to_string()
        })?;

        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

        if let Some(out) = stdout {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }
        if let Some(err) = stderr {
            let tx = line_tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.send(line);
                }
            });
        }
        drop(line_tx);

        let max_kept_lines = MAX_BUILD_LOG_LINES * 4;
        let mut build_ring = std::collections::VecDeque::with_capacity(max_kept_lines.min(2048));
        let status_res = tokio::time::timeout(DOCKER_BUILD_TIMEOUT, async {
            while let Some(line) = line_rx.recv().await {
                if !line.trim().is_empty() {
                    if let Some(tx) = log_tx {
                        let _ = tx.send(format!("{line}\n"));
                    }
                    if build_ring.len() == max_kept_lines {
                        build_ring.pop_front();
                    }
                    build_ring.push_back(line);
                }
            }
            child.wait().await
        })
        .await;
        let build_lines: Vec<String> = build_ring.into_iter().collect();

        let tail = tail_lines(&build_lines.join("\n"), MAX_BUILD_LOG_LINES);
        if !tail.is_empty() {
            logs.push_str(&tail);
            logs.push('\n');
        }

        match status_res {
            Ok(Ok(status)) if status.success() => {
                emit(logs, log_tx, &format!("[build] image ready: {image_tag}"));
                let spec_clone = spec.clone();
                let keep_tag = image_tag.clone();
                tokio::spawn(async move {
                    Self::prune_superseded_service_images(&spec_clone, &keep_tag).await;
                });
                Ok(image_tag)
            }
            Ok(Ok(_)) => {
                let summary = summarize_build_failure(&build_lines);
                if summary.contains("out of disk space") {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(15),
                        Self::command().args(["builder", "prune", "-af"]).output(),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(15),
                        Self::command().args(["image", "prune", "-f"]).output(),
                    )
                    .await;
                }
                Err(summary)
            }
            Ok(Err(err)) => {
                emit(logs, log_tx, &format!("[docker] wait error: {err}"));
                Err("Docker build error".to_string())
            }
            Err(_) => {
                let _ = child.kill().await;
                emit(logs, log_tx, "[docker] build timed out after 10 minutes");
                Err("Docker build timed out".to_string())
            }
        }
    }

    /// Inspects an image's `EXPOSE` ports so repo Dockerfiles that listen on
    /// e.g. port 80 (Nginx/Apache) or 3000 (Node) automatically route instead
    /// of 502'ing when the service still has the default port 8080.
    /// Deletes superseded `hb-build/<project>-<env>-<svc>:<old_sha>` tags after
    /// a successful rollout so redeployments never leak disk space, while
    /// preserving the active tag and `:latest`.
    async fn prune_superseded_service_images(spec: &DeploySpec, keep_tag: &str) {
        let repo_prefix = format!(
            "hb-build/{}-{}-{}",
            spec.project_slug, spec.environment_slug, spec.service_slug
        );
        let latest_tag = Self::latest_image_tag(spec);
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(5),
            Self::command()
                .args([
                    "images",
                    "--format",
                    "{{.Repository}}:{{.Tag}}",
                    &repo_prefix,
                ])
                .output(),
        )
        .await
            && out.status.success()
        {
            for tag in String::from_utf8_lossy(&out.stdout).lines() {
                let tag = tag.trim();
                if !tag.is_empty()
                    && tag.starts_with(&repo_prefix)
                    && tag != keep_tag
                    && tag != latest_tag
                {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        Self::command().args(["rmi", "--", tag]).output(),
                    )
                    .await;
                }
            }
        }
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            Self::command().args(["image", "prune", "-f"]).output(),
        )
        .await;
    }

    async fn detect_exposed_port(image: &str, configured_port: i32) -> Option<i32> {
        let out = tokio::time::timeout(
            Duration::from_secs(4),
            Self::command()
                .args([
                    "image",
                    "inspect",
                    "--format",
                    "{{json .Config.ExposedPorts}}",
                    image,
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
        pick_exposed_port(&raw, configured_port)
    }

    async fn resolve_loopback_url(container: &str, internal_port: i32) -> Option<String> {
        let port_spec = format!("{internal_port}/tcp");
        let out = tokio::time::timeout(
            Duration::from_secs(3),
            Self::command()
                .args(["port", container, &port_spec])
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let binding = String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()?
            .trim()
            .to_string();
        if binding.starts_with("127.0.0.1:") {
            Some(format!("http://{binding}"))
        } else {
            None
        }
    }

    async fn run_deploy(
        &self,
        spec: &DeploySpec,
        log_tx: Option<LogSender>,
    ) -> Result<DeployOutcome> {
        let base_container = Self::container_name(spec);
        let network = Self::network_name(spec);
        let active_existing = Self::find_running_service_containers(
            &spec.project_slug,
            &spec.environment_slug,
            &spec.service_slug,
        )
        .await;
        let has_existing = !active_existing.is_empty();
        let blue_green = spec.expose_loopback;
        let desired_replicas = if blue_green {
            spec.replicas
                .clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS)
        } else {
            1
        };
        let target_color = Self::pick_next_color(&active_existing);
        let target_containers: Vec<(i32, String)> = if blue_green {
            (1..=desired_replicas)
                .map(|idx| {
                    (
                        idx,
                        Self::replica_slot_name(&base_container, idx, target_color),
                    )
                })
                .collect()
        } else {
            vec![(1, base_container.clone())]
        };
        let mut logs = String::new();
        emit(&mut logs, &log_tx, "[homebody] runtime=docker");

        let image_to_run = if !spec.image.trim().is_empty() {
            let img = spec.image.trim();
            if let Err(err) = validate_container_image(img) {
                emit(&mut logs, &log_tx, &format!("[homebody] {err}"));
                return Ok(DeployOutcome::failed(err, logs, has_existing));
            }
            if img.starts_with("hb-remote/") && Self::image_exists_locally(img).await {
                emit(
                    &mut logs,
                    &log_tx,
                    "[docker] using built image loaded from Build Machine",
                );
            } else {
                // Use an ephemeral `0700` DOCKER_CONFIG directory for authenticated
                // pulls so private GHCR/ECR credentials are never persisted into
                // shared `~/.docker/config.json` across tenants.
                let mut ephemeral_docker_cfg: Option<EphemeralDockerConfig> = None;
                if img.starts_with("ghcr.io/") {
                    let gh_token = match spec
                        .git_auth_token
                        .as_deref()
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                    {
                        Some(t) => Some(t.to_string()),
                        None => resolve_github_token(&spec.env_vars).await,
                    };
                    if let Some(token) = gh_token
                        && let Some(cfg_dir) = EphemeralDockerConfig::create()
                        && docker_login_ghcr_with_config(&token, cfg_dir.path()).await
                    {
                        ephemeral_docker_cfg = Some(cfg_dir);
                    }
                }
                if ephemeral_docker_cfg.is_none()
                    && parse_aws_ecr_host_and_region(img).is_some()
                    && let Some(cfg_dir) = EphemeralDockerConfig::create()
                    && ensure_ecr_docker_login_in_dir(
                        img,
                        spec.registry_auth.as_ref(),
                        cfg_dir.path(),
                    )
                    .await
                {
                    ephemeral_docker_cfg = Some(cfg_dir);
                }
                let log_img = display_image_for_logs(img);
                emit(
                    &mut logs,
                    &log_tx,
                    &format!("[docker] pulling '{log_img}'..."),
                );
                let mut pull_cmd = Self::command();
                if let Some(ref cfg_dir) = ephemeral_docker_cfg {
                    pull_cmd.env("DOCKER_CONFIG", cfg_dir.path());
                }
                let pull_child = pull_cmd
                    .args(["pull", "--", img])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn();
                let pull = match pull_child {
                    Ok(child) => {
                        tokio::time::timeout(Duration::from_secs(180), child.wait_with_output())
                            .await
                    }
                    Err(e) => Ok(Err(e)),
                };
                let pull_error = match pull {
                    Ok(Ok(out)) if out.status.success() => None,
                    Ok(Ok(out)) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        Some(
                            stderr
                                .lines()
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("failed to pull image")
                                .to_string(),
                        )
                    }
                    Ok(Err(e)) => Some(format!("failed to invoke docker pull: {e}")),
                    Err(_) => Some("timed out pulling image after 180s".to_string()),
                };
                if let Some(first) = pull_error
                    && !Self::image_exists_locally(img).await
                {
                    let safe_err = first.replace(img, log_img);
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[docker] pull failed: {safe_err}"),
                    );
                    return Ok(DeployOutcome::failed(
                        format!("Failed to pull image: {safe_err}"),
                        logs,
                        has_existing,
                    ));
                }
            }
            if !spec.git_repo.trim().is_empty() {
                // Keep the canonical `hb-build/<proj>-<env>-<svc>:latest` alias up
                // to date for offloaded / prebuilt Git images (paired Build Machine
                // or GitHub Actions) so Cron Scheduler one-shot jobs and cached
                // restarts always find the latest build.
                let latest_tag = Self::latest_image_tag(spec);
                if img != latest_tag {
                    let _ = Self::command()
                        .args(["tag", "--", img, &latest_tag])
                        .output()
                        .await;
                }
            }
            img.to_string()
        } else if !spec.git_repo.trim().is_empty() {
            let latest_tag = Self::latest_image_tag(spec);
            let cache_probe = active_existing
                .first()
                .map(String::as_str)
                .unwrap_or(&base_container);
            if spec.reuse_cached_image
                && let Some(cached) = Self::find_cached_image(cache_probe, &latest_tag).await
            {
                let log_cached = display_image_for_logs(&cached);
                emit(
                    &mut logs,
                    &log_tx,
                    &format!(
                        "[docker] env/scale update: reusing cached image '{log_cached}' (skipping build)"
                    ),
                );
                cached
            } else if spec.reuse_cached_image
                && crate::infra::capabilities::current().strict_isolation
            {
                emit(
                    &mut logs,
                    &log_tx,
                    "[homebody] cached image not found on compute server; please run a full Deploy.",
                );
                return Ok(DeployOutcome::failed(
                    "Cached image unavailable; please trigger a full Deploy",
                    logs,
                    has_existing,
                ));
            } else {
                match Self::build_from_git(spec, &mut logs, &log_tx).await {
                    Ok(built_tag) => built_tag,
                    Err(summary) => {
                        return Ok(DeployOutcome::failed(summary, logs, has_existing));
                    }
                }
            }
        } else {
            emit(
                &mut logs,
                &log_tx,
                "[homebody] neither a container image nor a Git repository URL is configured.",
            );
            return Ok(DeployOutcome::failed(
                "No container image or Git repo configured",
                logs,
                has_existing,
            ));
        };

        if spec.build_only {
            if has_existing {
                emit(
                    &mut logs,
                    &log_tx,
                    &format!(
                        "[homebody] build-only job mode: stopping {} previously running container(s)",
                        active_existing.len()
                    ),
                );
                for old in &active_existing {
                    let _ = Self::command().args(["rm", "-f", old]).output().await;
                }
            }
            let ready_tag = if !spec.git_repo.trim().is_empty() {
                Self::latest_image_tag(spec)
            } else {
                image_to_run.clone()
            };
            emit(
                &mut logs,
                &log_tx,
                &format!(
                    "[homebody] build-only job mode: image '{ready_tag}' is ready (no long-running container started)"
                ),
            );
            return Ok(DeployOutcome {
                succeeded: true,
                runtime_ref: "build-only".to_string(),
                summary: format!("Built image {ready_tag} (ready for Cron / one-shot runs)"),
                logs,
                access_url: None,
                access_urls: Vec::new(),
                retiring_runtime_ids: Vec::new(),
                preserve_existing_on_failure: false,
            });
        }

        let net_out = Self::command()
            .args(["network", "create", "--driver", "bridge", &network])
            .output()
            .await;
        match net_out {
            Ok(out) if out.status.success() => {
                emit(
                    &mut logs,
                    &log_tx,
                    &format!("[docker] created bridge network '{network}'"),
                );
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("already exists") {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[docker] using bridge network '{network}'"),
                    );
                } else {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[docker] network check failed: {}", stderr.trim()),
                    );
                    return Ok(DeployOutcome::failed(
                        "Docker daemon unreachable",
                        logs,
                        has_existing,
                    ));
                }
            }
            Err(err) => {
                emit(
                    &mut logs,
                    &log_tx,
                    &format!("[docker] failed to invoke docker: {err}"),
                );
                return Ok(DeployOutcome::failed(
                    "Docker CLI unavailable",
                    logs,
                    has_existing,
                ));
            }
        }

        if blue_green && has_existing {
            emit(
                &mut logs,
                &log_tx,
                &format!(
                    "[homebody] zero-downtime rollout: keeping {} existing container(s) live while starting {} target replica(s)",
                    active_existing.len(),
                    desired_replicas
                ),
            );
        }

        let preserve_existing = blue_green && has_existing;

        // Validate persistent named Docker volumes once for stateful plugins/databases.
        let mut valid_volumes: Vec<(String, String)> = Vec::new();
        for (idx, mount) in spec.volumes.iter().enumerate() {
            let mount = mount.trim();
            if !mount.starts_with('/')
                || mount.trim_matches('/').is_empty()
                || mount.contains("..")
                || mount.contains(':')
                || mount.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                emit(
                    &mut logs,
                    &log_tx,
                    &format!("[docker] skipping invalid volume mount path '{mount}'"),
                );
                continue;
            }
            let vol_name = Self::volume_name(spec, idx);
            emit(
                &mut logs,
                &log_tx,
                &format!("[docker] mounting persistent volume '{vol_name}' -> '{mount}'"),
            );
            valid_volumes.push((vol_name, mount.to_string()));
        }

        let effective_port = if spec.expose_loopback && !spec.env_vars.contains_key("PORT") {
            match Self::detect_exposed_port(&image_to_run, spec.internal_port).await {
                Some(detected) if detected != spec.internal_port => {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!(
                            "[docker] detected image EXPOSE port {detected} (routing {detected} instead of default {})",
                            spec.internal_port
                        ),
                    );
                    detected
                }
                _ => spec.internal_port,
            }
        } else {
            spec.internal_port
        };

        // Write single-line service env vars to a mode-0600 temp `--env-file`
        // (cleaned up immediately on drop) so secrets never appear in
        // `/proc/<pid>/cmdline` AND user-controlled keys like `DOCKER_HOST`,
        // `LD_PRELOAD`, or `PATH` can never pollute the host `docker` CLI env.
        struct TempEnvFile(PathBuf);
        impl Drop for TempEnvFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let mut env_file_guard: Option<TempEnvFile> = None;
        let mut multiline_envs: Vec<(&str, &str)> = Vec::new();
        if !spec.env_vars.is_empty() {
            let env_dir =
                std::env::temp_dir().join(format!("homebody-docker-env-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&env_dir);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&env_dir, std::fs::Permissions::from_mode(0o700));
            }
            let env_path = env_dir.join(format!("env-{}.list", uuid::Uuid::new_v4()));
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut file = open_opts
                .open(&env_path)
                .map_err(|e| AppError::Internal(format!("Failed creating temp env-file: {e}")))?;
            let guard = TempEnvFile(env_path.clone());
            let mut wrote_any = false;
            for (k, v) in &spec.env_vars {
                if !is_valid_env_key(k) {
                    return Ok(DeployOutcome::failed(
                        format!("Invalid environment variable name '{k}'."),
                        logs,
                        preserve_existing,
                    ));
                }
                if v.contains('\0') {
                    return Ok(DeployOutcome::failed(
                        format!("Environment variable '{k}' cannot contain NUL bytes."),
                        logs,
                        preserve_existing,
                    ));
                }
                if !v.contains(['\n', '\r']) {
                    use std::io::Write;
                    writeln!(file, "{k}={v}").map_err(|e| {
                        AppError::Internal(format!("Failed writing temp env-file: {e}"))
                    })?;
                    wrote_any = true;
                } else if !is_host_sensitive_env_key(k) {
                    multiline_envs.push((k.as_str(), v.as_str()));
                } else {
                    return Ok(DeployOutcome::failed(
                        format!("Environment variable '{k}' cannot contain newlines."),
                        logs,
                        preserve_existing,
                    ));
                }
            }
            drop(file);
            if wrote_any {
                env_file_guard = Some(guard);
            }
        }

        let cmd_args: Vec<String> = if !spec.start_command.trim().is_empty() {
            if spec.start_command.contains("{{REDIS_PASSWORD}}") {
                vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    r#"if [ -n "${REDIS_PASSWORD:-}" ]; then exec docker-entrypoint.sh redis-server --appendonly yes --requirepass "$REDIS_PASSWORD"; else exec docker-entrypoint.sh redis-server --appendonly yes; fi"#.to_string(),
                ]
            } else {
                split_command_args(&spec.start_command)
            }
        } else {
            Vec::new()
        };

        let mut launched_containers: Vec<String> = Vec::new();
        let mut first_short_id = String::new();
        let mut access_urls: Vec<String> = Vec::new();

        for (replica_idx, container) in &target_containers {
            if !blue_green {
                // Gracefully stop stateful databases/plugins first so WAL and
                // dirty pages flush cleanly before removing the container.
                let _ = tokio::time::timeout(
                    Duration::from_secs(15),
                    Self::command()
                        .args(["stop", "-t", "10", container])
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
            }
            let _ = Self::command().args(["rm", "-f", container]).output().await;

            let mut run = Self::command();
            run.args([
                "run",
                "-d",
                "--restart",
                "unless-stopped",
                "--security-opt",
                "no-new-privileges:true",
                "--name",
                container,
                "--network",
                &network,
                "--network-alias",
                &format!("{}.homebody.internal", spec.service_slug),
                "--label",
                "managed-by=homebody",
                "--label",
                &format!("homebody.project={}", spec.project_slug),
                "--label",
                &format!("homebody.environment={}", spec.environment_slug),
                "--label",
                &format!("homebody.service={}", spec.service_slug),
                "--label",
                &format!("homebody.replica={replica_idx}"),
            ]);
            run.args(container_log_rotation_docker_args());
            let host_caps = crate::infra::capabilities::current();
            run.args(isolation_and_limit_docker_args(
                crate::domain::service::ServiceLimits {
                    cpu_limit_millicores: spec.cpu_limit_millicores,
                    memory_limit_mb: spec.memory_limit_mb,
                    pids_limit: spec.pids_limit,
                },
                &host_caps,
            ));

            for (vol_name, mount) in &valid_volumes {
                run.arg("-v").arg(format!("{vol_name}:{mount}"));
            }

            if spec.expose_loopback {
                run.arg("-p").arg(format!("127.0.0.1::{}", effective_port));
                if !spec.env_vars.contains_key("PORT") {
                    run.arg("-e").arg(format!("PORT={}", effective_port));
                }
                if !spec.env_vars.contains_key("HOST") {
                    run.arg("-e").arg("HOST=0.0.0.0");
                }
                if !spec.env_vars.contains_key("HOMEBODY_BIND") {
                    run.arg("-e").arg("HOMEBODY_BIND=0.0.0.0");
                }
                run.arg("-e")
                    .arg(format!("HOMEBODY_REPLICA_INDEX={replica_idx}"));
            }

            if let Some(ref guard) = env_file_guard {
                run.arg("--env-file").arg(&guard.0);
            }
            for (k, v) in &multiline_envs {
                run.arg("-e").arg(k).env(k, v);
            }

            run.arg("--").arg(&image_to_run);
            for part in &cmd_args {
                run.arg(part);
            }

            let log_img = display_image_for_logs(&image_to_run);
            emit(
                &mut logs,
                &log_tx,
                &format!(
                    "[docker] launching '{container}' ({replica_idx}/{desired_replicas}) from '{log_img}' on port {effective_port}"
                ),
            );

            let run_child = run
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn();
            let run_res = match run_child {
                Ok(child) => {
                    tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
                        .await
                        .unwrap_or_else(|_| {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "docker run timed out after 120s",
                            ))
                        })
                }
                Err(e) => Err(e),
            };

            let out = match run_res {
                Ok(out) if out.status.success() => out,
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[docker] run failed on '{container}':\n{stderr}"),
                    );
                    for created in &launched_containers {
                        let _ = Self::command().args(["rm", "-f", created]).output().await;
                    }
                    drop(env_file_guard);
                    return Ok(DeployOutcome::failed(
                        "Docker container failed to start",
                        logs,
                        preserve_existing,
                    ));
                }
                Err(err) => {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[docker] execution error on '{container}': {err}"),
                    );
                    for created in &launched_containers {
                        let _ = Self::command().args(["rm", "-f", created]).output().await;
                    }
                    drop(env_file_guard);
                    return Ok(DeployOutcome::failed(
                        "Docker execution error",
                        logs,
                        preserve_existing,
                    ));
                }
            };

            launched_containers.push(container.clone());
            let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let short_id = id.chars().take(12).collect::<String>();
            if first_short_id.is_empty() {
                first_short_id = short_id.clone();
            }
            emit(
                &mut logs,
                &log_tx,
                &format!("[docker] container running: {short_id}"),
            );

            let replica_url = if spec.expose_loopback {
                let url = Self::resolve_loopback_url(container, effective_port).await;
                if let Some(ref u) = url {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[homebody] replica {replica_idx} loopback URL: {u}"),
                    );
                    access_urls.push(u.clone());
                }
                url
            } else {
                None
            };

            if blue_green {
                emit(
                    &mut logs,
                    &log_tx,
                    &format!(
                        "[homebody] waiting for '{container}' to accept connections on port {effective_port}..."
                    ),
                );
                if let Err(reason) = Self::wait_until_container_ready(
                    container,
                    &network,
                    effective_port,
                    replica_url.as_deref(),
                )
                .await
                {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!("[homebody] readiness check failed on '{container}': {reason}"),
                    );
                    emit(
                        &mut logs,
                        &log_tx,
                        "[homebody] hint: if this service is a one-shot script or Cron job (not a web server), enable \"One-Shot / Cron Job (Build Only)\" in Service Settings.",
                    );
                    if let Some(crash_logs) = self.container_logs(container).await {
                        emit(
                            &mut logs,
                            &log_tx,
                            &format!("[docker] new slot startup logs:\n{crash_logs}"),
                        );
                    }
                    for created in &launched_containers {
                        let _ = Self::command().args(["rm", "-f", created]).output().await;
                    }
                    drop(env_file_guard);
                    if preserve_existing {
                        emit(
                            &mut logs,
                            &log_tx,
                            "[homebody] rolled back automatically: previous healthy slot(s) remain live with zero downtime",
                        );
                    }
                    return Ok(DeployOutcome::failed(
                        if preserve_existing {
                            format!("Health check failed ({reason}); kept previous container live")
                        } else {
                            format!("Container failed readiness check: {reason}")
                        },
                        logs,
                        preserve_existing,
                    ));
                }
            } else {
                // For non-blue/green stateful containers (databases/plugins),
                // briefly verify the container stayed alive instead of crashing
                // immediately on startup (e.g. invalid config or OOM).
                tokio::time::sleep(Duration::from_millis(700)).await;
                let still_running = tokio::time::timeout(
                    Duration::from_secs(5),
                    Self::command()
                        .args(["inspect", "-f", "{{.State.Running}}", container])
                        .kill_on_drop(true)
                        .output(),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
                if !still_running {
                    emit(
                        &mut logs,
                        &log_tx,
                        &format!(
                            "[homebody] container '{container}' exited immediately after start"
                        ),
                    );
                    if let Some(crash_logs) = self.container_logs(container).await {
                        emit(
                            &mut logs,
                            &log_tx,
                            &format!("[docker] startup logs:\n{crash_logs}"),
                        );
                    }
                    for created in &launched_containers {
                        let _ = Self::command().args(["rm", "-f", created]).output().await;
                    }
                    drop(env_file_guard);
                    return Ok(DeployOutcome::failed(
                        "Container exited immediately after start",
                        logs,
                        preserve_existing,
                    ));
                }
            }
        }
        drop(env_file_guard);

        if blue_green {
            emit(
                &mut logs,
                &log_tx,
                &format!(
                    "[homebody] all {desired_replicas} replica(s) healthy: switching traffic with zero downtime"
                ),
            );
        }

        let retiring_runtime_ids: Vec<String> = if blue_green {
            active_existing
                .into_iter()
                .filter(|old| !launched_containers.contains(old))
                .collect()
        } else {
            Vec::new()
        };

        let access_url = access_urls.first().cloned();
        let summary = if !retiring_runtime_ids.is_empty() {
            if desired_replicas > 1 {
                format!(
                    "Zero-downtime deploy of {image_to_run} ({desired_replicas} replicas) on Docker Engine"
                )
            } else {
                format!("Zero-downtime deploy of {image_to_run} on Docker Engine")
            }
        } else if desired_replicas > 1 {
            format!("Deployed {image_to_run} ({desired_replicas} replicas) on Docker Engine")
        } else {
            format!("Deployed {image_to_run} on Docker Engine")
        };

        Ok(DeployOutcome {
            succeeded: true,
            runtime_ref: first_short_id,
            summary,
            logs,
            access_url,
            access_urls,
            retiring_runtime_ids,
            preserve_existing_on_failure: false,
        })
    }

    pub async fn deploy_with_logs(
        &self,
        spec: &DeploySpec,
        log_tx: Option<LogSender>,
    ) -> Result<DeployOutcome> {
        self.run_deploy(spec, log_tx).await
    }

    pub async fn stop(&self, runtime_id: &str) -> Result<String> {
        let id = runtime_id.trim();
        if is_sentinel_runtime_id(id) {
            return Ok("Service had no active container.".to_string());
        }
        validate_runtime_id(id).map_err(AppError::BadRequest)?;
        let out = Self::command().args(["rm", "-f", "--", id]).output().await;
        match out {
            Ok(res) if res.status.success() => Ok(format!("Stopped Docker container {id}.")),
            Ok(res) => Ok(format!(
                "Docker stop returned: {}",
                String::from_utf8_lossy(&res.stderr).trim()
            )),
            Err(err) => Ok(format!("Docker CLI unavailable while stopping: {err}")),
        }
    }

    /// Stops and removes all running replica slots for a service.
    pub async fn stop_all_slots(
        &self,
        project_slug: &str,
        environment_slug: &str,
        service_slug: &str,
        runtime_id: &str,
    ) -> Result<()> {
        let mut targets = Self::slot_names(project_slug, environment_slug, service_slug);
        let id = runtime_id.trim();
        if !is_sentinel_runtime_id(id)
            && validate_runtime_id(id).is_ok()
            && !targets.iter().any(|t| t == id)
        {
            targets.push(id.to_string());
        }
        for target in targets {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                Self::command().args(["rm", "-f", "--", &target]).output(),
            )
            .await;
        }
        Ok(())
    }

    /// Gracefully drains and removes all superseded blue/green replica
    /// containers concurrently (single 5s drain window instead of N sequential waits).
    pub async fn retire_containers_parallel(&self, containers: Vec<String>) {
        let valid: Vec<String> = containers
            .into_iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty() && validate_runtime_id(c).is_ok())
            .collect();
        if valid.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut set = tokio::task::JoinSet::new();
        for id in valid {
            set.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(15),
                    Self::command()
                        .args(["stop", "-t", "10", "--", &id])
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    Self::command()
                        .args(["rm", "-f", "--", &id])
                        .kill_on_drop(true)
                        .output(),
                )
                .await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// Updates the internal Docker network DNS alias across every running
    /// replica container of a service after rename.
    pub async fn update_network_aliases_for_service(
        &self,
        project_slug: &str,
        environment_slug: &str,
        old_service_slug: &str,
        new_service_slug: &str,
        runtime_id: &str,
    ) {
        let mut targets =
            Self::find_running_service_containers(project_slug, environment_slug, old_service_slug)
                .await;
        let rt = runtime_id.trim();
        if !rt.is_empty() && !targets.iter().any(|t| t == rt) {
            targets.push(rt.to_string());
        }
        for c in targets {
            let _ = self
                .update_network_alias(
                    project_slug,
                    environment_slug,
                    &c,
                    old_service_slug,
                    new_service_slug,
                )
                .await;
        }
    }

    pub async fn container_logs(&self, runtime_id: &str) -> Option<String> {
        let id = runtime_id.trim();
        if is_sentinel_runtime_id(id) || validate_runtime_id(id).is_err() {
            return None;
        }
        let out = tokio::time::timeout(
            Duration::from_secs(2),
            Self::command()
                .args(["logs", "--timestamps", "--tail", "50", "--", id])
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let trimmed = combined.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    }

    pub async fn update_network_alias(
        &self,
        project_slug: &str,
        environment_slug: &str,
        runtime_id: &str,
        old_slug: &str,
        new_slug: &str,
    ) -> Result<()> {
        let id = runtime_id.trim();
        if id.is_empty() || old_slug == new_slug || validate_runtime_id(id).is_err() {
            return Ok(());
        }
        let network = format!("homebody-{project_slug}-{environment_slug}");
        let new_alias = format!("{new_slug}.homebody.internal");
        let old_alias = format!("{old_slug}.homebody.internal");

        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            Self::command()
                .args(["network", "disconnect", &network, id])
                .output(),
        )
        .await;

        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            Self::command()
                .args([
                    "network", "connect", "--alias", &new_alias, "--alias", &old_alias, &network,
                    id,
                ])
                .output(),
        )
        .await;
        Ok(())
    }

    pub async fn cleanup_service_artifacts(
        &self,
        project_slug: &str,
        environment_slug: &str,
        service_slug: &str,
        runtime_id: &str,
    ) -> Result<()> {
        let id = runtime_id.trim();
        if !id.is_empty() && validate_runtime_id(id).is_ok() {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                Self::command().args(["rm", "-f", "--", id]).output(),
            )
            .await;
        }
        for candidate in Self::slot_names(project_slug, environment_slug, service_slug) {
            if candidate != id {
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    Self::command()
                        .args(["rm", "-f", "--", &candidate])
                        .output(),
                )
                .await;
            }
        }
        // Remove locally built image tags for this service so deleted apps don't leak disk space.
        let repo_prefix = format!("hb-build/{project_slug}-{environment_slug}-{service_slug}");
        if let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(5),
            Self::command()
                .args([
                    "images",
                    "--format",
                    "{{.Repository}}:{{.Tag}}",
                    &repo_prefix,
                ])
                .output(),
        )
        .await
            && out.status.success()
        {
            for tag in String::from_utf8_lossy(&out.stdout).lines() {
                let tag = tag.trim();
                if !tag.is_empty() && tag.starts_with(&repo_prefix) {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        Self::command().args(["rmi", "-f", "--", tag]).output(),
                    )
                    .await;
                }
            }
        }
        Ok(())
    }

    pub async fn remove_network(&self, project_slug: &str, environment_slug: &str) -> Result<()> {
        let network = format!("homebody-{project_slug}-{environment_slug}");
        detach_self_from_network(&network).await;
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            Self::command()
                .args(["network", "rm", "--", &network])
                .output(),
        )
        .await;
        Ok(())
    }
}

/// True when this process runs inside a Docker container configured with
/// `--network host`, where Docker bridge DNS names cannot resolve and
/// `127.0.0.1:<published_port>` reaches host-published container ports directly.
pub async fn is_host_network_container() -> bool {
    if !crate::infra::node::is_container_mode() {
        return false;
    }
    static HOST_NET: tokio::sync::OnceCell<bool> = tokio::sync::OnceCell::const_new();
    *HOST_NET
        .get_or_init(|| async {
            let Some(self_id) = crate::infra::node::self_container_id() else {
                return false;
            };
            match tokio::time::timeout(
                Duration::from_secs(4),
                Command::new("docker")
                    .args([
                        "inspect",
                        "--format",
                        "{{.HostConfig.NetworkMode}}",
                        self_id,
                    ])
                    .output(),
            )
            .await
            {
                Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .eq_ignore_ascii_case("host"),
                _ => false,
            }
        })
        .await
}

/// When Homebody itself runs inside Docker (bridge networking), attaches the
/// Homebody container to an environment's bridge network so `app_proxy` or
/// readiness probes can connect across Docker DNS. Returns `false` when running
/// on `--network host` or if the attach fails.
pub async fn attach_self_to_network(network: &str) -> bool {
    if is_host_network_container().await {
        return false;
    }
    let Some(self_id) = crate::infra::node::self_container_id() else {
        return false;
    };
    match tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args(["network", "connect", "--", network, self_id])
            .output(),
    )
    .await
    {
        Ok(Ok(out)) if out.status.success() => true,
        Ok(Ok(out)) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.to_ascii_lowercase().contains("already exists") {
                return true;
            }
            warn!(
                network = %network,
                container = %self_id,
                stderr = %stderr.trim(),
                "failed to attach homebody container to environment network"
            );
            false
        }
        Ok(Err(err)) => {
            warn!(network = %network, error = %err, "docker network connect failed");
            false
        }
        Err(_) => {
            warn!(network = %network, "docker network connect timed out");
            false
        }
    }
}

fn readiness_probe_bytes(container_port: i32) -> &'static [u8] {
    match container_port {
        // PostgreSQL SSLRequest: replies 'S' or 'N' without logging invalid packet errors.
        5432 => &[0, 0, 0, 8, 4, 210, 22, 47],
        // Redis RESP PING: replies +PONG or -NOAUTH.
        6379 => b"*1\r\n$4\r\nPING\r\n",
        _ => b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nUser-Agent: homebody-readiness/1.0\r\n\r\n",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SelfUpdateContainerSpec {
    name: String,
    network_mode: Option<String>,
    env: Vec<String>,
    cmd: Vec<String>,
    binds: Vec<String>,
    group_add: Vec<String>,
    security_opt: Vec<String>,
    oom_score_adj: Option<i64>,
}

fn parse_self_update_inspect_json(raw: &str) -> Result<SelfUpdateContainerSpec> {
    let parsed: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| AppError::Internal(format!("Invalid docker inspect JSON: {e}")))?;
    let entry = parsed
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or_else(|| AppError::NotFound("Container not found for self-update.".into()))?;
    let name = entry
        .get("Name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_start_matches('/')
        .trim()
        .to_string();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AppError::BadRequest(
            "Invalid container name for self-update.".into(),
        ));
    }
    let string_vec = |ptr: &str| -> Vec<String> {
        entry
            .pointer(ptr)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let network_mode = entry
        .pointer("/HostConfig/NetworkMode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|m| {
            !m.is_empty()
                && !m.eq_ignore_ascii_case("default")
                && !m.eq_ignore_ascii_case("bridge")
                && m.len() <= 128
                && m.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        })
        .map(String::from);
    let oom_score_adj = entry
        .pointer("/HostConfig/OomScoreAdj")
        .and_then(|v| v.as_i64())
        .filter(|&v| v != 0);

    Ok(SelfUpdateContainerSpec {
        name,
        network_mode,
        env: string_vec("/Config/Env"),
        cmd: string_vec("/Config/Cmd"),
        binds: string_vec("/HostConfig/Binds"),
        group_add: string_vec("/HostConfig/GroupAdd"),
        security_opt: string_vec("/HostConfig/SecurityOpt"),
        oom_score_adj,
    })
}

fn release_versions_match(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        t.strip_prefix('v')
            .or_else(|| t.strip_prefix('V'))
            .unwrap_or(t)
    }
    let na = norm(a);
    let nb = norm(b);
    !na.is_empty() && na.eq_ignore_ascii_case(nb)
}

/// Checks whether a containerized `node-agent` or `build-worker` is behind the
/// control plane's version (`server_version`). When idle and a newer image digest
/// is available in the registry, launches a 1-shot detached helper container
/// (`./app self-update-container`) to atomically replace this container with the
/// exact same config & secrets (passed via a `0600` temp env-file, never CLI args).
pub async fn maybe_self_update_container(
    default_image: &str,
    server_version: &str,
    last_attempt: &mut Option<std::time::Instant>,
) {
    let target_ver = server_version.trim();
    let local_ver = crate::infra::self_update::current_release_version();
    if target_ver.is_empty()
        || release_versions_match(target_ver, &local_ver)
        || !crate::infra::node::is_container_mode()
    {
        return;
    }
    if let Some(prev) = *last_attempt
        && prev.elapsed() < Duration::from_secs(600)
    {
        return;
    }
    let attempt_started = std::time::Instant::now();
    *last_attempt = Some(attempt_started);

    let Some(self_id) = crate::infra::node::self_container_id() else {
        eprintln!("[homebody] self-update skipped: could not determine own container ID");
        return;
    };
    let image = std::env::var("HOMEBODY_AGENT_IMAGE")
        .or_else(|_| std::env::var("HOMEBODY_WORKER_IMAGE"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_image.to_string());
    if validate_container_image(&image).is_err() {
        return;
    }

    let current_img_id = match tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["inspect", "--format", "{{.Image}}", self_id])
            .output(),
    )
    .await
    {
        Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Ok(Ok(o)) => {
            eprintln!(
                "[homebody] self-update skipped: docker inspect failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
            return;
        }
        _ => {
            eprintln!("[homebody] self-update skipped: docker inspect timed out or failed");
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
            return;
        }
    };

    let pulled = tokio::time::timeout(
        Duration::from_secs(120),
        Command::new("docker").args(["pull", "--", &image]).output(),
    )
    .await;
    match pulled {
        Ok(Ok(ref o)) if o.status.success() => {}
        Ok(Ok(ref o)) => {
            eprintln!(
                "[homebody] self-update pull of {image} failed (will retry in ~60s): {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
            return;
        }
        _ => {
            eprintln!("[homebody] self-update pull of {image} timed out (will retry in ~60s)");
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
            return;
        }
    }

    let new_img_id = match tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker")
            .args(["image", "inspect", "--format", "{{.Id}}", &image])
            .output(),
    )
    .await
    {
        Ok(Ok(o)) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => {
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
            return;
        }
    };
    if new_img_id.is_empty() || new_img_id == current_img_id {
        return;
    }

    let target_label = if target_ver.starts_with(['v', 'V']) {
        target_ver.to_string()
    } else {
        format!("v{target_ver}")
    };
    println!(
        "[homebody] control plane is on {target_label} (this agent is {local_ver}); launching self-update to {image}..."
    );

    let mut helper = Command::new("docker");
    helper.args([
        "run",
        "-d",
        "--rm",
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
    ]);
    if let Ok(Ok(insp)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("docker").args(["inspect", self_id]).output(),
    )
    .await
        && insp.status.success()
        && let Ok(spec) = parse_self_update_inspect_json(&String::from_utf8_lossy(&insp.stdout))
    {
        for g in spec.group_add {
            helper.arg("--group-add").arg(g);
        }
    }
    helper
        .arg("--")
        .arg(&image)
        .args(["./app", "self-update-container", self_id, &image]);

    match tokio::time::timeout(Duration::from_secs(30), helper.output()).await {
        Ok(Ok(o)) if o.status.success() => {}
        Ok(Ok(o)) => {
            eprintln!(
                "[homebody] self-update helper failed to start: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
        }
        _ => {
            eprintln!("[homebody] self-update helper timed out or failed to launch");
            *last_attempt = attempt_started.checked_sub(Duration::from_secs(540));
        }
    }
}

/// Runs inside the short-lived `--rm` updater container to replace an older
/// `homebody-node-agent` or `homebody-build-worker` container in place.
pub async fn run_self_update_container(old_container_id: &str, image: &str) -> Result<()> {
    let old_id = old_container_id.trim();
    if old_id.is_empty()
        || !old_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AppError::BadRequest(
            "Invalid container ID for self-update.".into(),
        ));
    }
    validate_container_image(image).map_err(AppError::BadRequest)?;

    let insp = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new("docker").args(["inspect", old_id]).output(),
    )
    .await
    .map_err(|_| AppError::Internal("Timed out inspecting container for self-update.".into()))?
    .map_err(|e| AppError::Internal(format!("Failed running docker inspect: {e}")))?;
    if !insp.status.success() {
        return Err(AppError::Internal(
            "Could not inspect target container for self-update.".into(),
        ));
    }
    let spec = parse_self_update_inspect_json(&String::from_utf8_lossy(&insp.stdout))?;

    // Write env vars atomically with mode 0600 (no world-readable window)
    // and an unpredictable UUID filename so secrets never appear in `ps`.
    let env_path = std::env::temp_dir().join(format!(
        "hb-self-update-{}.env",
        uuid::Uuid::new_v4().simple()
    ));
    let mut env_body = String::new();
    for entry in &spec.env {
        if !entry.contains('\n') && !entry.contains('\r') && entry.contains('=') {
            env_body.push_str(entry);
            env_body.push('\n');
        }
    }
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&env_path)
            .map_err(|e| AppError::Internal(format!("Failed creating temp env file: {e}")))?;
        file.write_all(env_body.as_bytes())
            .map_err(|e| AppError::Internal(format!("Failed writing temp env file: {e}")))?;
    }

    tokio::time::sleep(Duration::from_secs(1)).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(30),
        Command::new("docker").args(["rm", "-f", old_id]).output(),
    )
    .await;

    let mut run = Command::new("docker");
    run.args([
        "run",
        "-d",
        "--name",
        &spec.name,
        "--restart",
        "unless-stopped",
    ]);
    if let Some(ref net) = spec.network_mode {
        run.arg("--network").arg(net);
    }
    if let Some(oom) = spec.oom_score_adj {
        run.arg("--oom-score-adj").arg(oom.to_string());
    }
    for sec in &spec.security_opt {
        run.arg("--security-opt").arg(sec);
    }
    for g in &spec.group_add {
        run.arg("--group-add").arg(g);
    }
    for b in &spec.binds {
        run.arg("-v").arg(b);
    }
    run.arg("--env-file").arg(&env_path);
    run.arg("--").arg(image);
    for arg in &spec.cmd {
        run.arg(arg);
    }

    let out = tokio::time::timeout(Duration::from_secs(60), run.output()).await;
    let _ = std::fs::remove_file(&env_path);
    match out {
        Ok(Ok(o)) if o.status.success() => {
            println!("[homebody] updated container '{}' to {image}", spec.name);
            Ok(())
        }
        Ok(Ok(o)) => Err(AppError::Internal(format!(
            "Failed recreating updated container '{}': {}",
            spec.name,
            String::from_utf8_lossy(&o.stderr).trim()
        ))),
        Ok(Err(e)) => Err(AppError::Internal(format!(
            "Failed invoking docker run for self-update: {e}"
        ))),
        Err(_) => Err(AppError::Internal(
            "Timed out starting updated container.".into(),
        )),
    }
}

/// Detaches the Homebody container from an environment bridge network before
/// deleting that network during environment/project teardown.
pub async fn detach_self_from_network(network: &str) {
    let Some(self_id) = crate::infra::node::self_container_id() else {
        return;
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(4),
        Command::new("docker")
            .args(["network", "disconnect", "-f", "--", network, self_id])
            .output(),
    )
    .await;
}

async fn inspect_active_slot_for_service(
    project_slug: &str,
    env_slug: &str,
    service_slug: &str,
    runtime_ref: Option<&str>,
) -> Option<(String, String)> {
    let mut candidates: Vec<String> = Vec::with_capacity(4);
    if let Some(r) = runtime_ref.map(str::trim).filter(|s| !s.is_empty())
        && validate_runtime_id(r).is_ok()
    {
        candidates.push(r.to_string());
    }
    candidates.extend(DockerDriver::slot_names(
        project_slug,
        env_slug,
        service_slug,
    ));

    for target in candidates {
        let Ok(Ok(out)) = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new("docker")
                .args([
                    "inspect",
                    "--format",
                    "{{.State.Running}}|{{.Name}}|{{json .NetworkSettings.Ports}}",
                    &target,
                ])
                .output(),
        )
        .await
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let mut parts = raw.trim().splitn(3, '|');
        let running = parts.next().unwrap_or_default().trim();
        let name = parts
            .next()
            .unwrap_or_default()
            .trim()
            .trim_start_matches('/');
        let ports_json = parts.next().unwrap_or_default().trim();
        if running == "true" && !name.is_empty() {
            return Some((name.to_string(), ports_json.to_string()));
        }
    }
    None
}

/// Resolves an in-Docker HTTP upstream URL (`http://hb-<project>-<env>-<svc>[-blue|-green]:<port>`)
/// when Homebody runs inside Docker and proxies traffic through `app_proxy`.
/// Inspects the running container's published `NetworkSettings.Ports` so even
/// auto-detected ports (e.g. `80/tcp`) and blue/green slots are matched accurately.
pub async fn resolve_container_proxy_target(
    project_slug: &str,
    env_slug: &str,
    service_slug: &str,
    fallback_port: i32,
    runtime_ref: Option<&str>,
) -> Option<String> {
    if !crate::infra::node::is_container_mode() || is_host_network_container().await {
        return None;
    }
    let network = format!("homebody-{project_slug}-{env_slug}");
    if !attach_self_to_network(&network).await {
        return None;
    }

    let (container, detected_port) =
        match inspect_active_slot_for_service(project_slug, env_slug, service_slug, runtime_ref)
            .await
        {
            Some((name, ports_json)) => (name, extract_published_container_port(&ports_json)),
            None => (format!("hb-{project_slug}-{env_slug}-{service_slug}"), None),
        };

    let port = detected_port
        .or_else(|| {
            (1..=65535)
                .contains(&fallback_port)
                .then_some(fallback_port)
        })
        .unwrap_or(8080);
    Some(format!("http://{container}:{port}"))
}

/// Collects all live loopback URLs (`r1..=rN`) for a service from the batched
/// `docker ps` map, strictly filtered to the active blue/green slot color so
/// retiring containers are never mixed into live route pools.
pub fn collect_service_replica_urls(
    live_ports: &std::collections::HashMap<String, String>,
    project_slug: &str,
    env_slug: &str,
    service_slug: &str,
    runtime_ref: Option<&str>,
) -> Vec<String> {
    let base = format!("hb-{project_slug}-{env_slug}-{service_slug}");
    let mut urls = Vec::new();
    let rt_clean = runtime_ref.map(str::trim).filter(|s| !s.is_empty());

    // Determine the active slot color ("blue" or "green") from `runtime_ref` so
    // retiring opposite-color containers during a swap are never included.
    let active_color: Option<&str> = rt_clean.and_then(|rt| {
        if rt.ends_with("-green") {
            return Some("green");
        }
        if rt.ends_with("-blue") {
            return Some("blue");
        }
        let rt_url = live_ports.get(rt)?;
        if live_ports.get(&format!("{base}-green")) == Some(rt_url) {
            Some("green")
        } else if live_ports.get(&format!("{base}-blue")) == Some(rt_url) {
            Some("blue")
        } else {
            None
        }
    });

    if let Some(rt) = rt_clean
        && let Some(u) = live_ports.get(rt)
        && !urls.contains(u)
    {
        urls.push(u.clone());
    }

    let candidates: Vec<String> = if let Some(color) = active_color {
        (1..=crate::domain::service::MAX_SERVICE_REPLICAS)
            .map(|idx| DockerDriver::replica_slot_name(&base, idx, color))
            .collect()
    } else {
        DockerDriver::slot_names(project_slug, env_slug, service_slug)
    };

    for name in candidates {
        if let Some(u) = live_ports.get(&name)
            && !urls.contains(u)
        {
            urls.push(u.clone());
        }
    }
    if urls.is_empty()
        && let Some(u) = live_ports.get(&base)
    {
        urls.push(u.clone());
    }
    urls
}

/// Resolves all in-Docker HTTP upstream URLs (`http://<container>:<port>`)
/// across every running active-color replica slot of a service when Homebody
/// runs inside Docker.
pub async fn resolve_container_replica_proxy_targets(
    project_slug: &str,
    env_slug: &str,
    service_slug: &str,
    fallback_port: i32,
    runtime_ref: Option<&str>,
) -> Vec<String> {
    if !crate::infra::node::is_container_mode() || is_host_network_container().await {
        return Vec::new();
    }
    let network = format!("homebody-{project_slug}-{env_slug}");
    if !attach_self_to_network(&network).await {
        return Vec::new();
    }

    let active_info =
        inspect_active_slot_for_service(project_slug, env_slug, service_slug, runtime_ref).await;
    let active_color: Option<&str> = active_info.as_ref().and_then(|(name, _)| {
        if name.ends_with("-green") {
            Some("green")
        } else if name.ends_with("-blue") {
            Some("blue")
        } else {
            None
        }
    });

    let base = format!("hb-{project_slug}-{env_slug}-{service_slug}");
    let slot_candidates: Vec<String> = if let Some(color) = active_color {
        (1..=crate::domain::service::MAX_SERVICE_REPLICAS)
            .map(|idx| DockerDriver::replica_slot_name(&base, idx, color))
            .collect()
    } else {
        DockerDriver::slot_names(project_slug, env_slug, service_slug)
    };

    let running = list_running_container_refs().await.unwrap_or_default();
    let mut matching_names: Vec<String> = Vec::new();
    for candidate in slot_candidates {
        if running.contains(&candidate) && !matching_names.contains(&candidate) {
            matching_names.push(candidate);
        }
    }
    if matching_names.is_empty() {
        return resolve_container_proxy_target(
            project_slug,
            env_slug,
            service_slug,
            fallback_port,
            runtime_ref,
        )
        .await
        .into_iter()
        .collect();
    }

    let detected_port = active_info
        .as_ref()
        .and_then(|(_, ports_json)| extract_published_container_port(ports_json));
    let port = detected_port
        .or_else(|| {
            (1..=65535)
                .contains(&fallback_port)
                .then_some(fallback_port)
        })
        .unwrap_or(8080);

    matching_names
        .into_iter()
        .map(|name| format!("http://{name}:{port}"))
        .collect()
}

/// Fetches live `http://127.0.0.1:<HostPort>` mappings for all running
/// containers in a single `docker ps` subprocess call, keyed by container ID,
/// 12-char short ID, and container name.
pub async fn batch_inspect_live_loopback_urls() -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        DockerDriver::command()
            .args(["ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Ports}}"])
            .kill_on_drop(true)
            .output(),
    )
    .await
    else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(raw_id) = parts.next() else { continue };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let Some(raw_ports) = parts.next() else {
            continue;
        };
        let Some(port) = extract_loopback_port_from_ps_ports(raw_ports) else {
            continue;
        };
        let url = format!("http://127.0.0.1:{port}");
        let id = raw_id.trim();
        let short_id: String = id.chars().take(12).collect();
        let name = raw_name.trim().trim_start_matches('/');
        if !id.is_empty() {
            map.insert(id.to_string(), url.clone());
        }
        if !short_id.is_empty() && short_id != id {
            map.insert(short_id, url.clone());
        }
        if !name.is_empty() {
            map.insert(name.to_string(), url);
        }
    }
    map
}

pub(crate) fn extract_loopback_port_from_ps_ports(ports: &str) -> Option<u16> {
    // Matches Docker `ps` port strings such as `127.0.0.1:32769->8080/tcp`.
    for entry in ports.split(',') {
        let trimmed = entry.trim();
        let Some((host_part, target_part)) = trimmed.split_once("->") else {
            continue;
        };
        if !target_part.to_ascii_lowercase().contains("/tcp") {
            continue;
        }
        if let Some(port_str) = host_part.trim().strip_prefix("127.0.0.1:")
            && let Ok(port) = port_str.parse::<u16>()
            && port > 0
        {
            return Some(port);
        }
    }
    None
}

/// Returns the set of currently running container names and short IDs in a
/// single `docker ps` call, or `None` if Docker is unreachable.
pub async fn list_running_container_refs() -> Option<std::collections::HashSet<String>> {
    let out = tokio::time::timeout(
        Duration::from_secs(4),
        DockerDriver::command()
            .args(["ps", "--format", "{{.ID}}\t{{.Names}}"])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut refs = std::collections::HashSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(2, '\t');
        if let Some(id) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
            refs.insert(id.to_string());
            if id.len() >= 12 {
                refs.insert(id[..12].to_string());
            }
        }
        if let Some(name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) {
            refs.insert(name.to_string());
        }
    }
    Some(refs)
}

/// Inspects a running Homebody container's live loopback mapping
/// (`http://127.0.0.1:<HostPort>`) across blue/green slots so the watchdog can
/// detect ephemeral host port changes after a container restart or host reboot.
pub async fn inspect_live_loopback_url(
    project_slug: &str,
    env_slug: &str,
    service_slug: &str,
    runtime_ref: Option<&str>,
) -> Option<String> {
    let (_, ports_json) =
        inspect_active_slot_for_service(project_slug, env_slug, service_slug, runtime_ref).await?;
    let host_port = extract_published_loopback_port(&ports_json)?;
    Some(format!("http://127.0.0.1:{host_port}"))
}

fn extract_published_loopback_port(ports_json: &str) -> Option<u16> {
    let parsed: serde_json::Value = serde_json::from_str(ports_json.trim()).ok()?;
    let obj = parsed.as_object()?;
    for (key, bindings) in obj {
        let (_, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        if !proto.eq_ignore_ascii_case("tcp") {
            continue;
        }
        let Some(arr) = bindings.as_array() else {
            continue;
        };
        for binding in arr {
            let host_ip = binding
                .get("HostIp")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let port_str = binding
                .get("HostPort")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if (host_ip == "127.0.0.1" || host_ip.is_empty())
                && let Ok(port) = port_str.parse::<u16>()
                && port > 0
            {
                return Some(port);
            }
        }
    }
    None
}

fn extract_published_container_port(ports_json: &str) -> Option<i32> {
    let parsed: serde_json::Value = serde_json::from_str(ports_json.trim()).ok()?;
    let obj = parsed.as_object()?;
    for (key, bindings) in obj {
        let has_binding = bindings.as_array().is_some_and(|arr| !arr.is_empty());
        if !has_binding {
            continue;
        }
        let (port_str, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        if proto.eq_ignore_ascii_case("tcp")
            && let Ok(port) = port_str.parse::<i32>()
            && (1..=65535).contains(&port)
        {
            return Some(port);
        }
    }
    None
}

fn display_image_for_logs(image: &str) -> &str {
    let trimmed = image.trim();
    let lower = trimmed.to_ascii_lowercase();
    if (lower.contains(".dkr.ecr.") && lower.contains(".amazonaws.com/"))
        || lower.starts_with("hb-remote/")
    {
        "built image"
    } else {
        trimmed
    }
}

/// Extracts `(registry_host, aws_region)` from an AWS ECR image URI like
/// `978355607776.dkr.ecr.us-east-2.amazonaws.com/homebody/release:api-hb-1`.
pub fn parse_aws_ecr_host_and_region(image: &str) -> Option<(String, String)> {
    let host = image.trim().split('/').next()?;
    let after_ecr = host.split_once(".dkr.ecr.")?.1;
    let region = after_ecr.strip_suffix(".amazonaws.com")?;
    if region.is_empty()
        || region.len() > 32
        || !region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some((host.to_string(), region.to_string()))
}

static ECR_LOGIN_CACHE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

struct EphemeralDockerConfig(PathBuf);

impl EphemeralDockerConfig {
    fn create() -> Option<Self> {
        let dir =
            std::env::temp_dir().join(format!("hb-docker-cfg-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Some(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralDockerConfig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ensures Docker is logged into AWS ECR inside an ephemeral `DOCKER_CONFIG`
/// directory (never persisting credentials into shared `~/.docker/config.json`).
async fn ensure_ecr_docker_login_in_dir(
    image: &str,
    registry_auth: Option<&RegistryPullAuth>,
    docker_config_dir: &Path,
) -> bool {
    let Some((host, region)) = parse_aws_ecr_host_and_region(image) else {
        return false;
    };

    if let Some(auth) = registry_auth
        && auth.host.eq_ignore_ascii_case(&host)
        && !auth.password.is_empty()
    {
        return docker_login_with_credentials_in_dir(
            &host,
            &auth.username,
            &auth.password,
            Some(docker_config_dir),
        )
        .await;
    }

    // Never fall back to host EC2 IAM role ECR login in multi-tenant Cloud
    // Compute mode; control-plane-scoped `registry_auth` is required.
    if crate::infra::capabilities::current().cloud_compute_enabled {
        return false;
    }

    let pw_out = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new("aws")
            .args(["ecr", "get-login-password", "--region", &region])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let Ok(Ok(out)) = pw_out else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let password = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if password.is_empty() {
        return false;
    }

    docker_login_with_credentials_in_dir(&host, "AWS", &password, Some(docker_config_dir)).await
}

/// Ensures Docker is logged into AWS ECR before pulling a private ECR image
/// (used by one-shot jobs; delegates to ephemeral config where possible).
async fn ensure_ecr_docker_login_if_needed(image: &str, registry_auth: Option<&RegistryPullAuth>) {
    let Some((host, region)) = parse_aws_ecr_host_and_region(image) else {
        return;
    };

    if let Some(auth) = registry_auth
        && auth.host.eq_ignore_ascii_case(&host)
        && !auth.password.is_empty()
    {
        if docker_login_with_credentials_in_dir(&host, &auth.username, &auth.password, None).await {
            ECR_LOGIN_CACHE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(host, std::time::Instant::now());
        }
        return;
    }

    if crate::infra::capabilities::current().cloud_compute_enabled {
        return;
    }

    {
        let cache = ECR_LOGIN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = cache.get(&host)
            && last.elapsed() < Duration::from_secs(6 * 3600)
        {
            return;
        }
    }

    let pw_out = tokio::time::timeout(
        Duration::from_secs(15),
        Command::new("aws")
            .args(["ecr", "get-login-password", "--region", &region])
            .kill_on_drop(true)
            .output(),
    )
    .await;

    let Ok(Ok(out)) = pw_out else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let password = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if password.is_empty() {
        return;
    }

    if docker_login_with_credentials_in_dir(&host, "AWS", &password, None).await {
        ECR_LOGIN_CACHE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host, std::time::Instant::now());
    }
}

async fn docker_login_with_credentials_in_dir(
    host: &str,
    username: &str,
    password: &str,
    docker_config_dir: Option<&Path>,
) -> bool {
    let mut cmd = DockerDriver::command();
    if let Some(dir) = docker_config_dir {
        cmd.env("DOCKER_CONFIG", dir);
    }
    let Ok(mut child) = cmd
        .args(["login", "--username", username, "--password-stdin", host])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        use tokio::io::AsyncWriteExt;
        let _ = stdin.write_all(password.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    matches!(
        tokio::time::timeout(Duration::from_secs(15), child.wait()).await,
        Ok(Ok(status)) if status.success()
    )
}

async fn docker_login_ghcr_with_config(token: &str, docker_config_dir: &Path) -> bool {
    use tokio::io::AsyncWriteExt;
    let mut cmd = DockerDriver::command();
    cmd.env("DOCKER_CONFIG", docker_config_dir)
        .args(["login", "ghcr.io", "-u", "homebody", "--password-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(token.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
        let _ = stdin.shutdown().await;
    }
    tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|s| s.success())
}

/// Removes persistent named Docker volumes (`hb-vol-s{service_id}-*`) created
/// for a service after its containers have been torn down during permanent purge.
pub async fn remove_service_volumes(service_id: PrimaryKey) {
    let prefix = format!("hb-vol-s{service_id}-");
    let Ok(Ok(out)) = tokio::time::timeout(
        Duration::from_secs(5),
        DockerDriver::command()
            .args([
                "volume",
                "ls",
                "--format",
                "{{.Name}}",
                "--filter",
                &format!("name={prefix}"),
            ])
            .output(),
    )
    .await
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    for name in String::from_utf8_lossy(&out.stdout).lines() {
        let name = name.trim();
        if name.starts_with(&prefix) {
            let _ = tokio::time::timeout(
                Duration::from_secs(10),
                DockerDriver::command()
                    .args(["volume", "rm", "-f", "--", name])
                    .output(),
            )
            .await;
        }
    }
}

/// Returns `(available_mib, used_percent)` for the root filesystem `/` using
/// the shared 15s cached check in `node.rs`.
pub async fn disk_usage_root() -> Option<(u64, u8)> {
    let (_, _, _, avail_bytes, pct) = crate::infra::node::cached_root_disk().await?;
    Some((avail_bytes / (1024 * 1024), pct))
}

/// Automatic background disk hygiene for small VPSes & Raspberry Pis.
/// - When `only_if_tight` is true: immediately prunes BuildKit cache
///   (`--keep-storage=256MB`), unused images, and exited containers ONLY when
///   `< 2.5 GiB` is free or disk usage `>= 85%`.
/// - When `only_if_tight` is false (daily scheduled cleanup): aggressively
///   prunes BuildKit cache, unused images, and stopped containers older than 24h.
///
/// Never touches running containers, their active images, or named DB volumes.
pub async fn auto_reclaim_disk_if_needed(only_if_tight: bool) -> bool {
    let tight = disk_usage_root()
        .await
        .is_some_and(|(avail_mb, pct)| avail_mb < 2560 || pct >= 85);

    if only_if_tight && !tight {
        return false;
    }

    if tight {
        info!("low disk pressure detected — running aggressive automatic Docker cleanup");
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new("docker")
                .args(["builder", "prune", "-af", "--keep-storage", "256MB"])
                .output(),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new("docker")
                .args(["image", "prune", "-af"])
                .output(),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new("docker")
                .args([
                    "container",
                    "prune",
                    "-f",
                    "--filter",
                    "label!=managed-by=homebody",
                ])
                .output(),
        )
        .await;
    } else {
        info!("running daily automatic Docker disk cleanup (unused artifacts >24h)");
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new("docker")
                .args(["builder", "prune", "-af", "--filter", "until=24h"])
                .output(),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(30),
            Command::new("docker")
                .args(["image", "prune", "-af", "--filter", "until=24h"])
                .output(),
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new("docker")
                .args([
                    "container",
                    "prune",
                    "-f",
                    "--filter",
                    "until=24h",
                    "--filter",
                    "label!=managed-by=homebody",
                ])
                .output(),
        )
        .await;
    }

    true
}

fn host_total_memory_mb() -> Option<u64> {
    let bytes = crate::infra::node::host_total_ram_bytes();
    (bytes > 0).then_some(bytes / (1024 * 1024))
}

fn summarize_build_failure(lines: &[String]) -> String {
    let tail_slice = if lines.len() > 60 {
        &lines[lines.len() - 60..]
    } else {
        lines
    };
    let joined_lower = tail_slice.join("\n").to_ascii_lowercase();
    if joined_lower.contains("no space left on device") {
        return "Build failed: out of disk space (pruned build cache; free disk space and retry)"
            .to_string();
    }
    if joined_lower.contains("exit code: 137")
        || joined_lower.contains("signal: killed")
        || joined_lower.contains("out of memory")
        || joined_lower.contains("cannot allocate memory")
    {
        return "Build failed: out of memory (OOM killed — add swap or use a pre-built Docker image)"
            .to_string();
    }
    if let Some(err_line) = tail_slice
        .iter()
        .rev()
        .map(|l| l.trim())
        .find(|l| l.starts_with("ERROR:") || l.starts_with("error[") || l.starts_with("error:"))
    {
        let clean: String = err_line.chars().take(120).collect();
        return format!("Build failed: {clean}");
    }
    "Docker image build failed (see build logs)".to_string()
}

/// Validates an OCI container image reference against CLI option injection
/// (rejecting leading `-`, whitespace, and shell/control metacharacters).
pub fn validate_container_image(image: &str) -> std::result::Result<(), String> {
    let trimmed = image.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err("Container image name must be between 1 and 255 characters.".to_string());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('/') {
        return Err("Container image name cannot start with '-' or '/'.".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@'))
    {
        return Err(
            "Container image contains invalid characters (allowed: letters, digits, . _ - / : @)."
                .to_string(),
        );
    }
    Ok(())
}

/// Returns true for non-container sentinel runtime IDs (empty, `"build-only"`,
/// or `"builtin:*"`) that must never be passed to `docker logs`/`stats`/`rm`.
pub fn is_sentinel_runtime_id(runtime_id: &str) -> bool {
    let id = runtime_id.trim();
    id.is_empty() || id == "build-only" || id.starts_with("builtin:")
}

/// Validates a Docker container ID or name before passing it to CLI commands.
pub fn validate_runtime_id(id: &str) -> std::result::Result<(), String> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with('-') {
        return Err("Invalid container runtime ID.".to_string());
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("Invalid container runtime ID.".to_string());
    }
    Ok(())
}

pub fn validate_git_branch(branch: &str) -> std::result::Result<(), String> {
    if branch.is_empty()
        || branch.len() > 128
        || branch.starts_with('-')
        || branch.contains("..")
        || !branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err("Invalid Git branch name.".to_string());
    }
    Ok(())
}

pub fn validate_git_source(repo: &str, branch: &str) -> std::result::Result<(), String> {
    if repo.is_empty() || repo.starts_with('-') || repo.chars().any(char::is_whitespace) {
        return Err("Invalid Git repository URL or path.".to_string());
    }
    if repo.starts_with("https://") || repo.starts_with("http://") {
        let parsed =
            url::Url::parse(repo).map_err(|_| "Invalid Git repository URL.".to_string())?;
        if let Some(host) = parsed.host() {
            match host {
                url::Host::Ipv4(ip) => {
                    if !crate::infra::plugins::hooks::is_public_ip(std::net::IpAddr::V4(ip)) {
                        return Err(
                            "Git repository URL cannot target a private, loopback, or metadata IP address."
                                .to_string(),
                        );
                    }
                }
                url::Host::Ipv6(ip) => {
                    if !crate::infra::plugins::hooks::is_public_ip(std::net::IpAddr::V6(ip)) {
                        return Err(
                            "Git repository URL cannot target a private, loopback, or metadata IP address."
                                .to_string(),
                        );
                    }
                }
                url::Host::Domain(domain) => {
                    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
                    if lower.is_empty()
                        || lower == "localhost"
                        || lower.ends_with(".localhost")
                        || lower.ends_with(".local")
                        || lower.ends_with(".internal")
                        || lower.ends_with(".arpa")
                    {
                        return Err(
                            "Git repository URL cannot target local or internal hostnames."
                                .to_string(),
                        );
                    }
                }
            }
        }
    }
    let cloud_compute = crate::infra::capabilities::current().cloud_compute_enabled;
    if cloud_compute {
        if !repo.starts_with("https://") {
            return Err(
                "Cloud Compute repositories must use a public https:// Git URL.".to_string(),
            );
        }
        return validate_git_branch(branch);
    }
    let is_remote =
        repo.starts_with("https://") || repo.starts_with("http://") || repo.starts_with("git@");
    let is_local_dir = repo.starts_with('/') && !repo.contains("..") && Path::new(repo).is_dir();
    if !is_remote && !is_local_dir {
        return Err(
            "Source must be an https://, http://, or git@ URL, or an existing local folder path (e.g. /home/user/my-app)."
                .to_string(),
        );
    }
    validate_git_branch(branch)
}

async fn resolve_github_token(
    env_vars: &std::collections::BTreeMap<String, String>,
) -> Option<String> {
    if let Some(tok) = env_vars
        .get("GITHUB_TOKEN")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(tok);
    }
    // Never fall back to the host operator's GitHub credentials in multi-tenant
    // Cloud Compute mode; tenants must supply their own GITHUB_TOKEN env var.
    if crate::infra::capabilities::current().cloud_compute_enabled {
        return None;
    }
    if let Some(tok) = crate::infra::source_picker::cached_github_token() {
        return Some(tok);
    }
    if let Ok(out) = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("gh").args(["auth", "token"]).output(),
    )
    .await
        && let Ok(out) = out
        && out.status.success()
    {
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

/// Validates an environment variable key (`[A-Za-z_][A-Za-z0-9_]*`, <= 128 chars).
pub fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Joins argv tokens into a single-line command string with POSIX single-quoting
/// only when an argument contains whitespace, quotes, or shell metacharacters.
pub fn join_command_args(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
                })
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Quote-aware POSIX tokenizer for `services.start_command` (supports `'...'`,
/// `"..."`, and backslash escapes so `sh -c "..."` commands pass intact).
pub fn split_command_args(cmd: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = cmd.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&next) = chars.peek()
                    && matches!(next, '"' | '\\' | '$' | '`' | '\n')
                {
                    current.push(chars.next().unwrap_or(c));
                } else {
                    current.push(c);
                }
            } else {
                current.push(c);
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    has_token = true;
                }
                '"' => {
                    in_double = true;
                    has_token = true;
                }
                '\\' => {
                    has_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if has_token {
                        args.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                _ => {
                    has_token = true;
                    current.push(c);
                }
            }
        }
    }
    if has_token {
        args.push(current);
    }
    args
}

/// Removes embedded `user:token@` credentials from Git URLs before logging.
pub(crate) fn scrub_git_url(url: &str) -> String {
    if let Ok(mut parsed) = url::Url::parse(url)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return parsed.to_string();
    }
    // Fallback redaction for malformed/partially-quoted `http(s)://creds@host` strings.
    if let Some(scheme_end) = url.find("://") {
        let after = &url[scheme_end + 3..];
        let auth_end = after.find('/').unwrap_or(after.len());
        if let Some(at_pos) = after[..auth_end].rfind('@') {
            return format!("{}://{}", &url[..scheme_end], &after[at_pos + 1..]);
        }
    }
    url.to_string()
}

/// Scrubs credentials from any `http://` or `https://` URLs embedded inside
/// command output (including single-quoted git stderr like `'https://tok@...'`).
pub(crate) fn scrub_git_output(raw: &str) -> String {
    raw.lines()
        .map(|line| {
            line.split_whitespace()
                .map(|tok| {
                    let scheme_pos = tok.find("https://").or_else(|| tok.find("http://"));
                    if let Some(start) = scheme_pos {
                        let prefix = &tok[..start];
                        let rest = &tok[start..];
                        let trimmed = rest
                            .trim_end_matches(&['\'', '"', ')', ']', '>', ',', ';', ':', '.'][..]);
                        let suffix = &rest[trimmed.len()..];
                        format!("{prefix}{}{suffix}", scrub_git_url(trimmed))
                    } else {
                        tok.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= max_lines {
        lines.join("\n")
    } else {
        let skipped = lines.len() - max_lines;
        format!(
            "... ({skipped} earlier build lines omitted)\n{}",
            lines[lines.len() - max_lines..].join("\n")
        )
    }
}

/// Uses an existing Dockerfile if present, or auto-generates a fast,
/// BuildKit-cached multi-stage Dockerfile for Rust (cargo-chef), Node.js / Bun
/// / Next.js / Vite, Go, Python (uv), or Static sites.
pub(crate) fn detect_or_generate_dockerfile(
    repo_dir: &Path,
    scratch_dir: &Path,
    port: i32,
    cdn_caching: bool,
) -> std::result::Result<(PathBuf, String), String> {
    for candidate in ["Dockerfile", "dockerfile", "Containerfile"] {
        let p = repo_dir.join(candidate);
        if p.is_file() {
            return Ok((p, format!("using repository {candidate}")));
        }
    }

    let generated_path = scratch_dir.join(".homebody.Dockerfile");
    let (label, contents) = if repo_dir.join("Cargo.toml").is_file() {
        let sqlx_offline = if repo_dir.join(".sqlx").is_dir() {
            "ENV SQLX_OFFLINE=true\n"
        } else {
            ""
        };
        (
            "auto-detected Rust (Cargo.toml): generated cargo-chef multi-stage Dockerfile with BuildKit cache mounts",
            format!(
                r#"# syntax=docker/dockerfile:1
FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo chef cook --release --recipe-path recipe.json
COPY . .
{sqlx_offline}RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release && \
    BIN=$(find target/release -maxdepth 1 -type f -executable ! -name '*.d' ! -name '*.so' | head -n 1) && \
    cp "$BIN" /app/app-bin

FROM debian:bookworm-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/app-bin /app/app-bin
ENV PORT={port}
EXPOSE {port}
CMD ["/app/app-bin"]
"#
            ),
        )
    } else if repo_dir.join("package.json").is_file() {
        let pkg_raw = std::fs::read_to_string(repo_dir.join("package.json")).unwrap_or_default();
        let pkg_json: serde_json::Value = serde_json::from_str(&pkg_raw).unwrap_or_default();
        let scripts = pkg_json.get("scripts").and_then(|v| v.as_object());
        let has_build = scripts.is_some_and(|s| s.contains_key("build"));
        let has_start = scripts.is_some_and(|s| s.contains_key("start"));
        let is_nextjs = repo_dir.join("next.config.js").is_file()
            || repo_dir.join("next.config.mjs").is_file()
            || repo_dir.join("next.config.ts").is_file()
            || pkg_raw.contains("\"next\"");
        let is_vite_spa = !has_start
            && has_build
            && (repo_dir.join("vite.config.ts").is_file()
                || repo_dir.join("vite.config.js").is_file()
                || repo_dir.join("vite.config.mjs").is_file());
        let next_cache_mount = if is_nextjs {
            "--mount=type=cache,target=/app/.next/cache "
        } else {
            ""
        };

        if repo_dir.join("bun.lock").is_file() || repo_dir.join("bun.lockb").is_file() {
            if is_vite_spa {
                (
                    "auto-detected Bun + Vite SPA: generated BuildKit-cached multi-stage Nginx Dockerfile",
                    format!(
                        r#"# syntax=docker/dockerfile:1
FROM oven/bun:1-alpine AS builder
WORKDIR /app
COPY package.json bun.lock* ./
RUN --mount=type=cache,target=/root/.bun/install/cache bun install --frozen-lockfile || bun install
COPY . .
RUN bun run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE {port}
"#
                    ),
                )
            } else {
                (
                    "auto-detected Bun (bun.lock): generated BuildKit-cached Dockerfile",
                    format!(
                        r#"# syntax=docker/dockerfile:1
FROM oven/bun:1-alpine
WORKDIR /app
COPY package.json bun.lock* ./
RUN --mount=type=cache,target=/root/.bun/install/cache bun install --frozen-lockfile || bun install
COPY . .
RUN {next_cache_mount}bun run build 2>/dev/null || true
ENV PORT={port}
EXPOSE {port}
CMD ["bun", "run", "start"]
"#
                    ),
                )
            }
        } else if repo_dir.join("pnpm-lock.yaml").is_file() {
            if is_vite_spa {
                (
                    "auto-detected pnpm + Vite SPA: generated BuildKit-cached multi-stage Nginx Dockerfile",
                    format!(
                        r#"# syntax=docker/dockerfile:1
FROM node:22-alpine AS builder
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY . .
RUN pnpm run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE {port}
"#
                    ),
                )
            } else {
                (
                    "auto-detected Node.js (pnpm): generated BuildKit-cached Dockerfile",
                    format!(
                        r#"# syntax=docker/dockerfile:1
FROM node:22-alpine
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY . .
RUN {next_cache_mount}pnpm run build --if-present
ENV PORT={port}
EXPOSE {port}
CMD ["pnpm", "start"]
"#
                    ),
                )
            }
        } else if repo_dir.join("yarn.lock").is_file() {
            (
                "auto-detected Node.js (yarn): generated BuildKit-cached Dockerfile",
                format!(
                    r#"# syntax=docker/dockerfile:1
FROM node:22-alpine
WORKDIR /app
RUN corepack enable
COPY package.json yarn.lock ./
RUN --mount=type=cache,target=/usr/local/share/.cache/yarn yarn install --frozen-lockfile || yarn install
COPY . .
RUN {next_cache_mount}yarn build 2>/dev/null || true
ENV PORT={port}
EXPOSE {port}
CMD ["yarn", "start"]
"#
                ),
            )
        } else if is_vite_spa {
            (
                "auto-detected Node.js + Vite SPA: generated BuildKit-cached multi-stage Nginx Dockerfile",
                format!(
                    r#"# syntax=docker/dockerfile:1
FROM node:22-alpine AS builder
WORKDIR /app
COPY package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci 2>/dev/null || npm install
COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=builder /app/dist /usr/share/nginx/html
EXPOSE {port}
"#
                ),
            )
        } else {
            (
                "auto-detected Node.js (npm): generated BuildKit-cached Dockerfile",
                format!(
                    r#"# syntax=docker/dockerfile:1
FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN --mount=type=cache,target=/root/.npm npm ci 2>/dev/null || npm install
COPY . .
RUN {next_cache_mount}npm run build --if-present
ENV PORT={port}
EXPOSE {port}
CMD ["npm", "start"]
"#
                ),
            )
        }
    } else if repo_dir.join("go.mod").is_file() {
        (
            "auto-detected Go (go.mod): generated multi-stage Dockerfile with BuildKit cache mounts",
            format!(
                r#"# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS builder
WORKDIR /app
COPY go.* ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -o /app/server ./...

FROM alpine:3.21
WORKDIR /app
RUN apk add --no-cache ca-certificates
COPY --from=builder /app/server /app/server
ENV PORT={port}
EXPOSE {port}
CMD ["/app/server"]
"#
            ),
        )
    } else if repo_dir.join("requirements.txt").is_file()
        || repo_dir.join("pyproject.toml").is_file()
    {
        (
            "auto-detected Python: generated uv BuildKit-cached Dockerfile",
            format!(
                r#"# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY pyproject.toml* uv.lock* requirements.txt* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    if [ -f uv.lock ]; then uv sync --frozen --no-dev; \
    elif [ -f requirements.txt ]; then uv pip install --system -r requirements.txt; \
    elif [ -f pyproject.toml ]; then uv pip install --system .; fi
COPY . .
ENV PATH="/app/.venv/bin:$PATH"
ENV PORT={port}
EXPOSE {port}
CMD ["sh", "-c", "if [ -f app.py ]; then python app.py; elif [ -f main.py ]; then python main.py; else python -m http.server $PORT; fi"]
"#
            ),
        )
    } else if let Some(static_root) = detect_static_root(repo_dir) {
        use base64::Engine;
        let listen_extra = if port == 80 {
            String::new()
        } else {
            format!("    listen {port};\n")
        };
        let cache_locations = if cdn_caching {
            r#"    # Long-lived browser + Cloudflare CDN edge cache for media & fonts
    location ~* \.(?:png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|mp4|webm)$ {
        expires 7d;
        add_header Cache-Control "public, max-age=604800, s-maxage=2592000, stale-while-revalidate=86400" always;
        add_header CDN-Cache-Control "public, max-age=2592000" always;
        try_files $uri =404;
    }

    # Fast browser + Cloudflare CDN edge cache for JS/CSS/JSON/WASM
    location ~* \.(?:css|m?js|json|xml|wasm)$ {
        expires 1h;
        add_header Cache-Control "public, max-age=3600, s-maxage=86400, stale-while-revalidate=86400" always;
        add_header CDN-Cache-Control "public, max-age=86400" always;
        try_files $uri =404;
    }

    # Short-TTL HTML with Cloudflare edge caching + stale-while-revalidate
    location / {
        add_header Cache-Control "public, max-age=60, s-maxage=300, stale-while-revalidate=600" always;
        add_header CDN-Cache-Control "public, max-age=300" always;
        try_files $uri $uri/ /index.html;
    }"#
        } else {
            r#"    # CDN & browser caching disabled by project settings
    location / {
        expires -1;
        add_header Cache-Control "no-store, no-cache, must-revalidate" always;
        add_header CDN-Cache-Control "no-store" always;
        try_files $uri $uri/ /index.html;
    }"#
        };
        let nginx_conf = format!(
            r#"server {{
    listen 80;
{listen_extra}    server_name _;
    root /usr/share/nginx/html;
    index index.html;

    # In-memory file descriptor & metadata cache
    open_file_cache max=2000 inactive=60s;
    open_file_cache_valid 120s;
    open_file_cache_min_uses 1;
    open_file_cache_errors on;

    # Zero-copy transfers & Gzip compression
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    etag on;
    gzip on;
    gzip_static on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 6;
    gzip_min_length 256;
    gzip_types
        text/plain text/css text/xml text/javascript
        application/javascript application/json application/xml
        application/wasm image/svg+xml font/woff font/woff2;

{cache_locations}
}}
"#
        );
        let conf_b64 = base64::engine::general_purpose::STANDARD.encode(nginx_conf.as_bytes());
        let strategy = if cdn_caching {
            "auto-detected Static site (index.html) — generated cached + gzipped Nginx Dockerfile"
        } else {
            "auto-detected Static site (index.html) — generated no-cache + gzipped Nginx Dockerfile"
        };
        (
            strategy,
            format!(
                "FROM nginx:alpine\n\
                 RUN printf '%s' '{conf_b64}' | base64 -d > /etc/nginx/conf.d/default.conf\n\
                 COPY {static_root} /usr/share/nginx/html\n\
                 EXPOSE {port}\n"
            ),
        )
    } else {
        return Err(
            "No Dockerfile found and project language could not be auto-detected (add a Dockerfile or configure a container image)."
                .to_string(),
        );
    };

    std::fs::write(&generated_path, contents)
        .map_err(|e| format!("Failed to write generated Dockerfile: {e}"))?;
    Ok((generated_path, label.to_string()))
}

fn detect_static_root(repo_dir: &Path) -> Option<&'static str> {
    if repo_dir.join("index.html").is_file() {
        return Some(".");
    }
    ["dist", "build", "public", "out"]
        .into_iter()
        .find(|sub| repo_dir.join(sub).join("index.html").is_file())
}

fn pick_exposed_port(exposed_json: &str, configured_port: i32) -> Option<i32> {
    let parsed: serde_json::Value = serde_json::from_str(exposed_json.trim()).ok()?;
    let obj = parsed.as_object()?;
    let mut tcp_ports: Vec<i32> = obj
        .keys()
        .filter_map(|key| {
            let (port_str, proto) = key.split_once('/').unwrap_or((key, "tcp"));
            if !proto.eq_ignore_ascii_case("tcp") {
                return None;
            }
            port_str
                .parse::<i32>()
                .ok()
                .filter(|&p| (1..=65535).contains(&p))
        })
        .collect();
    if tcp_ports.is_empty() {
        return None;
    }
    tcp_ports.sort_unstable();
    tcp_ports.dedup();

    // Respect the configured port whenever the image exposes it, or when the
    // user explicitly picked a non-default port.
    if tcp_ports.contains(&configured_port) || configured_port != 8080 {
        return Some(configured_port);
    }

    for preferred in [80, 3000, 5000, 4000, 8000, 5173, 4321, 8080] {
        if tcp_ports.contains(&preferred) {
            return Some(preferred);
        }
    }
    tcp_ports
        .iter()
        .copied()
        .find(|&p| p != 443)
        .or_else(|| tcp_ports.first().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarizes_common_docker_build_failures() {
        let oom = vec![
            "#12 45.2 Compiling serde v1.0".to_string(),
            "ERROR: process \"/bin/sh -c cargo build --release\" did not complete successfully: exit code: 137".to_string(),
        ];
        assert!(summarize_build_failure(&oom).contains("out of memory"));

        let disk = vec!["failed to write layer: no space left on device".to_string()];
        assert!(summarize_build_failure(&disk).contains("out of disk space"));

        let syntax = vec!["ERROR: failed to solve: dockerfile parse error".to_string()];
        assert!(summarize_build_failure(&syntax).contains("dockerfile parse error"));
    }

    #[test]
    fn picks_alternating_blue_green_slots() {
        let base = "hb-bytebury-production-portfolio";
        assert_eq!(
            DockerDriver::pick_next_slot(base, None),
            "hb-bytebury-production-portfolio-blue"
        );
        assert_eq!(
            DockerDriver::pick_next_slot(base, Some(base)),
            "hb-bytebury-production-portfolio-blue"
        );
        assert_eq!(
            DockerDriver::pick_next_slot(base, Some("hb-bytebury-production-portfolio-blue")),
            "hb-bytebury-production-portfolio-green"
        );
        assert_eq!(
            DockerDriver::pick_next_slot(base, Some("hb-bytebury-production-portfolio-green")),
            "hb-bytebury-production-portfolio-blue"
        );
    }

    #[test]
    fn extracts_published_container_port_from_docker_inspect() {
        assert_eq!(
            extract_published_container_port(
                r#"{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"32769"}],"443/tcp":null}"#
            ),
            Some(80)
        );
        assert_eq!(extract_published_container_port(r#"{"80/tcp":null}"#), None);
        assert_eq!(
            extract_published_loopback_port(
                r#"{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"32769"}],"443/tcp":null}"#
            ),
            Some(32769)
        );
        assert_eq!(extract_published_loopback_port(r#"{"80/tcp":null}"#), None);
    }

    #[test]
    fn picks_exposed_http_port_when_default_8080_is_not_exposed() {
        assert_eq!(pick_exposed_port(r#"{"80/tcp":{}}"#, 8080), Some(80));
        assert_eq!(
            pick_exposed_port(r#"{"443/tcp":{},"80/tcp":{}}"#, 8080),
            Some(80)
        );
        assert_eq!(pick_exposed_port(r#"{"3000/tcp":{}}"#, 8080), Some(3000));
        assert_eq!(
            pick_exposed_port(r#"{"80/tcp":{},"8080/tcp":{}}"#, 8080),
            Some(8080)
        );
        // Explicit custom port is preserved even if the image exposes something else.
        assert_eq!(pick_exposed_port(r#"{"80/tcp":{}}"#, 9000), Some(9000));
        assert_eq!(pick_exposed_port("null", 8080), None);
    }

    #[test]
    fn validates_git_sources_and_scrubs_tokens() {
        assert!(validate_git_source("https://github.com/bytebury/homebody", "main").is_ok());
        assert!(validate_git_source("git@github.com:bytebury/homebody.git", "feat/v2").is_ok());
        assert!(validate_git_source("--upload-pack=evil", "main").is_err());
        assert!(validate_git_source("file:///etc/passwd", "main").is_err());
        assert!(validate_git_source("https://github.com/a/b", "--evil").is_err());
        assert!(validate_git_source("https://github.com/a/b", "main..bad").is_err());

        assert_eq!(
            scrub_git_url("https://ghp_secret123@github.com/bytebury/homebody.git"),
            "https://github.com/bytebury/homebody.git"
        );
        assert_eq!(
            scrub_git_url("https://github.com/bytebury/homebody"),
            "https://github.com/bytebury/homebody"
        );
    }

    #[test]
    fn validates_docker_images_and_runtime_ids() {
        assert!(validate_container_image("postgres:17-alpine").is_ok());
        assert!(validate_container_image("ghcr.io/bytebury/homebody:latest").is_ok());
        assert!(validate_container_image("nginx@sha256:abcdef123456").is_ok());
        assert!(validate_container_image("--privileged").is_err());
        assert!(validate_container_image("-v /:/host alpine").is_err());
        assert!(validate_container_image("nginx:alpine; rm -rf /").is_err());

        assert!(validate_runtime_id("0a9c7e629d0f").is_ok());
        assert!(validate_runtime_id("hb-test-production-web").is_ok());
        assert!(validate_runtime_id("--all").is_err());
        assert!(validate_runtime_id("abc;id").is_err());
    }

    #[test]
    fn builds_resource_limit_docker_args_cleanly() {
        assert!(resource_limit_docker_args(None, None, None).is_empty());
        assert_eq!(
            resource_limit_docker_args(Some(500), Some(512), Some(256)),
            vec![
                "--cpus",
                "0.50",
                "--memory",
                "512m",
                "--memory-swap",
                "512m",
                "--pids-limit",
                "256",
            ]
        );
        // Out-of-bounds values clamp defensively to safe bounds
        assert_eq!(
            resource_limit_docker_args(Some(10), Some(16), Some(5)),
            vec![
                "--cpus",
                "0.10",
                "--memory",
                "64m",
                "--memory-swap",
                "64m",
                "--pids-limit",
                "32",
            ]
        );

        // Strict isolation adds gVisor runtime, --cap-drop ALL, safe caps, and fallback limits
        let strict_caps = crate::infra::capabilities::Capabilities {
            relay_enabled: false,
            cloud_compute_enabled: true,
            usage_billing_enabled: false,
            strict_isolation: true,
            require_strict_compute_nodes: true,
            container_runtime: Some("runsc".to_string()),
            default_cpu_limit_millicores: Some(500),
            default_memory_limit_mb: Some(512),
            default_pids_limit: Some(256),
            cloud_provider: "aws".to_string(),
            availability_zone: "us-east-1a".to_string(),
        };
        let strict_args = isolation_and_limit_docker_args(
            crate::domain::service::ServiceLimits::default(),
            &strict_caps,
        );
        assert!(strict_args.windows(2).any(|w| w == ["--runtime", "runsc"]));
        assert!(strict_args.windows(2).any(|w| w == ["--cap-drop", "ALL"]));
        assert!(strict_args.windows(2).any(|w| w == ["--cpus", "0.50"]));
        assert!(strict_args.windows(2).any(|w| w == ["--memory", "512m"]));
        assert!(strict_args.windows(2).any(|w| w == ["--pids-limit", "256"]));

        // Storage quota flag is emitted when host supports overlay2 + XFS pquota, omitted otherwise.
        let with_quota = isolation_and_limit_docker_args_with_storage(
            crate::domain::service::ServiceLimits::default(),
            &strict_caps,
            true,
        );
        assert!(
            with_quota
                .windows(2)
                .any(|w| w == ["--storage-opt", "size=5G"])
        );
        let without_quota = isolation_and_limit_docker_args_with_storage(
            crate::domain::service::ServiceLimits::default(),
            &strict_caps,
            false,
        );
        assert!(!without_quota.iter().any(|a| a == "--storage-opt"));

        // Log rotation caps prevent runaway container stdout from filling host disk.
        let log_args = container_log_rotation_docker_args();
        assert!(
            log_args
                .windows(2)
                .any(|w| w == ["--log-opt", "max-size=10m"])
        );
        assert!(
            log_args
                .windows(2)
                .any(|w| w == ["--log-opt", "max-file=3"])
        );

        // /proc/mounts parser matches longest mount prefix for XFS + pquota/prjquota only.
        let sample_mounts = "\
/dev/sda1 / ext4 rw,relatime 0 0
/dev/sdb1 /var/lib/docker xfs rw,relatime,attr2,inode64,prjquota 0 0
/dev/sdc1 /var/lib/other xfs rw,relatime,noquota 0 0
";
        assert!(parse_mounts_has_xfs_pquota(
            sample_mounts,
            "/var/lib/docker"
        ));
        assert!(parse_mounts_has_xfs_pquota(
            sample_mounts,
            "/var/lib/docker/overlay2"
        ));
        assert!(!parse_mounts_has_xfs_pquota(
            sample_mounts,
            "/var/lib/other"
        ));
        assert!(!parse_mounts_has_xfs_pquota(sample_mounts, "/tmp"));

        assert_eq!(
            parse_aws_ecr_host_and_region(
                "978355607776.dkr.ecr.us-east-2.amazonaws.com/homebody/release:api-hb-1"
            ),
            Some((
                "978355607776.dkr.ecr.us-east-2.amazonaws.com".to_string(),
                "us-east-2".to_string(),
            ))
        );
        assert_eq!(
            parse_aws_ecr_host_and_region("ghcr.io/bytebury/homebody:latest"),
            None
        );
    }

    #[test]
    fn detects_existing_dockerfile_or_generates_smart_default() {
        let dir = TempBuildDir::create("test-detect").unwrap();
        let scratch = TempBuildDir::create("test-scratch").unwrap();
        assert!(detect_or_generate_dockerfile(dir.path(), scratch.path(), 8080, true).is_err());

        std::fs::write(dir.path().join("package.json"), r#"{"name":"demo"}"#).unwrap();
        let (path, strategy) =
            detect_or_generate_dockerfile(dir.path(), scratch.path(), 3000, true).unwrap();
        assert!(strategy.contains("Node.js"));
        assert!(path.starts_with(scratch.path()));
        let df = std::fs::read_to_string(&path).unwrap();
        assert!(df.contains("EXPOSE 3000"));
        assert!(df.contains("--mount=type=cache,target=/root/.npm"));

        // Rust projects get cargo-chef + BuildKit cache mounts (+ SQLX_OFFLINE when .sqlx exists)
        let rust_dir = TempBuildDir::create("test-rust").unwrap();
        let rust_scratch = TempBuildDir::create("test-rust-scratch").unwrap();
        std::fs::write(
            rust_dir.path().join("Cargo.toml"),
            "[package]\nname=\"api\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(rust_dir.path().join(".sqlx")).unwrap();
        let (rust_df, rust_strategy) =
            detect_or_generate_dockerfile(rust_dir.path(), rust_scratch.path(), 8080, true)
                .unwrap();
        assert!(rust_strategy.contains("cargo-chef"));
        let rust_text = std::fs::read_to_string(&rust_df).unwrap();
        assert!(rust_text.contains("cargo chef cook --release"));
        assert!(rust_text.contains("--mount=type=cache,target=/usr/local/cargo/registry"));
        assert!(rust_text.contains("ENV SQLX_OFFLINE=true"));

        // pnpm + Next.js gets pnpm store cache + .next/cache mount
        let next_dir = TempBuildDir::create("test-next").unwrap();
        let next_scratch = TempBuildDir::create("test-next-scratch").unwrap();
        std::fs::write(
            next_dir.path().join("package.json"),
            r#"{"dependencies":{"next":"15.0.0"},"scripts":{"build":"next build","start":"next start"}}"#,
        )
        .unwrap();
        std::fs::write(
            next_dir.path().join("pnpm-lock.yaml"),
            "lockfileVersion: 9\n",
        )
        .unwrap();
        let (next_df, next_strategy) =
            detect_or_generate_dockerfile(next_dir.path(), next_scratch.path(), 3000, true)
                .unwrap();
        assert!(next_strategy.contains("pnpm"));
        let next_text = std::fs::read_to_string(&next_df).unwrap();
        assert!(next_text.contains("--mount=type=cache,target=/root/.local/share/pnpm/store"));
        assert!(next_text.contains("--mount=type=cache,target=/app/.next/cache"));

        // Bun + Vite SPA builds dist/ and serves via nginx:alpine
        let vite_dir = TempBuildDir::create("test-vite").unwrap();
        let vite_scratch = TempBuildDir::create("test-vite-scratch").unwrap();
        std::fs::write(
            vite_dir.path().join("package.json"),
            r#"{"scripts":{"build":"vite build"}}"#,
        )
        .unwrap();
        std::fs::write(vite_dir.path().join("bun.lock"), "").unwrap();
        std::fs::write(
            vite_dir.path().join("vite.config.ts"),
            "export default {}\n",
        )
        .unwrap();
        let (vite_df, vite_strategy) =
            detect_or_generate_dockerfile(vite_dir.path(), vite_scratch.path(), 80, true).unwrap();
        assert!(vite_strategy.contains("Bun + Vite SPA"));
        let vite_text = std::fs::read_to_string(&vite_df).unwrap();
        assert!(vite_text.contains("FROM oven/bun:1-alpine AS builder"));
        assert!(vite_text.contains("FROM nginx:alpine"));

        // Go gets Go module & build cache mounts
        let go_dir = TempBuildDir::create("test-go").unwrap();
        let go_scratch = TempBuildDir::create("test-go-scratch").unwrap();
        std::fs::write(go_dir.path().join("go.mod"), "module example.com/app\n").unwrap();
        let (go_df, go_strategy) =
            detect_or_generate_dockerfile(go_dir.path(), go_scratch.path(), 8080, true).unwrap();
        assert!(go_strategy.contains("Go"));
        let go_text = std::fs::read_to_string(&go_df).unwrap();
        assert!(go_text.contains("--mount=type=cache,target=/go/pkg/mod"));
        assert!(go_text.contains("--mount=type=cache,target=/root/.cache/go-build"));

        // Python gets uv + BuildKit cache mount
        let py_dir = TempBuildDir::create("test-py").unwrap();
        let py_scratch = TempBuildDir::create("test-py-scratch").unwrap();
        std::fs::write(
            py_dir.path().join("pyproject.toml"),
            "[project]\nname=\"api\"\n",
        )
        .unwrap();
        let (py_df, py_strategy) =
            detect_or_generate_dockerfile(py_dir.path(), py_scratch.path(), 8000, true).unwrap();
        assert!(py_strategy.contains("uv"));
        let py_text = std::fs::read_to_string(&py_df).unwrap();
        assert!(py_text.contains("ghcr.io/astral-sh/uv:python3.12-bookworm-slim"));
        assert!(py_text.contains("--mount=type=cache,target=/root/.cache/uv"));

        std::fs::write(dir.path().join("Dockerfile"), "FROM alpine:latest\n").unwrap();
        let (path2, strategy2) =
            detect_or_generate_dockerfile(dir.path(), scratch.path(), 3000, true).unwrap();
        assert_eq!(path2.file_name().unwrap(), "Dockerfile");
        assert!(strategy2.contains("Dockerfile"));

        // Static sites get in-memory Nginx open_file_cache, gzip, and CDN cache headers
        let static_dir = TempBuildDir::create("test-static").unwrap();
        let static_scratch = TempBuildDir::create("test-static-scratch").unwrap();
        std::fs::create_dir_all(static_dir.path().join("dist")).unwrap();
        std::fs::write(static_dir.path().join("dist/index.html"), "<h1>hello</h1>").unwrap();
        let (static_df, static_strategy) =
            detect_or_generate_dockerfile(static_dir.path(), static_scratch.path(), 8080, true)
                .unwrap();
        assert!(static_strategy.contains("cached + gzipped Nginx"));
        let static_text = std::fs::read_to_string(&static_df).unwrap();
        assert!(static_text.contains("COPY dist /usr/share/nginx/html"));
        assert!(static_text.contains("EXPOSE 8080"));
        let b64 = static_text
            .split("printf '%s' '")
            .nth(1)
            .and_then(|s| s.split('\'').next())
            .expect("base64 nginx conf present");
        use base64::Engine;
        let decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
        )
        .unwrap();
        assert!(decoded.contains("listen 8080;"));
        assert!(decoded.contains("open_file_cache"));
        assert!(decoded.contains("CDN-Cache-Control"));
        assert!(decoded.contains("gzip on;"));

        // With CDN caching disabled, Nginx emits no-store headers instead.
        let (nocache_df, nocache_strategy) =
            detect_or_generate_dockerfile(static_dir.path(), static_scratch.path(), 8080, false)
                .unwrap();
        assert!(nocache_strategy.contains("no-cache"));
        let nocache_text = std::fs::read_to_string(&nocache_df).unwrap();
        let nocache_b64 = nocache_text
            .split("printf '%s' '")
            .nth(1)
            .and_then(|s| s.split('\'').next())
            .expect("base64 nginx conf present");
        let nocache_decoded = String::from_utf8(
            base64::engine::general_purpose::STANDARD
                .decode(nocache_b64)
                .unwrap(),
        )
        .unwrap();
        assert!(nocache_decoded.contains("CDN-Cache-Control \"no-store\""));
    }

    #[test]
    fn roundtrips_quoted_commands_and_scrubs_quoted_git_credentials() {
        let redis_cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            r#"if [ -n "${REDIS_PASSWORD:-}" ]; then exec redis-server --appendonly yes --requirepass "$REDIS_PASSWORD"; else exec redis-server --appendonly yes; fi"#.to_string(),
        ];
        let joined = join_command_args(&redis_cmd);
        assert_eq!(split_command_args(&joined), redis_cmd);

        assert!(is_valid_env_key("DATABASE_URL"));
        assert!(!is_valid_env_key("BAD\nKEY"));
        assert!(!is_valid_env_key("1INVALID"));

        let stderr = "fatal: repository 'https://x-access-token:ghp_supersecret@github.com/org/repo.git/' not found";
        let scrubbed = scrub_git_output(stderr);
        assert!(!scrubbed.contains("ghp_supersecret"));
        assert!(scrubbed.contains("https://github.com/org/repo.git/"));

        let stderr_colon =
            "fatal: could not read from https://user:secret_tok@github.com/org/repo.git:";
        let scrubbed_colon = scrub_git_output(stderr_colon);
        assert!(!scrubbed_colon.contains("secret_tok"));
        assert!(scrubbed_colon.contains("https://github.com/org/repo.git"));
    }

    #[test]
    fn readiness_probe_uses_protocol_specific_bytes() {
        assert_eq!(readiness_probe_bytes(5432), &[0, 0, 0, 8, 4, 210, 22, 47]);
        assert_eq!(readiness_probe_bytes(6379), b"*1\r\n$4\r\nPING\r\n");
        assert!(readiness_probe_bytes(8080).starts_with(b"HEAD / HTTP/1.1"));
    }

    #[test]
    fn parses_self_update_container_inspect_json() {
        let raw = r#"[{
            "Name": "/homebody-node-agent",
            "Config": {
                "Env": ["HOMEBODY_SERVER_URL=https://homebody.cloud", "HOMEBODY_NODE_TOKEN=hb_node_secret"],
                "Cmd": ["./app", "node-agent"]
            },
            "HostConfig": {
                "NetworkMode": "host",
                "Binds": ["/var/run/docker.sock:/var/run/docker.sock"],
                "GroupAdd": ["999"],
                "SecurityOpt": ["no-new-privileges:true"],
                "OomScoreAdj": -500
            }
        }]"#;
        let spec = parse_self_update_inspect_json(raw).expect("valid inspect json");
        assert_eq!(spec.name, "homebody-node-agent");
        assert_eq!(spec.network_mode.as_deref(), Some("host"));
        assert_eq!(spec.cmd, vec!["./app", "node-agent"]);
        assert_eq!(spec.group_add, vec!["999"]);
        assert_eq!(spec.oom_score_adj, Some(-500));
        assert_eq!(
            spec.binds,
            vec!["/var/run/docker.sock:/var/run/docker.sock"]
        );
    }

    #[test]
    fn recognizes_sentinel_runtime_ids() {
        assert!(is_sentinel_runtime_id(""));
        assert!(is_sentinel_runtime_id("  "));
        assert!(is_sentinel_runtime_id("build-only"));
        assert!(is_sentinel_runtime_id("builtin:cron"));
        assert!(is_sentinel_runtime_id("builtin:worm-audit"));
        assert!(!is_sentinel_runtime_id("hb-proj-prod-web-a"));
        assert!(!is_sentinel_runtime_id("a1b2c3d4e5f6"));
    }

    #[test]
    fn matches_release_versions_with_or_without_v_prefix() {
        assert!(release_versions_match("v0.22.0", "0.22.0"));
        assert!(release_versions_match("0.22.0", "V0.22.0"));
        assert!(release_versions_match("v0.22.0", "v0.22.0"));
        assert!(!release_versions_match("v0.22.0", "v0.21.0"));
        assert!(!release_versions_match("", "v0.22.0"));
    }
}
