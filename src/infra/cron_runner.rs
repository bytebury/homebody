//! Native zero-container **Cron Scheduler** execution engine (`builtin:cron`).
//!
//! Runs two kinds of scheduled jobs with ~0 MB extra RAM:
//! 1. **Service Command (`service_command`)**: launches a fresh ephemeral
//!    `docker run --rm` container using any service's built image, resolved
//!    environment variables, private environment network, volumes, and
//!    `start_command` (or optional override) — no HTTP server required.
//! 2. **HTTP Request (`http_request`)**: invokes an internal service endpoint
//!    via its loopback target or an SSRF-validated external `https://` URL.

use crate::domain::cron_job::{CronJob, CronRun, CronSchedule, validate_external_cron_url};
use crate::domain::environment::Environment;
use crate::domain::plugin::Plugin;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::ServiceSourceKind;
use crate::infra::cloudflare;
use crate::infra::docker::{DockerDriver, OneshotJobSpec};
use crate::infra::encryption;
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_CONCURRENT_CRON_JOBS: usize = 8;

/// Tracks every in-flight cron job (`job_id -> Option<run_id>`) so a slow job
/// cannot overlap itself and the periodic reaper never touches live runs.
static RUNNING_CRON_JOBS: LazyLock<Mutex<HashMap<PrimaryKey, Option<PrimaryKey>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Caps simultaneous cron container/HTTP runs so small home servers / Pis stay snappy.
static CRON_CONCURRENCY: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_CRON_JOBS)));

fn active_job_and_run_ids() -> (Vec<PrimaryKey>, Vec<PrimaryKey>) {
    let guard = RUNNING_CRON_JOBS.lock().unwrap_or_else(|e| e.into_inner());
    let job_ids: Vec<PrimaryKey> = guard.keys().copied().collect();
    let run_ids: Vec<PrimaryKey> = guard.values().flatten().copied().collect();
    (job_ids, run_ids)
}

async fn cleanup_orphan_cron_container(job_id: PrimaryKey, run_id: PrimaryKey) {
    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return;
    }
    let cname = format!("hb-cron-j{job_id}-r{run_id}");
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::process::Command::new("docker")
            .args(["rm", "-f", "--", &cname])
            .kill_on_drop(true)
            .output(),
    )
    .await;
}

/// Starts the background UTC cron scheduler loop whenever projects are enabled
/// (HTTP Endpoint cron jobs run on both self-hosted and Cloud Compute; local
/// service-command jobs remain gated on `local_docker_workloads_enabled()`).
pub fn start_scheduler(db: Arc<PgPool>) {
    if !crate::infra::capabilities::current().projects_enabled() {
        return;
    }
    tokio::spawn(async move {
        let recovered = CronJob::recover_interrupted_runs(&db).await;
        for (job_id, run_id) in recovered {
            cleanup_orphan_cron_container(job_id, run_id).await;
        }
        // Poll every 15s to reap any orphaned runs and deduplicate scheduled
        // dispatches per UTC minute bucket.
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            reap_orphaned_runs(&db).await;
            dispatch_due_jobs(&db, Utc::now()).await;
        }
    });
}

async fn reap_orphaned_runs(db: &PgPool) {
    let (active_job_ids, active_run_ids) = active_job_and_run_ids();
    let reaped = CronJob::reap_orphaned_runs(db, &active_run_ids, &active_job_ids).await;
    for (job_id, run_id) in reaped {
        cleanup_orphan_cron_container(job_id, run_id).await;
    }
}

async fn dispatch_due_jobs(db: &Arc<PgPool>, now: DateTime<Utc>) {
    let Ok(jobs) = CronJob::list_all_active_enabled(db.as_ref()).await else {
        return;
    };
    let now_minute = now.timestamp().div_euclid(60);

    for job in jobs {
        let already_ran_this_minute = job
            .last_run_at
            .is_some_and(|t| t.timestamp().div_euclid(60) == now_minute);
        if already_ran_this_minute {
            continue;
        }
        let Ok(schedule) = CronSchedule::parse(&job.schedule) else {
            continue;
        };
        if !schedule.matches(now) {
            continue;
        }

        let db_clone = Arc::clone(db);
        tokio::spawn(async move {
            let _ = execute_job(db_clone.as_ref(), &job, "schedule").await;
        });
    }
}

struct RunningJobGuard(PrimaryKey);
impl Drop for RunningJobGuard {
    fn drop(&mut self) {
        RUNNING_CRON_JOBS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

async fn begin_job_run(
    db: &PgPool,
    job: &CronJob,
    trigger: &str,
) -> Result<(RunningJobGuard, CronRun, DateTime<Utc>, Instant)> {
    {
        let mut running = RUNNING_CRON_JOBS.lock().unwrap_or_else(|e| e.into_inner());
        if running.contains_key(&job.id) {
            return Err(AppError::Conflict(
                "This cron job is already running. Wait for the current run to finish.".into(),
            ));
        }
        running.insert(job.id, None);
    }
    let guard = RunningJobGuard(job.id);
    let started_at = Utc::now();
    let timer = Instant::now();
    CronJob::mark_running(db, job.id, started_at).await?;
    let run = CronRun::create(db, job.id, trigger, started_at).await?;
    {
        let mut running = RUNNING_CRON_JOBS.lock().unwrap_or_else(|e| e.into_inner());
        running.insert(job.id, Some(run.id));
    }
    Ok((guard, run, started_at, timer))
}

async fn finish_job_run(
    db: &PgPool,
    job: &CronJob,
    run_id: PrimaryKey,
    trigger: &str,
    started_at: DateTime<Utc>,
    timer: Instant,
) -> CronRun {
    let permit = CRON_CONCURRENCY.acquire().await;
    let (status, exit_code, output) = match permit {
        Ok(_permit) => {
            if job.is_service_command() {
                run_service_command_job(db, job, run_id).await
            } else {
                run_http_request_job(db, job).await
            }
        }
        Err(_) => (
            "failed",
            None,
            "Cron scheduler concurrency semaphore closed.".to_string(),
        ),
    };

    let duration_ms = timer.elapsed().as_millis().min(i32::MAX as u128) as i32;
    let _ = CronRun::finish(db, run_id, job.id, status, exit_code, duration_ms, &output).await;
    let _ = CronJob::mark_finished(db, job.id, status, duration_ms, exit_code).await;

    CronRun {
        id: run_id,
        job_id: job.id,
        trigger: trigger.to_string(),
        status: status.to_string(),
        exit_code,
        duration_ms,
        output,
        started_at,
        finished_at: Some(Utc::now()),
    }
}

/// Starts a cron job immediately in a detached background task and returns the
/// initial `running` `CronRun` row so client disconnects or HTTP timeouts can
/// never cancel or orphan the execution.
pub async fn trigger_job_background(
    db: Arc<PgPool>,
    job: CronJob,
    trigger: &str,
) -> Result<CronRun> {
    let (guard, run, started_at, timer) = begin_job_run(db.as_ref(), &job, trigger).await?;
    let run_id = run.id;
    let trigger_owned = trigger.to_string();
    tokio::spawn(async move {
        let _guard = guard;
        let _ = finish_job_run(db.as_ref(), &job, run_id, &trigger_owned, started_at, timer).await;
    });
    Ok(run)
}

/// Runs a single cron job to completion (`trigger`: `"manual"` or `"schedule"`).
/// Returns an error if the job is already in flight.
pub async fn execute_job(db: &PgPool, job: &CronJob, trigger: &str) -> Result<CronRun> {
    let (_guard, run, started_at, timer) = begin_job_run(db, job, trigger).await?;
    Ok(finish_job_run(db, job, run.id, trigger, started_at, timer).await)
}

async fn run_service_command_job(
    db: &PgPool,
    job: &CronJob,
    run_id: PrimaryKey,
) -> (&'static str, Option<i32>, String) {
    let caps = crate::infra::capabilities::current();
    if !caps.local_docker_workloads_enabled() {
        return (
            "failed",
            None,
            "One-shot container command cron jobs are disabled on Cloud Compute control planes. Use an HTTP Endpoint cron job instead."
                .to_string(),
        );
    }
    let Some(target_id) = job.target_service_id else {
        return (
            "failed",
            None,
            "No target service selected for this cron job.".to_string(),
        );
    };

    let Ok(target) = Service::find_by_id(db, target_id).await else {
        return (
            "failed",
            None,
            "Target service no longer exists.".to_string(),
        );
    };
    if target.project_id != job.project_id || target.environment_id != job.environment_id {
        return (
            "failed",
            None,
            "Target service must belong to the same project and environment.".to_string(),
        );
    }
    if target.is_native_builtin_plugin() {
        return (
            "failed",
            None,
            "Built-in Homebody plugins cannot be executed as one-shot container commands."
                .to_string(),
        );
    }

    let (proj_res, env_res, siblings_res) = tokio::join!(
        Project::find_by_id(db, job.project_id),
        Environment::find_by_id(db, job.environment_id),
        Service::list_for_environment(db, job.environment_id),
    );
    let (Ok(project), Ok(env), Ok(siblings)) = (proj_res, env_res, siblings_res) else {
        return (
            "failed",
            None,
            "Could not load project or environment metadata for cron job.".to_string(),
        );
    };

    let resolved = target.resolve_env_vars(&siblings);
    let volumes = if let Some(pid) = target.plugin_id {
        Plugin::find_by_id(db, pid)
            .await
            .ok()
            .and_then(|p| p.parsed_manifest().ok())
            .and_then(|m| m.runtime)
            .map(|r| r.volumes)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let command = if !job.command_override.trim().is_empty() {
        job.command_override.trim().to_string()
    } else {
        target.start_command.trim().to_string()
    };

    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let flush_db = db.clone();
    let flusher = tokio::spawn(async move {
        let mut buf = String::new();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                maybe = log_rx.recv() => {
                    match maybe {
                        Some(chunk) => {
                            buf.push_str(&chunk);
                            if buf.len() >= 2048 {
                                let _ = CronRun::append_output(&flush_db, run_id, &buf).await;
                                buf.clear();
                            }
                        }
                        None => {
                            if !buf.is_empty() {
                                let _ = CronRun::append_output(&flush_db, run_id, &buf).await;
                            }
                            break;
                        }
                    }
                }
                _ = tick.tick() => {
                    if !buf.is_empty() {
                        let _ = CronRun::append_output(&flush_db, run_id, &buf).await;
                        buf.clear();
                    }
                }
            }
        }
    });

    let owner_is_pro = if caps.cloud_compute_enabled {
        crate::domain::user::User::find_by_id(db, project.user_id)
            .await
            .map(|u| u.is_pro() || u.is_admin())
            .unwrap_or(false)
    } else {
        true
    };
    let effective_limits = caps.effective_limits_for_plan(target.resource_limits(), owner_is_pro);
    let driver = DockerDriver;
    let outcome = driver
        .run_oneshot_job(
            &OneshotJobSpec {
                container_name: format!("hb-cron-j{}-r{run_id}", job.id),
                service_id: target.id,
                project_slug: project.slug.to_string(),
                environment_slug: env.slug.to_string(),
                service_slug: target.slug.to_string(),
                is_git_source: target.source_kind == ServiceSourceKind::Git,
                image: target.image.clone(),
                command,
                env_vars: resolved.resolved,
                volumes,
                timeout_secs: job.timeout_secs.clamp(5, 1800) as u64,
                cpu_limit_millicores: effective_limits.cpu_limit_millicores,
                memory_limit_mb: effective_limits.memory_limit_mb,
                pids_limit: effective_limits.pids_limit,
            },
            Some(log_tx),
        )
        .await;
    let _ = flusher.await;

    let status = if outcome.timed_out {
        "timed_out"
    } else if outcome.succeeded {
        "succeeded"
    } else {
        "failed"
    };
    let output = if outcome.output.trim().is_empty() {
        if outcome.succeeded {
            "(exited 0 with no output)".to_string()
        } else {
            format!("Process exited with code {:?}.", outcome.exit_code)
        }
    } else {
        outcome.output
    };
    (status, outcome.exit_code, output)
}

async fn run_http_request_job(db: &PgPool, job: &CronJob) -> (&'static str, Option<i32>, String) {
    let timeout = Duration::from_secs(job.timeout_secs.clamp(5, 1800) as u64);
    let method = match job.http_method.as_str() {
        "GET" => reqwest::Method::GET,
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        "DELETE" => reqwest::Method::DELETE,
        _ => reqwest::Method::POST,
    };

    let (url, client) = if let Some(target_id) = job.target_service_id {
        let Ok(target) = Service::find_by_id(db, target_id).await else {
            return (
                "failed",
                None,
                "Target service no longer exists.".to_string(),
            );
        };
        if target.project_id != job.project_id || target.environment_id != job.environment_id {
            return (
                "failed",
                None,
                "Target service must belong to the same project and environment.".to_string(),
            );
        }
        if !cloudflare::is_valid_loopback_target(&target.local_url) {
            return (
                "failed",
                None,
                format!(
                    "Service '{}' is not running with an internal HTTP port. Start it first or switch this job to Run Service.",
                    target.name
                ),
            );
        }
        let path = if job.http_url.starts_with('/') {
            job.http_url.as_str()
        } else {
            "/"
        };
        let full = format!("{}{path}", target.local_url.trim_end_matches('/'));
        let Ok(c) = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("homebody-cron/2.0")
            .build()
        else {
            return (
                "failed",
                None,
                "Could not initialize HTTP client.".to_string(),
            );
        };
        (full, c)
    } else {
        let clean_url = match validate_external_cron_url(&job.http_url) {
            Ok(u) => u,
            Err(err) => return ("failed", None, err.to_string()),
        };
        let client = match ssrf_safe_https_client(&clean_url, timeout).await {
            Ok(c) => c,
            Err(err) => return ("failed", None, err),
        };
        (clean_url, client)
    };

    let mut req = client.request(method.clone(), &url);
    let mut has_content_type = false;

    if !job.http_headers_encrypted.trim().is_empty() {
        let Ok(decrypted) = encryption::decrypt(&job.http_headers_encrypted) else {
            return (
                "failed",
                None,
                "Could not decrypt stored request headers.".to_string(),
            );
        };
        let parsed_headers: Vec<(String, String)> =
            serde_json::from_str(&decrypted).unwrap_or_default();
        for (k, v) in parsed_headers {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade"
            ) {
                continue;
            }
            if lower == "content-type" {
                has_content_type = true;
            }
            if let (Ok(hk), Ok(hv)) = (
                reqwest::header::HeaderName::from_bytes(k.as_bytes()),
                reqwest::header::HeaderValue::from_str(&v),
            ) {
                req = req.header(hk, hv);
            }
        }
    }

    if !job.http_body.is_empty() && method != reqwest::Method::GET {
        let trimmed = job.http_body.trim_start();
        if !has_content_type && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
            req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
        }
        req = req.body(job.http_body.clone());
    }

    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16() as i32;
            let ok = resp.status().is_success();
            let body = resp.text().await.unwrap_or_default();
            let snippet: String = body.chars().take(4096).collect();
            let msg = if snippet.trim().is_empty() {
                format!("HTTP {code} (empty response body)")
            } else {
                format!("HTTP {code}\n{snippet}")
            };
            (if ok { "succeeded" } else { "failed" }, Some(code), msg)
        }
        Err(err) if err.is_timeout() => (
            "timed_out",
            None,
            format!("HTTP request timed out after {}s.", job.timeout_secs),
        ),
        Err(err) => (
            "failed",
            None,
            format!("HTTP request failed: {}", err.without_url()),
        ),
    }
}

/// Builds an SSRF-safe HTTPS client that resolves DNS upfront, rejects any
/// private/loopback/link-local/metadata IP, pins the validated public IP
/// (blocking DNS rebinding), and disables redirects.
async fn ssrf_safe_https_client(
    raw_url: &str,
    timeout: Duration,
) -> std::result::Result<reqwest::Client, String> {
    let parsed = url::Url::parse(raw_url).map_err(|_| "Invalid HTTPS URL.".to_string())?;
    if parsed.scheme() != "https" {
        return Err("External cron endpoints must use https://.".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL is missing a hostname.".to_string())?;
    let port = parsed.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?
        .collect();
    let pinned = addrs
        .into_iter()
        .find(|sa| is_public_ip(sa.ip()))
        .ok_or_else(|| {
            format!("Blocked SSRF target: '{host}' resolves to a private or reserved IP address.")
        })?;

    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("homebody-cron/2.0")
        .resolve(host, pinned)
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::Role;
    use crate::test_support::insert_user;
    use crate::use_cases::orchestrator::{CreateCronJobRequest, OrchestratorUseCases};
    use axum::Router;
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Serialize DB tests that share process-global RUNNING_CRON_JOBS so
    // parallel `#[sqlx::test]` runs with overlapping `cron_jobs.id = 1` rows
    // never collide.
    static CRON_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
        LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[sqlx::test]
    async fn cron_scheduler_end_to_end_http_service_command_rbac_and_ssrf(pool: PgPool) {
        let _cron_lock = CRON_TEST_LOCK.lock().await;
        let owner = insert_user(&pool, "cron-owner@example.com", Role::Admin, "127.0.0.1").await;
        let outsider =
            insert_user(&pool, "cron-outsider@example.com", Role::Free, "127.0.0.2").await;

        let orch = OrchestratorUseCases::new(Arc::new(pool.clone()));

        let proj_id: i32 = sqlx::query_scalar!(
            "INSERT INTO projects (user_id, name, slug, description, logo) VALUES ($1, 'CronDemo', 'crondemo', '', 'clock') RETURNING id",
            owner.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let env_id: i32 = sqlx::query_scalar!(
            "INSERT INTO environments (project_id, name, slug, is_production) VALUES ($1, 'Production', 'production', true) RETURNING id",
            proj_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let other_env_id: i32 = sqlx::query_scalar!(
            "INSERT INTO environments (project_id, name, slug, is_production) VALUES ($1, 'Staging', 'staging', false) RETURNING id",
            proj_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        // Start a mock internal HTTP service on 127.0.0.1:0.
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let mock_app = Router::new().route(
            "/internal/tick",
            post(move |headers: axum::http::HeaderMap, body: String| {
                let h = Arc::clone(&hits_clone);
                async move {
                    let n = h.fetch_add(1, Ordering::SeqCst) + 1;
                    let secret = headers
                        .get("x-cron-secret")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let ct = headers
                        .get(axum::http::header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    format!("tick-ok-{n}|secret={secret}|ct={ct}|body={body}")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let cron_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, runtime_id, status
            )
            VALUES ($1, $2, 'Cron Scheduler', 'cron-runner', 'plugin', '', 'builtin:cron', 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let api_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, local_url, status
            )
            VALUES ($1, $2, 'API', 'api', 'image', 'nginx:alpine', $3, 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
            format!("http://127.0.0.1:{}", addr.port()),
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let script_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, git_repo, start_command, status
            )
            VALUES ($1, $2, 'Nightly Worker', 'nightly-worker', 'git', 'https://github.com/example/worker', 'python sync.py', 'stopped')
            RETURNING id
            "#,
            proj_id,
            env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let staging_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, status
            )
            VALUES ($1, $2, 'Staging API', 'staging-api', 'image', 'nginx:alpine', 'running')
            RETURNING id
            "#,
            proj_id,
            other_env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        // 1. Security: outsider cannot create a cron job on owner's project (IDOR).
        assert!(
            orch.create_cron_job(
                &outsider,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "Sneaky",
                    schedule: "* * * * *",
                    job_kind: "service_command",
                    target_service_id: Some(script_svc_id),
                    command_override: "",
                    http_method: "POST",
                    http_url: "",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 30,
                },
            )
            .await
            .is_err()
        );

        // 2. Security: cannot target a service in a different environment.
        assert!(
            orch.create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "Cross Env",
                    schedule: "* * * * *",
                    job_kind: "service_command",
                    target_service_id: Some(staging_svc_id),
                    command_override: "",
                    http_method: "POST",
                    http_url: "",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 30,
                },
            )
            .await
            .is_err()
        );

        // 3. Security: external HTTP job rejects metadata / loopback SSRF URLs.
        assert!(
            orch.create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "SSRF",
                    schedule: "* * * * *",
                    job_kind: "http_request",
                    target_service_id: None,
                    command_override: "",
                    http_method: "GET",
                    http_url: "http://169.254.169.254/latest/meta-data/",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 15,
                },
            )
            .await
            .is_err()
        );

        // 4. Create & run an internal HTTP job with encrypted headers + JSON body (blank name auto-filled!).
        let http_job = orch
            .create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "",
                    schedule: "* * * * *",
                    job_kind: "http_request",
                    target_service_id: Some(api_svc_id),
                    command_override: "",
                    http_method: "POST",
                    http_url: "/internal/tick",
                    http_headers: "X-Cron-Secret: top-secret-42",
                    http_body: r#"{"source":"cron"}"#,
                    timeout_secs: 30,
                },
            )
            .await
            .unwrap();
        assert!(!http_job.name.is_empty());
        assert!(http_job.http_headers_encrypted.starts_with("enc:v1:"));
        let serialized_job = serde_json::to_string(&http_job).unwrap();
        assert!(!serialized_job.contains("top-secret-42"));
        assert!(!serialized_job.contains("enc:v1:"));

        let run = orch
            .run_cron_job_now(&owner, proj_id, cron_svc_id, http_job.id)
            .await
            .unwrap();
        assert_eq!(run.status, "succeeded");
        assert_eq!(run.exit_code, Some(200));
        assert!(run.output.contains("tick-ok-1"));
        assert!(run.output.contains("secret=top-secret-42"));
        assert!(run.output.contains("ct=application/json"));
        assert!(run.output.contains(r#"body={"source":"cron"}"#));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 5. Minute-bucket dedup: dispatch_due_jobs in the same UTC minute must NOT double-fire.
        dispatch_due_jobs(&Arc::new(pool.clone()), Utc::now()).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 6. Create & run a service_command job for a non-API Git worker service (unbuilt image returns clear message).
        let worker_job = orch
            .create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "",
                    schedule: "0 2 * * *",
                    job_kind: "service_command",
                    target_service_id: Some(script_svc_id),
                    command_override: "",
                    http_method: "POST",
                    http_url: "",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 60,
                },
            )
            .await
            .unwrap();
        assert_eq!(worker_job.name, "Run Nightly Worker");
        let worker_run = orch
            .run_cron_job_now(&owner, proj_id, cron_svc_id, worker_job.id)
            .await
            .unwrap();
        assert_eq!(worker_run.status, "failed");
        assert!(worker_run.output.contains("not built yet"));

        // 7. Pause/resume & delete enforce RBAC.
        assert!(
            orch.toggle_cron_job(&outsider, proj_id, cron_svc_id, worker_job.id)
                .await
                .is_err()
        );
        assert!(
            !orch
                .toggle_cron_job(&owner, proj_id, cron_svc_id, worker_job.id)
                .await
                .unwrap()
        );
        orch.delete_cron_job(&owner, proj_id, cron_svc_id, worker_job.id)
            .await
            .unwrap();
        assert!(
            CronJob::find_by_id(&pool, worker_job.id)
                .await
                .unwrap()
                .is_none()
        );

        server_task.abort();
    }

    #[sqlx::test]
    async fn background_trigger_prevents_overlap_and_reaper_cleans_orphaned_runs(pool: PgPool) {
        let _cron_lock = CRON_TEST_LOCK.lock().await;
        use axum::routing::get;

        let app = Router::new().route(
            "/slow-tick",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                "bg-done"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let owner = insert_user(&pool, "cron-bg@example.com", Role::Admin, "127.0.0.1").await;
        let orch = OrchestratorUseCases::new(Arc::new(pool.clone()));
        let proj_id: i32 = sqlx::query_scalar!(
            "INSERT INTO projects (user_id, name, slug, description, logo) VALUES ($1, 'CronBG', 'cronbg', '', 'clock') RETURNING id",
            owner.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let env_id: i32 = sqlx::query_scalar!(
            "INSERT INTO environments (project_id, name, slug, is_production) VALUES ($1, 'Production', 'production', true) RETURNING id",
            proj_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let cron_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, runtime_id, status
            )
            VALUES ($1, $2, 'Cron Scheduler', 'cron-runner', 'plugin', '', 'builtin:cron', 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let api_svc_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO services (
                project_id, environment_id, name, slug, source_kind, image, local_url, status
            )
            VALUES ($1, $2, 'API', 'api', 'image', 'nginx:alpine', $3, 'running')
            RETURNING id
            "#,
            proj_id,
            env_id,
            format!("http://127.0.0.1:{}", addr.port()),
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let job_bg = orch
            .create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "Slow Background Job",
                    schedule: "0 0 * * *",
                    job_kind: "http_request",
                    target_service_id: Some(api_svc_id),
                    command_override: "",
                    http_method: "GET",
                    http_url: "/slow-tick",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 30,
                },
            )
            .await
            .unwrap();

        // 1. Background trigger returns immediately with `running`, and rejects a duplicate trigger.
        let (name, initial_run) = orch
            .start_cron_job_now(&owner, proj_id, cron_svc_id, job_bg.id)
            .await
            .unwrap();
        assert_eq!(name, "Slow Background Job");
        assert_eq!(initial_run.status, "running");

        let dup = orch
            .start_cron_job_now(&owner, proj_id, cron_svc_id, job_bg.id)
            .await;
        assert!(matches!(dup, Err(AppError::Conflict(_))));

        // Wait for the detached background task to finish.
        let mut finished = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let runs = CronRun::list_recent_for_cron_service(&pool, cron_svc_id, 5)
                .await
                .unwrap();
            if let Some(r) = runs.into_iter().find(|r| r.id == initial_run.id)
                && r.status != "running"
            {
                finished = Some(r);
                break;
            }
        }
        let finished = finished.expect("background cron run should finish");
        assert_eq!(finished.status, "succeeded");
        assert!(finished.output.contains("bg-done"));

        // 2. Orphan reaper cleans stale untracked running runs while preserving live tracked ones.
        let job_orphan = orch
            .create_cron_job(
                &owner,
                proj_id,
                cron_svc_id,
                CreateCronJobRequest {
                    name: "Orphaned Job",
                    schedule: "0 0 * * *",
                    job_kind: "http_request",
                    target_service_id: Some(api_svc_id),
                    command_override: "",
                    http_method: "GET",
                    http_url: "/slow-tick",
                    http_headers: "",
                    http_body: "",
                    timeout_secs: 30,
                },
            )
            .await
            .unwrap();

        let old_ts = Utc::now() - chrono::Duration::seconds(60);
        CronJob::mark_running(&pool, job_bg.id, old_ts)
            .await
            .unwrap();
        CronJob::mark_running(&pool, job_orphan.id, old_ts)
            .await
            .unwrap();
        let active_run = CronRun::create(&pool, job_bg.id, "manual", old_ts)
            .await
            .unwrap();
        let orphan_run = CronRun::create(&pool, job_orphan.id, "manual", old_ts)
            .await
            .unwrap();
        sqlx::query!(
            "UPDATE cron_jobs SET updated_at = $1 WHERE id IN ($2, $3)",
            old_ts,
            job_bg.id,
            job_orphan.id
        )
        .execute(&pool)
        .await
        .unwrap();

        let reaped = CronJob::reap_orphaned_runs(&pool, &[active_run.id], &[job_bg.id]).await;
        assert_eq!(reaped, vec![(job_orphan.id, orphan_run.id)]);

        let runs = CronRun::list_recent_for_cron_service(&pool, cron_svc_id, 10)
            .await
            .unwrap();
        let active_after = runs.iter().find(|r| r.id == active_run.id).unwrap();
        let orphan_after = runs.iter().find(|r| r.id == orphan_run.id).unwrap();
        assert_eq!(active_after.status, "running");
        assert_eq!(orphan_after.status, "failed");
        assert!(
            orphan_after
                .output
                .contains("interrupted before completion")
        );

        let job_bg_after = CronJob::find_by_id(&pool, job_bg.id)
            .await
            .unwrap()
            .unwrap();
        let job_orphan_after = CronJob::find_by_id(&pool, job_orphan.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job_bg_after.last_status, "running");
        assert_eq!(job_orphan_after.last_status, "failed");

        server_task.abort();
    }
}
