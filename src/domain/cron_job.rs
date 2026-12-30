//! Domain models and 5-field UTC cron schedule parser for the native
//! zero-container **Cron Scheduler** plugin (`builtin:cron`).

use crate::domain::load_balancer::validate_external_backend_url;
use crate::infra::encryption;
use crate::prelude::*;
use chrono::{Datelike, Timelike};
use sqlx::PgPool;

pub const MAX_CRON_JOBS_PER_PLUGIN: usize = 32;
pub const MAX_CRON_RUNS_PER_JOB: i64 = 20;
pub const MAX_CRON_OUTPUT_BYTES: usize = 16 * 1024;
pub const MAX_CRON_HTTP_HEADERS_COUNT: usize = 20;
pub const MAX_CRON_HTTP_HEADERS_BYTES: usize = 4 * 1024;
pub const MAX_CRON_HTTP_BODY_BYTES: usize = 64 * 1024;
pub const MIN_CRON_TIMEOUT_SECS: i32 = 5;
pub const MAX_CRON_TIMEOUT_SECS: i32 = 1800;

/// Parsed standard 5-field UTC cron expression (`min hour dom month dow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    pub raw: String,
    minutes: u64, // bits 0..=59
    hours: u32,   // bits 0..=23
    doms: u32,    // bits 1..=31
    months: u16,  // bits 1..=12
    dows: u8,     // bits 0..=6 (0 = Sunday)
    dom_any: bool,
    dow_any: bool,
}

impl CronSchedule {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@every_5m" => "*/5 * * * *",
            "@every_15m" => "*/15 * * * *",
            _ => trimmed,
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(AppError::BadRequest(
                "Cron expression must have 5 fields: minute hour day month weekday (e.g. '*/5 * * * *' or '0 2 * * *').".into(),
            ));
        }

        let minutes = parse_field_u64(fields[0], 0, 59, false, "minute")?;
        let hours = parse_field_u64(fields[1], 0, 23, false, "hour")? as u32;
        let dom_any = fields[2] == "*";
        let doms = parse_field_u64(fields[2], 1, 31, false, "day of month")? as u32;
        let months = parse_field_u64(fields[3], 1, 12, false, "month")? as u16;
        let dow_any = fields[4] == "*";
        let dows = parse_field_u64(fields[4], 0, 7, true, "day of week")? as u8;

        Ok(Self {
            raw: expanded.to_string(),
            minutes,
            hours,
            doms,
            months,
            dows,
            dom_any,
            dow_any,
        })
    }

    /// Returns true if `dt` (in UTC) matches this cron expression.
    /// Follows standard Vixie cron semantics: when both day-of-month and
    /// day-of-week are restricted (neither is `*`), matching either triggers.
    pub fn matches(&self, dt: DateTime<Utc>) -> bool {
        let min = dt.minute();
        let hour = dt.hour();
        let dom = dt.day();
        let month = dt.month();
        let dow = dt.weekday().num_days_from_sunday(); // 0 = Sun .. 6 = Sat

        if (self.minutes & (1u64 << min)) == 0 {
            return false;
        }
        if (self.hours & (1u32 << hour)) == 0 {
            return false;
        }
        if (self.months & (1u16 << month)) == 0 {
            return false;
        }

        let dom_match = (self.doms & (1u32 << dom)) != 0;
        let dow_match = (self.dows & (1u8 << dow)) != 0;
        match (self.dom_any, self.dow_any) {
            (true, true) => true,
            (false, true) => dom_match,
            (true, false) => dow_match,
            (false, false) => dom_match || dow_match,
        }
    }
}

fn parse_field_u64(
    field: &str,
    min: u32,
    max: u32,
    wrap_seven_to_zero: bool,
    label: &str,
) -> Result<u64> {
    if field.is_empty() || field.len() > 64 {
        return Err(AppError::BadRequest(format!(
            "Invalid cron {label} field '{field}'."
        )));
    }
    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(AppError::BadRequest(format!(
                "Empty item in cron {label} field '{field}'."
            )));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s = rhs.parse::<u32>().map_err(|_| {
                    AppError::BadRequest(format!("Invalid step '{rhs}' in cron {label} field."))
                })?;
                if s == 0 || s > max.max(1) {
                    return Err(AppError::BadRequest(format!(
                        "Step '{s}' out of range in cron {label} field."
                    )));
                }
                (lhs, s)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, if wrap_seven_to_zero { 6 } else { max })
        } else if let Some((a, b)) = range_part.split_once('-') {
            let sa = a.parse::<u32>().map_err(|_| {
                AppError::BadRequest(format!("Invalid value '{a}' in cron {label} field."))
            })?;
            let sb = b.parse::<u32>().map_err(|_| {
                AppError::BadRequest(format!("Invalid value '{b}' in cron {label} field."))
            })?;
            if sa < min || sb > max || sa > sb {
                return Err(AppError::BadRequest(format!(
                    "Range '{range_part}' out of bounds ({min}..={max}) in cron {label} field."
                )));
            }
            (sa, sb)
        } else {
            let val = range_part.parse::<u32>().map_err(|_| {
                AppError::BadRequest(format!(
                    "Invalid value '{range_part}' in cron {label} field."
                ))
            })?;
            if val < min || val > max {
                return Err(AppError::BadRequest(format!(
                    "Value '{val}' out of bounds ({min}..={max}) in cron {label} field."
                )));
            }
            if part.contains('/') {
                (val, if wrap_seven_to_zero { 6 } else { max })
            } else {
                (val, val)
            }
        };

        let mut cur = start;
        while cur <= end {
            let bit = if wrap_seven_to_zero && cur == 7 {
                0
            } else {
                cur
            };
            mask |= 1u64 << bit;
            cur = cur.saturating_add(step);
            if cur == 0 {
                break;
            }
        }
    }

    if mask == 0 {
        return Err(AppError::BadRequest(format!(
            "Cron {label} field '{field}' never matches."
        )));
    }
    Ok(mask)
}

pub fn normalize_job_kind(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http_request" | "http" | "url" => "http_request",
        _ => "service_command",
    }
}

pub fn normalize_http_method(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => "GET",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        _ => "POST",
    }
}

/// Parses and validates `Header-Name: value` lines (one per line), blocking
/// hop-by-hop / SSRF-sensitive headers like `Host` and `Content-Length`.
pub fn parse_and_validate_http_headers(raw: &str) -> Result<Vec<(String, String)>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.len() > MAX_CRON_HTTP_HEADERS_BYTES {
        return Err(AppError::BadRequest(
            "Request headers cannot exceed 4 KiB.".into(),
        ));
    }

    let mut out = Vec::new();
    for line in trimmed.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err(AppError::BadRequest(format!(
                "Invalid header line '{line}'. Use 'Header-Name: value' format (one per line)."
            )));
        };
        let name = name_raw.trim();
        let val = val_raw.trim();
        if name.is_empty()
            || name.len() > 128
            || reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err()
        {
            return Err(AppError::BadRequest(format!(
                "Invalid HTTP header name '{name}'."
            )));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "upgrade"
        ) {
            return Err(AppError::BadRequest(format!(
                "Header '{name}' is managed automatically and cannot be overridden."
            )));
        }
        if reqwest::header::HeaderValue::from_str(val).is_err() {
            return Err(AppError::BadRequest(format!(
                "Invalid characters in value for header '{name}'."
            )));
        }
        out.push((name.to_string(), val.to_string()));
        if out.len() > MAX_CRON_HTTP_HEADERS_COUNT {
            return Err(AppError::BadRequest(format!(
                "At most {MAX_CRON_HTTP_HEADERS_COUNT} request headers are allowed."
            )));
        }
    }
    Ok(out)
}

/// Validates an external HTTPS cron endpoint URL (allows path and query string,
/// while rejecting non-HTTPS, embedded credentials, fragments, and all private,
/// loopback, link-local, or cloud metadata hosts).
pub fn validate_external_cron_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(AppError::BadRequest(
            "Enter a valid HTTPS URL (for example: https://api.example.com/hook).".into(),
        ));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        AppError::BadRequest(
            "Enter a valid HTTPS URL (for example: https://api.example.com/hook).".into(),
        )
    })?;
    if parsed.scheme() != "https" {
        return Err(AppError::BadRequest(
            "External cron endpoints must use https://.".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(AppError::BadRequest(
            "External cron URL must not contain credentials or URL fragments.".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::BadRequest("External cron URL must include a host.".into()))?;
    let origin = match parsed.port() {
        Some(port) => format!("https://{host}:{port}"),
        None => format!("https://{host}"),
    };
    validate_external_backend_url(&origin)?;
    Ok(parsed.to_string())
}

/// Validates either a relative path (`/internal/tick`) when targeting an
/// internal service, or an SSRF-checked external `https://` URL.
pub fn normalize_cron_http_url(raw: &str, has_target_service: bool) -> Result<String> {
    let trimmed = raw.trim();
    if has_target_service {
        if trimmed.is_empty() {
            return Ok("/".to_string());
        }
        if !trimmed.starts_with('/')
            || trimmed.starts_with("//")
            || trimmed.len() > 256
            || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AppError::BadRequest(
                "Internal endpoint path must start with '/' (for example: /internal/tick).".into(),
            ));
        }
        return Ok(trimmed.to_string());
    }
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "Enter an HTTPS URL or select a target service in this environment.".into(),
        ));
    }
    validate_external_cron_url(trimmed)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJob {
    pub id: PrimaryKey,
    pub cron_service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub name: String,
    pub schedule: String,
    pub job_kind: String,
    pub target_service_id: Option<PrimaryKey>,
    pub command_override: String,
    pub http_method: String,
    pub http_url: String,
    #[serde(skip_serializing)]
    pub http_headers_encrypted: String,
    pub http_body: String,
    pub timeout_secs: i32,
    pub enabled: bool,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_status: String,
    pub last_duration_ms: i32,
    pub last_exit_code: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct CreateCronJobInput<'a> {
    pub cron_service_id: PrimaryKey,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub name: &'a str,
    pub schedule: &'a str,
    pub job_kind: &'a str,
    pub target_service_id: Option<PrimaryKey>,
    pub command_override: &'a str,
    pub http_method: &'a str,
    pub http_url: &'a str,
    pub http_headers: &'a str,
    pub http_body: &'a str,
    pub timeout_secs: i32,
}

impl CronJob {
    pub fn is_service_command(&self) -> bool {
        self.job_kind != "http_request"
    }

    pub fn has_http_headers(&self) -> bool {
        !self.http_headers_encrypted.trim().is_empty()
    }

    pub fn has_http_body(&self) -> bool {
        !self.http_body.trim().is_empty()
    }

    pub fn status_badge_class(&self) -> &'static str {
        match self.last_status.as_str() {
            "succeeded" => "badge-success",
            "failed" | "timed_out" => "badge-danger",
            "running" => "badge-warning",
            _ => "badge-neutral",
        }
    }

    pub fn status_label(&self) -> &'static str {
        match self.last_status.as_str() {
            "succeeded" => "ok",
            "failed" => "failed",
            "timed_out" => "timed out",
            "running" => "running",
            _ => "scheduled",
        }
    }

    pub fn duration_label(&self) -> String {
        format_duration_ms(self.last_duration_ms)
    }

    pub async fn list_for_environment(
        db: &PgPool,
        environment_id: PrimaryKey,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            CronJob,
            r#"
            SELECT id, cron_service_id, project_id, environment_id, name, schedule,
                   job_kind, target_service_id, command_override, http_method, http_url,
                   http_headers_encrypted, http_body, timeout_secs, enabled, last_run_at,
                   last_status, last_duration_ms, last_exit_code, created_at, updated_at
              FROM cron_jobs
             WHERE environment_id = $1
             ORDER BY id ASC
            "#,
            environment_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn list_for_cron_service(
        db: &PgPool,
        cron_service_id: PrimaryKey,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            CronJob,
            r#"
            SELECT id, cron_service_id, project_id, environment_id, name, schedule,
                   job_kind, target_service_id, command_override, http_method, http_url,
                   http_headers_encrypted, http_body, timeout_secs, enabled, last_run_at,
                   last_status, last_duration_ms, last_exit_code, created_at, updated_at
              FROM cron_jobs
             WHERE cron_service_id = $1
             ORDER BY id ASC
            "#,
            cron_service_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Returns all enabled jobs belonging to active (running, non-deleted)
    /// Cron Scheduler plugin services.
    pub async fn list_all_active_enabled(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            CronJob,
            r#"
            SELECT j.id, j.cron_service_id, j.project_id, j.environment_id, j.name,
                   j.schedule, j.job_kind, j.target_service_id, j.command_override,
                   j.http_method, j.http_url, j.http_headers_encrypted, j.http_body,
                   j.timeout_secs, j.enabled, j.last_run_at, j.last_status,
                   j.last_duration_ms, j.last_exit_code, j.created_at, j.updated_at
              FROM cron_jobs j
              JOIN services s ON s.id = j.cron_service_id
             WHERE j.enabled = TRUE
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY j.id ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn find_by_id(db: &PgPool, id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            CronJob,
            r#"
            SELECT id, cron_service_id, project_id, environment_id, name, schedule,
                   job_kind, target_service_id, command_override, http_method, http_url,
                   http_headers_encrypted, http_body, timeout_secs, enabled, last_run_at,
                   last_status, last_duration_ms, last_exit_code, created_at, updated_at
              FROM cron_jobs
             WHERE id = $1
            "#,
            id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn create(db: &PgPool, input: CreateCronJobInput<'_>) -> Result<Self> {
        let count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM cron_jobs WHERE cron_service_id = $1",
            input.cron_service_id,
        )
        .fetch_one(db)
        .await?
        .unwrap_or(0);
        if count as usize >= MAX_CRON_JOBS_PER_PLUGIN {
            return Err(AppError::BadRequest(format!(
                "Each Cron Scheduler supports at most {MAX_CRON_JOBS_PER_PLUGIN} jobs."
            )));
        }

        let clean_name: String = input.name.trim().chars().take(64).collect();
        if clean_name.is_empty() {
            return Err(AppError::BadRequest(
                "Give this cron job a name (for example: Nightly Cleanup).".into(),
            ));
        }

        let parsed = CronSchedule::parse(input.schedule)?;
        let kind = normalize_job_kind(input.job_kind);
        let timeout = input
            .timeout_secs
            .clamp(MIN_CRON_TIMEOUT_SECS, MAX_CRON_TIMEOUT_SECS);
        let method = normalize_http_method(input.http_method);

        let (target_service_id, command_override, http_url, http_headers_encrypted, http_body) =
            if kind == "service_command" {
                let tid = input.target_service_id.ok_or_else(|| {
                    AppError::BadRequest("Select a service in this environment to run.".into())
                })?;
                let cmd: String = input.command_override.trim().chars().take(512).collect();
                (Some(tid), cmd, String::new(), String::new(), String::new())
            } else {
                let url =
                    normalize_cron_http_url(input.http_url, input.target_service_id.is_some())?;
                let headers = parse_and_validate_http_headers(input.http_headers)?;
                let headers_enc = if headers.is_empty() {
                    String::new()
                } else {
                    let serialized = serde_json::to_string(&headers).map_err(|e| {
                        AppError::Internal(format!("Failed to serialize headers: {e}"))
                    })?;
                    encryption::encrypt(&serialized)?
                };
                if input.http_body.len() > MAX_CRON_HTTP_BODY_BYTES {
                    return Err(AppError::BadRequest(
                        "Request body cannot exceed 64 KiB.".into(),
                    ));
                }
                (
                    input.target_service_id,
                    String::new(),
                    url,
                    headers_enc,
                    input.http_body.to_string(),
                )
            };

        let row = sqlx::query_as!(
            CronJob,
            r#"
            INSERT INTO cron_jobs (
                cron_service_id, project_id, environment_id, name, schedule,
                job_kind, target_service_id, command_override, http_method,
                http_url, http_headers_encrypted, http_body, timeout_secs
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING id, cron_service_id, project_id, environment_id, name, schedule,
                      job_kind, target_service_id, command_override, http_method, http_url,
                      http_headers_encrypted, http_body, timeout_secs, enabled, last_run_at,
                      last_status, last_duration_ms, last_exit_code, created_at, updated_at
            "#,
            input.cron_service_id,
            input.project_id,
            input.environment_id,
            clean_name,
            parsed.raw,
            kind,
            target_service_id,
            command_override,
            method,
            http_url,
            http_headers_encrypted,
            http_body,
            timeout,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn set_enabled(
        db: &PgPool,
        job_id: PrimaryKey,
        cron_service_id: PrimaryKey,
        enabled: bool,
    ) -> Result<()> {
        sqlx::query!(
            "UPDATE cron_jobs SET enabled = $3, updated_at = NOW() WHERE id = $1 AND cron_service_id = $2",
            job_id,
            cron_service_id,
            enabled,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn delete_for_service(
        db: &PgPool,
        job_id: PrimaryKey,
        cron_service_id: PrimaryKey,
    ) -> Result<bool> {
        let res = sqlx::query!(
            "DELETE FROM cron_jobs WHERE id = $1 AND cron_service_id = $2",
            job_id,
            cron_service_id,
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn mark_running(
        db: &PgPool,
        job_id: PrimaryKey,
        started_at: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query!(
            "UPDATE cron_jobs SET last_run_at = $2, last_status = 'running', updated_at = NOW() WHERE id = $1",
            job_id,
            started_at,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn mark_finished(
        db: &PgPool,
        job_id: PrimaryKey,
        status: &str,
        duration_ms: i32,
        exit_code: Option<i32>,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            UPDATE cron_jobs
               SET last_status = $2,
                   last_duration_ms = $3,
                   last_exit_code = $4,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            job_id,
            status,
            duration_ms.max(0),
            exit_code,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Marks any `running` cron runs/jobs left behind by a previous process crash
    /// or restart as failed, returning `(job_id, run_id)` pairs so any leftover
    /// one-shot Docker containers can also be cleaned up.
    pub async fn recover_interrupted_runs(db: &PgPool) -> Vec<(PrimaryKey, PrimaryKey)> {
        let rows = sqlx::query!(
            r#"
            UPDATE cron_runs
               SET status = 'failed',
                   output = CASE WHEN output = '' THEN 'Interrupted by Homebody restart.' ELSE output || E'\n[Interrupted by Homebody restart]' END,
                   finished_at = NOW()
             WHERE status = 'running'
            RETURNING job_id, id
            "#
        )
        .fetch_all(db)
        .await
        .unwrap_or_default();
        let _ = sqlx::query!(
            "UPDATE cron_jobs SET last_status = 'failed', updated_at = NOW() WHERE last_status = 'running'"
        )
        .execute(db)
        .await;
        rows.into_iter().map(|r| (r.job_id, r.id)).collect()
    }

    /// Reaps any `running` cron runs or jobs in Postgres that are older than 15s
    /// and are not backed by an active in-memory execution in this process.
    pub async fn reap_orphaned_runs(
        db: &PgPool,
        active_run_ids: &[PrimaryKey],
        active_job_ids: &[PrimaryKey],
    ) -> Vec<(PrimaryKey, PrimaryKey)> {
        let rows = sqlx::query!(
            r#"
            UPDATE cron_runs
               SET status = 'failed',
                   output = CASE
                       WHEN output = '' THEN 'Run was interrupted before completion.'
                       ELSE output || E'\n[Run was interrupted before completion]'
                   END,
                   finished_at = NOW()
             WHERE status = 'running'
               AND started_at < NOW() - INTERVAL '15 seconds'
               AND NOT (id = ANY($1))
            RETURNING job_id, id
            "#,
            active_run_ids,
        )
        .fetch_all(db)
        .await
        .unwrap_or_default();

        let _ = sqlx::query!(
            r#"
            UPDATE cron_jobs
               SET last_status = 'failed',
                   updated_at = NOW()
             WHERE last_status = 'running'
               AND updated_at < NOW() - INTERVAL '15 seconds'
               AND NOT (id = ANY($1))
            "#,
            active_job_ids,
        )
        .execute(db)
        .await;

        rows.into_iter().map(|r| (r.job_id, r.id)).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronRun {
    pub id: PrimaryKey,
    pub job_id: PrimaryKey,
    pub trigger: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub duration_ms: i32,
    pub output: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

impl CronRun {
    pub fn badge_class(&self) -> &'static str {
        match self.status.as_str() {
            "succeeded" => "badge-success",
            "failed" | "timed_out" => "badge-danger",
            "running" => "badge-warning",
            _ => "badge-neutral",
        }
    }

    pub fn duration_label(&self) -> String {
        format_duration_ms(self.duration_ms)
    }

    pub async fn create(
        db: &PgPool,
        job_id: PrimaryKey,
        trigger: &str,
        started_at: DateTime<Utc>,
    ) -> Result<Self> {
        let row = sqlx::query_as!(
            CronRun,
            r#"
            INSERT INTO cron_runs (job_id, trigger, status, started_at)
            VALUES ($1, $2, 'running', $3)
            RETURNING id, job_id, trigger, status, exit_code, duration_ms,
                      output, started_at, finished_at
            "#,
            job_id,
            trigger,
            started_at,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    /// Streams live output into an in-progress cron run without exceeding
    /// `MAX_CRON_OUTPUT_BYTES`.
    pub async fn append_output(db: &PgPool, run_id: PrimaryKey, chunk: &str) -> Result<()> {
        if chunk.is_empty() {
            return Ok(());
        }
        sqlx::query!(
            r#"
            UPDATE cron_runs
               SET output = RIGHT(output || $2, $3)
             WHERE id = $1 AND status = 'running'
            "#,
            run_id,
            chunk,
            MAX_CRON_OUTPUT_BYTES as i32,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Finds the most recent currently running one-shot container cron run
    /// targeting `target_service_id`, if any.
    pub async fn find_latest_running_for_target_service(
        db: &PgPool,
        target_service_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            CronRun,
            r#"
            SELECT r.id, r.job_id, r.trigger, r.status, r.exit_code,
                   r.duration_ms, r.output, r.started_at, r.finished_at
              FROM cron_runs r
              JOIN cron_jobs j ON j.id = r.job_id
             WHERE j.target_service_id = $1
               AND j.job_kind <> 'http_request'
               AND r.status = 'running'
             ORDER BY r.started_at DESC, r.id DESC
             LIMIT 1
            "#,
            target_service_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn finish(
        db: &PgPool,
        run_id: PrimaryKey,
        job_id: PrimaryKey,
        status: &str,
        exit_code: Option<i32>,
        duration_ms: i32,
        output: &str,
    ) -> Result<()> {
        let truncated = truncate_utf8_bytes(output, MAX_CRON_OUTPUT_BYTES);
        sqlx::query!(
            r#"
            UPDATE cron_runs
               SET status = $2,
                   exit_code = $3,
                   duration_ms = $4,
                   output = $5,
                   finished_at = NOW()
             WHERE id = $1
            "#,
            run_id,
            status,
            exit_code,
            duration_ms.max(0),
            truncated,
        )
        .execute(db)
        .await?;

        // Keep the latest N runs per job so Postgres stays tiny on small Pis.
        let _ = sqlx::query!(
            r#"
            DELETE FROM cron_runs
             WHERE job_id = $1
               AND id NOT IN (
                   SELECT id FROM cron_runs
                    WHERE job_id = $1
                    ORDER BY started_at DESC, id DESC
                    LIMIT $2
               )
            "#,
            job_id,
            MAX_CRON_RUNS_PER_JOB,
        )
        .execute(db)
        .await;
        Ok(())
    }

    /// Loads recent runs across all jobs of a Cron Scheduler plugin in one query.
    pub async fn list_recent_for_cron_service(
        db: &PgPool,
        cron_service_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            CronRun,
            r#"
            SELECT r.id, r.job_id, r.trigger, r.status, r.exit_code,
                   r.duration_ms, r.output, r.started_at, r.finished_at
              FROM cron_runs r
              JOIN cron_jobs j ON j.id = r.job_id
             WHERE j.cron_service_id = $1
             ORDER BY r.started_at DESC, r.id DESC
             LIMIT $2
            "#,
            cron_service_id,
            limit.clamp(1, 50),
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }
}

pub fn format_duration_ms(ms: i32) -> String {
    if ms <= 0 {
        "-".to_string()
    } else if ms < 1000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("{}m {}s", secs / 60, secs % 60)
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn parses_and_matches_five_field_cron_expressions() {
        let every_5 = CronSchedule::parse("*/5 * * * *").unwrap();
        assert!(every_5.matches(Utc.with_ymd_and_hms(2026, 12, 29, 10, 0, 0).unwrap()));
        assert!(every_5.matches(Utc.with_ymd_and_hms(2026, 12, 29, 10, 15, 0).unwrap()));
        assert!(!every_5.matches(Utc.with_ymd_and_hms(2026, 12, 29, 10, 17, 0).unwrap()));

        let nightly = CronSchedule::parse("30 2 * * 1-5").unwrap();
        // 2026-12-29 is a Tuesday (weekday = 2)
        assert!(nightly.matches(Utc.with_ymd_and_hms(2026, 12, 29, 2, 30, 0).unwrap()));
        // 2026-12-27 is a Sunday (weekday = 0)
        assert!(!nightly.matches(Utc.with_ymd_and_hms(2026, 12, 27, 2, 30, 0).unwrap()));

        // Weekday 7 is an alias for Sunday (0)
        let sunday = CronSchedule::parse("0 0 * * 7").unwrap();
        assert!(sunday.matches(Utc.with_ymd_and_hms(2026, 12, 27, 0, 0, 0).unwrap()));
        assert!(!sunday.matches(Utc.with_ymd_and_hms(2026, 12, 28, 0, 0, 0).unwrap()));

        // Aliases
        assert_eq!(CronSchedule::parse("@daily").unwrap().raw, "0 0 * * *");
        assert_eq!(CronSchedule::parse("@hourly").unwrap().raw, "0 * * * *");

        // Invalid expressions rejected cleanly
        assert!(CronSchedule::parse("* * *").is_err());
        assert!(CronSchedule::parse("60 * * * *").is_err());
        assert!(CronSchedule::parse("*/0 * * * *").is_err());
        assert!(CronSchedule::parse("0 25 * * *").is_err());
        assert!(CronSchedule::parse("0 0 0 * *").is_err());
    }

    #[test]
    fn validates_internal_and_external_cron_http_targets() {
        assert_eq!(
            normalize_cron_http_url("/internal/tick", true).unwrap(),
            "/internal/tick"
        );
        assert_eq!(normalize_cron_http_url("", true).unwrap(), "/");
        assert!(normalize_cron_http_url("//evil.com/x", true).is_err());
        assert!(normalize_cron_http_url("http://169.254.169.254/", false).is_err());
        assert!(normalize_cron_http_url("http://127.0.0.1:8080/tick", false).is_err());
        assert_eq!(
            normalize_cron_http_url("https://api.example.com/hook", false).unwrap(),
            "https://api.example.com/hook"
        );

        let headers = parse_and_validate_http_headers(
            "Authorization: Bearer secret123\nX-Env: prod\n# comment\n",
        )
        .unwrap();
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].0, "Authorization");
        assert!(parse_and_validate_http_headers("Host: evil.com").is_err());
        assert!(parse_and_validate_http_headers("MalformedHeaderWithoutColon").is_err());
    }
}
