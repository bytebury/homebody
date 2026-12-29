//! Built-in Railway-style Database Viewer & Query Runner for PostgreSQL,
//! SQLite, and Redis services.
//!
//! Runs directly against the service's running Docker container via `docker exec`
//! (zero exposed ports, zero external drivers, and credentials are read from
//! inside the container environment rather than host argv).

use crate::domain::environment::Environment;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::prelude::*;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const QUERY_TIMEOUT: Duration = Duration::from_secs(15);
const DUMP_IMPORT_TIMEOUT: Duration = Duration::from_secs(120);
pub const MAX_IMPORT_BYTES: usize = 100 * 1024 * 1024; // 100 MiB
pub const PAGE_SIZE: usize = 50;
const MAX_DISPLAY_ROWS: usize = 200;

#[derive(Debug, Clone)]
pub struct DatabaseDump {
    pub filename: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportPayloadKind {
    PlainSql,
    GzipSql,
    PostgresCustom,
    SqliteBinary,
}

impl ImportPayloadKind {
    pub fn detect(bytes: &[u8]) -> Self {
        if bytes.starts_with(b"PGDMP") {
            Self::PostgresCustom
        } else if bytes.starts_with(b"SQLite format 3\0") {
            Self::SqliteBinary
        } else if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
            Self::GzipSql
        } else {
            Self::PlainSql
        }
    }
}

fn format_bytes_short(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseKind {
    Postgres,
    Sqlite,
    Redis,
}

impl DatabaseKind {
    pub fn detect(service: &Service) -> Option<Self> {
        let img = service.image.to_ascii_lowercase();
        let slug = service.slug.as_str();
        if img.contains("postgres") || slug.contains("postgres") {
            Some(Self::Postgres)
        } else if img.contains("sqlite") || img.contains("litestream") || slug.contains("sqlite") {
            Some(Self::Sqlite)
        } else if img.contains("redis") || img.contains("valkey") || slug.contains("redis") {
            Some(Self::Redis)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Sqlite => "sqlite",
            Self::Redis => "redis",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Sqlite => "SQLite",
            Self::Redis => "Redis",
        }
    }

    pub fn query_placeholder(self) -> &'static str {
        match self {
            Self::Postgres => "SELECT * FROM your_table LIMIT 50;",
            Self::Sqlite => "SELECT * FROM your_table LIMIT 50;",
            Self::Redis => "KEYS *   (or GET my_key, INFO keyspace, DBSIZE)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TableInfo {
    pub schema: String,
    pub name: String,
    pub row_estimate: Option<i64>,
    pub size_label: String,
    pub kind_badge: String,
}

impl TableInfo {
    pub fn qualified_id(&self) -> String {
        if self.schema.is_empty() || self.schema == "public" || self.schema == "main" {
            self.name.clone()
        } else {
            format!("{}.{}", self.schema, self.name)
        }
    }
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub row_count: usize,
    pub duration_ms: u64,
    pub message: Option<String>,
    pub error: Option<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct DatabaseView {
    pub kind: DatabaseKind,
    pub db_name: String,
    pub connection_internal: String,
    pub tables: Vec<TableInfo>,
    pub selected_table: Option<String>,
    pub page: usize,
    pub has_prev: bool,
    pub has_next: bool,
    pub sql_query: String,
    pub result: Option<QueryResult>,
    pub error: Option<String>,
}

/// Loads the database overview (table list, and optionally a browsed table's rows).
pub async fn inspect_database(
    project: &Project,
    env: &Environment,
    service: &Service,
    selected_table: Option<&str>,
    page: usize,
) -> DatabaseView {
    let kind = DatabaseKind::detect(service).unwrap_or(DatabaseKind::Postgres);
    let db_name = display_db_name(kind, service);
    let connection_internal = connection_hint(kind, service);

    let container = match resolve_running_container(project, env, service).await {
        Ok(c) => c,
        Err(err) => {
            return DatabaseView {
                kind,
                db_name,
                connection_internal,
                tables: Vec::new(),
                selected_table: None,
                page: 0,
                has_prev: false,
                has_next: false,
                sql_query: String::new(),
                result: None,
                error: Some(err.to_string()),
            };
        }
    };

    let (tables, list_err) = match list_tables(kind, &container, service).await {
        Ok(t) => (t, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };

    let clean_table = selected_table
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    let mut sql_query = String::new();
    let mut result = None;
    let mut has_next = false;

    if let Some(ref tbl_id) = clean_table {
        if let Some(info) = tables
            .iter()
            .find(|t| t.qualified_id() == *tbl_id || t.name == *tbl_id)
        {
            match kind {
                DatabaseKind::Postgres => {
                    let offset = page * PAGE_SIZE;
                    let quoted = quote_pg_table(&info.schema, &info.name);
                    let display_sql = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    let exec_sql = format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    );
                    sql_query = display_sql;
                    let mut qr = run_postgres_sql(&container, service, &exec_sql).await;
                    if qr.rows.len() > PAGE_SIZE {
                        qr.rows.truncate(PAGE_SIZE);
                        qr.row_count = qr.rows.len();
                        has_next = true;
                    }
                    result = Some(qr);
                }
                DatabaseKind::Sqlite => {
                    let offset = page * PAGE_SIZE;
                    let quoted = quote_ident(&info.name);
                    let display_sql = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    let exec_sql = format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    );
                    sql_query = display_sql;
                    let mut qr = run_sqlite_sql(&container, service, &exec_sql).await;
                    if qr.rows.len() > PAGE_SIZE {
                        qr.rows.truncate(PAGE_SIZE);
                        qr.row_count = qr.rows.len();
                        has_next = true;
                    }
                    result = Some(qr);
                }
                DatabaseKind::Redis => {
                    sql_query = format!("GET {}", info.name);
                    result =
                        Some(inspect_redis_key(&container, &info.name, &info.kind_badge).await);
                }
            }
        } else {
            result = Some(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                duration_ms: 0,
                message: None,
                error: Some(format!("Table or key '{tbl_id}' was not found.")),
                truncated: false,
            });
        }
    } else if let Some(first) = tables.first() {
        sql_query = match kind {
            DatabaseKind::Postgres | DatabaseKind::Sqlite => {
                format!("SELECT * FROM {}", quote_ident(&first.name))
            }
            DatabaseKind::Redis => format!("GET {}", first.name),
        };
    }

    DatabaseView {
        kind,
        db_name,
        connection_internal,
        tables,
        selected_table: clean_table,
        page,
        has_prev: page > 0,
        has_next,
        sql_query,
        result,
        error: list_err,
    }
}

/// Executes an ad-hoc SQL query (or Redis command) entered by an authorized user
/// and refreshes the table list (so `CREATE TABLE` / `DROP TABLE` shows up immediately).
pub async fn run_query(
    project: &Project,
    env: &Environment,
    service: &Service,
    raw_query: &str,
) -> DatabaseView {
    let kind = DatabaseKind::detect(service).unwrap_or(DatabaseKind::Postgres);
    let db_name = display_db_name(kind, service);
    let connection_internal = connection_hint(kind, service);
    let trimmed = raw_query.trim();

    let container = match resolve_running_container(project, env, service).await {
        Ok(c) => c,
        Err(err) => {
            return DatabaseView {
                kind,
                db_name,
                connection_internal,
                tables: Vec::new(),
                selected_table: None,
                page: 0,
                has_prev: false,
                has_next: false,
                sql_query: trimmed.to_string(),
                result: None,
                error: Some(err.to_string()),
            };
        }
    };

    let result = if trimmed.is_empty() {
        None
    } else {
        Some(match kind {
            DatabaseKind::Postgres => run_postgres_sql(&container, service, trimmed).await,
            DatabaseKind::Sqlite => run_sqlite_sql(&container, service, trimmed).await,
            DatabaseKind::Redis => run_redis_command(&container, trimmed).await,
        })
    };

    let (tables, list_err) = match list_tables(kind, &container, service).await {
        Ok(t) => (t, None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };

    DatabaseView {
        kind,
        db_name,
        connection_internal,
        tables,
        selected_table: None,
        page: 0,
        has_prev: false,
        has_next: false,
        sql_query: trimmed.to_string(),
        result,
        error: list_err,
    }
}

fn display_db_name(kind: DatabaseKind, service: &Service) -> String {
    match kind {
        DatabaseKind::Postgres => service
            .env_vars
            .get("POSTGRES_DB")
            .or_else(|| service.env_vars.get("POSTGRES_USER"))
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "postgres".to_string()),
        DatabaseKind::Sqlite => service
            .env_vars
            .get("SQLITE_DB_PATH")
            .or_else(|| service.env_vars.get("SQLITE_PATH"))
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| "/data/app.db".to_string()),
        DatabaseKind::Redis => "db0".to_string(),
    }
}

fn connection_hint(kind: DatabaseKind, service: &Service) -> String {
    if let Some(url) = service
        .env_vars
        .get("DATABASE_URL")
        .or_else(|| service.env_vars.get("REDIS_URL"))
        .filter(|s| !s.trim().is_empty())
    {
        return url.clone();
    }
    match kind {
        DatabaseKind::Postgres => format!(
            "postgres://{}:5432/{}",
            service.internal_hostname(),
            display_db_name(kind, service)
        ),
        DatabaseKind::Sqlite => format!("sqlite://{}", display_db_name(kind, service)),
        DatabaseKind::Redis => format!("redis://{}:6379", service.internal_hostname()),
    }
}

async fn resolve_running_container(
    project: &Project,
    env: &Environment,
    service: &Service,
) -> Result<String> {
    let mut candidates = Vec::new();
    if !service.runtime_id.trim().is_empty() && !service.runtime_id.starts_with("builtin:") {
        candidates.push(service.runtime_id.trim().to_string());
    }
    let base = format!(
        "hb-{}-{}-{}",
        project.slug.as_str(),
        env.slug.as_str(),
        service.slug.as_str()
    );
    candidates.push(format!("{base}-blue"));
    candidates.push(format!("{base}-green"));
    candidates.push(base);

    for cand in candidates {
        let out = Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", &cand])
            .output()
            .await;
        if let Ok(out) = out
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).trim() == "true"
        {
            return Ok(cand);
        }
    }

    Err(AppError::BadRequest(format!(
        "{} is not currently running — deploy or start it to browse tables and run queries.",
        service.name
    )))
}

async fn list_tables(
    kind: DatabaseKind,
    container: &str,
    service: &Service,
) -> Result<Vec<TableInfo>> {
    match kind {
        DatabaseKind::Postgres => {
            let sql = r#"
SELECT t.table_schema,
       t.table_name,
       COALESCE(s.n_live_tup, 0) AS row_estimate,
       COALESCE(pg_size_pretty(pg_total_relation_size(format('%I.%I', t.table_schema, t.table_name)::regclass)), '') AS total_size
  FROM information_schema.tables t
  LEFT JOIN pg_stat_user_tables s
    ON s.schemaname = t.table_schema AND s.relname = t.table_name
 WHERE t.table_type = 'BASE TABLE'
   AND t.table_schema NOT IN ('pg_catalog', 'information_schema')
 ORDER BY CASE WHEN t.table_schema = 'public' THEN 0 ELSE 1 END,
          t.table_schema,
          t.table_name;
"#;
            let qr = run_postgres_sql(container, service, sql).await;
            if let Some(err) = qr.error {
                return Err(AppError::Internal(err));
            }
            let mut out = Vec::with_capacity(qr.rows.len());
            for row in qr.rows {
                if row.len() >= 4 {
                    out.push(TableInfo {
                        schema: row[0].clone(),
                        name: row[1].clone(),
                        row_estimate: row[2].parse::<i64>().ok(),
                        size_label: row[3].clone(),
                        kind_badge: String::new(),
                    });
                }
            }
            Ok(out)
        }
        DatabaseKind::Sqlite => {
            let sql = "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;";
            let qr = run_sqlite_sql(container, service, sql).await;
            if let Some(err) = qr.error {
                return Err(AppError::Internal(err));
            }
            let mut out = Vec::with_capacity(qr.rows.len());
            for row in qr.rows {
                if let Some(name) = row.first()
                    && !name.is_empty()
                {
                    out.push(TableInfo {
                        schema: "main".to_string(),
                        name: name.clone(),
                        row_estimate: None,
                        size_label: String::new(),
                        kind_badge: String::new(),
                    });
                }
            }
            Ok(out)
        }
        DatabaseKind::Redis => list_redis_keys(container).await,
    }
}

async fn run_postgres_sql(container: &str, service: &Service, sql: &str) -> QueryResult {
    let pg_user = service
        .env_vars
        .get("POSTGRES_USER")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("postgres");
    let pg_db = service
        .env_vars
        .get("POSTGRES_DB")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pg_user);

    let start = Instant::now();
    let spawn_res = Command::new("docker")
        .args([
            "exec",
            "-i",
            container,
            "sh",
            "-c",
            r#"PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -X -v ON_ERROR_STOP=1 --csv -P null=NULL"#,
            "--",
            pg_user,
            pg_db,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            return QueryResult::from_error(format!("Failed to start psql: {e}"), start);
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(sql.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
    }

    let output = match tokio::time::timeout(QUERY_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return QueryResult::from_error(format!("psql execution failed: {e}"), start),
        Err(_) => {
            return QueryResult::from_error(
                "Query timed out after 15 seconds (try adding a LIMIT).".to_string(),
                start,
            );
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: None,
            error: Some(if stderr.is_empty() {
                "Query failed with non-zero exit status.".to_string()
            } else {
                stderr
            }),
            truncated: false,
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_psql_csv_output(&stdout, duration_ms)
}

async fn run_sqlite_sql(container: &str, service: &Service, sql: &str) -> QueryResult {
    let db_path = service
        .env_vars
        .get("SQLITE_DB_PATH")
        .or_else(|| service.env_vars.get("SQLITE_PATH"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
        .unwrap_or("/data/app.db");

    let start = Instant::now();
    let script = r#"
set -e
DB="$1"
if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "sqlite3 CLI is not installed in this container image." >&2
  exit 1
fi
exec sqlite3 -header -csv -nullvalue NULL "$DB"
"#;

    let mut child = match Command::new("docker")
        .args(["exec", "-i", container, "sh", "-c", script, "--", db_path])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return QueryResult::from_error(format!("Failed to start sqlite3: {e}"), start),
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(sql.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
    }

    let output = match tokio::time::timeout(QUERY_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return QueryResult::from_error(format!("sqlite3 failed: {e}"), start),
        Err(_) => {
            return QueryResult::from_error("Query timed out after 15 seconds.".to_string(), start);
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: None,
            error: Some(if stderr.is_empty() {
                "SQLite query failed.".to_string()
            } else {
                stderr
            }),
            truncated: false,
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_psql_csv_output(&stdout, duration_ms)
}

async fn list_redis_keys(container: &str) -> Result<Vec<TableInfo>> {
    let script = r#"
REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning --raw SCAN 0 COUNT 100 | tail -n +2 | head -n 100 | while IFS= read -r k; do
  [ -z "$k" ] && continue
  t=$(REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning --raw TYPE "$k")
  printf '%s\t%s\n' "$k" "$t"
done
"#;
    let out = tokio::time::timeout(
        QUERY_TIMEOUT,
        Command::new("docker")
            .args(["exec", container, "sh", "-c", script])
            .output(),
    )
    .await
    .map_err(|_| AppError::Internal("Timed out listing Redis keys.".into()))?
    .map_err(|e| AppError::Internal(format!("Failed to list Redis keys: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "Redis key scan failed: {}",
            stderr.trim()
        )));
    }

    let mut items = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((key, kind)) = line.split_once('\t') else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        items.push(TableInfo {
            schema: String::new(),
            name: key.to_string(),
            row_estimate: None,
            size_label: String::new(),
            kind_badge: kind.trim().to_string(),
        });
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}

async fn inspect_redis_key(container: &str, key: &str, key_type: &str) -> QueryResult {
    let cmd = match key_type {
        "hash" => format!("HGETALL {}", quote_redis_arg(key)),
        "list" => format!("LRANGE {} 0 49", quote_redis_arg(key)),
        "set" => format!("SMEMBERS {}", quote_redis_arg(key)),
        "zset" => format!("ZRANGE {} 0 49 WITHSCORES", quote_redis_arg(key)),
        _ => format!("GET {}", quote_redis_arg(key)),
    };
    run_redis_command(container, &cmd).await
}

async fn run_redis_command(container: &str, command_line: &str) -> QueryResult {
    let start = Instant::now();
    let mut child = match Command::new("docker")
        .args([
            "exec",
            "-i",
            container,
            "sh",
            "-c",
            r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return QueryResult::from_error(format!("Failed to start redis-cli: {e}"), start),
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(command_line.as_bytes()).await;
        let _ = stdin.write_all(b"\n").await;
    }

    let output = match tokio::time::timeout(QUERY_TIMEOUT, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return QueryResult::from_error(format!("redis-cli failed: {e}"), start),
        Err(_) => {
            return QueryResult::from_error(
                "Redis command timed out after 15 seconds.".to_string(),
                start,
            );
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: None,
            error: Some(if stderr.is_empty() {
                "Redis command failed.".to_string()
            } else {
                stderr
            }),
            truncated: false,
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<Vec<String>> = stdout
        .lines()
        .take(MAX_DISPLAY_ROWS)
        .map(|l| vec![l.to_string()])
        .collect();
    let row_count = lines.len();
    QueryResult {
        columns: vec!["value".to_string()],
        rows: lines,
        row_count,
        duration_ms,
        message: if row_count == 0 {
            Some("OK (empty response)".to_string())
        } else {
            None
        },
        error: None,
        truncated: stdout.lines().count() > MAX_DISPLAY_ROWS,
    }
}

impl QueryResult {
    fn from_error(err: String, start: Instant) -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            message: None,
            error: Some(err),
            truncated: false,
        }
    }
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn quote_pg_table(schema: &str, table: &str) -> String {
    if schema.is_empty() || schema == "public" {
        quote_ident(table)
    } else {
        format!("{}.{}", quote_ident(schema), quote_ident(table))
    }
}

fn quote_redis_arg(arg: &str) -> String {
    format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Parses RFC-4180 CSV output returned by `psql --csv` or `sqlite3 -header -csv`,
/// gracefully handling DDL/DML status lines (`CREATE TABLE`, `INSERT 0 1`, etc.).
fn parse_psql_csv_output(raw: &str, duration_ms: u64) -> QueryResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: Some("Query executed successfully (0 rows returned).".to_string()),
            error: None,
            truncated: false,
        };
    }

    let records = parse_csv_records(raw);
    if records.is_empty() {
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: Some(trimmed.to_string()),
            error: None,
            truncated: false,
        };
    }

    // Non-SELECT command tags from psql (e.g. "CREATE TABLE", "INSERT 0 1", "DELETE 2")
    if records.len() == 1 && records[0].len() == 1 && is_sql_command_tag(records[0][0].trim()) {
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: Some(records[0][0].trim().to_string()),
            error: None,
            truncated: false,
        };
    }

    let columns = records[0].clone();
    let total_data_rows = records.len().saturating_sub(1);
    let truncated = total_data_rows > MAX_DISPLAY_ROWS;
    let rows: Vec<Vec<String>> = records
        .into_iter()
        .skip(1)
        .take(MAX_DISPLAY_ROWS)
        .map(|mut r| {
            r.resize(columns.len(), String::new());
            r
        })
        .collect();
    let row_count = rows.len();

    QueryResult {
        columns,
        rows,
        row_count,
        duration_ms,
        message: if row_count == 0 {
            Some("0 rows returned.".to_string())
        } else {
            None
        },
        error: None,
        truncated,
    }
}

fn is_sql_command_tag(line: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "CREATE ", "ALTER ", "DROP ", "INSERT ", "UPDATE ", "DELETE ", "TRUNCATE", "GRANT",
        "REVOKE", "VACUUM", "ANALYZE", "SET", "BEGIN", "COMMIT", "ROLLBACK",
    ];
    PREFIXES.iter().any(|p| line.starts_with(p))
}

fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' if field.is_empty() => in_quotes = true,
                ',' => {
                    row.push(std::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                _ => field.push(c),
            }
        }
    }

    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].is_empty()) {
            records.push(row);
        }
    }

    records
}

/// Exports a portable SQL dump (plain `.sql` or compressed `.sql.gz`) from a
/// running PostgreSQL or SQLite container via `docker exec`.
pub async fn dump_database(
    project: &Project,
    env: &Environment,
    service: &Service,
    gzip: bool,
) -> Result<DatabaseDump> {
    let kind = DatabaseKind::detect(service).ok_or_else(|| {
        AppError::BadRequest("This service is not a supported database.".to_string())
    })?;
    if kind == DatabaseKind::Redis {
        return Err(AppError::BadRequest(
            "SQL dumps are available for PostgreSQL and SQLite databases.".to_string(),
        ));
    }

    let container = resolve_running_container(project, env, service).await?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let ext = if gzip { "sql.gz" } else { "sql" };
    let filename = format!("{}-{}-{stamp}.{ext}", project.slug, service.slug);
    let content_type = if gzip {
        "application/gzip"
    } else {
        "application/sql; charset=utf-8"
    };

    let output = match kind {
        DatabaseKind::Postgres => {
            let pg_user = service
                .env_vars
                .get("POSTGRES_USER")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("postgres");
            let pg_db = service
                .env_vars
                .get("POSTGRES_DB")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(pg_user);
            let script = if gzip {
                r#"set -eu
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" pg_dump -h 127.0.0.1 -U "$1" -d "$2" --no-owner --no-privileges --clean --if-exists | gzip -c"#
            } else {
                r#"set -eu
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec pg_dump -h 127.0.0.1 -U "$1" -d "$2" --no-owner --no-privileges --clean --if-exists"#
            };
            tokio::time::timeout(
                DUMP_IMPORT_TIMEOUT,
                Command::new("docker")
                    .args(["exec", &container, "sh", "-c", script, "--", pg_user, pg_db])
                    .output(),
            )
            .await
            .map_err(|_| AppError::Internal("Database dump timed out after 2 minutes.".into()))?
            .map_err(|e| AppError::Internal(format!("Failed to run pg_dump: {e}")))?
        }
        DatabaseKind::Sqlite => {
            let db_path = service
                .env_vars
                .get("SQLITE_DB_PATH")
                .or_else(|| service.env_vars.get("SQLITE_PATH"))
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                .unwrap_or("/data/app.db");
            let script = if gzip {
                r#"set -eu
sqlite3 "$1" .dump | gzip -c"#
            } else {
                r#"set -eu
exec sqlite3 "$1" .dump"#
            };
            tokio::time::timeout(
                DUMP_IMPORT_TIMEOUT,
                Command::new("docker")
                    .args(["exec", &container, "sh", "-c", script, "--", db_path])
                    .output(),
            )
            .await
            .map_err(|_| AppError::Internal("SQLite dump timed out after 2 minutes.".into()))?
            .map_err(|e| AppError::Internal(format!("Failed to run sqlite3 .dump: {e}")))?
        }
        DatabaseKind::Redis => unreachable!(),
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(AppError::Internal(if stderr.is_empty() {
            "Database dump failed with non-zero exit status.".to_string()
        } else {
            format!("Database dump failed: {stderr}")
        }));
    }

    Ok(DatabaseDump {
        filename,
        content_type,
        bytes: output.stdout,
    })
}

/// Imports a `.sql`, `.sql.gz`, or PostgreSQL custom-format (`.dump`) file
/// directly into a running PostgreSQL or SQLite container and returns the
/// refreshed `DatabaseView` with a status banner.
pub async fn import_database(
    project: &Project,
    env: &Environment,
    service: &Service,
    payload: &[u8],
    source_label: &str,
    reset_schema: bool,
) -> DatabaseView {
    let kind = DatabaseKind::detect(service).unwrap_or(DatabaseKind::Postgres);
    let db_name = display_db_name(kind, service);
    let connection_internal = connection_hint(kind, service);

    let mut view = DatabaseView {
        kind,
        db_name,
        connection_internal,
        tables: Vec::new(),
        selected_table: None,
        page: 0,
        has_prev: false,
        has_next: false,
        sql_query: String::new(),
        result: None,
        error: None,
    };

    if kind == DatabaseKind::Redis {
        view.result = Some(QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms: 0,
            message: None,
            error: Some("SQL import is available for PostgreSQL and SQLite databases.".to_string()),
            truncated: false,
        });
        return view;
    }

    if payload.is_empty() {
        view.result = Some(QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms: 0,
            message: None,
            error: Some("Choose a .sql, .sql.gz, or .dump file to import.".to_string()),
            truncated: false,
        });
        return view;
    }

    if payload.len() > MAX_IMPORT_BYTES {
        view.result = Some(QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms: 0,
            message: None,
            error: Some(format!(
                "Dump exceeds the {} upload limit.",
                format_bytes_short(MAX_IMPORT_BYTES)
            )),
            truncated: false,
        });
        return view;
    }

    let container = match resolve_running_container(project, env, service).await {
        Ok(c) => c,
        Err(err) => {
            view.error = Some(err.to_string());
            return view;
        }
    };

    let payload_kind = ImportPayloadKind::detect(payload);
    let start = Instant::now();

    let exec_result: std::result::Result<std::process::Output, String> = match kind {
        DatabaseKind::Postgres => {
            if payload_kind == ImportPayloadKind::SqliteBinary {
                Err("SQLite binary (.db) snapshots cannot be imported into PostgreSQL. Export as plain .sql instead.".to_string())
            } else {
                let pg_user = service
                    .env_vars
                    .get("POSTGRES_USER")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("postgres");
                let pg_db = service
                    .env_vars
                    .get("POSTGRES_DB")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(pg_user);

                let reset_cmd = if reset_schema {
                    "PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" psql -h 127.0.0.1 -U \"$1\" -d \"$2\" -X -v ON_ERROR_STOP=1 -c 'DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;'\n"
                } else {
                    ""
                };
                let import_cmd = match payload_kind {
                    ImportPayloadKind::PostgresCustom => {
                        if reset_schema {
                            "PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" exec pg_restore -h 127.0.0.1 -U \"$1\" -d \"$2\" --no-owner --no-privileges"
                        } else {
                            "PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" exec pg_restore -h 127.0.0.1 -U \"$1\" -d \"$2\" --no-owner --no-privileges --clean --if-exists"
                        }
                    }
                    ImportPayloadKind::GzipSql => {
                        "gzip -dc | PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" psql -h 127.0.0.1 -U \"$1\" -d \"$2\" -X -v ON_ERROR_STOP=1"
                    }
                    ImportPayloadKind::PlainSql => {
                        "PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" exec psql -h 127.0.0.1 -U \"$1\" -d \"$2\" -X -v ON_ERROR_STOP=1"
                    }
                    ImportPayloadKind::SqliteBinary => unreachable!(),
                };
                let script = format!("set -eu\n{reset_cmd}{import_cmd}");
                run_docker_stdin_bytes(
                    &[
                        "exec", "-i", &container, "sh", "-c", &script, "--", pg_user, pg_db,
                    ],
                    payload,
                )
                .await
            }
        }
        DatabaseKind::Sqlite => {
            if payload_kind == ImportPayloadKind::PostgresCustom {
                Err("PostgreSQL binary (.dump) archives cannot be imported into SQLite. Export as plain .sql instead.".to_string())
            } else {
                let db_path = service
                    .env_vars
                    .get("SQLITE_DB_PATH")
                    .or_else(|| service.env_vars.get("SQLITE_PATH"))
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                    .unwrap_or("/data/app.db");
                let script = if payload_kind == ImportPayloadKind::SqliteBinary {
                    // Atomic replacement for SQLite binary backup files (.db)
                    "set -eu\nDB=\"$1\"\nTMP=\"${DB}.hb-import\"\ncat > \"$TMP\"\nrm -f \"${DB}-wal\" \"${DB}-shm\"\nmv \"$TMP\" \"$DB\"".to_string()
                } else {
                    let reset_cmd = if reset_schema {
                        "rm -f \"$1\" \"$1-wal\" \"$1-shm\"\n"
                    } else {
                        ""
                    };
                    let import_cmd = match payload_kind {
                        ImportPayloadKind::GzipSql => "gzip -dc | sqlite3 \"$1\"",
                        _ => "exec sqlite3 \"$1\"",
                    };
                    format!("set -eu\n{reset_cmd}{import_cmd}")
                };
                run_docker_stdin_bytes(
                    &["exec", "-i", &container, "sh", "-c", &script, "--", db_path],
                    payload,
                )
                .await
            }
        }
        DatabaseKind::Redis => unreachable!(),
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if let Ok(tables) = list_tables(kind, &container, service).await {
        view.tables = tables;
    }

    match exec_result {
        Ok(out) if out.status.success() => {
            let label = if source_label.trim().is_empty() {
                "dump.sql"
            } else {
                source_label.trim()
            };
            let table_word = if view.tables.len() == 1 {
                "table"
            } else {
                "tables"
            };
            view.result = Some(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                duration_ms,
                message: Some(format!(
                    "Imported {label} ({}) into {} ({} {table_word} now present).",
                    format_bytes_short(payload.len()),
                    view.db_name,
                    view.tables.len()
                )),
                error: None,
                truncated: false,
            });
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                "Import exited with non-zero status.".to_string()
            };
            view.result = Some(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                duration_ms,
                message: None,
                error: Some(detail),
                truncated: false,
            });
        }
        Err(err) => {
            view.result = Some(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                duration_ms,
                message: None,
                error: Some(err),
                truncated: false,
            });
        }
    }

    view
}

async fn run_docker_stdin_bytes(
    args: &[&str],
    payload: &[u8],
) -> std::result::Result<std::process::Output, String> {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to start docker exec: {e}"))?;

    let stdin = child.stdin.take();
    let write_fut = async {
        if let Some(mut stdin) = stdin {
            let _ = stdin.write_all(payload).await;
            let _ = stdin.shutdown().await;
        }
    };

    // Write stdin concurrently while draining stdout/stderr so large SQL dumps
    // cannot deadlock on a full pipe buffer.
    let (_, wait_res) = tokio::time::timeout(DUMP_IMPORT_TIMEOUT, async {
        tokio::join!(write_fut, child.wait_with_output())
    })
    .await
    .map_err(|_| "Import timed out after 2 minutes.".to_string())?;

    wait_res.map_err(|e| format!("Import failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sql_gzip_and_pg_custom_dump_formats() {
        assert_eq!(
            ImportPayloadKind::detect(b"-- PostgreSQL database dump\nCREATE TABLE x();"),
            ImportPayloadKind::PlainSql
        );
        assert_eq!(
            ImportPayloadKind::detect(&[0x1f, 0x8b, 0x08, 0x00]),
            ImportPayloadKind::GzipSql
        );
        assert_eq!(
            ImportPayloadKind::detect(b"PGDMP\x01\x0f\x00"),
            ImportPayloadKind::PostgresCustom
        );
        assert_eq!(
            ImportPayloadKind::detect(b"SQLite format 3\0extra"),
            ImportPayloadKind::SqliteBinary
        );
        assert_eq!(format_bytes_short(512), "512 B");
        assert_eq!(format_bytes_short(2048), "2.0 KB");
        assert_eq!(format_bytes_short(3 * 1024 * 1024), "3.0 MB");
    }

    #[test]
    fn parses_psql_csv_with_quotes_commas_and_newlines() {
        let csv = "id,name,bio\n1,Alice,\"Hello, \"\"World\"\"\"\n2,Bob,\"Line 1\nLine 2\"\n";
        let qr = parse_psql_csv_output(csv, 7);
        assert_eq!(qr.columns, vec!["id", "name", "bio"]);
        assert_eq!(qr.row_count, 2);
        assert_eq!(qr.rows[0], vec!["1", "Alice", "Hello, \"World\""]);
        assert_eq!(qr.rows[1], vec!["2", "Bob", "Line 1\nLine 2"]);
        assert!(qr.error.is_none());
    }

    #[test]
    fn recognizes_ddl_and_dml_command_tags() {
        let qr = parse_psql_csv_output("CREATE TABLE\n", 3);
        assert!(qr.columns.is_empty());
        assert_eq!(qr.message.as_deref(), Some("CREATE TABLE"));
    }

    #[test]
    fn safely_quotes_pg_identifiers() {
        assert_eq!(quote_pg_table("public", "users"), "\"users\"");
        assert_eq!(
            quote_pg_table("analytics", "weird\"name"),
            "\"analytics\".\"weird\"\"name\""
        );
    }
}
