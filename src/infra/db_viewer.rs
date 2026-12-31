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

pub struct StreamingDatabaseDump {
    pub filename: String,
    pub content_type: &'static str,
    pub body: axum::body::Body,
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
        let use_slug = service.source_kind
            != crate::domain::value_objects::orchestrator::ServiceSourceKind::Git;
        let slug = service.slug.as_str();
        if img.contains("postgres") || (use_slug && slug.contains("postgres")) {
            Some(Self::Postgres)
        } else if img.contains("sqlite")
            || img.contains("litestream")
            || (use_slug && slug.contains("sqlite"))
        {
            Some(Self::Sqlite)
        } else if img.contains("redis")
            || img.contains("valkey")
            || (use_slug && slug.contains("redis"))
        {
            Some(Self::Redis)
        } else {
            None
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Some(Self::Postgres),
            "sqlite" => Some(Self::Sqlite),
            "redis" | "valkey" => Some(Self::Redis),
            _ => None,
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

    pub fn encoded_qualified_id(&self) -> String {
        let id = self.qualified_id();
        url::form_urlencoded::byte_serialize(id.as_bytes()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

impl DatabaseView {
    pub fn encoded_selected_table(&self) -> Option<String> {
        self.selected_table
            .as_deref()
            .map(|tbl| url::form_urlencoded::byte_serialize(tbl.as_bytes()).collect())
    }
}

/// Loads the database overview on either local Docker (self-hosted) or a
/// paired Fleet node (Cloud Compute / remote Fleet target).
pub async fn inspect_database_for_service(
    db: &sqlx::PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    selected_table: Option<&str>,
    page: usize,
) -> DatabaseView {
    let use_remote_fleet = if crate::infra::capabilities::current().local_docker_workloads_enabled()
    {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        true
    };
    if !use_remote_fleet {
        return inspect_database(project, env, service, selected_table, page).await;
    }

    let kind = DatabaseKind::detect(service).unwrap_or(DatabaseKind::Postgres);
    let db_name = display_db_name(kind, service);
    let connection_internal = connection_hint(kind, service);

    let (tables, list_err) = match list_tables_remote(db, project, env, service, kind).await {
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
            let exec_sql = match kind {
                DatabaseKind::Postgres => {
                    let offset = page.min(100_000).saturating_mul(PAGE_SIZE);
                    let quoted = quote_pg_table(&info.schema, &info.name);
                    sql_query = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    )
                }
                DatabaseKind::Sqlite => {
                    let offset = page.min(100_000).saturating_mul(PAGE_SIZE);
                    let quoted = quote_ident(&info.name);
                    sql_query = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    )
                }
                DatabaseKind::Redis => {
                    sql_query = format!("GET {}", info.name);
                    sql_query.clone()
                }
            };
            match crate::infra::fleet::run_remote_db_query(
                db, project, env, service, kind, &exec_sql, true,
            )
            .await
            {
                Ok(mut qr) => {
                    if kind != DatabaseKind::Redis && qr.rows.len() > PAGE_SIZE {
                        qr.rows.truncate(PAGE_SIZE);
                        qr.row_count = qr.rows.len();
                        has_next = true;
                    }
                    result = Some(qr);
                }
                Err(err) => {
                    result = Some(QueryResult::from_error(err.to_string(), Instant::now()));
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
            DatabaseKind::Postgres => {
                format!(
                    "SELECT * FROM {}",
                    quote_pg_table(&first.schema, &first.name)
                )
            }
            DatabaseKind::Sqlite => {
                format!("SELECT * FROM {}", quote_ident(&first.name))
            }
            DatabaseKind::Redis => format!("GET {}", quote_redis_arg(&first.name)),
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

async fn list_tables_remote(
    db: &sqlx::PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    kind: DatabaseKind,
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
            let qr = crate::infra::fleet::run_remote_db_query(
                db, project, env, service, kind, sql, true,
            )
            .await?;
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
            let qr = crate::infra::fleet::run_remote_db_query(
                db, project, env, service, kind, sql, true,
            )
            .await?;
            if let Some(err) = qr.error {
                return Err(AppError::Internal(err));
            }
            Ok(qr
                .rows
                .into_iter()
                .filter_map(|row| row.into_iter().next())
                .filter(|name| !name.is_empty())
                .map(|name| TableInfo {
                    schema: "main".to_string(),
                    name,
                    row_estimate: None,
                    size_label: String::new(),
                    kind_badge: String::new(),
                })
                .collect())
        }
        DatabaseKind::Redis => {
            let qr = crate::infra::fleet::run_remote_db_query(
                db,
                project,
                env,
                service,
                kind,
                "SCAN 0 COUNT 100",
                true,
            )
            .await?;
            if let Some(err) = qr.error {
                return Err(AppError::Internal(err));
            }
            // SCAN output puts cursor on first line followed by key names.
            Ok(qr
                .rows
                .into_iter()
                .skip(1)
                .filter_map(|row| row.into_iter().next())
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .map(|name| TableInfo {
                    schema: String::new(),
                    name,
                    row_estimate: None,
                    size_label: String::new(),
                    kind_badge: "key".to_string(),
                })
                .collect())
        }
    }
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
                    let offset = page.min(100_000).saturating_mul(PAGE_SIZE);
                    let quoted = quote_pg_table(&info.schema, &info.name);
                    let display_sql = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    let exec_sql = format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    );
                    sql_query = display_sql;
                    let mut qr = run_postgres_sql(&container, service, &exec_sql, true).await;
                    if qr.rows.len() > PAGE_SIZE {
                        qr.rows.truncate(PAGE_SIZE);
                        qr.row_count = qr.rows.len();
                        has_next = true;
                    }
                    result = Some(qr);
                }
                DatabaseKind::Sqlite => {
                    let offset = page.min(100_000).saturating_mul(PAGE_SIZE);
                    let quoted = quote_ident(&info.name);
                    let display_sql = format!("SELECT * FROM {quoted} LIMIT {PAGE_SIZE}");
                    let exec_sql = format!(
                        "SELECT * FROM {quoted} LIMIT {} OFFSET {offset};",
                        PAGE_SIZE + 1
                    );
                    sql_query = display_sql;
                    let mut qr = run_sqlite_sql(&container, service, &exec_sql, true).await;
                    if qr.rows.len() > PAGE_SIZE {
                        qr.rows.truncate(PAGE_SIZE);
                        qr.row_count = qr.rows.len();
                        has_next = true;
                    }
                    result = Some(qr);
                }
                DatabaseKind::Redis => {
                    sql_query = format!("GET {}", quote_redis_arg(&info.name));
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
            DatabaseKind::Postgres => {
                format!(
                    "SELECT * FROM {}",
                    quote_pg_table(&first.schema, &first.name)
                )
            }
            DatabaseKind::Sqlite => {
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

/// Strict read-only query validator for read-only PATs and read-only team
/// members. Blocks psql `\` meta-commands, SQLite `.` dot-commands, mutating
/// PRAGMAs, side-effecting PG system functions, multi-statement SQL, and
/// multi-line Redis command smuggling.
pub fn is_safe_read_only_query(kind: DatabaseKind, query: &str) -> bool {
    let trimmed = query.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    match kind {
        DatabaseKind::Redis => {
            if trimmed.contains('\n') || trimmed.contains('\r') {
                return false;
            }
            let Ok(tokens) = tokenize_redis_command(trimmed) else {
                return false;
            };
            let Some(cmd) = tokens.first() else {
                return false;
            };
            matches!(
                cmd.to_ascii_uppercase().as_str(),
                "GET"
                    | "MGET"
                    | "HGET"
                    | "HGETALL"
                    | "HKEYS"
                    | "HLEN"
                    | "LRANGE"
                    | "LLEN"
                    | "SMEMBERS"
                    | "SCARD"
                    | "ZRANGE"
                    | "ZCARD"
                    | "KEYS"
                    | "SCAN"
                    | "TYPE"
                    | "TTL"
                    | "PTTL"
                    | "DBSIZE"
                    | "INFO"
                    | "EXISTS"
                    | "PING"
            )
        }
        DatabaseKind::Postgres => {
            // Never allow psql backslash meta-commands (\!, \g |, \copy, etc.).
            if trimmed.contains('\\') {
                return false;
            }
            let without_trailing_semi = trimmed.trim_end_matches(';').trim();
            if without_trailing_semi.contains(';') {
                return false;
            }
            let Some(stripped) = strip_sql_comments(without_trailing_semi) else {
                return false;
            };
            let upper = stripped.to_ascii_uppercase();
            let first = upper.split_whitespace().next().unwrap_or("");
            if !matches!(first, "SELECT" | "SHOW" | "EXPLAIN" | "WITH" | "VALUES") {
                return false;
            }
            let forbidden = [
                "INSERT",
                "UPDATE",
                "DELETE",
                "DROP",
                "ALTER",
                "TRUNCATE",
                "CREATE",
                "GRANT",
                "REVOKE",
                "COPY",
                "MERGE",
                "VACUUM",
                "REINDEX",
                "CALL",
                "DO",
                "SET",
                "RESET",
                "LOCK",
                "DISCARD",
                "LISTEN",
                "NOTIFY",
                "INTO",
                "SETVAL",
                "PG_READ_FILE",
                "PG_READ_BINARY_FILE",
                "PG_LS_DIR",
                "PG_STAT_FILE",
                "PG_TERMINATE_BACKEND",
                "PG_CANCEL_BACKEND",
                "PG_RELOAD_CONF",
                "PG_ROTATE_LOGFILE",
                "PG_SWITCH_WAL",
                "PG_CREATE_RESTORE_POINT",
                "PG_PROMOTE",
                "PG_LOG_BACKEND_MEMORY_CONTEXTS",
                "LO_IMPORT",
                "LO_EXPORT",
                "LO_UNLINK",
                "LO_PUT",
                "LO_GET",
                "SET_CONFIG",
                "QUERY_TO_XML",
                "DBLINK",
                "DBLINK_EXEC",
            ];
            let tokens: Vec<&str> = upper
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| !t.is_empty())
                .collect();
            for token in &tokens {
                if forbidden.contains(token)
                    || token.starts_with("PG_ADVISORY_")
                    || token.starts_with("PG_TRY_ADVISORY_")
                    || *token == "PG_SLEEP"
                    || token.starts_with("PG_SLEEP_")
                {
                    return false;
                }
            }
            // Block row-locking clauses without false-positives on columns named `share`.
            if tokens.windows(2).any(|w| w == ["FOR", "SHARE"])
                || tokens.windows(3).any(|w| w == ["FOR", "KEY", "SHARE"])
            {
                return false;
            }
            true
        }
        DatabaseKind::Sqlite => {
            // Reject any SQLite CLI dot-command on any line (.shell, .system, .output, etc.).
            if trimmed.lines().any(|l| l.trim_start().starts_with('.')) {
                return false;
            }
            let without_trailing_semi = trimmed.trim_end_matches(';').trim();
            if without_trailing_semi.contains(';') {
                return false;
            }
            let upper = without_trailing_semi.to_ascii_uppercase();
            let first = upper.split_whitespace().next().unwrap_or("");
            if first == "PRAGMA" {
                // Only allow read-only PRAGMA inspections (no `=` assignment).
                if upper.contains('=') {
                    return false;
                }
            } else if !matches!(first, "SELECT" | "EXPLAIN" | "WITH" | "VALUES") {
                return false;
            }
            let forbidden = [
                "INSERT",
                "UPDATE",
                "DELETE",
                "DROP",
                "ALTER",
                "CREATE",
                "REPLACE",
                "ATTACH",
                "DETACH",
                "VACUUM",
                "REINDEX",
                "LOAD_EXTENSION",
                "READFILE",
                "WRITEFILE",
                "EDIT",
                "FSDIR",
                "LSDIR",
                "FTS3_TOKENIZER",
            ];
            for token in upper.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if forbidden.contains(&token) {
                    return false;
                }
            }
            true
        }
    }
}

/// Strips SQL `--` line comments and nested `/* ... */` block comments outside
/// quoted literals/identifiers, replacing each with a space so adjacent tokens
/// never merge. Returns `None` on unterminated comments or quotes (fail-closed).
fn strip_sql_comments(sql: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut block_depth: usize = 0;

    while i < len {
        if block_depth > 0 {
            if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < len && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                if block_depth == 0 {
                    out.push(' ');
                }
            } else {
                i += 1;
            }
            continue;
        }

        if in_single {
            let ch = sql[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\'' {
                if i < len && bytes[i] == b'\'' {
                    out.push('\'');
                    i += 1;
                } else {
                    in_single = false;
                }
            }
            continue;
        }

        if in_double {
            let ch = sql[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            if ch == '"' {
                if i < len && bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                } else {
                    in_double = false;
                }
            }
            continue;
        }

        if i + 1 < len && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }

        if i + 1 < len && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }

        let ch = sql[i..].chars().next()?;
        if ch == '\'' {
            in_single = true;
        } else if ch == '"' {
            in_double = true;
        }
        out.push(ch);
        i += ch.len_utf8();
    }

    if block_depth > 0 || in_single || in_double {
        return None;
    }
    Some(out)
}

fn tokenize_redis_command(line: &str) -> std::result::Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut saw_token = false;

    for ch in line.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            saw_token = true;
            continue;
        }
        match ch {
            '\\' if in_double => escape = true,
            '\'' if !in_double => {
                in_single = !in_single;
                saw_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                saw_token = true;
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if saw_token {
                    args.push(std::mem::take(&mut cur));
                    saw_token = false;
                }
            }
            c => {
                cur.push(c);
                saw_token = true;
            }
        }
    }
    if in_single || in_double || escape {
        return Err("Unterminated quote or escape in Redis command.".to_string());
    }
    if saw_token {
        args.push(cur);
    }
    Ok(args)
}

/// Executes a database query directly inside a known local Docker container
/// (used by both local self-hosted DB Viewer/MCP and remote Fleet `node-agent`
/// workers executing encrypted `db_query` jobs).
pub async fn execute_query_on_local_container(
    kind: DatabaseKind,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    raw_query: &str,
    read_only: bool,
) -> QueryResult {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return QueryResult::from_error("Query cannot be empty.".to_string(), Instant::now());
    }
    if read_only && !is_safe_read_only_query(kind, trimmed) {
        return QueryResult::from_error(
            "Query blocked by read-only database guard.".to_string(),
            Instant::now(),
        );
    }
    match kind {
        DatabaseKind::Postgres => {
            run_postgres_sql_env(container, env_vars, trimmed, read_only).await
        }
        DatabaseKind::Sqlite => run_sqlite_sql_env(container, env_vars, trimmed, read_only).await,
        DatabaseKind::Redis => run_redis_command(container, trimmed, read_only).await,
    }
}

/// Executes an ad-hoc SQL query or Redis command for a service, automatically
/// routing to the local Docker host in self-hosted mode or dispatching an
/// encrypted zero-port Fleet query job in Cloud Compute / Fleet mode.
pub async fn run_query_for_service(
    db: &sqlx::PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    raw_query: &str,
    read_only: bool,
    refresh_tables: bool,
) -> DatabaseView {
    let use_remote_fleet = if crate::infra::capabilities::current().local_docker_workloads_enabled()
    {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        true
    };
    if !use_remote_fleet {
        return run_query_with_options(project, env, service, raw_query, read_only, refresh_tables)
            .await;
    }

    let kind = DatabaseKind::detect(service).unwrap_or(DatabaseKind::Postgres);
    let db_name = display_db_name(kind, service);
    let connection_internal = connection_hint(kind, service);
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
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
            error: None,
        };
    }
    if read_only && !is_safe_read_only_query(kind, trimmed) {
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
            result: Some(QueryResult::from_error(
                "Query blocked by read-only database guard.".to_string(),
                Instant::now(),
            )),
            error: None,
        };
    }

    match crate::infra::fleet::run_remote_db_query(
        db, project, env, service, kind, trimmed, read_only,
    )
    .await
    {
        Ok(result) => {
            let tables = if refresh_tables {
                list_tables_remote(db, project, env, service, kind)
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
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
                result: Some(result),
                error: None,
            }
        }
        Err(err) => DatabaseView {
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
        },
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
    run_query_with_options(project, env, service, raw_query, false, true).await
}

/// Executes a query with optional engine-level read-only enforcement
/// (`PGOPTIONS="-c default_transaction_read_only=on"` + `-c`, `sqlite3 -readonly`,
/// and single-command tokenized `redis-cli` argv). Skips refreshing the table
/// catalog when `refresh_tables` is `false` (e.g. MCP callers that don't display
/// the sidebar table list).
pub async fn run_query_with_mode(
    project: &Project,
    env: &Environment,
    service: &Service,
    raw_query: &str,
    read_only: bool,
) -> DatabaseView {
    run_query_with_options(project, env, service, raw_query, read_only, false).await
}

async fn run_query_with_options(
    project: &Project,
    env: &Environment,
    service: &Service,
    raw_query: &str,
    read_only: bool,
    refresh_tables: bool,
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
    } else if read_only && !is_safe_read_only_query(kind, trimmed) {
        Some(QueryResult::from_error(
            "Query blocked by read-only database guard.".to_string(),
            Instant::now(),
        ))
    } else {
        Some(match kind {
            DatabaseKind::Postgres => {
                run_postgres_sql(&container, service, trimmed, read_only).await
            }
            DatabaseKind::Sqlite => run_sqlite_sql(&container, service, trimmed, read_only).await,
            DatabaseKind::Redis => run_redis_command(&container, trimmed, read_only).await,
        })
    };

    let (tables, list_err) = if refresh_tables {
        match list_tables(kind, &container, service).await {
            Ok(t) => (t, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        }
    } else {
        (Vec::new(), None)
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
    if !crate::infra::capabilities::current().local_docker_workloads_enabled() {
        return Err(AppError::Forbidden(
            "In-browser dump and import are not available for this hosted database yet.".into(),
        ));
    }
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
        "{} is not currently running: deploy or start it to browse tables and run queries.",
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
            let qr = run_postgres_sql(container, service, sql, true).await;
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
            let qr = run_sqlite_sql(container, service, sql, true).await;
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

async fn run_postgres_sql(
    container: &str,
    service: &Service,
    sql: &str,
    read_only: bool,
) -> QueryResult {
    run_postgres_sql_env(container, &service.env_vars, sql, read_only).await
}

fn validate_docker_container(container: &str) -> std::result::Result<(), &'static str> {
    if container.is_empty()
        || container.len() > 128
        || !container.as_bytes()[0].is_ascii_alphanumeric()
        || !container
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err("Invalid container identifier.");
    }
    Ok(())
}

fn validate_db_cli_arg(value: &str, label: &str) -> std::result::Result<(), String> {
    if value.is_empty()
        || value.len() > 128
        || value.starts_with('-')
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
    {
        return Err(format!("Invalid {label} value."));
    }
    Ok(())
}

fn validate_sqlite_db_path(path: &str) -> std::result::Result<(), &'static str> {
    if !path.starts_with('/')
        || path.len() > 512
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err("Invalid SQLite database path.");
    }
    Ok(())
}

const MAX_QUERY_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_QUERY_STDERR_BYTES: usize = 64 * 1024;

struct BoundedQueryOutput {
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

async fn run_bounded_docker_query(
    mut cmd: Command,
    sql: &str,
    tool_label: &str,
    timeout_msg: &str,
) -> std::result::Result<BoundedQueryOutput, String> {
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start {tool_label}: {e}"))?;
    let mut stdin = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let exec_res = tokio::time::timeout(QUERY_TIMEOUT, async {
        let write_fut = async {
            if let Some(mut s) = stdin.take() {
                let _ = s.write_all(sql.as_bytes()).await;
                let _ = s.shutdown().await;
            }
        };
        let read_out_fut = async {
            use tokio::io::AsyncReadExt;
            let mut buf = Vec::new();
            let mut truncated = false;
            if let Some(out) = stdout_pipe {
                let mut limited = out.take((MAX_QUERY_STDOUT_BYTES + 1) as u64);
                let _ = limited.read_to_end(&mut buf).await;
                if buf.len() > MAX_QUERY_STDOUT_BYTES {
                    buf.truncate(MAX_QUERY_STDOUT_BYTES);
                    truncated = true;
                }
            }
            (buf, truncated)
        };
        let read_err_fut = async {
            use tokio::io::AsyncReadExt;
            let mut buf = Vec::new();
            if let Some(err) = stderr_pipe {
                let mut limited = err.take(MAX_QUERY_STDERR_BYTES as u64);
                let _ = limited.read_to_end(&mut buf).await;
            }
            buf
        };
        let (_, (stdout, truncated), stderr) = tokio::join!(write_fut, read_out_fut, read_err_fut);
        if truncated {
            let _ = child.kill().await;
        }
        let status = child.wait().await;
        (status, stdout, stderr, truncated)
    })
    .await;

    let (status_res, stdout, stderr, truncated) = exec_res.map_err(|_| timeout_msg.to_string())?;
    let status = status_res.map_err(|e| format!("{tool_label} execution failed: {e}"))?;
    Ok(BoundedQueryOutput {
        status,
        stdout,
        stderr,
        truncated,
    })
}

async fn run_postgres_sql_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    sql: &str,
    read_only: bool,
) -> QueryResult {
    let start = Instant::now();
    if let Err(msg) = validate_docker_container(container) {
        return QueryResult::from_error(msg.to_string(), start);
    }
    let pg_user = env_vars
        .get("POSTGRES_USER")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("postgres");
    let pg_db = env_vars
        .get("POSTGRES_DB")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pg_user);
    if let Err(msg) = validate_db_cli_arg(pg_user, "POSTGRES_USER") {
        return QueryResult::from_error(msg, start);
    }
    if let Err(msg) = validate_db_cli_arg(pg_db, "POSTGRES_DB") {
        return QueryResult::from_error(msg, start);
    }

    let mut cmd = Command::new("docker");
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped())
        .kill_on_drop(true);

    // Always execute via `-c "$SQL"` so psql never interprets stdin backslash
    // meta-commands such as `\!` (shell execution) even in write mode.
    let script = if read_only {
        r#"SQL=$(cat)
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" PGOPTIONS="-c default_transaction_read_only=on" exec psql -h 127.0.0.1 -U "$1" -d "$2" -X -v ON_ERROR_STOP=1 --csv -P null=NULL -c "$SQL""#
    } else {
        r#"SQL=$(cat)
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec psql -h 127.0.0.1 -U "$1" -d "$2" -X -v ON_ERROR_STOP=1 --csv -P null=NULL -c "$SQL""#
    };
    cmd.args([
        "exec", "-i", container, "sh", "-c", script, "--", pg_user, pg_db,
    ]);

    let output = match run_bounded_docker_query(
        cmd,
        sql,
        "psql",
        "Query timed out after 15 seconds (try adding a LIMIT).",
    )
    .await
    {
        Ok(out) => out,
        Err(msg) => return QueryResult::from_error(msg, start),
    };

    let duration_ms = start.elapsed().as_millis() as u64;
    if !output.truncated && !output.status.success() {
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
    let mut parsed = parse_psql_csv_output(&stdout, duration_ms);
    if output.truncated {
        parsed.truncated = true;
    }
    parsed
}

async fn run_sqlite_sql(
    container: &str,
    service: &Service,
    sql: &str,
    read_only: bool,
) -> QueryResult {
    run_sqlite_sql_env(container, &service.env_vars, sql, read_only).await
}

async fn run_sqlite_sql_env(
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    sql: &str,
    read_only: bool,
) -> QueryResult {
    let start = Instant::now();
    if let Err(msg) = validate_docker_container(container) {
        return QueryResult::from_error(msg.to_string(), start);
    }
    let db_path = env_vars
        .get("SQLITE_DB_PATH")
        .or_else(|| env_vars.get("SQLITE_PATH"))
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
        .unwrap_or("/data/app.db");
    if let Err(msg) = validate_sqlite_db_path(db_path) {
        return QueryResult::from_error(msg.to_string(), start);
    }
    // Block sqlite3 dot-commands (`.shell`, `.system`, `.output`, etc.) in both
    // read-only and write modes so the SQL runner stays strictly SQL-only.
    if sql.lines().any(|l| l.trim_start().starts_with('.')) {
        return QueryResult::from_error(
            "SQLite dot-commands (such as .shell or .output) are disabled in the SQL runner."
                .to_string(),
            start,
        );
    }

    let mut cmd = Command::new("docker");
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped())
        .kill_on_drop(true);

    // Always execute non-interactively with `--safe` so dot-commands and
    // host-accessing SQL functions (`readfile`, `writefile`, `edit`) stay
    // disabled even in write mode.
    let script = if read_only {
        r#"
set -e
DB="$1"
SQL=$(cat)
if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "sqlite3 CLI is not installed in this container image." >&2
  exit 1
fi
exec sqlite3 --safe -readonly -header -csv -nullvalue NULL "$DB" "$SQL"
"#
    } else {
        r#"
set -e
DB="$1"
SQL=$(cat)
if ! command -v sqlite3 >/dev/null 2>&1; then
  echo "sqlite3 CLI is not installed in this container image." >&2
  exit 1
fi
exec sqlite3 --safe -header -csv -nullvalue NULL "$DB" "$SQL"
"#
    };
    cmd.args(["exec", "-i", container, "sh", "-c", script, "--", db_path]);

    let output =
        match run_bounded_docker_query(cmd, sql, "sqlite3", "Query timed out after 15 seconds.")
            .await
        {
            Ok(out) => out,
            Err(msg) => return QueryResult::from_error(msg, start),
        };

    let duration_ms = start.elapsed().as_millis() as u64;
    if !output.truncated && !output.status.success() {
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
    let mut parsed = parse_psql_csv_output(&stdout, duration_ms);
    if output.truncated {
        parsed.truncated = true;
    }
    parsed
}

async fn list_redis_keys(container: &str) -> Result<Vec<TableInfo>> {
    let script = r#"
CURSOR="0"
COUNT=0
ITER=0
while [ "$ITER" -lt 5 ] && [ "$COUNT" -lt 100 ]; do
  OUT=$(REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning --raw SCAN "$CURSOR" COUNT 100)
  CURSOR=$(printf '%s\n' "$OUT" | head -n 1)
  KEYS=$(printf '%s\n' "$OUT" | tail -n +2)
  if [ -n "$KEYS" ]; then
    printf '%s\n' "$KEYS"
    ADDED=$(printf '%s\n' "$KEYS" | wc -l)
    COUNT=$((COUNT + ADDED))
  fi
  [ "$CURSOR" = "0" ] && break
  ITER=$((ITER + 1))
done | head -n 100 | while IFS= read -r k; do
  [ -z "$k" ] && continue
  t=$(REDISCLI_AUTH="${REDIS_PASSWORD:-}" redis-cli --no-auth-warning --raw TYPE "$k")
  printf '%s\t%s\n' "$k" "$t"
done
"#;
    let child = Command::new("docker")
        .args(["exec", container, "sh", "-c", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to list Redis keys: {e}")))?;
    let out = tokio::time::timeout(QUERY_TIMEOUT, child.wait_with_output())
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
    run_redis_command(container, &cmd, true).await
}

async fn run_redis_command(container: &str, command_line: &str, read_only: bool) -> QueryResult {
    let start = Instant::now();
    let mut cmd = Command::new("docker");
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let output = if read_only {
        let args = match tokenize_redis_command(command_line) {
            Ok(a) if !a.is_empty() => a,
            Ok(_) => return QueryResult::from_error("Empty Redis command.".to_string(), start),
            Err(e) => return QueryResult::from_error(e, start),
        };
        cmd.args([
            "exec",
            container,
            "sh",
            "-c",
            r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning "$@""#,
            "--",
        ]);
        cmd.args(&args);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return QueryResult::from_error(format!("Failed to start redis-cli: {e}"), start);
            }
        };
        match tokio::time::timeout(QUERY_TIMEOUT, child.wait_with_output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => return QueryResult::from_error(format!("redis-cli failed: {e}"), start),
            Err(_) => {
                return QueryResult::from_error(
                    "Redis command timed out after 15 seconds.".to_string(),
                    start,
                );
            }
        }
    } else {
        cmd.args([
            "exec",
            "-i",
            container,
            "sh",
            "-c",
            r#"REDISCLI_AUTH="${REDIS_PASSWORD:-}" exec redis-cli --no-auth-warning"#,
        ])
        .stdin(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return QueryResult::from_error(format!("Failed to start redis-cli: {e}"), start);
            }
        };
        let mut stdin = child.stdin.take();
        let (wait_res, _) = match tokio::time::timeout(QUERY_TIMEOUT, async {
            let write_fut = async {
                if let Some(mut s) = stdin.take() {
                    let _ = s.write_all(command_line.as_bytes()).await;
                    let _ = s.write_all(b"\n").await;
                    let _ = s.shutdown().await;
                }
            };
            tokio::join!(child.wait_with_output(), write_fut)
        })
        .await
        {
            Ok(pair) => pair,
            Err(_) => {
                return QueryResult::from_error(
                    "Redis command timed out after 15 seconds.".to_string(),
                    start,
                );
            }
        };
        match wait_res {
            Ok(out) => out,
            Err(e) => return QueryResult::from_error(format!("redis-cli failed: {e}"), start),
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
            Some(if read_only {
                "(empty)".to_string()
            } else {
                "OK (empty response)".to_string()
            })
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

    // Strip leading/trailing non-SELECT psql command tags (e.g. "CREATE TABLE",
    // "INSERT 0 1", "COMMIT") so multi-statement batches like
    // `CREATE TABLE ...; INSERT ...; SELECT ...;` display the actual result set
    // instead of treating the first command tag as a 1-column CSV header.
    let mut command_tags: Vec<String> = Vec::new();
    let mut start_idx = 0usize;
    while start_idx < records.len()
        && records[start_idx].len() == 1
        && is_sql_command_tag(records[start_idx][0].trim())
    {
        command_tags.push(records[start_idx][0].trim().to_string());
        start_idx += 1;
    }
    let mut end_idx = records.len();
    while end_idx > start_idx
        && records[end_idx - 1].len() == 1
        && is_sql_command_tag(records[end_idx - 1][0].trim())
    {
        command_tags.push(records[end_idx - 1][0].trim().to_string());
        end_idx -= 1;
    }

    let result_records = &records[start_idx..end_idx];
    if result_records.is_empty() {
        return QueryResult {
            columns: Vec::new(),
            rows: Vec::new(),
            row_count: 0,
            duration_ms,
            message: Some(command_tags.join(" · ")),
            error: None,
            truncated: false,
        };
    }

    let columns = result_records[0].clone();
    let total_data_rows = result_records.len().saturating_sub(1);
    let truncated = total_data_rows > MAX_DISPLAY_ROWS;
    let rows: Vec<Vec<String>> = result_records
        .iter()
        .skip(1)
        .take(MAX_DISPLAY_ROWS)
        .map(|row| {
            let mut r = row.clone();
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
        message: if !command_tags.is_empty() {
            Some(command_tags.join(" · "))
        } else if row_count == 0 {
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

/// Streams a portable SQL dump (`.sql` or `.sql.gz`) for either a local Docker
/// database or a database hosted on a paired Fleet compute node.
pub async fn stream_database_dump_for_service(
    db: &sqlx::PgPool,
    project: &Project,
    env: &Environment,
    service: &Service,
    gzip: bool,
) -> Result<StreamingDatabaseDump> {
    let kind = DatabaseKind::detect(service).ok_or_else(|| {
        AppError::BadRequest("This service is not a supported database.".to_string())
    })?;
    if kind == DatabaseKind::Redis {
        return Err(AppError::BadRequest(
            "SQL dumps are available for PostgreSQL and SQLite databases.".to_string(),
        ));
    }

    let caps = crate::infra::capabilities::current();
    let use_remote_fleet = if caps.local_docker_workloads_enabled() {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        if !caps.fleet_enabled() {
            return Err(AppError::Forbidden(
                "In-browser dump and import are not available on this relay-only hub.".into(),
            ));
        }
        true
    };

    if use_remote_fleet {
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let ext = if gzip { "sql.gz" } else { "sql" };
        let filename = format!("{}-{}-{stamp}.{ext}", project.slug, service.slug);
        let content_type = if gzip {
            "application/gzip"
        } else {
            "application/sql; charset=utf-8"
        };
        let async_file =
            crate::infra::fleet::run_remote_db_sql_dump(db, project, env, service, kind, gzip)
                .await?;
        return Ok(StreamingDatabaseDump {
            filename,
            content_type,
            body: axum::body::Body::new(reqwest::Body::from(async_file)),
        });
    }

    stream_database_dump(project, env, service, gzip).await
}

/// Captures a portable SQL dump (`.sql` or `.sql.gz`) from a local running
/// container on a Fleet node agent, capped to fit within Fleet blob limits.
pub(crate) async fn dump_container_sql_bytes(
    kind: DatabaseKind,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    gzip: bool,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    if kind == DatabaseKind::Redis {
        return Err(AppError::BadRequest(
            "SQL dumps are available for PostgreSQL and SQLite databases.".to_string(),
        ));
    }
    const MAX_REMOTE_SQL_DUMP_BYTES: usize = 120 * 1024 * 1024;

    let mut cmd = Command::new("docker");
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    match kind {
        DatabaseKind::Postgres => {
            let pg_user = env_vars
                .get("POSTGRES_USER")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("postgres");
            let pg_db = env_vars
                .get("POSTGRES_DB")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(pg_user);
            let script = r#"set -eu
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec pg_dump -h 127.0.0.1 -U "$1" -d "$2" --no-owner --no-privileges --clean --if-exists"#;
            cmd.args(["exec", container, "sh", "-c", script, "--", pg_user, pg_db]);
        }
        DatabaseKind::Sqlite => {
            let db_path = env_vars
                .get("SQLITE_DB_PATH")
                .or_else(|| env_vars.get("SQLITE_PATH"))
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                .unwrap_or("/data/app.db");
            let script = r#"set -eu
exec sqlite3 "$1" .dump"#;
            cmd.args(["exec", container, "sh", "-c", script, "--", db_path]);
        }
        DatabaseKind::Redis => unreachable!(),
    }

    if gzip {
        let mut dump_child = cmd
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to start database dump: {e}")))?;
        let mut dump_stdout = dump_child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("Database dump stdout unavailable.".into()))?;
        let mut gzip_child = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to start gzip compressor: {e}")))?;
        let mut gzip_stdin = gzip_child
            .stdin
            .take()
            .ok_or_else(|| AppError::Internal("gzip stdin unavailable.".into()))?;
        let gzip_stdout = gzip_child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("gzip stdout unavailable.".into()))?;
        let gzip_stderr = gzip_child
            .stderr
            .take()
            .ok_or_else(|| AppError::Internal("gzip stderr unavailable.".into()))?;

        let (copy_res, read_res, gzip_err_bytes, dump_res, gzip_status_res) =
            tokio::time::timeout(DUMP_IMPORT_TIMEOUT, async {
                let copy_fut = async {
                    let res = tokio::io::copy(&mut dump_stdout, &mut gzip_stdin).await;
                    drop(dump_stdout);
                    drop(gzip_stdin);
                    res
                };
                let read_fut = async {
                    let mut buf = Vec::new();
                    let mut limited = gzip_stdout.take((MAX_REMOTE_SQL_DUMP_BYTES + 1) as u64);
                    limited.read_to_end(&mut buf).await?;
                    Ok::<Vec<u8>, std::io::Error>(buf)
                };
                let err_fut = async {
                    let mut buf = Vec::new();
                    let mut limited = gzip_stderr.take(16 * 1024);
                    let _ = limited.read_to_end(&mut buf).await;
                    buf
                };
                tokio::join!(
                    copy_fut,
                    read_fut,
                    err_fut,
                    dump_child.wait_with_output(),
                    gzip_child.wait()
                )
            })
            .await
            .map_err(|_| AppError::Internal("Database dump timed out after 2 minutes.".into()))?;

        let bytes = read_res
            .map_err(|e| AppError::Internal(format!("Failed reading compressed dump: {e}")))?;
        if bytes.len() > MAX_REMOTE_SQL_DUMP_BYTES {
            return Err(AppError::BadRequest(
                "Database dump exceeds the 120 MB in-browser transfer limit. Use Homebody Backups for larger snapshots."
                    .into(),
            ));
        }
        let dump_out = dump_res
            .map_err(|e| AppError::Internal(format!("Failed to run database dump: {e}")))?;
        let gzip_status = gzip_status_res
            .map_err(|e| AppError::Internal(format!("Failed to compress dump: {e}")))?;
        if !dump_out.status.success() {
            let stderr = String::from_utf8_lossy(&dump_out.stderr).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Database dump failed with non-zero exit status.".to_string()
            } else {
                format!("Database dump failed: {stderr}")
            }));
        }
        copy_res.map_err(|e| AppError::Internal(format!("Failed piping dump to gzip: {e}")))?;
        if !gzip_status.success() {
            let stderr = String::from_utf8_lossy(&gzip_err_bytes).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Failed compressing database dump with gzip.".to_string()
            } else {
                format!("gzip failed: {stderr}")
            }));
        }
        return Ok(bytes);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to start database dump: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Internal("Database dump stdout unavailable.".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::Internal("Database dump stderr unavailable.".into()))?;

    let (out_res, err_bytes, status_res) = tokio::time::timeout(DUMP_IMPORT_TIMEOUT, async {
        let out_fut = async {
            let mut buf = Vec::new();
            let mut limited = stdout.take((MAX_REMOTE_SQL_DUMP_BYTES + 1) as u64);
            limited.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let err_fut = async {
            let mut buf = Vec::new();
            let mut limited = stderr.take(16 * 1024);
            let _ = limited.read_to_end(&mut buf).await;
            buf
        };
        tokio::join!(out_fut, err_fut, child.wait())
    })
    .await
    .map_err(|_| AppError::Internal("Database dump timed out after 2 minutes.".into()))?;

    let bytes = out_res.map_err(|e| AppError::Internal(format!("Failed reading dump: {e}")))?;
    if bytes.len() > MAX_REMOTE_SQL_DUMP_BYTES {
        return Err(AppError::BadRequest(
            "Database dump exceeds the 120 MB in-browser transfer limit. Download as .sql.gz or use Homebody Backups."
                .into(),
        ));
    }
    let status = status_res
        .map_err(|e| AppError::Internal(format!("Failed waiting for database dump: {e}")))?;
    if !status.success() {
        let stderr_str = String::from_utf8_lossy(&err_bytes).trim().to_string();
        return Err(AppError::Internal(if stderr_str.is_empty() {
            "Database dump failed with non-zero exit status.".to_string()
        } else {
            format!("Database dump failed: {stderr_str}")
        }));
    }
    Ok(bytes)
}

/// Streams a portable SQL dump (`.sql` or `.sql.gz`) without buffering the dump
/// into RAM: writes `docker exec` stdout directly to an unlinked temp file,
/// verifies exit status before responding, and streams the file handle in chunks.
pub async fn stream_database_dump(
    project: &Project,
    env: &Environment,
    service: &Service,
    gzip: bool,
) -> Result<StreamingDatabaseDump> {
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

    let tmp_path = std::env::temp_dir().join(format!("hb-dump-{}.tmp", uuid::Uuid::new_v4()));
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let std_file = open_opts
        .open(&tmp_path)
        .map_err(|e| AppError::Internal(format!("Failed creating temporary dump file: {e}")))?;
    // Unlink immediately on Unix so the OS reclaims disk blocks as soon as the
    // streaming response handle drops, even if the server crashes mid-download.
    let _ = std::fs::remove_file(&tmp_path);
    let mut stdout_handle =
        Some(std_file.try_clone().map_err(|e| {
            AppError::Internal(format!("Failed duplicating temp file handle: {e}"))
        })?);

    let mut cmd = Command::new("docker");
    cmd.stderr(Stdio::piped()).kill_on_drop(true);
    if gzip {
        cmd.stdout(Stdio::piped());
    } else if let Some(handle) = stdout_handle.take() {
        cmd.stdout(Stdio::from(handle));
    }

    match kind {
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
            let script = r#"set -eu
PGPASSWORD="${POSTGRES_PASSWORD:-${PGPASSWORD:-}}" exec pg_dump -h 127.0.0.1 -U "$1" -d "$2" --no-owner --no-privileges --clean --if-exists"#;
            cmd.args(["exec", &container, "sh", "-c", script, "--", pg_user, pg_db]);
        }
        DatabaseKind::Sqlite => {
            let db_path = service
                .env_vars
                .get("SQLITE_DB_PATH")
                .or_else(|| service.env_vars.get("SQLITE_PATH"))
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                .unwrap_or("/data/app.db");
            let script = r#"set -eu
exec sqlite3 "$1" .dump"#;
            cmd.args(["exec", &container, "sh", "-c", script, "--", db_path]);
        }
        DatabaseKind::Redis => unreachable!(),
    }

    if gzip {
        // Compress on the host in a separate `gzip -c` child so we check BOTH
        // `pg_dump`/`sqlite3` AND `gzip` exit statuses (POSIX `/bin/sh` lacks
        // `pipefail` and would otherwise return 0 on an empty failed dump).
        let mut dump_child = cmd
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to start database dump: {e}")))?;
        let mut dump_stdout = dump_child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("Database dump stdout unavailable.".into()))?;
        let gzip_out_file = stdout_handle
            .take()
            .ok_or_else(|| AppError::Internal("Dump output handle unavailable.".into()))?;
        let mut gzip_child = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::from(gzip_out_file))
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to start gzip compressor: {e}")))?;
        let mut gzip_stdin = gzip_child
            .stdin
            .take()
            .ok_or_else(|| AppError::Internal("gzip stdin unavailable.".into()))?;

        let (copy_res, dump_res, gzip_res) = tokio::time::timeout(DUMP_IMPORT_TIMEOUT, async {
            // Run the pipe copy concurrently with both `wait_with_output()` calls
            // so >64 KiB of stderr warnings from `pg_dump`/`sqlite3` can never deadlock.
            let copy_fut = async {
                let res = tokio::io::copy(&mut dump_stdout, &mut gzip_stdin).await;
                drop(dump_stdout);
                drop(gzip_stdin);
                res
            };
            tokio::join!(
                copy_fut,
                dump_child.wait_with_output(),
                gzip_child.wait_with_output()
            )
        })
        .await
        .map_err(|_| AppError::Internal("Database dump timed out after 2 minutes.".into()))?;

        let dump_out = dump_res
            .map_err(|e| AppError::Internal(format!("Failed to run database dump: {e}")))?;
        let gzip_out =
            gzip_res.map_err(|e| AppError::Internal(format!("Failed to compress dump: {e}")))?;

        if copy_res.is_err() && !gzip_out.status.success() {
            let stderr = String::from_utf8_lossy(&gzip_out.stderr).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Failed compressing database dump with gzip.".to_string()
            } else {
                format!("gzip failed: {stderr}")
            }));
        }
        if !dump_out.status.success() {
            let stderr = String::from_utf8_lossy(&dump_out.stderr).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Database dump failed with non-zero exit status.".to_string()
            } else {
                format!("Database dump failed: {stderr}")
            }));
        }
        copy_res.map_err(|e| AppError::Internal(format!("Failed piping dump to gzip: {e}")))?;
        if !gzip_out.status.success() {
            let stderr = String::from_utf8_lossy(&gzip_out.stderr).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Failed compressing database dump with gzip.".to_string()
            } else {
                format!("gzip failed: {stderr}")
            }));
        }
    } else {
        // Use `spawn()` + `wait_with_output()` (NOT `cmd.output()`, which overwrites
        // `stdout` back to `Stdio::piped()`) so dump bytes stream directly into the
        // unlinked temp file instead of buffering in RAM.
        let child = cmd
            .spawn()
            .map_err(|e| AppError::Internal(format!("Failed to start database dump: {e}")))?;
        let output = tokio::time::timeout(DUMP_IMPORT_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| AppError::Internal("Database dump timed out after 2 minutes.".into()))?
            .map_err(|e| AppError::Internal(format!("Failed to run database dump: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(AppError::Internal(if stderr.is_empty() {
                "Database dump failed with non-zero exit status.".to_string()
            } else {
                format!("Database dump failed: {stderr}")
            }));
        }
    }

    let mut async_file = tokio::fs::File::from_std(std_file);
    tokio::io::AsyncSeekExt::seek(&mut async_file, std::io::SeekFrom::Start(0))
        .await
        .map_err(|e| AppError::Internal(format!("Failed seeking dump file: {e}")))?;

    Ok(StreamingDatabaseDump {
        filename,
        content_type,
        body: axum::body::Body::new(reqwest::Body::from(async_file)),
    })
}

/// Imports a `.sql`, `.sql.gz`, `.dump`, or `.db` payload into either a local
/// Docker database or a database hosted on a paired Fleet compute node.
pub async fn import_database_for_service(
    db: &sqlx::PgPool,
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

    let caps = crate::infra::capabilities::current();
    let use_remote_fleet = if caps.local_docker_workloads_enabled() {
        crate::infra::fleet::has_fleet_targets_for_service(db, service.id).await
    } else {
        true
    };

    if !use_remote_fleet {
        return import_database(project, env, service, payload, source_label, reset_schema).await;
    }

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

    if !caps.fleet_enabled() {
        view.error = Some(
            "In-browser dump and import are not available on this relay-only hub.".to_string(),
        );
        return view;
    }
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

    let start = Instant::now();
    let remote_res = crate::infra::fleet::run_remote_db_import(
        db,
        project,
        env,
        service,
        kind,
        payload,
        reset_schema,
    )
    .await;
    let duration_ms = start.elapsed().as_millis() as u64;

    if let Ok(tables) = list_tables_remote(db, project, env, service, kind).await {
        view.tables = tables;
    }

    match remote_res {
        Ok(()) => {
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
        Err(err) => {
            view.result = Some(QueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                row_count: 0,
                duration_ms,
                message: None,
                error: Some(err.to_string()),
                truncated: false,
            });
        }
    }

    view
}

/// Executes an import payload (`.sql`, `.sql.gz`, `.dump`, or `.db`) against a
/// running local database container. Shared by local Docker imports and remote
/// Fleet node agents.
pub(crate) async fn import_container_bytes(
    kind: DatabaseKind,
    container: &str,
    env_vars: &std::collections::BTreeMap<String, String>,
    payload: &[u8],
    reset_schema: bool,
) -> std::result::Result<(), String> {
    if kind == DatabaseKind::Redis {
        return Err("SQL import is available for PostgreSQL and SQLite databases.".to_string());
    }
    if payload.is_empty() {
        return Err("Choose a .sql, .sql.gz, or .dump file to import.".to_string());
    }
    if payload.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "Dump exceeds the {} upload limit.",
            format_bytes_short(MAX_IMPORT_BYTES)
        ));
    }

    let payload_kind = ImportPayloadKind::detect(payload);

    // Decompress `.sql.gz` on the host first with an explicit decompression cap
    // and exit-status verification so corrupt/truncated archives never succeed
    // silently behind a POSIX `sh` pipeline (`gzip -dc | psql`).
    let decompressed_sql: Option<Vec<u8>> = if payload_kind == ImportPayloadKind::GzipSql {
        Some(gunzip_bounded(payload, MAX_IMPORT_BYTES * 4).await?)
    } else {
        None
    };
    let effective_payload: &[u8] = decompressed_sql.as_deref().unwrap_or(payload);

    let exec_result: std::result::Result<std::process::Output, String> = match kind {
        DatabaseKind::Postgres => {
            if payload_kind == ImportPayloadKind::SqliteBinary {
                Err("SQLite binary (.db) snapshots cannot be imported into PostgreSQL. Export as plain .sql instead.".to_string())
            } else {
                let pg_user = env_vars
                    .get("POSTGRES_USER")
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("postgres");
                let pg_db = env_vars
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
                    ImportPayloadKind::GzipSql | ImportPayloadKind::PlainSql => {
                        "PGPASSWORD=\"${POSTGRES_PASSWORD:-${PGPASSWORD:-}}\" exec psql -h 127.0.0.1 -U \"$1\" -d \"$2\" -X -v ON_ERROR_STOP=1"
                    }
                    ImportPayloadKind::SqliteBinary => unreachable!(),
                };
                let script = format!("set -eu\n{reset_cmd}{import_cmd}");
                run_docker_stdin_bytes(
                    &[
                        "exec", "-i", container, "sh", "-c", &script, "--", pg_user, pg_db,
                    ],
                    effective_payload,
                )
                .await
            }
        }
        DatabaseKind::Sqlite => {
            if payload_kind == ImportPayloadKind::PostgresCustom {
                Err("PostgreSQL binary (.dump) archives cannot be imported into SQLite. Export as plain .sql instead.".to_string())
            } else {
                let db_path = env_vars
                    .get("SQLITE_DB_PATH")
                    .or_else(|| env_vars.get("SQLITE_PATH"))
                    .map(String::as_str)
                    .filter(|s| !s.trim().is_empty() && s.starts_with('/'))
                    .unwrap_or("/data/app.db");
                let script = if payload_kind == ImportPayloadKind::SqliteBinary {
                    // Atomic replacement for SQLite binary backup files (.db)
                    "set -eu\nDB=\"$1\"\nTMP=\"${DB}.hb-import\"\ntrap 'rm -f \"$TMP\"' EXIT\ncat > \"$TMP\"\nrm -f \"${DB}-wal\" \"${DB}-shm\" \"${DB}-journal\"\nmv -f \"$TMP\" \"$DB\"".to_string()
                } else {
                    let reset_cmd = if reset_schema {
                        "rm -f \"$1\" \"$1-wal\" \"$1-shm\" \"$1-journal\"\n"
                    } else {
                        ""
                    };
                    format!("set -eu\n{reset_cmd}exec sqlite3 \"$1\"")
                };
                run_docker_stdin_bytes(
                    &["exec", "-i", container, "sh", "-c", &script, "--", db_path],
                    effective_payload,
                )
                .await
            }
        }
        DatabaseKind::Redis => unreachable!(),
    };

    match &exec_result {
        Ok(out) if payload_kind == ImportPayloadKind::PostgresCustom => {
            crate::infra::backups::classify_pg_restore_result(out)
        }
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Err(if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                "Import exited with non-zero status.".to_string()
            })
        }
        Err(err) => Err(err.clone()),
    }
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

    let start = Instant::now();
    let import_ok =
        import_container_bytes(kind, &container, &service.env_vars, payload, reset_schema).await;

    let duration_ms = start.elapsed().as_millis() as u64;
    if let Ok(tables) = list_tables(kind, &container, service).await {
        view.tables = tables;
    }

    match import_ok {
        Ok(()) => {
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
        Err(detail) => {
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
    }

    view
}

async fn gunzip_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    let mut child = Command::new("gzip")
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("Failed to start gzip decompressor: {e}"))?;

    let stdin = child.stdin.take();
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "gzip stdout unavailable".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "gzip stderr unavailable".to_string())?;

    tokio::time::timeout(DUMP_IMPORT_TIMEOUT, async {
        let write_fut = async {
            if let Some(mut s) = stdin {
                let _ = s.write_all(compressed).await;
                let _ = s.shutdown().await;
            }
        };
        let read_out = async {
            let mut buf = Vec::new();
            let mut limited = stdout.take((max_bytes + 1) as u64);
            limited.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let read_err = async {
            let mut buf = Vec::new();
            let mut limited = stderr.take(16 * 1024);
            let _ = limited.read_to_end(&mut buf).await;
            buf
        };
        let (_, out_res, err_bytes) = tokio::join!(write_fut, read_out, read_err);
        let out_bytes = out_res.map_err(|e| format!("Failed decompressing gzip archive: {e}"))?;
        if out_bytes.len() > max_bytes {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err(format!(
                "Decompressed .sql.gz archive exceeds {} safety limit.",
                format_bytes_short(max_bytes)
            ));
        }
        let status = child
            .wait()
            .await
            .map_err(|e| format!("Failed waiting for gzip: {e}"))?;
        if !status.success() {
            let err_msg = String::from_utf8_lossy(&err_bytes).trim().to_string();
            return Err(if err_msg.is_empty() {
                "Invalid or corrupted .sql.gz archive.".to_string()
            } else {
                format!("Invalid or corrupted .sql.gz archive: {err_msg}")
            });
        }
        Ok(out_bytes)
    })
    .await
    .map_err(|_| "Decompressing .sql.gz archive timed out.".to_string())?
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
        .kill_on_drop(true)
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

        let multi_ddl = parse_psql_csv_output("CREATE TABLE\nCREATE INDEX\n", 5);
        assert!(multi_ddl.columns.is_empty());
        assert_eq!(
            multi_ddl.message.as_deref(),
            Some("CREATE TABLE · CREATE INDEX")
        );

        let mixed =
            parse_psql_csv_output("CREATE TABLE\nINSERT 0 1\nid,label\n1,live-browser-ok\n", 8);
        assert_eq!(mixed.columns, vec!["id", "label"]);
        assert_eq!(mixed.row_count, 1);
        assert_eq!(mixed.rows[0], vec!["1", "live-browser-ok"]);
        assert_eq!(mixed.message.as_deref(), Some("CREATE TABLE · INSERT 0 1"));
    }

    #[test]
    fn safely_quotes_pg_identifiers() {
        assert_eq!(quote_pg_table("public", "users"), "\"users\"");
        assert_eq!(
            quote_pg_table("analytics", "weird\"name"),
            "\"analytics\".\"weird\"\"name\""
        );
    }

    #[test]
    fn read_only_query_guard_blocks_sqlite_fileio_and_pg_io_functions() {
        assert!(is_safe_read_only_query(
            DatabaseKind::Sqlite,
            "SELECT id, name FROM users LIMIT 10"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Sqlite,
            "SELECT readfile('/etc/passwd')"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Sqlite,
            "SELECT writefile('/tmp/pwn', 'x')"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Sqlite,
            "SELECT fts3_tokenizer('simple')"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT pg_read_file('/etc/passwd')"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT * INTO new_users FROM users"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT * INTO TEMP t FROM users"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT * FROM users FOR SHARE"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT * FROM users FOR KEY SHARE"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT * FROM users FOR /* bypass */ SHARE"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "EXPLAIN ANALYZE SELECT pg_advisory_lock(42)"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT pg_advisory_unlock_all()"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT pg_try_advisory_xact_lock(1)"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT pg_sleep(5)"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT pg_sleep_for('5 seconds')"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT setval('users_id_seq', 1)"
        ));
        assert!(!is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT /* unclosed comment"
        ));
        // Legitimate column named `share` remains allowed.
        assert!(is_safe_read_only_query(
            DatabaseKind::Postgres,
            "SELECT id, share FROM revenue ORDER BY id LIMIT 10"
        ));
    }
}
