//! Built-in Streamable HTTP Model Context Protocol (MCP) server at `/mcp`.
//!
//! Designed to be fast and token-efficient (compact JSON output with nulls and
//! empty fields pruned, parallel async fetches, non-blocking token touch) while
//! enforcing the exact same IDOR, RBAC, and admin rules as the web UI.
//!
//! Authenticates strictly via Personal Access Tokens (`Authorization: Bearer hb_pat_...`)
//! created in **Settings > API & MCP** (never via browser session cookies).

use crate::SharedState;
use crate::domain::api_token::ApiToken;
use crate::domain::deployment::Deployment;
use crate::domain::environment::Environment;
use crate::domain::plugin::Plugin;
use crate::domain::project::{Project, UpdateProject};
use crate::domain::project_template::ProjectTemplate;
use crate::domain::release_note::{ReleaseNote, ReleaseNoteForm, ReleaseNoteSubmission};
use crate::domain::service::Service;
use crate::domain::status_page::{StatusIncident, StatusPage};
use crate::domain::user::User;
use crate::domain::value_objects::markdown::Markdown;
use crate::domain::value_objects::orchestrator::ServiceSourceKind;
use crate::infra::api::extract::real_ip::RealIp;
use crate::infra::rate_limit::RateLimiter;
use crate::infra::{backups, connect, db_viewer, docs, log_format, node, origin, self_update};
use crate::prelude::*;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

static MCP_RATE_LIMITER: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(240, Duration::from_secs(60)));
use axum::extract::{Path, Query, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

fn server_version() -> String {
    self_update::current_release_version()
        .trim_start_matches(['v', 'V'])
        .to_string()
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/mcp", get(mcp_discovery).post(mcp_rpc))
        .route(
            "/api/cli/services/{service_id}/database/dump",
            get(cli_dump_database),
        )
}

#[derive(Deserialize, Default)]
struct CliDumpQuery {
    #[serde(default)]
    format: String,
}

/// Bearer-authenticated SQL dump endpoint used by `homebody db dump`.
async fn cli_dump_database(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Path(service_id): Path<PrimaryKey>,
    Query(query): Query<CliDumpQuery>,
) -> Result<impl IntoResponse> {
    if !MCP_RATE_LIMITER.allow(&client_ip, Instant::now()) {
        return Err(AppError::TooManyRequests(
            "Too many CLI requests. Please try again shortly.".into(),
        ));
    }
    let raw_token = extract_bearer(&headers).ok_or(AppError::Unauthorized)?;
    let (_token, user) = ApiToken::authenticate(state.db.as_ref(), raw_token).await?;
    crate::infra::api::ensure_projects_access(&user)?;
    let service = Service::find_by_id(state.db.as_ref(), service_id).await?;
    let project = Project::find_by_id(state.db.as_ref(), service.project_id).await?;
    Project::ensure_user_can_read(state.db.as_ref(), &user, &project).await?;
    let env = Environment::find_by_id(state.db.as_ref(), service.environment_id).await?;
    let gzip = matches!(
        query.format.trim().to_ascii_lowercase().as_str(),
        "gz" | "gzip" | "sql.gz"
    );
    let dump = db_viewer::stream_database_dump_for_service(
        state.db.as_ref(),
        &project,
        &env,
        &service,
        gzip,
    )
    .await?;
    let disposition = format!("attachment; filename=\"{}\"", dump.filename);
    Ok((
        [
            (CONTENT_TYPE, dump.content_type.to_string()),
            (CONTENT_DISPOSITION, disposition),
            (CACHE_CONTROL, "no-store".to_string()),
        ],
        dump.body,
    ))
}

#[derive(Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn jsonrpc_ok(id: Value, result: Value) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> (StatusCode, Json<Value>) {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message.into(),
            },
        })),
    )
}

/// Strips `null`, empty strings `""`, and empty arrays `[]` from JSON objects
/// recursively so MCP responses stay lean and token-efficient.
pub fn compact_json(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let cv = compact_json(v);
                let skip = match &cv {
                    Value::Null => true,
                    Value::String(s) => s.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    _ => false,
                };
                if !skip {
                    out.insert(k, cv);
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(compact_json).collect()),
        other => other,
    }
}

fn tool_ok(data: Value) -> Value {
    let compact = compact_json(data);
    let text = serde_json::to_string(&compact).unwrap_or_else(|_| compact.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false,
    })
}

fn tool_text_ok(text: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": false,
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true,
    })
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(AUTHORIZATION)?.to_str().ok()?.trim();
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn scrub_git_repo_credentials(repo: &str) -> String {
    let trimmed = repo.trim();
    if let Ok(mut parsed) = url::Url::parse(trimmed)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        return parsed.to_string();
    }
    trimmed.to_string()
}

/// Public discovery endpoint (`GET /mcp`).
async fn mcp_discovery(headers: HeaderMap) -> impl IntoResponse {
    let base = origin::resolve(Some(&headers));
    let base = base.trim_end_matches('/');
    let cache_control = if origin::configured().is_some() {
        "public, max-age=300"
    } else {
        "private, max-age=300"
    };
    (
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (CACHE_CONTROL, cache_control),
            (axum::http::header::VARY, "Host, X-Forwarded-Host"),
        ],
        Json(json!({
            "name": "homebody",
            "version": server_version(),
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "transport": "streamable-http",
            "endpoint": format!("{base}/mcp"),
            "auth": "Authorization: Bearer hb_pat_...",
            "docs": format!("{base}/docs/mcp"),
            "llms_txt": format!("{base}/llms.txt"),
            "llms_full_txt": format!("{base}/llms-full.txt"),
        })),
    )
}

async fn mcp_rpc(
    State(state): State<SharedState>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> impl IntoResponse {
    if headers.contains_key(axum::http::header::ORIGIN)
        && !crate::infra::csrf::is_same_origin_request(&headers)
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.id.unwrap_or(Value::Null),
                "error": {
                    "code": -32003,
                    "message": "Cross-origin MCP requests are not allowed."
                }
            })),
        )
            .into_response();
    }
    if !MCP_RATE_LIMITER.allow(&client_ip, Instant::now()) {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.id.unwrap_or(Value::Null),
                "error": {
                    "code": -32029,
                    "message": "Too many MCP requests. Please slow down."
                }
            })),
        )
            .into_response();
    }
    let Some(raw_token) = extract_bearer(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::WWW_AUTHENTICATE,
                "Bearer realm=\"Homebody MCP\"".to_string(),
            )],
            Json(json!({
                "jsonrpc": "2.0",
                "id": req.id.unwrap_or(Value::Null),
                "error": {
                    "code": -32001,
                    "message": "Missing Authorization: Bearer hb_pat_... header. Create a token in Settings > API & MCP."
                }
            })),
        )
            .into_response();
    };

    let (token, user) = match ApiToken::authenticate(state.db.as_ref(), raw_token).await {
        Ok(pair) => pair,
        Err(err) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.id.unwrap_or(Value::Null),
                    "error": {
                        "code": -32001,
                        "message": err.to_string()
                    }
                })),
            )
                .into_response();
        }
    };

    if req.id.is_none() || req.method.starts_with("notifications/") {
        return StatusCode::ACCEPTED.into_response();
    }

    let id = req.id.unwrap_or(Value::Null);
    let resp = match req.method.as_str() {
        "initialize" => jsonrpc_ok(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": false, "listChanged": false }
                },
                "serverInfo": {
                    "name": "homebody",
                    "version": server_version()
                },
                "instructions": "Homebody self-hosted cloud MCP. All project/service tools enforce IDOR/team permissions; releases and plugin approvals require admin. Submit community plugins via submit_plugin (goes to admin approval bucket with duplicate check and pixel logo)."
            }),
        ),
        "ping" => jsonrpc_ok(id, json!({})),
        "tools/list" => jsonrpc_ok(id, json!({ "tools": cached_tool_definitions() })),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let result = dispatch_tool(&state, &token, &user, name, &args).await;
            jsonrpc_ok(id, result)
        }
        "resources/list" => jsonrpc_ok(id, json!({ "resources": cached_resource_definitions() })),
        "resources/read" => {
            let uri = req
                .params
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default();
            match read_resource(&state, &user, uri).await {
                Ok(contents) => jsonrpc_ok(id, json!({ "contents": [contents] })),
                Err(msg) => jsonrpc_err(id, -32602, msg),
            }
        }
        other => jsonrpc_err(id, -32601, format!("Method not found: {other}")),
    };

    resp.into_response()
}

static CACHED_TOOL_DEFINITIONS: std::sync::LazyLock<Value> =
    std::sync::LazyLock::new(tool_definitions);
static CACHED_RESOURCE_DEFINITIONS: std::sync::LazyLock<Value> =
    std::sync::LazyLock::new(resource_definitions);

fn cached_tool_definitions() -> &'static Value {
    &CACHED_TOOL_DEFINITIONS
}

fn cached_resource_definitions() -> &'static Value {
    &CACHED_RESOURCE_DEFINITIONS
}

fn tool_definitions() -> Value {
    let mut tools = Vec::with_capacity(40);
    if let Value::Array(core_tools) = json!([
        {
            "name": "list_projects",
            "description": "List projects accessible to the user.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "get_project",
            "description": "Get project environments, services, domains, PR base settings, and statuses.",
            "inputSchema": {
                "type": "object",
                "properties": { "project_id": { "type": "integer" } },
                "required": ["project_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_project",
            "description": "Create a new project (optional team_id).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "team_id": { "type": "integer" }
                },
                "required": ["name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "update_project",
            "description": "Update project settings including auto_deploy, pr_environments, pr_base_environment_id, and cdn_caching.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "auto_deploy": { "type": "boolean" },
                    "pr_environments": { "type": "boolean" },
                    "pr_base_environment_id": { "type": ["integer", "null"], "description": "Non-PR environment ID to clone PR previews from (null = Production)." },
                    "cdn_caching": { "type": "boolean" }
                },
                "required": ["project_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "create_environment",
            "description": "Create a new environment in a project, optionally cloning services, plugins, and env vars from base_environment_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "name": { "type": "string" },
                    "base_environment_id": { "type": "integer", "description": "Optional environment ID in the same project to clone from." },
                    "blank_secrets": { "type": "boolean", "description": "Blank sensitive env vars when cloning from base_environment_id." }
                },
                "required": ["project_id", "name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "delete_environment",
            "description": "Tear down and permanently delete a non-production environment and all of its services.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "environment_id": { "type": "integer" }
                },
                "required": ["project_id", "environment_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        },
        {
            "name": "deploy_environment",
            "description": "Deploy all stopped/pending services in an environment (backing plugins/DBs first, then Git apps).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "environment_id": { "type": "integer" }
                },
                "required": ["project_id", "environment_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "get_service",
            "description": "Get service config, domains, env keys (redacted), and recent deploys.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_service",
            "description": "Create a Docker image or Git repository service in an environment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "environment_id": { "type": "integer" },
                    "name": { "type": "string" },
                    "source_kind": { "type": "string", "enum": ["docker_image", "git_repo"] },
                    "image": { "type": "string" },
                    "git_repo": { "type": "string" },
                    "git_branch": { "type": "string" },
                    "internal_port": { "type": "integer" },
                    "build_only": { "type": "boolean", "description": "Build image only without running a long-running container or port check (for Cron / one-shot jobs)." },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } }
                },
                "required": ["project_id", "environment_id", "name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "install_plugin",
            "description": "Install an approved plugin into a project environment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_id": { "type": "integer" },
                    "environment_id": { "type": "integer" },
                    "plugin_slug": { "type": "string" },
                    "name": { "type": "string" },
                    "config": { "type": "object", "additionalProperties": { "type": "string" } },
                    "auto_deploy": { "type": "boolean" }
                },
                "required": ["project_id", "plugin_slug"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "deploy_service",
            "description": "Deploy or redeploy a service.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "stop_service",
            "description": "Stop a running service container.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "delete_service",
            "description": "Schedule 7-day deletion (default) or purge immediately (runs pre-delete backup if attached).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "purge": { "type": "boolean" }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        },
        {
            "name": "restore_service",
            "description": "Cancel scheduled deletion for a service.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "get_service_logs",
            "description": "Fetch newest-first timestamped runtime or build logs (default 50 lines).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "source": { "type": "string", "enum": ["runtime", "build"] },
                    "limit": { "type": "integer" }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "update_service_env",
            "description": "Set or unset env vars on a service (auto-redeploys if running).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "set": { "type": "object", "additionalProperties": { "type": "string" } },
                    "unset": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "query_database",
            "description": "Run SQL (PostgreSQL/SQLite) or Redis query. Writes require Read & Write token.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "query": { "type": "string" }
                },
                "required": ["service_id", "query"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_service_backups",
            "description": "List encrypted backup snapshots for a service or backups plugin.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "limit": { "type": "integer" }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_service_backup",
            "description": "Capture an immediate encrypted backup snapshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "target_service_id": { "type": "integer" }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "restore_service_backup",
            "description": "Restore a completed encrypted backup snapshot into its service.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "backup_id": { "type": "integer" }
                },
                "required": ["service_id", "backup_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true }
        }
    ]) {
        tools.extend(core_tools);
    }
    if let Value::Array(hub_tools) = json!([
        {
            "name": "list_plugins",
            "description": "Search approved plugins in the Plugin Hub.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "category": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "submit_plugin",
            "description": "Submit a homebody-plugin.toml plugin to the admin approval bucket. Checks duplicates first and ensures a 16x16 pixel logo.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_toml": { "type": "string", "description": "Valid homebody-plugin.toml manifest." },
                    "source_url": { "type": "string" },
                    "logo_svg": { "type": "string", "description": "Optional crisp pixel-art SVG (<=32x32 <rect> grid); smooth SVGs are replaced with a pixel equivalent." },
                    "logo_url": { "type": "string", "description": "Optional HTTPS PNG/JPEG/WebP/GIF logo URL to pixelate into 16x16 pixel SVG." }
                },
                "required": ["manifest_toml"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_pending_plugins",
            "description": "[Admin] List plugins waiting in the admin approval bucket with audit summaries.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "review_plugin",
            "description": "[Admin] Audit, approve, or reject a plugin in the approval bucket.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "action": { "type": "string", "enum": ["audit", "approve", "reject"] },
                    "notes": { "type": "string" }
                },
                "required": ["slug", "action"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_templates",
            "description": "List approved official and community project templates.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "category": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_project_from_template",
            "description": "Create a new project pre-wired from an approved project template slug.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "template_slug": { "type": "string" },
                    "name": { "type": "string" },
                    "description": { "type": "string" },
                    "logo": { "type": "string" },
                    "team_id": { "type": "integer" }
                },
                "required": ["template_slug", "name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "apply_template",
            "description": "Apply an approved project template onto an existing project environment.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "template_slug": { "type": "string" },
                    "project_id": { "type": "integer" },
                    "environment_id": { "type": "integer" }
                },
                "required": ["template_slug", "project_id", "environment_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "submit_template",
            "description": "Submit a homebody-template.toml project blueprint (goes to admin review on homebody.cloud, auto-approved on self-hosted).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_toml": { "type": "string", "description": "Valid homebody-template.toml manifest." }
                },
                "required": ["manifest_toml"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_pending_templates",
            "description": "[Admin] List community project templates waiting in the admin approval bucket.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "review_template",
            "description": "[Admin] Approve or reject a community project template in the approval bucket.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "slug": { "type": "string" },
                    "action": { "type": "string", "enum": ["approve", "reject"] },
                    "reason": { "type": "string" }
                },
                "required": ["slug", "action"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_releases",
            "description": "List Homebody release notes (paginated, 10 per page by default).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "page": { "type": "integer", "minimum": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "get_release",
            "description": "Read a single release post by ID.",
            "inputSchema": {
                "type": "object",
                "properties": { "release_id": { "type": "integer" } },
                "required": ["release_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "draft_release_from_github",
            "description": "[Admin] Pull GitHub commits and contributor avatars since the last release commit or tag to draft a release.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "owner/repo (defaults to bytebury/homebody)." },
                    "from_ref": { "type": "string", "description": "Starting tag/SHA (optional; auto-uses last release commit or latest tag)." },
                    "to_ref": { "type": "string", "description": "Target branch/SHA (default main)." },
                    "version": { "type": "string", "description": "Optional release title/version." },
                    "limit": { "type": "integer", "description": "Max commits (default 30)." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "create_release",
            "description": "[Admin] Publish a new release note in Markdown with optional GitHub contributor credits and commit SHA.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "content": { "type": "string", "description": "Markdown body." },
                    "image_url": { "type": "string" },
                    "commit_sha": { "type": "string", "description": "Head Git commit SHA covered by this release." },
                    "contributors": {
                        "type": "array",
                        "description": "GitHub usernames or {login, avatar_url, commits} objects."
                    }
                },
                "required": ["title", "content"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "update_release",
            "description": "[Admin] Update an existing release note, commit SHA, and contributors.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "release_id": { "type": "integer" },
                    "title": { "type": "string" },
                    "content": { "type": "string" },
                    "image_url": { "type": "string" },
                    "commit_sha": { "type": "string" },
                    "contributors": {
                        "type": "array",
                        "description": "Optional replacement list of GitHub contributors."
                    }
                },
                "required": ["release_id", "title", "content"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_self_hosts",
            "description": "List linked self-hosted Homebody servers (Connect nodes) accessible to the user, including dashboard URLs, MCP endpoints, app routes, and team sharing.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "get_status_page",
            "description": "Inspect a Status Page plugin service: public URL, 30-day uptime, monitor statuses, latency, and active incidents.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "manage_status_incident",
            "description": "Create, update, resolve, or delete an incident on a Status Page plugin service.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "action": { "type": "string", "enum": ["create", "update", "resolve", "delete"] },
                    "incident_id": { "type": "integer" },
                    "title": { "type": "string" },
                    "body": { "type": "string" },
                    "status": { "type": "string", "enum": ["investigating", "identified", "monitoring", "resolved"] },
                    "impact": { "type": "string", "enum": ["none", "minor", "major", "critical"] }
                },
                "required": ["service_id", "action"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "scale_service_replicas",
            "description": "Scale a stateless application service between 1 and 8 load-balanced replicas. Triggers a zero-downtime rollout if already running.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "replicas": { "type": "integer", "minimum": 1, "maximum": 8 }
                },
                "required": ["service_id", "replicas"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "get_load_balancer",
            "description": "Inspect a native Load Balancer plugin service: algorithm, health checks, sticky sessions, domains, and live backend health/connection stats.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "configure_load_balancer",
            "description": "Configure a native Load Balancer plugin: update routing settings or add/update/remove a local or external HTTPS backend.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "action": { "type": "string", "enum": ["update_config", "add_backend", "update_backend", "remove_backend", "enable_edge_geo", "disable_edge_geo"] },
                    "algorithm": { "type": "string", "enum": ["round_robin", "least_connections", "ip_hash", "weighted"] },
                    "health_path": { "type": "string" },
                    "health_interval_secs": { "type": "integer", "minimum": 5, "maximum": 300 },
                    "unhealthy_threshold": { "type": "integer", "minimum": 1, "maximum": 10 },
                    "sticky_sessions": { "type": "boolean" },
                    "backend_id": { "type": "integer" },
                    "target_service_id": { "type": "integer" },
                    "external_url": { "type": "string" },
                    "label": { "type": "string" },
                    "region": { "type": "string" },
                    "path_prefix": { "type": "string" },
                    "weight": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "enabled": { "type": "boolean" },
                    "is_backup": { "type": "boolean" }
                },
                "required": ["service_id", "action"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "list_worm_events",
            "description": "Search and read permanent Write-Once Read-Many (WORM) audit log entries for a worm-audit plugin service (supports full-text query, source, severity, actor, and UTC date range).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "query": { "type": "string" },
                    "source": { "type": "string", "enum": ["platform", "app", "http", "webhook", "vault"] },
                    "severity": { "type": "string", "enum": ["info", "notice", "warning", "critical"] },
                    "actor": { "type": "string" },
                    "from": { "type": "string", "description": "UTC RFC3339 timestamp or YYYY-MM-DD" },
                    "to": { "type": "string", "description": "UTC RFC3339 timestamp or YYYY-MM-DD" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "verify_worm_chain",
            "description": "Cryptographically verify the entire SHA-256 hash chain and HMAC server seals for a WORM Audit Log plugin service.",
            "inputSchema": {
                "type": "object",
                "properties": { "service_id": { "type": "integer" } },
                "required": ["service_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "list_fleet_nodes",
            "description": "List paired regional Fleet Servers (multi-server deploy targets) with region, online status, specs, and public HTTPS URL.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "set_service_fleet_targets",
            "description": "Assign regional Fleet Server IDs to a stateless application service so every deploy rolls out across those regions automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "service_id": { "type": "integer" },
                    "fleet_node_ids": {
                        "type": "array",
                        "items": { "type": "integer" }
                    },
                    "replicas_per_region": { "type": "integer", "minimum": 1, "maximum": 8 }
                },
                "required": ["service_id", "fleet_node_ids"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false }
        },
        {
            "name": "get_node_status",
            "description": "[Admin] Host CPU, RAM, disk, Docker, and Backups posture.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true }
        },
        {
            "name": "search_docs",
            "description": "Search Homebody docs or fetch one page by slug.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "slug": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true }
        }
    ]) {
        tools.extend(hub_tools);
    }
    Value::Array(tools)
}

fn resource_definitions() -> Value {
    let mut resources: Vec<Value> = docs::all_pages()
        .iter()
        .map(|p| {
            json!({
                "uri": format!("homebody://docs/{}", p.slug),
                "name": p.title,
                "description": p.description,
                "mimeType": "text/markdown",
            })
        })
        .collect();

    resources.push(json!({
        "uri": "homebody://node/status",
        "name": "Node & Host Status",
        "description": "Live CPU, memory, disk, Docker posture, and Backups status.",
        "mimeType": "application/json",
    }));

    Value::Array(resources)
}

async fn read_resource(
    state: &SharedState,
    user: &User,
    uri: &str,
) -> std::result::Result<Value, String> {
    if let Some(slug) = uri.strip_prefix("homebody://docs/") {
        let page = docs::find_page(slug).ok_or_else(|| format!("Unknown doc resource: {uri}"))?;
        return Ok(json!({
            "uri": format!("homebody://docs/{}", page.slug),
            "mimeType": "text/markdown",
            "text": page.markdown,
        }));
    }
    if uri == "homebody://node/status" {
        if !can_access_node(user) {
            return Err("Admin privileges are required to read host node status.".to_string());
        }
        let status = compact_json(build_node_status(state).await);
        return Ok(json!({
            "uri": uri,
            "mimeType": "application/json",
            "text": serde_json::to_string(&status).unwrap_or_default(),
        }));
    }
    Err(format!("Unknown resource URI: {uri}"))
}

fn can_access_node(user: &User) -> bool {
    user.is_admin() && !connect::is_relay_enabled()
}

fn arg_i32(args: &Value, key: &str) -> std::result::Result<PrimaryKey, String> {
    args.get(key)
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .ok_or_else(|| format!("Missing or invalid integer `{key}`."))
}

fn arg_str<'a>(args: &'a Value, key: &str) -> std::result::Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing non-empty string `{key}`."))
}

fn require_write_scope(token: &ApiToken) -> std::result::Result<(), String> {
    if token.can_write() {
        Ok(())
    } else {
        Err("Read-only token cannot perform write actions. Create a Read & Write token in Settings > API & MCP.".to_string())
    }
}

async fn dispatch_tool(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    name: &str,
    args: &Value,
) -> Value {
    let requires_host_admin = matches!(name, "get_node_status" | "list_fleet_nodes");
    if requires_host_admin && let Err(e) = crate::infra::api::ensure_local_host_admin(user) {
        return tool_err(e.public_message());
    }

    let requires_projects_access = matches!(
        name,
        "list_projects"
            | "get_project"
            | "create_project"
            | "update_project"
            | "create_environment"
            | "delete_environment"
            | "deploy_environment"
            | "get_service"
            | "create_service"
            | "install_plugin"
            | "deploy_service"
            | "stop_service"
            | "delete_service"
            | "restore_service"
            | "get_service_logs"
            | "update_service_env"
            | "query_database"
            | "list_service_backups"
            | "create_service_backup"
            | "list_worm_events"
            | "verify_worm_chain"
            | "restore_service_backup"
            | "get_status_page"
            | "manage_status_incident"
            | "scale_service_replicas"
            | "get_load_balancer"
            | "configure_load_balancer"
            | "set_service_fleet_targets"
            | "create_project_from_template"
            | "apply_template"
    );
    if requires_projects_access && let Err(e) = crate::infra::api::ensure_projects_access(user) {
        return tool_err(e.public_message());
    }

    match name {
        "list_projects" => tool_list_projects(state, user).await,
        "get_project" => tool_get_project(state, user, args).await,
        "create_project" => tool_create_project(state, token, user, args).await,
        "update_project" => tool_update_project(state, token, user, args).await,
        "create_environment" => tool_create_environment(state, token, user, args).await,
        "delete_environment" => tool_delete_environment(state, token, user, args).await,
        "deploy_environment" => tool_deploy_environment(state, token, user, args).await,
        "get_service" => tool_get_service(state, user, args).await,
        "create_service" => tool_create_service(state, token, user, args).await,
        "install_plugin" => tool_install_plugin(state, token, user, args).await,
        "deploy_service" => tool_deploy_service(state, token, user, args).await,
        "stop_service" => tool_stop_service(state, token, user, args).await,
        "delete_service" => tool_delete_service(state, token, user, args).await,
        "restore_service" => tool_restore_service(state, token, user, args).await,
        "get_service_logs" => tool_get_service_logs(state, user, args).await,
        "update_service_env" => tool_update_service_env(state, token, user, args).await,
        "query_database" => tool_query_database(state, token, user, args).await,
        "list_service_backups" => tool_list_service_backups(state, user, args).await,
        "create_service_backup" => tool_create_service_backup(state, token, user, args).await,
        "restore_service_backup" => tool_restore_service_backup(state, token, user, args).await,
        "list_plugins" => tool_list_plugins(state, args).await,
        "submit_plugin" => tool_submit_plugin(state, token, user, args).await,
        "list_pending_plugins" => tool_list_pending_plugins(state, user).await,
        "review_plugin" => tool_review_plugin(state, token, user, args).await,
        "list_templates" => tool_list_templates(state, user, args).await,
        "create_project_from_template" => {
            tool_create_project_from_template(state, token, user, args).await
        }
        "apply_template" => tool_apply_template(state, token, user, args).await,
        "submit_template" => tool_submit_template(state, token, user, args).await,
        "list_pending_templates" => tool_list_pending_templates(state, user).await,
        "review_template" => tool_review_template(state, token, user, args).await,
        "list_releases" => tool_list_releases(state, args).await,
        "get_release" => tool_get_release(state, args).await,
        "draft_release_from_github" => tool_draft_release_from_github(state, user, args).await,
        "create_release" => tool_create_release(state, token, user, args).await,
        "update_release" => tool_update_release(state, token, user, args).await,
        "list_self_hosts" => tool_list_self_hosts(state, user).await,
        "get_status_page" => tool_get_status_page(state, user, args).await,
        "manage_status_incident" => tool_manage_status_incident(state, token, user, args).await,
        "scale_service_replicas" => tool_scale_service_replicas(state, token, user, args).await,
        "get_load_balancer" => tool_get_load_balancer(state, user, args).await,
        "configure_load_balancer" => tool_configure_load_balancer(state, token, user, args).await,
        "list_worm_events" => tool_list_worm_events(state, user, args).await,
        "verify_worm_chain" => tool_verify_worm_chain(state, user, args).await,
        "list_fleet_nodes" => tool_list_fleet_nodes(state, user).await,
        "set_service_fleet_targets" => {
            tool_set_service_fleet_targets(state, token, user, args).await
        }
        "get_node_status" => tool_get_node_status(state, user).await,
        "search_docs" => tool_search_docs(args),
        other => tool_err(format!("Unknown tool: {other}")),
    }
}

async fn tool_list_projects(state: &SharedState, user: &User) -> Value {
    let projects = match Project::list_visible(state.db.as_ref(), user).await {
        Ok(p) => p,
        Err(err) => return tool_err(err.to_string()),
    };
    let items: Vec<Value> = projects
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "slug": p.slug.as_str(),
                "description": p.description,
                "team_id": p.team_id,
                "auto_deploy": p.auto_deploy,
            })
        })
        .collect();
    tool_ok(json!({ "projects": items, "count": items.len() }))
}

async fn tool_get_project(state: &SharedState, user: &User, args: &Value) -> Value {
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let project = match Project::find_by_id(state.db.as_ref(), project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    let (month_since, month_until, month_label) =
        crate::domain::usage::current_month_window(Utc::now());
    let (envs_res, svcs_res, usage_res) = tokio::join!(
        Environment::list_for_project(state.db.as_ref(), project.id),
        Service::list_mcp_summaries_for_project(state.db.as_ref(), project.id),
        crate::domain::usage::UsageBucket::summarize_for_project(
            state.db.as_ref(),
            project.id,
            month_since,
            month_until,
            month_label,
        ),
    );
    let month_usage = usage_res.ok().filter(|u| u.has_data()).map(|u| {
        json!({
            "period": u.period_label,
            "vcpu_hours": (u.vcpu_hours() * 100.0).round() / 100.0,
            "memory_gib_hours": (u.memory_gib_hours() * 100.0).round() / 100.0,
            "disk_gib_hours": (u.disk_gib_hours() * 100.0).round() / 100.0,
            "egress_bytes": u.egress_bytes,
            "build_seconds": u.build_seconds,
        })
    });
    let envs = envs_res.unwrap_or_default();
    let mut svcs_by_env: std::collections::HashMap<PrimaryKey, Vec<_>> =
        std::collections::HashMap::new();
    for s in svcs_res.unwrap_or_default() {
        svcs_by_env.entry(s.environment_id).or_default().push(s);
    }

    let mut env_views = Vec::with_capacity(envs.len());
    for env in envs {
        let services = svcs_by_env.remove(&env.id).unwrap_or_default();
        let svc_views: Vec<Value> = services
            .into_iter()
            .map(|s| {
                let db_kind = {
                    let img = s.image.to_ascii_lowercase();
                    let slug = s.slug.as_str();
                    if img.contains("postgres") || slug.starts_with("postgres") {
                        Some("postgres")
                    } else if img.contains("redis")
                        || img.contains("valkey")
                        || slug.starts_with("redis")
                        || slug.starts_with("valkey")
                    {
                        Some("redis")
                    } else if img.contains("sqlite")
                        || img.contains("litestream")
                        || slug.starts_with("sqlite")
                    {
                        Some("sqlite")
                    } else {
                        None
                    }
                };
                json!({
                    "id": s.id,
                    "name": s.name,
                    "slug": s.slug.as_str(),
                    "status": s.status.as_str(),
                    "image": s.image,
                    "internal_host": format!("{}:{}", s.internal_hostname(), s.internal_port),
                    "public_domain": s.public_domain,
                    "serverless": s.serverless,
                    "build_only": s.build_only,
                    "db": db_kind,
                })
            })
            .collect();
        env_views.push(json!({
            "id": env.id,
            "name": env.name,
            "slug": env.slug.as_str(),
            "is_production": env.is_production,
            "base_environment_id": env.base_environment_id,
            "services": svc_views,
        }));
    }

    tool_ok(json!({
        "id": project.id,
        "name": project.name,
        "slug": project.slug.as_str(),
        "description": project.description,
        "auto_deploy": project.auto_deploy,
        "pr_environments": project.pr_environments,
        "pr_base_environment_id": project.pr_base_environment_id,
        "cdn_caching": project.cdn_caching,
        "month_usage": month_usage,
        "environments": env_views,
    }))
}

async fn tool_create_project(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let name = match arg_str(args, "name") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let description = args
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let team_id = args
        .get("team_id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());

    match state
        .orchestrator
        .create_project_with_options(user, name, description, "rocket", team_id)
        .await
    {
        Ok(project) => {
            let default_env_id = Environment::list_for_project(state.db.as_ref(), project.id)
                .await
                .ok()
                .and_then(|envs| envs.first().map(|e| e.id));
            tool_ok(json!({
                "id": project.id,
                "name": project.name,
                "slug": project.slug.as_str(),
                "default_environment_id": default_env_id,
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_update_project(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let current = match Project::find_by_id(state.db.as_ref(), project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| current.name.clone());
    let description = args
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| current.description.clone());
    let auto_deploy = args
        .get("auto_deploy")
        .and_then(Value::as_bool)
        .unwrap_or(current.auto_deploy);
    let pr_environments = args
        .get("pr_environments")
        .and_then(Value::as_bool)
        .unwrap_or(current.pr_environments);
    let pr_base_environment_id = match args.get("pr_base_environment_id") {
        Some(Value::Null) => None,
        Some(v) => match v.as_i64().and_then(|n| i32::try_from(n).ok()) {
            Some(id) => Some(id),
            None => {
                return tool_err(
                    "`pr_base_environment_id` must be an integer environment ID or null.",
                );
            }
        },
        None => current.pr_base_environment_id,
    };
    let cdn_caching = args
        .get("cdn_caching")
        .and_then(Value::as_bool)
        .unwrap_or(current.cdn_caching);

    match state
        .orchestrator
        .update_project(
            user,
            project_id,
            UpdateProject {
                name,
                description,
                logo: current.logo,
                team_id: current.team_id,
                auto_deploy,
                pr_environments,
                pr_base_environment_id,
                cdn_caching,
            },
        )
        .await
    {
        Ok(p) => tool_ok(json!({
            "id": p.id,
            "name": p.name,
            "slug": p.slug.as_str(),
            "auto_deploy": p.auto_deploy,
            "pr_environments": p.pr_environments,
            "pr_base_environment_id": p.pr_base_environment_id,
            "cdn_caching": p.cdn_caching,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_create_environment(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let name = match arg_str(args, "name") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let base_environment_id = args
        .get("base_environment_id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());
    let blank_secrets = args
        .get("blank_secrets")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match state
        .orchestrator
        .create_environment_with_options(user, project_id, name, base_environment_id, blank_secrets)
        .await
    {
        Ok(env) => tool_ok(json!({
            "id": env.id,
            "project_id": env.project_id,
            "name": env.name,
            "slug": env.slug.as_str(),
            "cloned_from_environment_id": base_environment_id,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_delete_environment(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let environment_id = match arg_i32(args, "environment_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state
        .orchestrator
        .delete_environment(user, project_id, environment_id)
        .await
    {
        Ok(()) => tool_ok(json!({
            "deleted": true,
            "project_id": project_id,
            "environment_id": environment_id,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_deploy_environment(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let environment_id = match arg_i32(args, "environment_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state
        .orchestrator
        .deploy_environment(user, project_id, environment_id)
        .await
    {
        Ok(deployed_count) => tool_ok(json!({
            "project_id": project_id,
            "environment_id": environment_id,
            "services_deployed": deployed_count,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_list_templates(state: &SharedState, user: &User, args: &Value) -> Value {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let category = args
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .clamp(1, 100) as usize;

    let listed = match state
        .template_use_cases
        .list
        .execute(Some(user), Some(&category), Some(&query), false)
        .await
    {
        Ok(res) => res,
        Err(e) => return tool_err(e.public_message()),
    };

    let items: Vec<Value> = listed
        .templates
        .into_iter()
        .take(limit)
        .map(|t| {
            let services = t.service_badges();
            json!({
                "slug": t.slug.as_str(),
                "name": t.name,
                "description": t.description,
                "category": t.category,
                "source_kind": t.source_kind,
                "author": t.author,
                "version": t.version,
                "services": services,
                "use_count": t.use_count,
            })
        })
        .collect();
    tool_ok(json!({ "templates": items, "count": items.len() }))
}

async fn tool_apply_template(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let template_slug = match arg_str(args, "template_slug") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let environment_id = match arg_i32(args, "environment_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state
        .orchestrator
        .apply_template_to_environment(
            user,
            template_slug,
            project_id,
            environment_id,
            &BTreeMap::new(),
        )
        .await
    {
        Ok(services_added) => tool_ok(json!({
            "project_id": project_id,
            "environment_id": environment_id,
            "template_slug": template_slug,
            "services_added": services_added,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_list_pending_templates(state: &SharedState, user: &User) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    let pending = match ProjectTemplate::list_pending(state.db.as_ref()).await {
        Ok(list) => list,
        Err(e) => return tool_err(e.public_message()),
    };
    let known: std::collections::HashSet<String> = Plugin::list_enabled(state.db.as_ref())
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.is_approved())
        .map(|p| p.slug.to_string())
        .collect();
    let items: Vec<Value> = pending
        .into_iter()
        .map(|t| {
            let warnings = t
                .parsed_manifest()
                .map(|m| m.audit_warnings(&known))
                .unwrap_or_else(|e| vec![e.to_string()]);
            json!({
                "slug": t.slug.as_str(),
                "name": t.name,
                "author": t.author,
                "category": t.category,
                "services": t.service_badges(),
                "warnings": warnings,
                "created_at": t.created_at,
            })
        })
        .collect();
    tool_ok(json!({ "pending_templates": items, "count": items.len() }))
}

async fn tool_review_template(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let slug = match arg_str(args, "slug") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let action = match arg_str(args, "action") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let reason = args.get("reason").and_then(Value::as_str).unwrap_or("");
    let res = match action {
        "approve" => state.template_use_cases.review.approve(user, slug).await,
        "reject" => {
            state
                .template_use_cases
                .review
                .reject(user, slug, reason)
                .await
        }
        other => return tool_err(format!("Invalid action '{other}'. Use approve or reject.")),
    };
    match res {
        Ok(tpl) => tool_ok(json!({
            "slug": tpl.slug.as_str(),
            "name": tpl.name,
            "approval_status": tpl.approval_status,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_create_project_from_template(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let template_slug = match arg_str(args, "template_slug") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let name = match arg_str(args, "name") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let description = args
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let logo = args.get("logo").and_then(Value::as_str).unwrap_or("");
    let team_id = args
        .get("team_id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());

    match state
        .orchestrator
        .create_project_from_template(user, template_slug, name, description, logo, team_id)
        .await
    {
        Ok((project, services_created)) => {
            let default_env_id = Environment::list_for_project(state.db.as_ref(), project.id)
                .await
                .ok()
                .and_then(|envs| envs.first().map(|e| e.id));
            tool_ok(json!({
                "id": project.id,
                "name": project.name,
                "slug": project.slug.as_str(),
                "default_environment_id": default_env_id,
                "services_created": services_created,
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_submit_template(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let manifest_toml = match arg_str(args, "manifest_toml") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    match state
        .template_use_cases
        .submit
        .execute(user, manifest_toml)
        .await
    {
        Ok(tpl) => tool_ok(json!({
            "slug": tpl.slug.as_str(),
            "name": tpl.name,
            "approval_status": tpl.approval_status,
            "service_count": tpl.service_count(),
            "url": format!("/templates/{}", tpl.slug),
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_get_service(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    let (month_since, month_until, month_label) =
        crate::domain::usage::current_month_window(Utc::now());
    let (domains, deployments, fleet_targets, usage_res) = tokio::join!(
        Service::list_domains(state.db.as_ref(), service.id),
        Deployment::list_for_service(state.db.as_ref(), service.id, 5),
        crate::domain::fleet::ServiceFleetTarget::list_for_service(state.db.as_ref(), service.id),
        crate::domain::usage::UsageBucket::summarize_for_service(
            state.db.as_ref(),
            service.id,
            month_since,
            month_until,
            month_label,
        ),
    );
    let month_usage = usage_res.ok().filter(|u| u.has_data()).map(|u| {
        json!({
            "period": u.period_label,
            "vcpu_hours": (u.vcpu_hours() * 100.0).round() / 100.0,
            "memory_gib_hours": (u.memory_gib_hours() * 100.0).round() / 100.0,
            "disk_gib_hours": (u.disk_gib_hours() * 100.0).round() / 100.0,
            "egress_bytes": u.egress_bytes,
            "build_seconds": u.build_seconds,
        })
    });
    let domains = domains.unwrap_or_default();
    let deployments = deployments.unwrap_or_default();
    let fleet_targets: Vec<Value> = fleet_targets
        .unwrap_or_default()
        .into_iter()
        .map(|t| {
            json!({
                "fleet_node_id": t.fleet_node_id,
                "replicas": t.replicas,
                "status": t.status,
                "public_url": t.public_url,
                "last_error": t.last_error,
            })
        })
        .collect();

    let env_keys: Vec<&String> = service.env_vars.keys().collect();
    let domain_views: Vec<Value> = domains
        .into_iter()
        .map(|d| json!({ "hostname": d.hostname, "url": d.url, "provider": d.provider }))
        .collect();
    let deploy_views: Vec<Value> = deployments
        .into_iter()
        .map(|d| {
            json!({
                "id": d.id,
                "status": d.status.as_str(),
                "summary": d.summary,
                "started_at": d.started_at,
                "finished_at": d.finished_at,
            })
        })
        .collect();

    tool_ok(json!({
        "id": service.id,
        "project_id": service.project_id,
        "environment_id": service.environment_id,
        "name": service.name,
        "slug": service.slug.as_str(),
        "status": service.status.as_str(),
        "image": service.image,
        "source_kind": service.source_kind.as_str(),
        "git_repo": scrub_git_repo_credentials(&service.git_repo),
        "git_branch": service.git_branch,
        "internal_host": service.internal_hostname(),
        "internal_port": service.internal_port,
        "public_domain": service.public_domain,
        "domains": domain_views,
        "replicas": service.effective_replicas(),
        "cpu_limit_millicores": service.cpu_limit_millicores,
        "memory_limit_mb": service.memory_limit_mb,
        "pids_limit": service.pids_limit,
        "month_usage": month_usage,
        "fleet_targets": fleet_targets,
        "serverless": service.serverless,
        "idle_timeout_minutes": service.idle_timeout_minutes,
        "build_only": service.build_only,
        "db": db_viewer::DatabaseKind::detect(&service).map(|k| k.as_str()),
        "env_var_keys": env_keys,
        "last_deployed_at": service.last_deployed_at,
        "recent_deployments": deploy_views,
    }))
}

async fn tool_create_service(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let environment_id = match arg_i32(args, "environment_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let name = match arg_str(args, "name") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let source_kind = match args
        .get("source_kind")
        .and_then(Value::as_str)
        .unwrap_or("docker_image")
    {
        "git_repo" | "git" => ServiceSourceKind::Git,
        "docker_image" | "image" => ServiceSourceKind::Image,
        other => {
            return tool_err(format!(
                "Invalid source_kind '{other}'. Use `docker_image` or `git_repo`."
            ));
        }
    };
    let image = args.get("image").and_then(Value::as_str).unwrap_or("");
    let git_repo = args.get("git_repo").and_then(Value::as_str).unwrap_or("");
    let git_branch = args
        .get("git_branch")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let internal_port = args
        .get("internal_port")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok())
        .unwrap_or(8080);
    let build_only = args
        .get("build_only")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut env_lines = Vec::new();
    if let Some(obj) = args.get("env").and_then(Value::as_object) {
        for (k, v) in obj {
            let key = k.trim();
            if !crate::domain::service::is_valid_env_key(key) {
                return tool_err(format!("Invalid env key: `{k}`"));
            }
            let Some(s) = v.as_str() else {
                return tool_err(format!("Value for `{key}` must be a string."));
            };
            if s.contains('\n') || s.contains('\r') {
                return tool_err(format!("Multiline values are not supported for `{key}`."));
            }
            env_lines.push(format!("{key}={s}"));
        }
    }
    let raw_env = env_lines.join("\n");

    match state
        .orchestrator
        .create_service(
            user,
            project_id,
            environment_id,
            name,
            source_kind,
            image,
            git_repo,
            git_branch,
            "",
            internal_port,
            "",
            &raw_env,
        )
        .await
    {
        Ok(svc) => {
            let applied_build_only = if build_only && svc.supports_build_only() {
                if let Err(err) = Service::update_build_only(state.db.as_ref(), svc.id, true).await
                {
                    return tool_err(err.public_message());
                }
                true
            } else {
                false
            };
            tool_ok(json!({
                "id": svc.id,
                "project_id": svc.project_id,
                "environment_id": svc.environment_id,
                "name": svc.name,
                "slug": svc.slug.as_str(),
                "status": svc.status.as_str(),
                "build_only": applied_build_only,
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_install_plugin(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let project_id = match arg_i32(args, "project_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let plugin_slug = match arg_str(args, "plugin_slug") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let environment_id = args
        .get("environment_id")
        .and_then(Value::as_i64)
        .and_then(|v| i32::try_from(v).ok());
    let custom_name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut overrides = BTreeMap::new();
    if let Some(obj) = args.get("config").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                overrides.insert(k.clone(), s.to_string());
            }
        }
    }

    let auto_deploy = args
        .get("auto_deploy")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    match state
        .orchestrator
        .install_plugin(
            user,
            plugin_slug,
            project_id,
            environment_id,
            custom_name,
            &overrides,
        )
        .await
    {
        Ok(mut svc) => {
            if auto_deploy
                && !svc.is_native_builtin_plugin()
                && state
                    .orchestrator
                    .deploy_service(user, svc.id)
                    .await
                    .is_ok()
                && let Ok(refreshed) = Service::find_by_id(state.db.as_ref(), svc.id).await
            {
                svc = refreshed;
            }
            tool_ok(json!({
                "service_id": svc.id,
                "name": svc.name,
                "slug": svc.slug.as_str(),
                "status": svc.status.as_str(),
                "internal_host": format!("{}:{}", svc.internal_hostname(), svc.internal_port),
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_deploy_service(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state.orchestrator.deploy_service(user, service_id).await {
        Ok(dep) => tool_ok(json!({
            "deployment_id": dep.id,
            "service_id": dep.service_id,
            "status": dep.status.as_str(),
            "summary": dep.summary,
            "started_at": dep.started_at,
            "finished_at": dep.finished_at,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_stop_service(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state.orchestrator.stop_service(user, service_id).await {
        Ok(()) => tool_ok(json!({ "service_id": service_id, "status": "stopped" })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_delete_service(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let purge = args.get("purge").and_then(Value::as_bool).unwrap_or(false);
    let res = if purge {
        state.orchestrator.purge_service_now(user, service_id).await
    } else {
        state.orchestrator.delete_service(user, service_id).await
    };
    match res {
        Ok(project_id) => tool_ok(json!({
            "service_id": service_id,
            "project_id": project_id,
            "action": if purge { "purged" } else { "scheduled_for_deletion_7d" },
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_restore_service(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    match state.orchestrator.restore_service(user, service_id).await {
        Ok(project_id) => tool_ok(json!({
            "service_id": service_id,
            "project_id": project_id,
            "restored": true,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_get_service_logs(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let source = args
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("runtime");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 400) as usize;

    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }

    if source == "build" {
        let deployments = Deployment::list_for_service(state.db.as_ref(), service.id, 1)
            .await
            .unwrap_or_default();
        let Some(latest) = deployments.into_iter().next() else {
            return tool_text_ok("No deployments recorded yet.");
        };
        let formatted =
            log_format::format_log_lines_with_fallback(&latest.logs, Some(latest.started_at));
        let lines: Vec<String> = formatted
            .into_iter()
            .take(limit)
            .map(|l| format!("{} {}", l.timestamp_fallback, l.text))
            .collect();
        return tool_ok(json!({
            "deployment_id": latest.id,
            "status": latest.status.as_str(),
            "lines": lines,
        }));
    }

    let raw = match state.orchestrator.runtime_logs(user, service.id).await {
        Ok(r) => r.unwrap_or_default(),
        Err(e) => return tool_err(e.public_message()),
    };
    if raw.trim().is_empty() {
        return tool_text_ok("No runtime container logs available yet.");
    }
    let formatted = log_format::format_log_lines(&raw);
    let lines: Vec<String> = formatted
        .into_iter()
        .take(limit)
        .map(|l| {
            let prefix = l.timestamp_utc.as_deref().unwrap_or(&l.timestamp_fallback);
            format!("{prefix} {}", l.text)
        })
        .collect();

    tool_ok(json!({ "lines": lines }))
}

async fn tool_update_service_env(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_write(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }

    let mut merged: BTreeMap<String, String> = service.env_vars.clone();
    if let Some(obj) = args.get("set").and_then(Value::as_object) {
        for (k, v) in obj {
            let key = k.trim();
            if !crate::domain::service::is_valid_env_key(key) {
                return tool_err(format!("Invalid env key: `{k}`"));
            }
            let Some(val) = v.as_str() else {
                return tool_err(format!("Value for `{key}` must be a string."));
            };
            if val.contains('\n') || val.contains('\r') {
                return tool_err(format!("Multiline values not supported for `{key}`."));
            }
            merged.insert(key.to_string(), val.to_string());
        }
    }
    if let Some(arr) = args.get("unset").and_then(Value::as_array) {
        for item in arr {
            if let Some(k) = item.as_str() {
                merged.remove(k.trim());
            }
        }
    }

    let keys: Vec<String> = merged.keys().cloned().collect();
    match state
        .orchestrator
        .update_service_env_map(user, service.id, merged)
        .await
    {
        Ok(redeployed) => tool_ok(json!({
            "service_id": service.id,
            "env_var_keys": keys,
            "redeployed": redeployed,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_list_service_backups(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let limit = args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(20)
        .clamp(1, 50);

    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }

    let rows = if service.is_backups_plugin() {
        backups::ServiceBackup::list_for_environment(
            state.db.as_ref(),
            project.id,
            service.environment_id,
            limit,
        )
        .await
    } else {
        backups::ServiceBackup::list_for_service(state.db.as_ref(), service.id, limit).await
    };

    let rows = match rows {
        Ok(r) => r,
        Err(e) => return tool_err(e.public_message()),
    };

    let items: Vec<Value> = rows
        .into_iter()
        .map(|b| {
            json!({
                "id": b.id,
                "service_id": b.service_id,
                "service_name": b.service_name,
                "deleted": b.is_service_deleted(),
                "engine": b.engine,
                "trigger": b.trigger_kind,
                "status": b.status,
                "size": b.size_label(),
                "created_at": b.created_at,
            })
        })
        .collect();

    tool_ok(json!({ "backups": items, "count": items.len() }))
}

async fn tool_create_service_backup(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    // Enforce project write authorization BEFORE inspecting plugin attachment
    // state so cross-tenant probes cannot infer service metadata.
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_write(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    let target_service_id = if service.is_backups_plugin() {
        if let Some(explicit) = args
            .get("target_service_id")
            .and_then(Value::as_i64)
            .and_then(|v| PrimaryKey::try_from(v).ok())
        {
            explicit
        } else {
            let attached = service.backups_attached_ids();
            match attached.as_slice() {
                [single] => *single,
                [] => {
                    return tool_err(
                        "No target database services are attached to this Backups plugin.",
                    );
                }
                _ => {
                    return tool_err(
                        "Multiple services are attached to this Backups plugin; pass the database's `service_id` directly.",
                    );
                }
            }
        }
    } else {
        service.id
    };
    match state
        .orchestrator
        .trigger_service_backup(user, service.project_id, service.id, target_service_id)
        .await
    {
        Ok(b) => tool_ok(json!({
            "id": b.id,
            "service_name": b.service_name,
            "engine": b.engine,
            "status": b.status,
            "size": b.size_label(),
            "summary": b.summary,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_restore_service_backup(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let backup_id = match arg_i32(args, "backup_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    match state
        .orchestrator
        .restore_service_backup(user, service.project_id, service.id, backup_id)
        .await
    {
        Ok(msg) => tool_ok(json!({ "restored": true, "message": msg })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_query_database(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let query = match arg_str(args, "query") {
        Ok(q) => q,
        Err(e) => return tool_err(e),
    };

    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    let Some(kind) = db_viewer::DatabaseKind::detect(&service) else {
        return tool_err("This service is not a PostgreSQL, SQLite, or Redis database.");
    };

    let safe_read_only = db_viewer::is_safe_read_only_query(kind, query);
    let can_write_db = if token.can_write() {
        match Project::ensure_user_can_write(state.db.as_ref(), user, &project).await {
            Ok(()) => true,
            Err(e) if !safe_read_only => return tool_err(e.public_message()),
            Err(_) => false,
        }
    } else {
        if !safe_read_only {
            return tool_err("This token only has `read` scope; a `write` token is required.");
        }
        false
    };
    if !can_write_db
        && let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await
    {
        return tool_err(e.public_message());
    }

    let env = match Environment::find_by_id(state.db.as_ref(), service.environment_id).await {
        Ok(e) => e,
        Err(e) => return tool_err(e.public_message()),
    };

    let enforce_read_only = !can_write_db;
    let view = db_viewer::run_query_for_service(
        state.db.as_ref(),
        &project,
        &env,
        &service,
        query,
        enforce_read_only,
        false,
    )
    .await;
    if let Some(err) = view.error {
        return tool_err(err);
    }
    let Some(qr) = view.result else {
        return tool_err("Query produced no result.");
    };
    if let Some(err) = qr.error {
        return tool_err(err);
    }

    tool_ok(json!({
        "database": view.db_name,
        "kind": view.kind.as_str(),
        "duration_ms": qr.duration_ms,
        "row_count": qr.row_count,
        "truncated": qr.truncated,
        "message": qr.message,
        "columns": qr.columns,
        "rows": qr.rows,
    }))
}

async fn tool_list_plugins(state: &SharedState, args: &Value) -> Value {
    let query = args.get("query").and_then(Value::as_str);
    let category = args.get("category").and_then(Value::as_str);
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(30)
        .clamp(1, 100) as usize;
    let listed = match state
        .plugin_use_cases
        .list
        .execute(None, category, query, false, false)
        .await
    {
        Ok(r) => r,
        Err(e) => return tool_err(e.public_message()),
    };
    let items: Vec<Value> = listed
        .plugins
        .into_iter()
        .take(limit)
        .map(|p| {
            json!({
                "slug": p.slug.as_str(),
                "name": p.name,
                "version": p.version,
                "category": p.category.as_str(),
                "official": p.is_official,
                "deprecated": p.is_deprecated(),
                "deprecated_by": p.deprecated_by(),
                "description": p.description,
            })
        })
        .collect();
    tool_ok(json!({ "plugins": items, "count": items.len() }))
}

async fn tool_submit_plugin(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let manifest_toml = match arg_str(args, "manifest_toml") {
        Ok(m) => m,
        Err(e) => return tool_err(e),
    };
    let source_url = args.get("source_url").and_then(Value::as_str).unwrap_or("");
    let logo_svg = args.get("logo_svg").and_then(Value::as_str);
    let logo_url = args.get("logo_url").and_then(Value::as_str);

    match state
        .plugin_use_cases
        .submit
        .execute(
            user,
            crate::use_cases::plugin::submit_plugin_use_case::SubmitPluginInput {
                manifest_toml,
                source_url,
                logo_svg,
                logo_url,
            },
        )
        .await
    {
        Ok((plugin, logo)) => {
            let audit = plugin.audit_report();
            tool_ok(json!({
                "id": plugin.id,
                "slug": plugin.slug.as_str(),
                "name": plugin.name,
                "version": plugin.version,
                "approval_status": plugin.approval_status,
                "logo_source": logo.source,
                "logo_note": logo.note,
                "audit_summary": audit.summary,
                "audit_checks": audit.checks,
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_list_pending_plugins(state: &SharedState, user: &User) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    let pending = match Plugin::list_pending(state.db.as_ref()).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    let items: Vec<Value> = pending
        .into_iter()
        .map(|p| {
            let audit = p.audit_report();
            json!({
                "id": p.id,
                "slug": p.slug.as_str(),
                "name": p.name,
                "version": p.version,
                "author": p.author,
                "category": p.category.as_str(),
                "image": p.runtime_image(),
                "has_pixel_logo": p.has_custom_pixel_logo(),
                "audit": audit.summary,
                "failures": audit.failures,
                "warnings": audit.warnings,
                "created_at": p.created_at,
            })
        })
        .collect();
    tool_ok(json!({ "pending": items, "count": items.len() }))
}

async fn tool_review_plugin(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    let slug = match arg_str(args, "slug") {
        Ok(s) => s,
        Err(e) => return tool_err(e),
    };
    let action = match arg_str(args, "action") {
        Ok(a) => a.to_ascii_lowercase(),
        Err(e) => return tool_err(e),
    };
    let notes = args.get("notes").and_then(Value::as_str).unwrap_or("");

    let plugin = match Plugin::find_by_slug(state.db.as_ref(), slug).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };

    match action.as_str() {
        "audit" => {
            let audit = plugin.audit_report();
            tool_ok(json!({
                "id": plugin.id,
                "slug": plugin.slug.as_str(),
                "name": plugin.name,
                "version": plugin.version,
                "author": plugin.author,
                "approval_status": plugin.approval_status,
                "source_url": plugin.source_url,
                "has_pixel_logo": plugin.has_custom_pixel_logo() || plugin.is_official,
                "audit": audit,
                "manifest_toml": plugin.manifest_toml,
            }))
        }
        "approve" => {
            if let Err(e) = require_write_scope(token) {
                return tool_err(e);
            }
            match state
                .orchestrator
                .approve_plugin(user, plugin.id, notes)
                .await
            {
                Ok(updated) => tool_ok(json!({
                    "id": updated.id,
                    "slug": updated.slug.as_str(),
                    "approval_status": updated.approval_status,
                    "enabled": updated.enabled,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "reject" => {
            if let Err(e) = require_write_scope(token) {
                return tool_err(e);
            }
            match state
                .orchestrator
                .reject_plugin(user, plugin.id, notes)
                .await
            {
                Ok(updated) => tool_ok(json!({
                    "id": updated.id,
                    "slug": updated.slug.as_str(),
                    "approval_status": updated.approval_status,
                    "review_notes": updated.review_notes,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        other => tool_err(format!(
            "Invalid review action `{other}` (use `audit`, `approve`, or `reject`)."
        )),
    }
}

fn parse_contributors_arg(args: &Value) -> Option<String> {
    let arr = args.get("contributors")?.as_array()?;
    let mut list = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(login) = item.as_str() {
            list.push(crate::domain::release_note::ReleaseContributor {
                login: login.to_string(),
                commits: 1,
                ..Default::default()
            });
        } else if let Ok(c) =
            serde_json::from_value::<crate::domain::release_note::ReleaseContributor>(item.clone())
        {
            list.push(c);
        }
    }
    let cleaned = crate::domain::release_note::sanitize_contributors(&list);
    Some(serde_json::to_string(&cleaned).unwrap_or_else(|_| "[]".to_string()))
}

async fn tool_draft_release_from_github(state: &SharedState, user: &User, args: &Value) -> Value {
    let repo = args.get("repo").and_then(Value::as_str).unwrap_or("");
    let from_ref = args.get("from_ref").and_then(Value::as_str).unwrap_or("");
    let to_ref = args.get("to_ref").and_then(Value::as_str).unwrap_or("");
    let version = args.get("version").and_then(Value::as_str).unwrap_or("");
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    match state
        .release_note_use_cases
        .draft_from_github
        .execute(
            user,
            crate::use_cases::release_note::draft_release_from_github_use_case::DraftReleaseInput {
                repo,
                from_ref,
                to_ref,
                version,
                limit,
            },
        )
        .await
    {
        Ok(draft) => tool_ok(json!({
            "repo": draft.repo,
            "compare_range": draft.compare_range,
            "head_commit_sha": draft.head_commit_sha,
            "title": draft.title,
            "version_source": draft.version_source,
            "previous_release": draft.previous_release,
            "content": draft.content,
            "commit_count": draft.commit_count,
            "contributors": draft.contributors,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_list_releases(state: &SharedState, args: &Value) -> Value {
    let page = args.get("page").and_then(Value::as_i64).unwrap_or(1).max(1);
    let page_size = args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(10)
        .clamp(1, 50);
    let paging = crate::infra::pagination::PagingInfo {
        page: Some(page),
        page_size: Some(page_size),
    };
    if !crate::infra::connect::is_relay_enabled() {
        let synced = crate::infra::releases_sync::synced_releases().await;
        if !synced.is_empty() {
            let paged = crate::infra::releases_sync::paginate_slice(&synced, &paging);
            let items: Vec<Value> = paged
                .data
                .iter()
                .map(|b| {
                    let contribs = b.contributors();
                    json!({
                        "id": b.id,
                        "title": b.title,
                        "slug": b.slug(),
                        "url": format!("/releases/{}/{}", b.id, b.slug()),
                        "commit_sha": b.commit_sha,
                        "contributors": contribs.iter().map(|c| c.login.as_str()).collect::<Vec<_>>(),
                        "created_at": b.created_at,
                        "updated_at": b.updated_at,
                    })
                })
                .collect();
            return tool_ok(json!({
                "releases": items,
                "count": items.len(),
                "page": paged.page,
                "page_size": paged.page_size,
                "total": paged.total,
                "total_pages": paged.total_pages(),
                "has_next_page": paged.has_next_page,
                "has_previous_page": paged.has_previous_page,
            }));
        }
    }
    let paged = match ReleaseNote::paginate_summaries(&state.db, &paging).await {
        Ok(r) => r,
        Err(e) => return tool_err(e.public_message()),
    };
    let items: Vec<Value> = paged
        .data
        .iter()
        .map(|b| {
            let contribs = b.contributors();
            let slug = b.slug();
            json!({
                "id": b.id,
                "title": b.title,
                "slug": slug,
                "url": format!("/releases/{}/{}", b.id, slug),
                "commit_sha": b.commit_sha,
                "contributors": contribs.iter().map(|c| c.login.as_str()).collect::<Vec<_>>(),
                "created_at": b.created_at,
                "updated_at": b.updated_at,
            })
        })
        .collect();
    tool_ok(json!({
        "releases": items,
        "count": items.len(),
        "page": paged.page,
        "page_size": paged.page_size,
        "total": paged.total,
        "total_pages": paged.total_pages(),
        "has_next_page": paged.has_next_page,
        "has_previous_page": paged.has_previous_page,
    }))
}

async fn tool_get_release(state: &SharedState, args: &Value) -> Value {
    let release_id = match arg_i32(args, "release_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let blog = if !crate::infra::connect::is_relay_enabled()
        && let Some(synced) = crate::infra::releases_sync::find_synced_release(release_id).await
    {
        synced
    } else {
        match ReleaseNote::find_by_id(state.db.as_ref(), release_id).await {
            Ok(b) => b,
            Err(e) => return tool_err(e.public_message()),
        }
    };
    tool_ok(json!({
        "id": blog.id,
        "title": blog.title,
        "slug": blog.slug(),
        "content": blog.content.raw(),
        "cover_url": blog.cover_url(),
        "commit_sha": blog.commit_sha,
        "contributors": blog.contributors(),
        "created_at": blog.created_at,
        "updated_at": blog.updated_at,
    }))
}

async fn tool_create_release(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let title = match arg_str(args, "title") {
        Ok(t) => t.to_string(),
        Err(e) => return tool_err(e),
    };
    let content = match arg_str(args, "content") {
        Ok(c) => Markdown::from(c.to_string()),
        Err(e) => return tool_err(e),
    };
    let image_url = args
        .get("image_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let commit_sha = args
        .get("commit_sha")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let contributors_json = parse_contributors_arg(args).unwrap_or_else(|| "[]".to_string());

    let form = ReleaseNoteForm {
        title,
        content,
        image_url,
        remove_image: false,
        contributors_json,
        commit_sha,
    };
    if let Err(e) = form.validate() {
        return tool_err(e.public_message());
    }
    match state
        .release_note_use_cases
        .save
        .execute(user, None, ReleaseNoteSubmission { form, image: None })
        .await
    {
        Ok(blog) => tool_ok(json!({
            "id": blog.id,
            "title": blog.title,
            "url": format!("/releases/{}/{}", blog.id, blog.slug()),
            "commit_sha": blog.commit_sha,
            "contributors": blog.contributors().len(),
            "created_at": blog.created_at,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_update_release(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = crate::infra::api::ensure_cloud_hub_admin(user) {
        return tool_err(e.public_message());
    }
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let release_id = match arg_i32(args, "release_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let existing = match ReleaseNote::find_by_id(state.db.as_ref(), release_id).await {
        Ok(b) => b,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = user.ensure_can_write(&existing) {
        return tool_err(e.public_message());
    }
    let title = match arg_str(args, "title") {
        Ok(t) => t.to_string(),
        Err(e) => return tool_err(e),
    };
    let content = match arg_str(args, "content") {
        Ok(c) => Markdown::from(c.to_string()),
        Err(e) => return tool_err(e),
    };
    let image_url = args
        .get("image_url")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.image_url.clone());
    let commit_sha = args
        .get("commit_sha")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| existing.commit_sha.clone());
    let contributors_json =
        parse_contributors_arg(args).unwrap_or_else(|| existing.contributors_json.clone());

    let form = ReleaseNoteForm {
        title,
        content,
        image_url,
        remove_image: false,
        contributors_json,
        commit_sha,
    };
    if let Err(e) = form.validate() {
        return tool_err(e.public_message());
    }
    match state
        .release_note_use_cases
        .save
        .execute(
            user,
            Some(&existing),
            ReleaseNoteSubmission { form, image: None },
        )
        .await
    {
        Ok(blog) => tool_ok(json!({
            "id": blog.id,
            "title": blog.title,
            "url": format!("/releases/{}/{}", blog.id, blog.slug()),
            "commit_sha": blog.commit_sha,
            "contributors": blog.contributors().len(),
            "updated_at": blog.updated_at,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn build_node_status(state: &SharedState) -> Value {
    let (posture, telemetry, backups_status) = tokio::join!(
        node::inspect_node(),
        node::inspect_host_telemetry(),
        backups::inspect_status(state.db.as_ref(), None, None),
    );
    json!({
        "hostname": telemetry.hostname,
        "os": telemetry.os_name,
        "uptime": telemetry.uptime,
        "cpu_pct": telemetry.cpu_pct,
        "cpu_cores": telemetry.cpu_cores,
        "load_1m": telemetry.load_1m,
        "load_5m": telemetry.load_5m,
        "memory_pct": telemetry.mem_pct,
        "memory_used": telemetry.mem_used_label(),
        "memory_total": telemetry.mem_total_label(),
        "disk_pct": telemetry.disk_pct,
        "disk_available": telemetry.disk_avail_label(),
        "docker_ready": posture.docker_ready,
        "firewall_active": posture.firewall_active,
        "cloudflared_running": posture.cloudflared.running,
        "backups": {
            "backend": backups_status.config.backend.as_str(),
            "schedule": backups_status.config.schedule.as_str(),
            "retention_count": backups_status.config.retention_count,
            "pre_delete_snapshot": backups_status.config.pre_delete_snapshot,
            "total_snapshots": backups_status.total_snapshots,
            "total_size": backups_status.total_size_label,
            "archived_snapshots": backups_status.archived_backups.len(),
        }
    })
}

async fn tool_list_self_hosts(state: &SharedState, user: &User) -> Value {
    if connect::is_relay_enabled() {
        let nodes = match connect::relay_list_user_nodes(state.db.as_ref(), user).await {
            Ok(n) => n,
            Err(err) => return tool_err(err.to_string()),
        };
        let max_nodes = connect::max_nodes_for_user(user);
        let items: Vec<Value> = nodes
            .into_iter()
            .map(|n| {
                let routes: Vec<Value> = n
                    .routes
                    .into_iter()
                    .map(|r| {
                        json!({
                            "url": format!("https://{}", r.hostname),
                            "hostname": r.hostname,
                            "local_target": r.local_target,
                        })
                    })
                    .collect();
                let mcp_endpoint = format!("{}/mcp", n.dashboard_url.trim_end_matches('/'));
                json!({
                    "id": n.id,
                    "name": n.name,
                    "slug": n.slug,
                    "dashboard_url": n.dashboard_url,
                    "dashboard_hostname": n.dashboard_hostname,
                    "mcp_endpoint": mcp_endpoint,
                    "route_count": n.route_count,
                    "routes": routes,
                    "team_id": n.team_id,
                    "team_name": n.team_name,
                    "is_owner": n.is_owner,
                    "can_manage": n.can_manage,
                    "last_seen_at": n.last_seen_at.to_rfc3339(),
                    "created_at": n.created_at.to_rfc3339(),
                })
            })
            .collect();
        return tool_ok(json!({
            "mode": "relay",
            "count": items.len(),
            "max_nodes": max_nodes,
            "self_hosts": items,
        }));
    }

    if !user.is_admin() {
        return tool_ok(json!({
            "mode": "self_hosted",
            "count": 0,
            "note": "This MCP endpoint is a self-hosted node. Connect to homebody.cloud/mcp to list all linked self-hosted servers across your account.",
        }));
    }

    match connect::load_client(state.db.as_ref()).await {
        Ok(Some(cfg)) => {
            let mcp_endpoint = format!("{}/mcp", cfg.dashboard_url.trim_end_matches('/'));
            tool_ok(json!({
                "mode": "self_hosted",
                "count": 1,
                "self_hosts": [{
                    "id": cfg.node_id,
                    "slug": cfg.node_slug,
                    "dashboard_url": cfg.dashboard_url,
                    "mcp_endpoint": mcp_endpoint,
                    "relay_url": cfg.relay_url,
                    "linked_to_cloud": cfg.is_linked_to_cloud(),
                }],
            }))
        }
        Ok(None) => tool_ok(json!({
            "mode": "self_hosted",
            "count": 0,
            "note": "This self-hosted node is not connected to Homebody Connect yet.",
        })),
        Err(err) => tool_err(err.to_string()),
    }
}

async fn tool_get_status_page(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_status_page_plugin() {
        return tool_err("Service is not a Status Page plugin.");
    }
    let page = match StatusPage::ensure_for_service(state.db.as_ref(), &service, &project).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    let view = match StatusPage::cached_public_view(state.db.as_ref(), page).await {
        Ok(v) => v,
        Err(e) => return tool_err(e.public_message()),
    };
    let monitors: Vec<Value> = view
        .monitors
        .iter()
        .map(|m| {
            json!({
                "id": m.monitor.id,
                "label": m.monitor.label,
                "state": m.monitor.current_state,
                "uptime_30d": m.uptime_label,
                "avg_latency_ms": m.avg_latency_ms,
                "last_error": m.monitor.last_error,
                "last_checked_at": m.monitor.last_checked_at.map(|t| t.to_rfc3339()),
            })
        })
        .collect();
    let incidents: Vec<Value> = view
        .active_incidents
        .iter()
        .map(|i| {
            json!({
                "id": i.id,
                "title": i.title,
                "body": i.body,
                "status": i.status,
                "impact": i.impact,
                "created_at": i.created_at.to_rfc3339(),
            })
        })
        .collect();
    tool_ok(json!({
        "service_id": service.id,
        "public_path": format!("/status/{}", view.page.public_slug),
        "badge_path": format!("/status/{}/badge.svg", view.page.public_slug),
        "title": view.page.title,
        "is_public": view.page.is_public,
        "check_interval_secs": view.page.check_interval_secs,
        "overall_state": view.overall_state,
        "overall_label": view.overall_label,
        "overall_uptime_30d": view.overall_uptime_label,
        "monitors": monitors,
        "active_incidents": incidents,
    }))
}

async fn tool_manage_status_incident(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let action = match arg_str(args, "action") {
        Ok(a) => a.to_ascii_lowercase(),
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_write(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_status_page_plugin() {
        return tool_err("Service is not a Status Page plugin.");
    }
    if let Err(e) = StatusPage::ensure_for_service(state.db.as_ref(), &service, &project).await {
        return tool_err(e.public_message());
    }

    match action.as_str() {
        "create" => {
            let title = match arg_str(args, "title") {
                Ok(t) => t,
                Err(e) => return tool_err(e),
            };
            let body = args.get("body").and_then(Value::as_str).unwrap_or("");
            let status = args
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("investigating");
            let impact = args
                .get("impact")
                .and_then(Value::as_str)
                .unwrap_or("minor");
            match StatusIncident::create(state.db.as_ref(), service.id, title, body, status, impact)
                .await
            {
                Ok(inc) => tool_ok(json!({
                    "id": inc.id,
                    "title": inc.title,
                    "status": inc.status,
                    "impact": inc.impact,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "update" | "resolve" => {
            let incident_id = match arg_i32(args, "incident_id") {
                Ok(id) => id,
                Err(e) => return tool_err(e),
            };
            let status = if action == "resolve" {
                "resolved"
            } else {
                match arg_str(args, "status") {
                    Ok(s) => s,
                    Err(e) => return tool_err(e),
                }
            };
            let body = args.get("body").and_then(Value::as_str);
            match StatusIncident::update(state.db.as_ref(), service.id, incident_id, status, body)
                .await
            {
                Ok(inc) => tool_ok(json!({
                    "id": inc.id,
                    "title": inc.title,
                    "status": inc.status,
                    "resolved_at": inc.resolved_at.map(|t| t.to_rfc3339()),
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "delete" => {
            let incident_id = match arg_i32(args, "incident_id") {
                Ok(id) => id,
                Err(e) => return tool_err(e),
            };
            match StatusIncident::delete(state.db.as_ref(), service.id, incident_id).await {
                Ok(()) => tool_ok(json!({ "deleted": true, "incident_id": incident_id })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        other => tool_err(format!("Unknown incident action `{other}`.")),
    }
}

async fn tool_scale_service_replicas(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let replicas = match arg_i32(args, "replicas") {
        Ok(n) => n,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    match state
        .orchestrator
        .scale_service_replicas(user, service.project_id, service.id, replicas)
        .await
    {
        Ok(deployment) => tool_ok(json!({
            "service_id": service.id,
            "replicas": replicas.clamp(1, crate::domain::service::MAX_SERVICE_REPLICAS),
            "rollout_started": deployment.is_some(),
            "deployment_id": deployment.map(|d| d.id),
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_get_load_balancer(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_load_balancer_plugin() {
        return tool_err("Service is not a Load Balancer plugin.");
    }
    let cfg = match crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
        state.db.as_ref(),
        service.id,
        project.id,
        service.environment_id,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return tool_err(e.public_message()),
    };
    let (backends_res, siblings_res, env_res, domains_res) = tokio::join!(
        crate::domain::load_balancer::LoadBalancerBackend::list_for_config(
            state.db.as_ref(),
            cfg.id,
        ),
        Service::list_for_environment(state.db.as_ref(), service.environment_id),
        Environment::find_by_id(state.db.as_ref(), service.environment_id),
        Service::list_domains(state.db.as_ref(), service.id),
    );
    let backends = backends_res.unwrap_or_default();
    let siblings = siblings_res.unwrap_or_default();
    let env_slug = env_res
        .map(|e| e.slug.to_string())
        .unwrap_or_else(|_| "production".to_string());
    let has_local_backend = backends.iter().any(|b| b.target_service_id.is_some());
    let live_ports = if has_local_backend && !crate::infra::node::is_container_mode() {
        Some(crate::infra::docker::batch_inspect_live_loopback_urls().await)
    } else {
        None
    };
    let svc_map: std::collections::HashMap<PrimaryKey, Service> =
        siblings.into_iter().map(|s| (s.id, s)).collect();

    let mut backend_rows = Vec::with_capacity(backends.len());
    for b in backends {
        let live = crate::infra::load_balancer::snapshot_backend_status(
            &b,
            &svc_map,
            project.slug.as_str(),
            &env_slug,
            live_ports.as_ref(),
        )
        .await;
        backend_rows.push(json!({
            "id": b.id,
            "target_service_id": b.target_service_id,
            "external_url": b.external_url,
            "label": b.label,
            "region": b.region,
            "path_prefix": b.path_prefix,
            "weight": b.weight,
            "enabled": b.enabled,
            "is_backup": b.is_backup,
            "healthy": live.healthy,
            "sleeping": live.sleeping,
            "replica_count": live.replica_count,
            "healthy_replicas": live.healthy_replicas,
            "active_connections": live.active_connections,
            "total_requests": live.total_requests,
            "last_latency_ms": live.last_latency_ms,
        }));
    }
    let domains: Vec<String> = domains_res
        .unwrap_or_default()
        .into_iter()
        .map(|d| d.url)
        .collect();

    tool_ok(json!({
        "service_id": service.id,
        "status": service.status.as_str(),
        "public_domain": service.public_domain,
        "domains": domains,
        "algorithm": cfg.algorithm,
        "health_path": cfg.health_path,
        "health_interval_secs": cfg.health_interval_secs,
        "unhealthy_threshold": cfg.unhealthy_threshold,
        "sticky_sessions": cfg.sticky_sessions,
        "edge_geo_enabled": cfg.edge_geo_enabled,
        "edge_route_pattern": cfg.edge_route_pattern,
        "backends": backend_rows,
    }))
}

async fn tool_configure_load_balancer(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let action = match arg_str(args, "action") {
        Ok(a) => a,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_write(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_load_balancer_plugin() {
        return tool_err("Service is not a Load Balancer plugin.");
    }

    match action {
        "update_config" => {
            let current = crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
                state.db.as_ref(),
                service.id,
                service.project_id,
                service.environment_id,
            )
            .await;
            let current = match current {
                Ok(c) => c,
                Err(e) => return tool_err(e.public_message()),
            };
            let algorithm = args
                .get("algorithm")
                .and_then(Value::as_str)
                .map(crate::domain::load_balancer::LbAlgorithm::parse)
                .unwrap_or_else(|| current.parsed_algorithm());
            let health_path = args
                .get("health_path")
                .and_then(Value::as_str)
                .unwrap_or(&current.health_path);
            let health_interval_secs = args
                .get("health_interval_secs")
                .and_then(Value::as_i64)
                .map(|n| n as i32)
                .unwrap_or(current.health_interval_secs);
            let unhealthy_threshold = args
                .get("unhealthy_threshold")
                .and_then(Value::as_i64)
                .map(|n| n as i32)
                .unwrap_or(current.unhealthy_threshold);
            let sticky_sessions = args
                .get("sticky_sessions")
                .and_then(Value::as_bool)
                .unwrap_or(current.sticky_sessions);

            match state
                .orchestrator
                .update_load_balancer_config(
                    user,
                    service.project_id,
                    service.id,
                    crate::use_cases::orchestrator::UpdateLoadBalancerConfigInput {
                        algorithm,
                        health_path,
                        health_interval_secs,
                        unhealthy_threshold,
                        sticky_sessions,
                    },
                )
                .await
            {
                Ok(cfg) => tool_ok(json!({
                    "service_id": service.id,
                    "algorithm": cfg.algorithm,
                    "health_path": cfg.health_path,
                    "health_interval_secs": cfg.health_interval_secs,
                    "unhealthy_threshold": cfg.unhealthy_threshold,
                    "sticky_sessions": cfg.sticky_sessions,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "add_backend" => {
            let target_service_id = args
                .get("target_service_id")
                .and_then(Value::as_i64)
                .and_then(|n| PrimaryKey::try_from(n).ok());
            let external_url = args
                .get("external_url")
                .and_then(Value::as_str)
                .unwrap_or("");
            let label = args.get("label").and_then(Value::as_str).unwrap_or("");
            let region = args.get("region").and_then(Value::as_str).unwrap_or("");
            let path_prefix = args
                .get("path_prefix")
                .and_then(Value::as_str)
                .unwrap_or("/");
            let weight = args
                .get("weight")
                .and_then(Value::as_i64)
                .map(|n| n as i32)
                .unwrap_or(100);
            let is_backup = args
                .get("is_backup")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match state
                .orchestrator
                .add_load_balancer_backend(
                    user,
                    service.project_id,
                    service.id,
                    crate::use_cases::orchestrator::AddLoadBalancerBackendInput {
                        target_service_id,
                        external_url,
                        label,
                        region,
                        path_prefix,
                        weight,
                        is_backup,
                    },
                )
                .await
            {
                Ok(b) => tool_ok(json!({
                    "id": b.id,
                    "target_service_id": b.target_service_id,
                    "external_url": b.external_url,
                    "label": b.label,
                    "region": b.region,
                    "path_prefix": b.path_prefix,
                    "weight": b.weight,
                    "is_backup": b.is_backup,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "update_backend" => {
            let backend_id = match arg_i32(args, "backend_id") {
                Ok(id) => id,
                Err(e) => return tool_err(e),
            };
            let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
                Ok(p) => p,
                Err(e) => return tool_err(e.public_message()),
            };
            if let Err(e) = Project::ensure_user_can_write(state.db.as_ref(), user, &project).await
            {
                return tool_err(e.public_message());
            }
            let cfg = match crate::domain::load_balancer::LoadBalancerConfig::ensure_for_service(
                state.db.as_ref(),
                service.id,
                project.id,
                service.environment_id,
            )
            .await
            {
                Ok(c) => c,
                Err(e) => return tool_err(e.public_message()),
            };
            let existing = match crate::domain::load_balancer::LoadBalancerBackend::find_by_id(
                state.db.as_ref(),
                backend_id,
            )
            .await
            {
                Ok(b) if b.config_id == cfg.id => b,
                _ => return tool_err("Load balancer backend not found."),
            };
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&existing.label);
            let region = args
                .get("region")
                .and_then(Value::as_str)
                .unwrap_or(&existing.region);
            let path_prefix = args
                .get("path_prefix")
                .and_then(Value::as_str)
                .unwrap_or(&existing.path_prefix);
            let weight = args
                .get("weight")
                .and_then(Value::as_i64)
                .map(|n| n as i32)
                .unwrap_or(existing.weight);
            let enabled = args
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(existing.enabled);
            let is_backup = args
                .get("is_backup")
                .and_then(Value::as_bool)
                .unwrap_or(existing.is_backup);
            match state
                .orchestrator
                .update_load_balancer_backend(
                    user,
                    service.project_id,
                    service.id,
                    backend_id,
                    crate::use_cases::orchestrator::UpdateLoadBalancerBackendInput {
                        label,
                        region,
                        path_prefix,
                        weight,
                        enabled,
                        is_backup,
                    },
                )
                .await
            {
                Ok(b) => tool_ok(json!({
                    "id": b.id,
                    "label": b.label,
                    "region": b.region,
                    "path_prefix": b.path_prefix,
                    "weight": b.weight,
                    "enabled": b.enabled,
                    "is_backup": b.is_backup,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "remove_backend" => {
            let backend_id = match arg_i32(args, "backend_id") {
                Ok(id) => id,
                Err(e) => return tool_err(e),
            };
            match state
                .orchestrator
                .remove_load_balancer_backend(user, service.project_id, service.id, backend_id)
                .await
            {
                Ok(()) => tool_ok(json!({ "deleted": true, "backend_id": backend_id })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        "enable_edge_geo" | "disable_edge_geo" => {
            let enable = action == "enable_edge_geo";
            match state
                .orchestrator
                .toggle_load_balancer_edge_geo(user, service.project_id, service.id, enable)
                .await
            {
                Ok(pattern) => tool_ok(json!({
                    "service_id": service.id,
                    "edge_geo_enabled": enable,
                    "edge_route_pattern": pattern,
                })),
                Err(e) => tool_err(e.public_message()),
            }
        }
        other => tool_err(format!("Unknown load balancer action `{other}`.")),
    }
}

async fn tool_list_fleet_nodes(state: &SharedState, user: &User) -> Value {
    if !user.is_admin() || !crate::infra::capabilities::current().fleet_enabled() {
        return tool_err(
            "Admin privileges on a self-hosted or Cloud Compute Homebody server are required.",
        );
    }
    let nodes = match crate::domain::fleet::FleetNode::list_all(state.db.as_ref()).await {
        Ok(list) => list,
        Err(e) => return tool_err(e.public_message()),
    };
    let items: Vec<Value> = nodes
        .into_iter()
        .map(|n| {
            json!({
                "id": n.id,
                "name": n.name,
                "region": n.region,
                "provider": n.provider,
                "availability_zone": n.availability_zone,
                "online": n.is_online(),
                "accepts_workloads": n.accepts_workloads,
                "strict_isolation": n.strict_isolation,
                "container_runtime": n.container_runtime,
                "public_url": n.public_url,
                "hostname": n.hostname,
                "arch": n.arch,
                "cpu_cores": n.cpu_cores,
                "ram_mib": n.ram_mib,
                "free_ram_mib": n.free_ram_mib,
                "free_disk_mib": n.free_disk_mib,
                "active_containers": n.active_containers,
                "max_containers": n.max_containers,
                "docker_version": n.docker_version,
                "last_seen_at": n.last_seen_at.map(|t| t.to_rfc3339()),
            })
        })
        .collect();
    tool_ok(json!({
        "count": items.len(),
        "fleet_nodes": items,
    }))
}

async fn tool_set_service_fleet_targets(
    state: &SharedState,
    token: &ApiToken,
    user: &User,
    args: &Value,
) -> Value {
    if let Err(e) = require_write_scope(token) {
        return tool_err(e);
    }
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let node_ids: Vec<PrimaryKey> = match args.get("fleet_node_ids").and_then(Value::as_array) {
        Some(arr) => {
            let mut ids = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(n) = item.as_i64().and_then(|v| PrimaryKey::try_from(v).ok()) else {
                    return tool_err(
                        "Every item in `fleet_node_ids` must be a valid integer node ID.",
                    );
                };
                ids.push(n);
            }
            ids
        }
        None => return tool_err("`fleet_node_ids` must be an array of fleet node IDs."),
    };
    let replicas_per_region = match args.get("replicas_per_region") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_i64().and_then(|n| i32::try_from(n).ok()) {
            Some(n) => Some(n),
            None => return tool_err("`replicas_per_region` must be a valid integer."),
        },
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    match state
        .orchestrator
        .set_service_fleet_targets(
            user,
            service.project_id,
            service.id,
            &node_ids,
            replicas_per_region,
        )
        .await
    {
        Ok((assigned_node_ids, queued)) => tool_ok(json!({
            "service_id": service.id,
            "assigned_node_ids": assigned_node_ids,
            "rollouts_queued": queued,
        })),
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_get_node_status(state: &SharedState, user: &User) -> Value {
    if !can_access_node(user) {
        return tool_err("Admin privileges on a self-hosted Homebody server are required.");
    }
    tool_ok(build_node_status(state).await)
}

fn tool_search_docs(args: &Value) -> Value {
    if let Some(slug) = args.get("slug").and_then(Value::as_str)
        && !slug.trim().is_empty()
    {
        return match docs::find_page(slug) {
            Some(page) => tool_text_ok(page.markdown),
            None => tool_err(format!("No documentation page found for slug `{slug}`.")),
        };
    }

    let query = args.get("query").and_then(Value::as_str).unwrap_or("");
    let hits = docs::search_pages(query, 5);
    let results: Vec<Value> = hits
        .into_iter()
        .map(|h| {
            json!({
                "slug": h.slug,
                "title": h.title,
                "section": h.section,
                "excerpt": h.excerpt,
            })
        })
        .collect();
    tool_ok(json!({ "results": results, "count": results.len() }))
}

fn parse_mcp_utc_bound(raw: Option<&str>, end_of_day: bool) -> Option<DateTime<Utc>> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(date) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = if end_of_day {
            date.and_hms_micro_opt(23, 59, 59, 999_999)?
        } else {
            date.and_hms_opt(0, 0, 0)?
        };
        return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
    }
    None
}

async fn tool_list_worm_events(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_worm_audit_plugin() {
        return tool_err("Service is not a WORM Audit Log plugin.");
    }
    let env = match Environment::find_by_id(state.db.as_ref(), service.environment_id).await {
        Ok(e) => e,
        Err(e) => return tool_err(e.public_message()),
    };
    let vault = match crate::domain::worm_audit::WormVault::ensure_for_service(
        state.db.as_ref(),
        &service,
        &project,
        &env,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return tool_err(e.public_message()),
    };

    let limit = args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(50)
        .clamp(1, 200);
    let filter = crate::domain::worm_audit::WormSearchFilter {
        query: args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        source: args
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        severity: args
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        actor: args
            .get("actor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        from: parse_mcp_utc_bound(args.get("from").and_then(Value::as_str), false),
        to: parse_mcp_utc_bound(args.get("to").and_then(Value::as_str), true),
        limit,
        offset: 0,
    };

    match crate::domain::worm_audit::WormEvent::search(state.db.as_ref(), vault.id, &filter).await {
        Ok((events, total)) => {
            let items: Vec<Value> = events
                .into_iter()
                .map(|ev| {
                    let payload: Value =
                        serde_json::from_str(&ev.payload_json).unwrap_or_else(|_| json!({}));
                    json!({
                        "sequence_no": ev.sequence_no,
                        "occurred_at": ev.occurred_iso(),
                        "source": ev.source,
                        "event_type": ev.event_type,
                        "severity": ev.severity,
                        "actor": ev.actor,
                        "resource": ev.resource,
                        "service_name": ev.service_name,
                        "payload": payload,
                        "entry_hash": ev.entry_hash,
                    })
                })
                .collect();
            tool_ok(json!({
                "vault_slug": vault.vault_slug,
                "retention": "permanent",
                "total_matching": total,
                "total_vault_entries": vault.last_sequence,
                "events": items,
            }))
        }
        Err(e) => tool_err(e.public_message()),
    }
}

async fn tool_verify_worm_chain(state: &SharedState, user: &User, args: &Value) -> Value {
    let service_id = match arg_i32(args, "service_id") {
        Ok(id) => id,
        Err(e) => return tool_err(e),
    };
    let service = match Service::find_by_id(state.db.as_ref(), service_id).await {
        Ok(s) => s,
        Err(e) => return tool_err(e.public_message()),
    };
    let project = match Project::find_by_id(state.db.as_ref(), service.project_id).await {
        Ok(p) => p,
        Err(e) => return tool_err(e.public_message()),
    };
    if let Err(e) = Project::ensure_user_can_read(state.db.as_ref(), user, &project).await {
        return tool_err(e.public_message());
    }
    if !service.is_worm_audit_plugin() {
        return tool_err("Service is not a WORM Audit Log plugin.");
    }
    let env = match Environment::find_by_id(state.db.as_ref(), service.environment_id).await {
        Ok(e) => e,
        Err(e) => return tool_err(e.public_message()),
    };
    let vault = match crate::domain::worm_audit::WormVault::ensure_for_service(
        state.db.as_ref(),
        &service,
        &project,
        &env,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => return tool_err(e.public_message()),
    };

    match crate::domain::worm_audit::WormEvent::verify_chain(state.db.as_ref(), &vault).await {
        Ok(report) => tool_ok(json!(report)),
        Err(e) => tool_err(e.public_message()),
    }
}

/// Conservative read-only query classifier for Read-only Personal Access Tokens.
pub fn is_read_only_db_query(kind: db_viewer::DatabaseKind, raw: &str) -> bool {
    db_viewer::is_safe_read_only_query(kind, raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_json_strips_nulls_and_empty_fields() {
        let v = compact_json(json!({
            "id": 1,
            "name": "app",
            "empty_str": "",
            "empty_arr": [],
            "missing": null,
            "nested": { "ok": true, "blank": "" }
        }));
        let s = serde_json::to_string(&v).unwrap();
        assert!(!s.contains("empty_str"));
        assert!(!s.contains("empty_arr"));
        assert!(!s.contains("missing"));
        assert!(!s.contains("blank"));
        assert!(s.contains("\"id\":1"));
        assert!(s.contains("\"ok\":true"));
    }

    #[test]
    fn read_only_query_guard_allows_selects_and_blocks_mutations() {
        assert!(is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "SELECT id, email FROM users LIMIT 10;"
        ));
        assert!(is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "WITH recent AS (SELECT * FROM posts) SELECT count(*) FROM recent"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "SELECT 1; DROP TABLE users;"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "SELECT 1\n\\! id"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "SELECT pg_read_file('/etc/passwd')"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Postgres,
            "UPDATE users SET role = 'admin'"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Sqlite,
            "SELECT 1\n.shell id"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Sqlite,
            "PRAGMA writable_schema = ON"
        ));
        assert!(is_read_only_db_query(
            db_viewer::DatabaseKind::Sqlite,
            "PRAGMA table_info(users)"
        ));
        assert!(is_read_only_db_query(
            db_viewer::DatabaseKind::Redis,
            "KEYS session:*"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Redis,
            "PING\nFLUSHALL"
        ));
        assert!(!is_read_only_db_query(
            db_viewer::DatabaseKind::Redis,
            "FLUSHALL"
        ));
    }

    #[test]
    fn mcp_tool_catalog_has_expected_tools_and_resources() {
        let tools = tool_definitions();
        let arr = tools.as_array().expect("tools array");
        assert_eq!(arr.len(), 47);
        assert!(arr.iter().any(|t| t["name"] == "list_self_hosts"));
        assert!(arr.iter().any(|t| t["name"] == "get_status_page"));
        assert!(arr.iter().any(|t| t["name"] == "manage_status_incident"));
        assert!(arr.iter().any(|t| t["name"] == "scale_service_replicas"));
        assert!(arr.iter().any(|t| t["name"] == "get_load_balancer"));
        assert!(arr.iter().any(|t| t["name"] == "configure_load_balancer"));
        assert!(arr.iter().any(|t| t["name"] == "list_worm_events"));
        assert!(arr.iter().any(|t| t["name"] == "verify_worm_chain"));
        assert!(arr.iter().any(|t| t["name"] == "list_fleet_nodes"));
        assert!(arr.iter().any(|t| t["name"] == "set_service_fleet_targets"));
        assert!(arr.iter().any(|t| t["name"] == "draft_release_from_github"));
        assert!(arr.iter().any(|t| t["name"] == "list_templates"));
        assert!(
            arr.iter()
                .any(|t| t["name"] == "create_project_from_template")
        );
        assert!(arr.iter().any(|t| t["name"] == "apply_template"));
        assert!(arr.iter().any(|t| t["name"] == "submit_template"));
        assert!(arr.iter().any(|t| t["name"] == "list_pending_templates"));
        assert!(arr.iter().any(|t| t["name"] == "review_template"));
        assert!(arr.iter().any(|t| t["name"] == "update_project"));
        assert!(arr.iter().any(|t| t["name"] == "delete_environment"));
        assert!(arr.iter().any(|t| t["name"] == "deploy_environment"));
        let resources = resource_definitions();
        assert!(resources.as_array().unwrap().len() > docs::all_pages().len());
    }

    #[sqlx::test]
    async fn mcp_enforces_pat_auth_read_write_scopes_admin_gates_and_project_idor(
        pool: sqlx::PgPool,
    ) {
        use crate::AppState;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::user::Role;
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;
        use std::sync::Arc;

        let state = Arc::new(AppState::new_for_test(Arc::new(pool.clone())).await);
        let alice = insert_user(&pool, "mcp-alice@example.com", Role::Free, "127.0.0.1").await;
        let bob = insert_user(&pool, "mcp-bob@example.com", Role::Free, "127.0.0.1").await;
        let admin = insert_user(&pool, "mcp-admin@example.com", Role::Admin, "127.0.0.1").await;

        let alice_proj = Project::create(
            &pool,
            &CreateProject {
                user_id: alice.id,
                name: "Alice Secret".to_string(),
                slug: Slug::parse("alice-secret").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let bob_proj = Project::create(
            &pool,
            &CreateProject {
                user_id: bob.id,
                name: "Bob Vault".to_string(),
                slug: Slug::parse("bob-vault").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();

        let (alice_read_tok, alice_read_pat) =
            ApiToken::create(&pool, alice.id, "read-only", "read")
                .await
                .unwrap();
        let (_, alice_rw_pat) = ApiToken::create(&pool, alice.id, "read-write", "read,write")
            .await
            .unwrap();
        let (_, admin_read_pat) = ApiToken::create(&pool, admin.id, "admin-read", "read")
            .await
            .unwrap();
        let (_, admin_rw_pat) = ApiToken::create(&pool, admin.id, "admin-rw", "read,write")
            .await
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes().with_state(state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/mcp");

        // 1. Unauthenticated and invalid tokens get HTTP 401.
        let unauth = client
            .post(&url)
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let bogus = client
            .post(&url)
            .bearer_auth("hb_pat_not_a_real_token")
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bogus.status(), StatusCode::UNAUTHORIZED);

        // Helper to invoke an MCP tool over real HTTP and return its JSON-RPC payload.
        let call_tool = |pat: &str, name: &str, args: Value| {
            let client = client.clone();
            let url = url.clone();
            let pat = pat.to_string();
            let name = name.to_string();
            async move {
                let res = client
                    .post(&url)
                    .bearer_auth(&pat)
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": { "name": name, "arguments": args }
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(res.status(), StatusCode::OK);
                res.json::<Value>().await.unwrap()
            }
        };

        // 2. Read-only PAT is blocked from mutating tools (`create_project`) even for an admin.
        let write_denied = call_tool(
            &admin_read_pat,
            "create_project",
            json!({ "name": "Blocked" }),
        )
        .await;
        assert_eq!(write_denied["result"]["isError"], json!(true));
        let write_msg = write_denied["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(write_msg.contains("write") || write_msg.contains("scope"));

        // 3. Direct tool-level Cloud Compute multi-tenant isolation:
        //    - Alice lists ONLY Alice's projects (never leaks Bob's).
        //    - Alice with read-only PAT cannot create a project.
        //    - Alice cannot read Bob's project (IDOR blocked), CAN read her own.
        let alice_list = tool_list_projects(&state, &alice).await;
        let alice_list_text = alice_list["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(alice_list_text.contains("Alice Secret"));
        assert!(!alice_list_text.contains("Bob Vault"));

        let alice_write_denied = tool_create_project(
            &state,
            &alice_read_tok,
            &alice,
            &json!({ "name": "Blocked" }),
        )
        .await;
        assert_eq!(alice_write_denied["isError"], json!(true));

        let idor_res =
            tool_get_project(&state, &alice, &json!({ "project_id": bob_proj.id })).await;
        assert_eq!(idor_res["isError"], json!(true));
        assert!(
            !idor_res.to_string().contains("Bob Vault"),
            "IDOR leaked Bob's project name"
        );
        let own_res =
            tool_get_project(&state, &alice, &json!({ "project_id": alice_proj.id })).await;
        assert_ne!(own_res["isError"], json!(true));
        assert!(own_res.to_string().contains("Alice Secret"));

        // 4. Over HTTP, non-admin PATs (both read and read+write) are strictly blocked
        //    from admin-only MCP tools (`get_node_status`, `list_pending_plugins`,
        //    `list_fleet_nodes`, `create_release`), while an admin PAT succeeds.
        for pat in [&alice_read_pat, &alice_rw_pat] {
            for admin_tool in [
                "get_node_status",
                "list_fleet_nodes",
                "list_pending_plugins",
                "create_release",
            ] {
                let denied = call_tool(pat, admin_tool, json!({})).await;
                assert_eq!(
                    denied["result"]["isError"],
                    json!(true),
                    "non-admin should be blocked from {admin_tool}"
                );
            }
        }
        let admin_ok = call_tool(&admin_rw_pat, "list_fleet_nodes", json!({})).await;
        assert_ne!(admin_ok["result"]["isError"], json!(true));

        server.abort();
    }
}
