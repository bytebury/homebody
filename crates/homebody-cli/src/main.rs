mod client;
mod config;
mod format;

use clap::{Parser, Subcommand};
use client::HomebodyClient;
use config::{
    Credentials, delete_credentials, normalize_server_url, resolve_auth, save_credentials,
};
use format::format_table;
use serde_json::{Map, Value, json};
use std::io::{self, Write};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Parser)]
#[command(
    name = "homebody",
    version,
    about = "CLI and stdio MCP bridge for Homebody self-hosted cloud servers"
)]
struct Cli {
    /// Homebody server URL (overrides saved credentials)
    #[arg(long, global = true, env = "HOMEBODY_URL")]
    url: Option<String>,

    /// Personal Access Token (hb_pat_..., overrides saved credentials)
    #[arg(long, global = true, env = "HOMEBODY_TOKEN")]
    token: Option<String>,

    /// Print machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Authenticate with a Homebody server using a Personal Access Token
    Login {
        /// Server URL (e.g. https://my-box.homebody.nexus or http://localhost:9090)
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove stored credentials from this machine
    Logout,
    /// Show connected server info and host hardware / Docker status
    Status,
    /// List accessible projects
    Projects,
    /// Inspect a project's environments and services
    Project {
        /// Numeric project ID
        id: i32,
    },
    /// Inspect a service's configuration, domains, and recent deployments
    Service {
        /// Numeric service ID
        id: i32,
    },
    /// Trigger a deploy or redeploy of a service
    Deploy {
        /// Numeric service ID
        service_id: i32,
    },
    /// Stop a running service container
    Stop {
        /// Numeric service ID
        service_id: i32,
    },
    /// Schedule 7-day deletion or immediately purge a service
    Delete {
        /// Numeric service ID
        service_id: i32,
        /// Purge immediately instead of scheduling 7-day deletion
        #[arg(long)]
        purge: bool,
    },
    /// Restore a service scheduled for deletion
    Restore {
        /// Numeric service ID
        service_id: i32,
    },
    /// Manage project environments (create/clone, deploy all, delete)
    Envs {
        #[command(subcommand)]
        action: EnvCommands,
    },
    /// Browse, deploy, apply, or submit reusable Project Templates
    Templates {
        #[command(subcommand)]
        action: TemplateCommands,
    },
    /// Inspect a Status Page plugin or post/resolve incidents
    StatusPage {
        #[command(subcommand)]
        action: StatusPageCommands,
    },
    /// Search permanent WORM audit logs or cryptographically verify chain integrity
    Worm {
        #[command(subcommand)]
        action: WormCommands,
    },
    /// Install an approved plugin into a project environment
    PluginInstall {
        /// Numeric project ID
        project_id: i32,
        /// Plugin slug (e.g. postgres-18, redis, status-page)
        plugin_slug: String,
        /// Target environment ID (defaults to Production)
        #[arg(long)]
        env: Option<i32>,
        /// Optional display name override
        #[arg(long)]
        name: Option<String>,
    },
    /// Fetch timestamped runtime container logs or latest build logs
    Logs {
        /// Numeric service ID
        service_id: i32,
        /// Show latest deployment build logs instead of runtime container logs
        #[arg(long)]
        build: bool,
        /// Maximum number of lines to return (1..400)
        #[arg(long, default_value_t = 100)]
        limit: u64,
    },
    /// View or update environment variables on a service
    Env {
        /// Numeric service ID
        service_id: i32,
        /// Set KEY=VALUE pairs (repeatable)
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set_vars: Vec<String>,
        /// Unset variable keys (repeatable)
        #[arg(long = "unset", value_name = "KEY")]
        unset_vars: Vec<String>,
    },
    /// Query or dump a PostgreSQL, SQLite, or Redis database service
    Db {
        #[command(subcommand)]
        action: DbCommands,
    },
    /// List encrypted backup snapshots for a service (or backups plugin)
    Backups {
        /// Numeric service ID
        service_id: i32,
        /// Maximum snapshots to list
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    /// Capture an immediate encrypted backup snapshot of a service
    Backup {
        /// Numeric service ID
        service_id: i32,
    },
    /// Search official and community plugins in the Plugin Hub
    Plugins {
        /// Optional search keyword
        query: Option<String>,
    },
    /// Search or read Homebody documentation
    Docs {
        /// Search query or doc slug (e.g. creating-plugins, mcp, backups)
        query: Option<String>,
        /// Fetch an exact documentation page by slug
        #[arg(long)]
        slug: bool,
    },
    /// Run a local stdio MCP server forwarding JSON-RPC requests to your Homebody server
    Mcp,
}

#[derive(Subcommand)]
enum EnvCommands {
    /// Create a new environment, optionally cloning from a base environment
    Create {
        /// Numeric project ID
        project_id: i32,
        /// New environment name (e.g. Staging)
        name: String,
        /// Optional base environment ID to clone services and plugins from
        #[arg(long = "from")]
        base_env_id: Option<i32>,
        /// Blank sensitive env vars while cloning
        #[arg(long)]
        blank_secrets: bool,
    },
    /// Deploy all stopped/pending services in an environment (DBs/plugins first)
    Deploy {
        /// Numeric project ID
        project_id: i32,
        /// Numeric environment ID
        environment_id: i32,
    },
    /// Tear down and permanently delete a non-production environment
    Delete {
        /// Numeric project ID
        project_id: i32,
        /// Numeric environment ID
        environment_id: i32,
    },
}

#[derive(Subcommand)]
enum TemplateCommands {
    /// List official and community project templates
    List {
        /// Optional search keyword
        query: Option<String>,
        /// Optional category filter (fullstack, api, storage, observability, networking, custom)
        #[arg(long)]
        category: Option<String>,
    },
    /// Create a new project pre-wired from an approved template
    Use {
        /// Template slug (e.g. cozy-postgres-stack)
        slug: String,
        /// New project name
        name: String,
        /// Optional project description
        #[arg(long)]
        description: Option<String>,
    },
    /// Apply an approved template onto an existing project environment
    Apply {
        /// Template slug
        slug: String,
        /// Target project ID
        project_id: i32,
        /// Target environment ID
        environment_id: i32,
    },
    /// Submit a homebody-template.toml file from disk
    Submit {
        /// Path to homebody-template.toml
        file: String,
    },
}

#[derive(Subcommand)]
enum StatusPageCommands {
    /// Inspect monitors, uptime, latency, and active incidents for a Status Page service
    Show {
        /// Numeric Status Page service ID
        service_id: i32,
    },
    /// Create, update, resolve, or delete a Status Page incident
    Incident {
        /// Numeric Status Page service ID
        service_id: i32,
        /// Action: create, update, resolve, or delete
        #[arg(long, default_value = "create")]
        action: String,
        /// Incident ID (required for update, resolve, delete)
        #[arg(long)]
        incident_id: Option<i32>,
        /// Incident title (required for create)
        #[arg(long)]
        title: Option<String>,
        /// Incident details / update note
        #[arg(long)]
        body: Option<String>,
        /// Status: investigating, identified, monitoring, resolved
        #[arg(long)]
        status: Option<String>,
        /// Impact: none, minor, major, critical
        #[arg(long)]
        impact: Option<String>,
    },
}

#[derive(Subcommand)]
enum WormCommands {
    /// Search and list permanent WORM audit events for a worm-audit plugin service
    Events {
        /// Numeric Audit Log (WORM) service ID
        service_id: i32,
        /// Full-text or substring search query (event, actor, resource, JSON, or hash)
        #[arg(long, short = 'q')]
        query: Option<String>,
        /// Filter by source (platform, app, http, webhook, vault)
        #[arg(long)]
        source: Option<String>,
        /// Filter by severity (info, notice, warning, critical)
        #[arg(long)]
        severity: Option<String>,
        /// Filter by actor identifier
        #[arg(long)]
        actor: Option<String>,
        /// Lower UTC bound (RFC3339 or YYYY-MM-DD)
        #[arg(long)]
        from: Option<String>,
        /// Upper UTC bound (RFC3339 or YYYY-MM-DD)
        #[arg(long)]
        to: Option<String>,
        /// Maximum entries to return (1..200)
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Cryptographically verify the entire SHA-256 hash chain and HMAC seals for a vault
    Verify {
        /// Numeric Audit Log (WORM) service ID
        service_id: i32,
    },
}

#[derive(Subcommand)]
enum DbCommands {
    /// Run a SQL query or Redis command against a database service
    Query {
        /// Numeric database service ID
        service_id: i32,
        /// SQL query or Redis command
        query: String,
    },
    /// Download a portable .sql or .sql.gz dump from a PostgreSQL or SQLite service
    Dump {
        /// Numeric database service ID
        service_id: i32,
        /// Compress output as .sql.gz
        #[arg(long)]
        gz: bool,
        /// Output file path (defaults to server filename, or '-' for stdout)
        #[arg(short, long)]
        output: Option<String>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Login { server } => {
            let raw_url = match server.or(cli.url) {
                Some(u) => u,
                None => prompt_line("Homebody server URL (e.g. https://box.homebody.nexus): ")?,
            };
            let url = normalize_server_url(&raw_url)?;
            let token = match cli.token {
                Some(t) => t.trim().to_string(),
                None => prompt_line("Personal Access Token (hb_pat_...): ")?,
            };
            if token.is_empty() {
                return Err("Personal Access Token cannot be empty.".to_string());
            }

            let creds = Credentials { url, token };
            let client = HomebodyClient::new(creds.clone())?;
            let init = client.initialize().await?;
            let saved_path = save_credentials(&creds)?;

            if cli.json {
                print_json(&json!({
                    "logged_in": true,
                    "url": creds.url,
                    "credentials_path": saved_path,
                    "server": init.get("serverInfo").cloned().unwrap_or(Value::Null),
                }));
            } else {
                let version = init
                    .pointer("/serverInfo/version")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                println!("Logged in to {} (homebody v{version})", creds.url);
                println!("Saved credentials to {}", saved_path.display());
            }
            Ok(())
        }
        Commands::Logout => {
            let removed = delete_credentials()?;
            if cli.json {
                print_json(&json!({ "logged_out": true, "removed": removed }));
            } else if removed {
                println!("Logged out and removed saved credentials.");
            } else {
                println!("No saved credentials found.");
            }
            Ok(())
        }
        Commands::Mcp => {
            let creds = resolve_auth(cli.url.as_deref(), cli.token.as_deref())?;
            let client = HomebodyClient::new(creds)?;
            run_stdio_mcp_bridge(&client).await
        }
        other => {
            let creds = resolve_auth(cli.url.as_deref(), cli.token.as_deref())?;
            let client = HomebodyClient::new(creds)?;
            dispatch_command(&client, other, cli.json).await
        }
    }
}

async fn dispatch_command(
    client: &HomebodyClient,
    cmd: Commands,
    json_out: bool,
) -> Result<(), String> {
    match cmd {
        Commands::Status => {
            let init = client.initialize().await?;
            let node = client.call_tool("get_node_status", json!({})).await;
            if json_out {
                print_json(&json!({
                    "url": client.base_url(),
                    "server": init.get("serverInfo").cloned().unwrap_or(Value::Null),
                    "node": node.ok(),
                }));
                return Ok(());
            }
            let ver = init
                .pointer("/serverInfo/version")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            println!("Server:   {} (v{ver})", client.base_url());
            if let Ok(n) = node {
                println!(
                    "Host:     {} ({}) | up {}",
                    str_field(&n, "hostname"),
                    str_field(&n, "os"),
                    str_field(&n, "uptime")
                );
                println!(
                    "CPU:      {}% ({} cores, load {} / {})",
                    val_str(&n["cpu_pct"]),
                    val_str(&n["cpu_cores"]),
                    str_field(&n, "load_1m"),
                    str_field(&n, "load_5m")
                );
                println!(
                    "Memory:   {}% ({} / {})",
                    val_str(&n["memory_pct"]),
                    str_field(&n, "memory_used"),
                    str_field(&n, "memory_total")
                );
                println!(
                    "Disk:     {}% ({} available)",
                    val_str(&n["disk_pct"]),
                    str_field(&n, "disk_available")
                );
                println!(
                    "Docker:   {} | Cloudflared: {}",
                    if n["docker_ready"].as_bool().unwrap_or(false) {
                        "ready"
                    } else {
                        "unavailable"
                    },
                    if n["cloudflared_running"].as_bool().unwrap_or(false) {
                        "running"
                    } else {
                        "stopped"
                    }
                );
                if let Some(bk) = n.get("backups") {
                    println!(
                        "Backups:  {} ({}) | {} snapshots ({})",
                        str_field(bk, "backend"),
                        str_field(bk, "schedule"),
                        val_str(&bk["total_snapshots"]),
                        str_field(bk, "total_size")
                    );
                }
            }
            Ok(())
        }
        Commands::Projects => {
            let data = client.call_tool("list_projects", json!({})).await?;
            if json_out {
                print_json(&data);
                return Ok(());
            }
            let rows: Vec<Vec<String>> = data["projects"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|p| {
                            vec![
                                val_str(&p["id"]),
                                str_field(p, "name").to_string(),
                                str_field(p, "slug").to_string(),
                                if p["auto_deploy"].as_bool().unwrap_or(false) {
                                    "on".to_string()
                                } else {
                                    "off".to_string()
                                },
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                println!("No projects found.");
            } else {
                print!(
                    "{}",
                    format_table(&["ID", "NAME", "SLUG", "AUTO-DEPLOY"], &rows)
                );
            }
            Ok(())
        }
        Commands::Project { id } => {
            let data = client
                .call_tool("get_project", json!({ "project_id": id }))
                .await?;
            if json_out {
                print_json(&data);
                return Ok(());
            }
            println!(
                "{} (#{}, {})",
                str_field(&data, "name"),
                val_str(&data["id"]),
                str_field(&data, "slug")
            );
            if let Some(envs) = data["environments"].as_array() {
                for env in envs {
                    println!(
                        "\nEnvironment: {} (#{})",
                        str_field(env, "name"),
                        val_str(&env["id"])
                    );
                    let rows: Vec<Vec<String>> = env["services"]
                        .as_array()
                        .map(|svcs| {
                            svcs.iter()
                                .map(|s| {
                                    vec![
                                        val_str(&s["id"]),
                                        str_field(s, "name").to_string(),
                                        str_field(s, "status").to_string(),
                                        str_field(s, "internal_host").to_string(),
                                        str_field(s, "public_domain").to_string(),
                                    ]
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if rows.is_empty() {
                        println!("  (no services)");
                    } else {
                        print!(
                            "{}",
                            format_table(&["ID", "SERVICE", "STATUS", "INTERNAL", "DOMAIN"], &rows)
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Service { id } => {
            let data = client
                .call_tool("get_service", json!({ "service_id": id }))
                .await?;
            if json_out {
                print_json(&data);
                return Ok(());
            }
            println!(
                "{} (#{}) [{}]",
                str_field(&data, "name"),
                val_str(&data["id"]),
                str_field(&data, "status")
            );
            let source_detail = {
                let img = str_field(&data, "image");
                if !img.is_empty() {
                    img.to_string()
                } else {
                    let repo = str_field(&data, "git_repo");
                    let branch = str_field(&data, "git_branch");
                    if !repo.is_empty() && !branch.is_empty() {
                        format!("{repo}@{branch}")
                    } else {
                        repo.to_string()
                    }
                }
            };
            println!(
                "Source:     {} ({})",
                str_field(&data, "source_kind"),
                source_detail
            );
            println!(
                "Internal:   {}:{}",
                str_field(&data, "internal_host"),
                val_str(&data["internal_port"])
            );
            let domain = str_field(&data, "public_domain");
            if !domain.is_empty() {
                if domain.starts_with("http://") || domain.starts_with("https://") {
                    println!("Domain:     {domain}");
                } else {
                    println!("Domain:     https://{domain}");
                }
            }
            let env_keys: Vec<&str> = data["env_var_keys"]
                .as_array()
                .map(|keys| keys.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            println!(
                "Env keys:   {}",
                if env_keys.is_empty() {
                    "(none)".to_string()
                } else {
                    env_keys.join(", ")
                }
            );
            if let Some(deps) = data["recent_deployments"].as_array()
                && !deps.is_empty()
            {
                println!("\nRecent Deployments:");
                let rows: Vec<Vec<String>> = deps
                    .iter()
                    .map(|d| {
                        vec![
                            val_str(&d["id"]),
                            str_field(d, "status").to_string(),
                            str_field(d, "started_at").to_string(),
                            str_field(d, "summary").to_string(),
                        ]
                    })
                    .collect();
                print!(
                    "{}",
                    format_table(&["ID", "STATUS", "STARTED", "SUMMARY"], &rows)
                );
            }
            Ok(())
        }
        Commands::Deploy { service_id } => {
            let data = client
                .call_tool("deploy_service", json!({ "service_id": service_id }))
                .await?;
            if json_out {
                print_json(&data);
            } else {
                println!(
                    "Deployment #{} [{}]: {}",
                    val_str(&data["deployment_id"]),
                    str_field(&data, "status"),
                    str_field(&data, "summary")
                );
            }
            Ok(())
        }
        Commands::Stop { service_id } => {
            let data = client
                .call_tool("stop_service", json!({ "service_id": service_id }))
                .await?;
            if json_out {
                print_json(&data);
            } else {
                println!("Stopped service #{service_id}.");
            }
            Ok(())
        }
        Commands::Delete { service_id, purge } => {
            let data = client
                .call_tool(
                    "delete_service",
                    json!({ "service_id": service_id, "purge": purge }),
                )
                .await?;
            if json_out {
                print_json(&data);
            } else if purge {
                println!("Purged service #{service_id}.");
            } else {
                println!("Scheduled service #{service_id} for 7-day deletion.");
            }
            Ok(())
        }
        Commands::Restore { service_id } => {
            let data = client
                .call_tool("restore_service", json!({ "service_id": service_id }))
                .await?;
            if json_out {
                print_json(&data);
            } else {
                println!("Restored service #{service_id} from scheduled deletion.");
            }
            Ok(())
        }
        Commands::Envs { action } => match action {
            EnvCommands::Create {
                project_id,
                name,
                base_env_id,
                blank_secrets,
            } => {
                let mut payload = json!({
                    "project_id": project_id,
                    "name": name,
                    "blank_secrets": blank_secrets,
                });
                if let Some(bid) = base_env_id {
                    payload["base_environment_id"] = json!(bid);
                }
                let data = client.call_tool("create_environment", payload).await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!(
                        "Created environment '{}' (#{}, slug: {}) in project #{project_id}.",
                        str_field(&data, "name"),
                        val_str(&data["id"]),
                        str_field(&data, "slug")
                    );
                }
                Ok(())
            }
            EnvCommands::Deploy {
                project_id,
                environment_id,
            } => {
                let data = client
                    .call_tool(
                        "deploy_environment",
                        json!({ "project_id": project_id, "environment_id": environment_id }),
                    )
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!(
                        "Deployed {} service(s) in environment #{environment_id}.",
                        val_str(&data["services_deployed"])
                    );
                }
                Ok(())
            }
            EnvCommands::Delete {
                project_id,
                environment_id,
            } => {
                let data = client
                    .call_tool(
                        "delete_environment",
                        json!({ "project_id": project_id, "environment_id": environment_id }),
                    )
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!("Deleted environment #{environment_id} from project #{project_id}.");
                }
                Ok(())
            }
        },
        Commands::Templates { action } => match action {
            TemplateCommands::List { query, category } => {
                let mut payload = json!({});
                if let Some(q) = query {
                    payload["query"] = json!(q);
                }
                if let Some(cat) = category {
                    payload["category"] = json!(cat);
                }
                let data = client.call_tool("list_templates", payload).await?;
                if json_out {
                    print_json(&data);
                    return Ok(());
                }
                let rows: Vec<Vec<String>> = data["templates"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .map(|t| {
                                let svcs = t["services"]
                                    .as_array()
                                    .map(|a| a.len().to_string())
                                    .unwrap_or_else(|| "0".to_string());
                                vec![
                                    str_field(t, "slug").to_string(),
                                    str_field(t, "name").to_string(),
                                    str_field(t, "category").to_string(),
                                    str_field(t, "source_kind").to_string(),
                                    svcs,
                                ]
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if rows.is_empty() {
                    println!("No matching project templates found.");
                } else {
                    print!(
                        "{}",
                        format_table(&["SLUG", "NAME", "CATEGORY", "TIER", "SERVICES"], &rows)
                    );
                }
                Ok(())
            }
            TemplateCommands::Use {
                slug,
                name,
                description,
            } => {
                let mut payload = json!({ "template_slug": slug, "name": name });
                if let Some(desc) = description {
                    payload["description"] = json!(desc);
                }
                let data = client
                    .call_tool("create_project_from_template", payload)
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!(
                        "Created project '{}' (#{}, {} services provisioned).",
                        str_field(&data, "name"),
                        val_str(&data["id"]),
                        val_str(&data["services_created"])
                    );
                }
                Ok(())
            }
            TemplateCommands::Apply {
                slug,
                project_id,
                environment_id,
            } => {
                let data = client
                    .call_tool(
                        "apply_template",
                        json!({
                            "template_slug": slug,
                            "project_id": project_id,
                            "environment_id": environment_id,
                        }),
                    )
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!(
                        "Applied template '{slug}' ({} services added to environment #{environment_id}).",
                        val_str(&data["services_added"])
                    );
                }
                Ok(())
            }
            TemplateCommands::Submit { file } => {
                let toml = std::fs::read_to_string(&file)
                    .map_err(|e| format!("Failed reading {file}: {e}"))?;
                let data = client
                    .call_tool("submit_template", json!({ "manifest_toml": toml }))
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!(
                        "Submitted template '{}' ({}) [{}].",
                        str_field(&data, "name"),
                        str_field(&data, "slug"),
                        str_field(&data, "approval_status")
                    );
                }
                Ok(())
            }
        },
        Commands::StatusPage { action } => match action {
            StatusPageCommands::Show { service_id } => {
                let data = client
                    .call_tool("get_status_page", json!({ "service_id": service_id }))
                    .await?;
                if json_out {
                    print_json(&data);
                    return Ok(());
                }
                println!(
                    "{} [{}] ({})",
                    str_field(&data, "title"),
                    str_field(&data, "overall_state"),
                    str_field(&data, "overall_uptime_30d")
                );
                let public_path = str_field(&data, "public_path");
                let public_url = if public_path.is_empty() {
                    str_field(&data, "public_url")
                } else {
                    public_path
                };
                if !public_url.is_empty() {
                    println!("URL: {public_url}");
                }
                if let Some(monitors) = data["monitors"].as_array() {
                    let rows: Vec<Vec<String>> = monitors
                        .iter()
                        .map(|m| {
                            vec![
                                str_field(m, "label").to_string(),
                                str_field(m, "state").to_string(),
                                str_field(m, "uptime_30d").to_string(),
                                val_str(&m["avg_latency_ms"]),
                            ]
                        })
                        .collect();
                    if !rows.is_empty() {
                        print!(
                            "\n{}",
                            format_table(
                                &["MONITOR", "STATE", "30D UPTIME", "LATENCY (MS)"],
                                &rows
                            )
                        );
                    }
                }
                Ok(())
            }
            StatusPageCommands::Incident {
                service_id,
                action,
                incident_id,
                title,
                body,
                status,
                impact,
            } => {
                let mut payload = json!({
                    "service_id": service_id,
                    "action": action,
                });
                if let Some(id) = incident_id {
                    payload["incident_id"] = json!(id);
                }
                if let Some(t) = title {
                    payload["title"] = json!(t);
                }
                if let Some(b) = body {
                    payload["body"] = json!(b);
                }
                if let Some(s) = status {
                    payload["status"] = json!(s);
                }
                if let Some(i) = impact {
                    payload["impact"] = json!(i);
                }
                let data = client.call_tool("manage_status_incident", payload).await?;
                if json_out {
                    print_json(&data);
                } else {
                    println!("Status page incident action '{action}' completed.");
                }
                Ok(())
            }
        },
        Commands::Worm { action } => match action {
            WormCommands::Events {
                service_id,
                query,
                source,
                severity,
                actor,
                from,
                to,
                limit,
            } => {
                let mut payload = json!({
                    "service_id": service_id,
                    "limit": limit.clamp(1, 200),
                });
                if let Some(q) = query {
                    payload["query"] = json!(q);
                }
                if let Some(s) = source {
                    payload["source"] = json!(s);
                }
                if let Some(sev) = severity {
                    payload["severity"] = json!(sev);
                }
                if let Some(a) = actor {
                    payload["actor"] = json!(a);
                }
                if let Some(f) = from {
                    payload["from"] = json!(f);
                }
                if let Some(t) = to {
                    payload["to"] = json!(t);
                }
                let data = client.call_tool("list_worm_events", payload).await?;
                if json_out {
                    print_json(&data);
                    return Ok(());
                }
                println!(
                    "Vault: {} (permanent) | matching {} of {} total entries",
                    str_field(&data, "vault_slug"),
                    val_str(&data["total_matching"]),
                    val_str(&data["total_vault_entries"]),
                );
                let rows: Vec<Vec<String>> = data["events"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|ev| {
                        let hash = str_field(ev, "entry_hash");
                        let short_hash = &hash[..hash.len().min(12)];
                        vec![
                            format!("#{}", val_str(&ev["sequence_no"])),
                            str_field(ev, "occurred_at").to_string(),
                            str_field(ev, "source").to_string(),
                            str_field(ev, "event_type").to_string(),
                            str_field(ev, "actor").to_string(),
                            str_field(ev, "resource").to_string(),
                            short_hash.to_string(),
                        ]
                    })
                    .collect();
                if rows.is_empty() {
                    println!("No matching WORM audit events.");
                } else {
                    print!(
                        "\n{}",
                        format_table(
                            &[
                                "SEQ", "UTC TIME", "SOURCE", "EVENT", "ACTOR", "RESOURCE", "HASH"
                            ],
                            &rows
                        )
                    );
                }
                Ok(())
            }
            WormCommands::Verify { service_id } => {
                let data = client
                    .call_tool("verify_worm_chain", json!({ "service_id": service_id }))
                    .await?;
                if json_out {
                    print_json(&data);
                } else {
                    let verified = data["verified"].as_bool().unwrap_or(false);
                    let checked = val_str(&data["checked_count"]);
                    let slug = str_field(&data, "vault_slug");
                    let root = str_field(&data, "root_hash");
                    if verified {
                        println!(
                            "VERIFIED: vault '{slug}' ({checked} permanent entries intact)\nRoot hash: {root}"
                        );
                    } else {
                        let reason = str_field(&data, "failure_reason");
                        eprintln!(
                            "INTEGRITY FAILURE: vault '{slug}' after {checked} entries\nReason: {reason}"
                        );
                    }
                }
                if !data["verified"].as_bool().unwrap_or(false) {
                    return Err("WORM chain verification failed.".into());
                }
                Ok(())
            }
        },
        Commands::PluginInstall {
            project_id,
            plugin_slug,
            env,
            name,
        } => {
            let mut payload = json!({
                "project_id": project_id,
                "plugin_slug": plugin_slug,
            });
            if let Some(eid) = env {
                payload["environment_id"] = json!(eid);
            }
            if let Some(n) = name {
                payload["name"] = json!(n);
            }
            let data = client.call_tool("install_plugin", payload).await?;
            if json_out {
                print_json(&data);
            } else {
                let svc_id = if !data["service_id"].is_null() {
                    val_str(&data["service_id"])
                } else {
                    val_str(&data["id"])
                };
                println!(
                    "Installed plugin '{plugin_slug}' as '{}' (#{svc_id}) in project #{project_id}.",
                    str_field(&data, "name"),
                );
            }
            Ok(())
        }
        Commands::Logs {
            service_id,
            build,
            limit,
        } => {
            let source = if build { "build" } else { "runtime" };
            let data = client
                .call_tool(
                    "get_service_logs",
                    json!({ "service_id": service_id, "source": source, "limit": limit }),
                )
                .await?;
            if json_out {
                print_json(&data);
            } else if let Some(lines) = data["lines"].as_array() {
                for line in lines {
                    if let Some(s) = line.as_str() {
                        println!("{s}");
                    }
                }
            } else if let Some(s) = data.as_str() {
                println!("{s}");
            }
            Ok(())
        }
        Commands::Env {
            service_id,
            set_vars,
            unset_vars,
        } => {
            if set_vars.is_empty() && unset_vars.is_empty() {
                let data = client
                    .call_tool("get_service", json!({ "service_id": service_id }))
                    .await?;
                if json_out {
                    let keys_val = if data["env_var_keys"].is_array() {
                        data["env_var_keys"].clone()
                    } else {
                        json!([])
                    };
                    print_json(&json!({
                        "service_id": service_id,
                        "env_var_keys": keys_val,
                    }));
                } else {
                    let keys: Vec<&str> = data["env_var_keys"]
                        .as_array()
                        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    if keys.is_empty() {
                        println!("No environment variables configured.");
                    } else {
                        for k in keys {
                            println!("{k}");
                        }
                    }
                }
                return Ok(());
            }

            let mut set_map = Map::new();
            for pair in set_vars {
                let (k, v) = parse_env_pair(&pair)?;
                set_map.insert(k, Value::String(v));
            }
            let data = client
                .call_tool(
                    "update_service_env",
                    json!({
                        "service_id": service_id,
                        "set": set_map,
                        "unset": unset_vars,
                    }),
                )
                .await?;
            if json_out {
                print_json(&data);
            } else {
                let redeployed = data["redeployed"].as_bool().unwrap_or(false);
                println!(
                    "Updated environment variables for service #{service_id}{}.",
                    if redeployed {
                        " and triggered redeploy"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        Commands::Db { action } => match action {
            DbCommands::Query { service_id, query } => {
                let data = client
                    .call_tool(
                        "query_database",
                        json!({ "service_id": service_id, "query": query }),
                    )
                    .await?;
                if json_out {
                    print_json(&data);
                    return Ok(());
                }
                if let Some(msg) = data["message"].as_str()
                    && !msg.is_empty()
                {
                    println!("{msg}");
                }
                let cols: Vec<&str> = data["columns"]
                    .as_array()
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let rows: Vec<Vec<String>> = data["rows"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|r| {
                                r.as_array()
                                    .map(|cells| {
                                        cells
                                            .iter()
                                            .map(|c| c.as_str().unwrap_or("").to_string())
                                            .collect()
                                    })
                                    .unwrap_or_default()
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !cols.is_empty() {
                    print!("{}", format_table(&cols, &rows));
                    println!(
                        "({} rows, {} ms)",
                        val_str(&data["row_count"]),
                        val_str(&data["duration_ms"])
                    );
                }
                Ok(())
            }
            DbCommands::Dump {
                service_id,
                gz,
                output,
            } => {
                let dump = client
                    .dump_database_to(service_id, gz, output.as_deref())
                    .await?;
                if output.as_deref() != Some("-") {
                    if json_out {
                        print_json(&json!({
                            "file": dump.target,
                            "bytes": dump.bytes,
                            "gzip": gz,
                        }));
                    } else {
                        println!("Saved {} ({} bytes)", dump.target, dump.bytes);
                    }
                }
                Ok(())
            }
        },
        Commands::Backups { service_id, limit } => {
            let data = client
                .call_tool(
                    "list_service_backups",
                    json!({ "service_id": service_id, "limit": limit }),
                )
                .await?;
            if json_out {
                print_json(&data);
                return Ok(());
            }
            let rows: Vec<Vec<String>> = data["backups"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|b| {
                            let size = {
                                let s = str_field(b, "size");
                                if s.is_empty() {
                                    str_field(b, "size_label")
                                } else {
                                    s
                                }
                            };
                            vec![
                                val_str(&b["id"]),
                                str_field(b, "service_name").to_string(),
                                str_field(b, "status").to_string(),
                                str_field(b, "engine").to_string(),
                                size.to_string(),
                                str_field(b, "trigger").to_string(),
                                str_field(b, "created_at").to_string(),
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                println!("No backups recorded yet.");
            } else {
                print!(
                    "{}",
                    format_table(
                        &[
                            "ID", "SERVICE", "STATUS", "ENGINE", "SIZE", "TRIGGER", "CREATED"
                        ],
                        &rows
                    )
                );
            }
            Ok(())
        }
        Commands::Backup { service_id } => {
            let data = client
                .call_tool("create_service_backup", json!({ "service_id": service_id }))
                .await?;
            if json_out {
                print_json(&data);
            } else {
                let size = {
                    let s = str_field(&data, "size");
                    if s.is_empty() {
                        str_field(&data, "size_label")
                    } else {
                        s
                    }
                };
                println!(
                    "Captured backup #{} ({}, {}): {}",
                    val_str(&data["id"]),
                    str_field(&data, "engine"),
                    size,
                    str_field(&data, "summary")
                );
            }
            Ok(())
        }
        Commands::Plugins { query } => {
            let data = client
                .call_tool(
                    "list_plugins",
                    json!({ "query": query.unwrap_or_default() }),
                )
                .await?;
            if json_out {
                print_json(&data);
                return Ok(());
            }
            let rows: Vec<Vec<String>> = data["plugins"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|p| {
                            vec![
                                str_field(p, "slug").to_string(),
                                str_field(p, "name").to_string(),
                                str_field(p, "version").to_string(),
                                str_field(p, "category").to_string(),
                                if p["deprecated"].as_bool().unwrap_or(false) {
                                    "deprecated".to_string()
                                } else if p["official"].as_bool().unwrap_or(false) {
                                    "official".to_string()
                                } else {
                                    "community".to_string()
                                },
                            ]
                        })
                        .collect()
                })
                .unwrap_or_default();
            if rows.is_empty() {
                println!("No matching plugins found.");
            } else {
                print!(
                    "{}",
                    format_table(&["SLUG", "NAME", "VERSION", "CATEGORY", "TIER"], &rows)
                );
            }
            Ok(())
        }
        Commands::Docs { query, slug } => {
            let args = if slug {
                json!({ "slug": query.unwrap_or_else(|| "getting-started".to_string()) })
            } else {
                json!({ "query": query.unwrap_or_default() })
            };
            let data = client.call_tool("search_docs", args).await?;
            if json_out {
                print_json(&data);
            } else if let Some(md) = data.as_str() {
                println!("{md}");
            } else if let Some(results) = data["results"].as_array()
                && !results.is_empty()
            {
                for r in results {
                    println!(
                        "{} ({}) [{}]",
                        str_field(r, "title"),
                        str_field(r, "slug"),
                        str_field(r, "section")
                    );
                    println!("  {}\n", str_field(r, "excerpt"));
                }
            } else {
                println!("No matching documentation pages found.");
            }
            Ok(())
        }
        Commands::Login { .. } | Commands::Logout | Commands::Mcp => unreachable!(),
    }
}

/// Bridges newline-delimited JSON-RPC 2.0 MCP traffic on stdin/stdout directly
/// to the configured Homebody server's Streamable HTTP `/mcp` endpoint.
async fn run_stdio_mcp_bridge(client: &HomebodyClient) -> Result<(), String> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|e| format!("Failed reading stdin: {e}"))?
    {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {err}") }
                });
                write_json_line(&mut stdout, &resp).await?;
                continue;
            }
        };

        let req_id = req.get("id").cloned();
        match client.raw_mcp_rpc(&req).await {
            Ok(Some(resp)) => write_json_line(&mut stdout, &resp).await?,
            Ok(None) => {}
            Err(err) => {
                if let Some(id) = req_id {
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32000, "message": err }
                    });
                    write_json_line(&mut stdout, &resp).await?;
                }
            }
        }
    }

    Ok(())
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<(), String> {
    let mut line = serde_json::to_string(value).map_err(|e| e.to_string())?;
    line.push('\n');
    stdout
        .write_all(line.as_bytes())
        .await
        .map_err(|e| format!("Failed writing stdout: {e}"))?;
    stdout
        .flush()
        .await
        .map_err(|e| format!("Failed flushing stdout: {e}"))?;
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    let mut stdout = io::stdout();
    stdout
        .write_all(prompt.as_bytes())
        .map_err(|e| format!("IO error: {e}"))?;
    stdout.flush().map_err(|e| format!("IO error: {e}"))?;
    let mut buf = String::new();
    io::stdin()
        .read_line(&mut buf)
        .map_err(|e| format!("Failed reading input: {e}"))?;
    Ok(buf.trim().to_string())
}

fn unquote_env_value(raw: &str) -> String {
    let v = raw.trim();
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        let inner = &v[1..v.len() - 1];
        if !inner.contains('\'') {
            return inner.to_string();
        }
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        let mut valid = true;
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        valid = false;
                        break;
                    }
                }
            } else if c == '"' {
                valid = false;
                break;
            } else {
                out.push(c);
            }
        }
        if valid {
            return out;
        }
    }
    v.to_string()
}

fn parse_env_pair(raw: &str) -> Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("Invalid --set `{raw}`: expected KEY=VALUE."))?;
    let key = k.trim();
    if key.is_empty() {
        return Err(format!("Invalid --set `{raw}`: key cannot be empty."));
    }
    Ok((key.to_string(), unquote_env_value(v)))
}

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    );
}

fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn val_str(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_env_key_value_pairs() {
        assert_eq!(
            parse_env_pair("DATABASE_URL=postgres://a:b@host/db?ssl=1").unwrap(),
            (
                "DATABASE_URL".to_string(),
                "postgres://a:b@host/db?ssl=1".to_string()
            )
        );
        assert_eq!(
            parse_env_pair(r#"BYTEBURY_API_TOKEN="TOKEN""#).unwrap(),
            ("BYTEBURY_API_TOKEN".to_string(), "TOKEN".to_string())
        );
        assert_eq!(
            parse_env_pair("BYTEBURY_API_TOKEN='TOKEN'").unwrap(),
            ("BYTEBURY_API_TOKEN".to_string(), "TOKEN".to_string())
        );
        assert!(parse_env_pair("NO_EQUALS").is_err());
        assert!(parse_env_pair("=empty").is_err());
    }

    #[test]
    fn parses_cli_subcommands() {
        let cli = Cli::try_parse_from(["homebody", "db", "dump", "42", "--gz", "-o", "out.sql.gz"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Db {
                action: DbCommands::Dump {
                    service_id: 42,
                    gz: true,
                    ..
                }
            }
        ));

        let mcp = Cli::try_parse_from(["homebody", "mcp"]).unwrap();
        assert!(matches!(mcp.command, Commands::Mcp));

        let env_create = Cli::try_parse_from([
            "homebody",
            "envs",
            "create",
            "5",
            "Staging",
            "--from",
            "1",
            "--blank-secrets",
        ])
        .unwrap();
        assert!(matches!(
            env_create.command,
            Commands::Envs {
                action: EnvCommands::Create {
                    project_id: 5,
                    base_env_id: Some(1),
                    blank_secrets: true,
                    ..
                }
            }
        ));

        let tpl_use = Cli::try_parse_from([
            "homebody",
            "templates",
            "use",
            "cozy-postgres-stack",
            "my-app",
        ])
        .unwrap();
        assert!(matches!(
            tpl_use.command,
            Commands::Templates {
                action: TemplateCommands::Use { .. }
            }
        ));

        let sp = Cli::try_parse_from(["homebody", "status-page", "show", "9"]).unwrap();
        assert!(matches!(
            sp.command,
            Commands::StatusPage {
                action: StatusPageCommands::Show { service_id: 9 }
            }
        ));

        let worm_ev = Cli::try_parse_from([
            "homebody",
            "worm",
            "events",
            "12",
            "--query",
            "invoice.paid",
            "--source",
            "app",
        ])
        .unwrap();
        assert!(matches!(
            worm_ev.command,
            Commands::Worm {
                action: WormCommands::Events { service_id: 12, .. }
            }
        ));

        let worm_ver = Cli::try_parse_from(["homebody", "worm", "verify", "12"]).unwrap();
        assert!(matches!(
            worm_ver.command,
            Commands::Worm {
                action: WormCommands::Verify { service_id: 12 }
            }
        ));
    }
}
