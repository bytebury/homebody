# MCP Server (AI Agents)

Homebody includes a fast, token-efficient **Model Context Protocol (MCP)** server over Streamable HTTP (`POST /mcp`) so AI coding agents like Claude Code, Cursor, Windsurf, Codex, and Antigravity can manage projects, environments, services, databases, backups, plugins, and releases directly against your server.

Every MCP tool enforces the same authorization, team membership, and IDOR checks as the web UI, plus Personal Access Token scopes (`read` vs `read,write`) and admin role gates. Responses are compact JSON (nulls, empty arrays, and empty strings stripped) to keep context usage low.

## 1. Create a Personal Access Token

1. Open **Settings > API & MCP** (`/settings?tab=api`).
2. Give the token a name (for example `Claude Code Laptop`).
3. Choose a scope:
   - **Read & Write**: Full access to inspect, create, deploy, update env vars, query databases, take or restore backups, and submit plugins on resources you are authorized to modify.
   - **Read-only**: Strictly read-only access (projects, logs, read-only SQL queries, backups list, releases, docs). All mutating tools are rejected automatically.
4. Copy the `hb_pat_...` token immediately. Homebody only stores its SHA-256 hash and never displays the raw token again.

## 2. Connect Your MCP Client

Point any HTTP MCP client at your Homebody server's `/mcp` endpoint with a Bearer token:

```json
{
  "mcpServers": {
    "homebody": {
      "url": "https://your-server.homebody.nexus/mcp",
      "headers": {
        "Authorization": "Bearer hb_pat_your_token_here"
      }
    }
  }
}
```

For local development, use `http://localhost:8080/mcp` (or `http://localhost:9090/mcp`).

### Option B: Stdio MCP Bridge via the `homebody` CLI

If your client prefers a local stdio MCP server (or you want to share your `homebody login` credentials without putting tokens into config files):

```bash
cargo install homebody
homebody login --url https://your-server.homebody.nexus --token hb_pat_your_token_here
```

Then configure your MCP client:

```json
{
  "mcpServers": {
    "homebody": {
      "command": "homebody",
      "args": ["mcp"]
    }
  }
}
```

You can verify connectivity anytime with `GET /mcp` (returns server metadata) or a JSON-RPC `initialize` call:

```bash
curl -sS https://your-server.homebody.nexus/mcp \
  -H "Authorization: Bearer hb_pat_your_token_here" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
```

## Available MCP Tools (40 Tools)

> **Security Note**: Local orchestration tools (`list_projects`, `deploy_service`, `query_database`, `get_node_status`, etc.) are available strictly to local administrators on self-hosted Homebody nodes (never on the `homebody.cloud` hub). Read-only PATs enforce engine-level read-only database execution (`default_transaction_read_only=on`, `sqlite3 -readonly`, single-command allowlisted Redis argv).

### Projects, Environments & Services

| Tool | Scope | Description |
| --- | --- | --- |
| `list_projects` | Read | List all projects you own or collaborate on via teams |
| `get_project` | Read | Inspect a project's environments, services, domains, PR base config, and status |
| `create_project` | Write | Create a new project (with default `production` environment) |
| `update_project` | Write | Update project name, description, `auto_deploy`, `pr_environments`, `pr_base_environment_id`, and `cdn_caching` |
| `create_environment` | Write | Create a new environment inside a project, optionally cloning services and plugins from `base_environment_id` (with optional `blank_secrets`) |
| `delete_environment` | Write | Tear down and permanently delete a non-production environment |
| `deploy_environment` | Write | Deploy all stopped or pending services in an environment (backing plugins/DBs first, then Git apps) |
| `create_service` | Write | Add a new Git or Docker image service to an environment |
| `get_service` | Read | Get full details and recent deployments for a service |
| `get_service_logs` | Read | Fetch timestamped runtime container logs or latest build logs |
| `deploy_service` | Write | Trigger a deploy or redeploy of a service |
| `stop_service` | Write | Stop a running service container |
| `delete_service` | Write | Soft-delete a service (auto-takes a pre-delete backup if attached) |
| `restore_service` | Write | Restore a recently soft-deleted service from trash |
| `update_service_env` | Write | Set or remove environment variables on a service |

### Databases & Encrypted Backups

| Tool | Scope | Description |
| --- | --- | --- |
| `query_database` | Read / Write | Execute SQL or Redis commands against a database service (write statements blocked for read-only tokens) |
| `list_service_backups` | Read | List encrypted backup snapshots for a service or environment |
| `create_service_backup` | Write | Capture an immediate encrypted backup snapshot |
| `restore_service_backup` | Write | Restore a database service from an encrypted backup snapshot |

### Plugin Hub & Community Submission Pipeline

| Tool | Scope | Description |
| --- | --- | --- |
| `list_plugins` | Read | Search approved official and community plugins |
| `install_plugin` | Write | Install an approved plugin onto a project canvas |
| `submit_plugin` | Write | Submit a new community `homebody-plugin.toml` to the admin approval bucket |
| `list_pending_plugins` | Admin | List community plugins waiting in the approval bucket with automated security audit summaries |
| `review_plugin` | Admin | Run a full security audit (`audit`), `approve` and publish, or `reject` a pending plugin |

When `submit_plugin` runs:

1. **Duplicate check first**: Homebody rejects submissions that duplicate an existing plugin's slug, name, or base container image repository, and tells the caller exactly why.
2. **Mandatory pixelated logo**: If `logo_svg` is provided and already crisp pixel art, it is sanitized and kept. If a raster `logo_url` or non-pixel logo is supplied, Homebody automatically pixelates it into a 16x16 SVG. If no logo is provided, Homebody generates a contextual 16x16 pixel-art logo from the plugin's category and metadata.
3. **Approval bucket**: Every MCP plugin submission lands in the **Admin Approval Bucket** on `/plugins` (hidden from the public catalog until an admin audits and approves it).

### Project Templates

| Tool | Scope | Description |
| --- | --- | --- |
| `list_templates` | Read | Browse approved official and community `homebody-template.toml` project blueprints |
| `create_project_from_template` | Write | Create a new project pre-wired from an approved template slug |
| `apply_template` | Write | Apply an approved template onto an existing project environment |
| `submit_template` | Write | Submit a new `homebody-template.toml` blueprint (queued for admin approval on `homebody.cloud`, auto-approved locally on self-hosted nodes) |
| `list_pending_templates` | Admin | List community templates waiting in the admin approval bucket with dependency and security checks |
| `review_template` | Admin + Write | Approve or reject a pending community template |

### Releases & GitHub Contributor Credits

| Tool | Scope | Description |
| --- | --- | --- |
| `list_releases` | Read | List published Homebody release notes |
| `get_release` | Read | Read a single release post with Markdown body and GitHub contributor credits |
| `draft_release_from_github` | Admin | Pull commits and GitHub contributor avatars since the last tag (or any Git ref) and draft grouped Markdown notes |
| `create_release` | Admin + Write | Publish a new Markdown release note with optional GitHub contributor credits |
| `update_release` | Admin + Write | Update an existing release note and its contributors |

### Self-Hosts, Node & Docs

| Tool | Scope | Description |
| --- | --- | --- |
| `list_self_hosts` | Read | List linked self-hosted Homebody servers (Connect nodes), dashboard URLs, MCP endpoints, and app routes |
| `get_status_page` | Read | Inspect a Status Page plugin service's public URL, 30-day uptime, monitor statuses, latency, and incidents |
| `manage_status_incident` | Write | Create, update, resolve, or delete an incident on a Status Page plugin service |
| `list_worm_events` | Read | Search permanent Write-Once Read-Many (WORM) audit log entries by query, source, severity, actor, and UTC date range |
| `verify_worm_chain` | Read | Cryptographically verify the entire SHA-256 hash chain and HMAC server seals for a WORM vault |
| `get_node_status` | Admin | Inspect host CPU, RAM, disk, Docker health, Connect, and Backups status |
| `search_docs` | Read | Search Homebody documentation and return matching Markdown sections |

## MCP Resources & Agent Docs

The MCP server also exposes every documentation page as an MCP Resource (`homebody://docs/{slug}`) plus live host posture at `homebody://node/status`.

For agents fetching docs over plain HTTP without MCP:

- `/llms.txt`: Compact index of all documentation pages (llmstxt.org format).
- `/llms-full.txt`: Complete documentation concatenated as clean Markdown in one request.
- `/docs/{slug}.md`: Raw Markdown for any individual page (or send `Accept: text/markdown` to `/docs/{slug}`).
