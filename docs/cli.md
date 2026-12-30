# CLI Reference

Homebody ships two binaries in its Rust workspace:

- **`homebody`** (`cargo install homebody`): Lightweight developer CLI and local stdio MCP bridge for talking to your Homebody servers from any laptop or CI pipeline.
- **`homebody-server`**: The self-hosted server binary that runs your control plane, reverse proxy, tunnels, and builder workers (installed automatically via Docker in `install.sh` / `install.ps1`).

## Installing the Developer CLI (`homebody`)

```bash
cargo install homebody
```

## Authenticating

Create a Personal Access Token in **Settings > API & MCP** (`/settings?tab=api`), then sign in:

```bash
homebody login --url https://your-server.homebody.nexus --token hb_pat_...
```

Credentials are stored with `0600` permissions in `~/.config/homebody/credentials.json` (or `%APPDATA%\homebody\credentials.json` on Windows). You can also override per command with `--url`, `--token`, `HOMEBODY_URL`, or `HOMEBODY_TOKEN`, and pass `--json` to any command for scriptable output.

## Developer CLI Commands

| Command | Description |
| --- | --- |
| `homebody login [--url URL] [--token TOKEN]` | Authenticate and save server credentials |
| `homebody logout` | Remove saved credentials from this machine |
| `homebody status` | Show connected server info, CPU, RAM, disk, Docker, and Backups status |
| `homebody projects` | List accessible projects |
| `homebody project <ID>` | Inspect a project's environments, services, domains, and status |
| `homebody service <ID>` | Inspect a service's config, domains, env var keys, and recent deploys |
| `homebody deploy <SERVICE_ID>` | Trigger a deploy or redeploy of a service |
| `homebody stop <SERVICE_ID>` | Stop a running service container |
| `homebody delete <SERVICE_ID> [--purge]` | Schedule 7-day deletion or purge a service immediately |
| `homebody restore <SERVICE_ID>` | Restore a service scheduled for deletion |
| `homebody envs create <PROJECT_ID> <NAME> [--from <ENV_ID>] [--blank-secrets]` | Create or clone an environment from an existing base environment |
| `homebody envs deploy <PROJECT_ID> <ENV_ID>` | Deploy all stopped services in an environment (DBs/plugins first) |
| `homebody envs delete <PROJECT_ID> <ENV_ID>` | Tear down and delete a non-production environment |
| `homebody templates list [QUERY] [--category CAT]` | List official and community project templates |
| `homebody templates use <SLUG> <NAME>` | Create a new project from an approved template |
| `homebody templates apply <SLUG> <PROJECT_ID> <ENV_ID>` | Apply a template onto an existing environment |
| `homebody templates submit <FILE>` | Submit a `homebody-template.toml` file |
| `homebody status-page show <SERVICE_ID>` | Inspect monitors, 30-day uptime, latency, and active incidents |
| `homebody status-page incident <SERVICE_ID> --action ...` | Create, update, resolve, or delete a Status Page incident |
| `homebody worm events <SERVICE_ID> [-q QUERY] [--source S] [--from UTC] [--to UTC]` | Search permanent WORM audit log entries |
| `homebody worm verify <SERVICE_ID>` | Cryptographically verify the entire SHA-256 chain and HMAC seals (exits non-zero on tamper) |
| `homebody logs <SERVICE_ID> [--build] [--limit N]` | Stream recent timestamped runtime logs or latest build logs |
| `homebody env <SERVICE_ID> [--set K=V] [--unset K]` | View env keys or update/remove env vars (auto-redeploys if running) |
| `homebody db query <SERVICE_ID> "<QUERY>"` | Run a SQL query or Redis command and print a formatted table |
| `homebody db dump <SERVICE_ID> [--gz] [-o FILE]` | Download a portable `.sql` or `.sql.gz` dump (use `-o -` for stdout) |
| `homebody backups <SERVICE_ID>` | List encrypted backup snapshots |
| `homebody backup <SERVICE_ID>` | Capture an immediate encrypted backup snapshot |
| `homebody plugins [QUERY]` | Search official and community plugins in the Plugin Hub |
| `homebody plugin-install <PROJECT_ID> <SLUG> [--env ID]` | Install an approved plugin into a project environment |
| `homebody docs [QUERY] [--slug]` | Search or read Homebody documentation in the terminal |
| `homebody mcp` | Run a local stdio MCP bridge forwarding JSON-RPC 2.0 to your server's `/mcp` |

### Examples

```bash
homebody projects
homebody project 2
homebody logs 5 --limit 50
homebody deploy 5
homebody env 5 --set LOG_LEVEL=debug
homebody db query 6 "SELECT count(*) FROM users;"
homebody db dump 6 --gz -o prod-backup.sql.gz
homebody backup 6
homebody worm events 12 -q "invoice.paid" --source app
homebody worm verify 12
homebody docs creating-plugins --slug
```

## Server Binary Commands (`homebody-server`)

When running the server binary directly (or via `docker compose exec homebody ./app ...`):

| Command | Description |
| --- | --- |
| `homebody-server serve` | Start the Homebody server (default) |
| `homebody-server connect [--name NAME] [--port PORT]` | Pair this server with Homebody Connect for `*.homebody.nexus` HTTPS |
| `homebody-server link` | Print a fresh 1-click sign-in URL for headless servers |
| `homebody-server status` | Show Homebody Connect URL and tunnel status |
| `homebody-server disconnect` | Disconnect from Homebody Connect and tear down the tunnel |
| `homebody-server builder-worker` | Run this machine as a paired Homebody Builds worker |
