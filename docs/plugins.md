# Plugins & Plugin Hub

Homebody's **Plugin Hub** (`/plugins`) ships 1-click official services and host-native plugins, and supports installing community plugins from declarative `homebody-plugin.toml` manifests.

Want to build and share your own? Read the full [Building Community Plugins](/docs/creating-plugins) guide.

## Built-In Official Plugins

| Slug | Name | Description |
| --- | --- | --- |
| `postgres-18` | PostgreSQL 18 | Latest PostgreSQL 18 (`postgres:18-alpine`) with persistent `/var/lib/postgresql` volume |
| `postgres` | PostgreSQL 17 (Deprecated) | Legacy PostgreSQL 17 (`postgres:17-alpine`); new projects should use `postgres-18` |
| `redis` | Redis | In-memory cache and queue (`redis:7-alpine`) with AOF persistence |
| `sqlite` | SQLite | Lightweight embedded SQL database container with persistent `/data` volume |
| `minio` | MinIO | S3-compatible object storage on your own hardware |
| `cron` | Cron Job | Scheduled container tasks; install multiple cron services per project |
| `homebody-telemetry` | Homebody Telemetry | Built-in zero-container HTTP latency, status code, and RPS collector |
| `homebody-builds` | Homebody Builds | Remote build offloading to a paired builder worker or registry |
| `homebody-backups` | Homebody Backups | Built-in zero-container AES-256-GCM backup and restore engine |
| `status-page` | Status Page & Uptime | Built-in zero-container uptime monitor and Hearth/Daylight public or private status page with SVG badges |
| `load-balancer` | Load Balancer | Built-in zero-container native L7 load balancer with weighted/canary splits and active health checks |
| `worm-audit` | Audit Log (WORM) | Built-in zero-container permanent Write-Once Read-Many legal audit ledger with SHA-256 hash chaining, search, and legal exports ([Guide](/docs/worm-audit)) |

You can install multiple instances of the same plugin in a single project (for example two separate Cron jobs or two PostgreSQL databases).

## Status Page & Uptime (`status-page`)

Drop **Status Page & Uptime** onto any project canvas for zero-container uptime monitoring:

- **Application services only**: Automatically filters out databases and backing plugins so only eligible app services are monitored.
- **Multi-path & custom URL checks**: Configure multiple health paths per service (for example `/`, `/api/health`, `/readyz`) plus external HTTPS endpoints (strictly SSRF-guarded).
- **Sleep-safe & blip-resistant**: Serverless sleeping apps are reported as `Sleeping` without waking them up. Isolated single-check network blips are absorbed, requiring consecutive failures before marking a monitor down or sending `ServiceDown` alerts.
- **Embeddable SVG badges**: Copy live Dark (Hearth) or Light (Daylight) SVG badges from `/status/{slug}/badge.svg` for READMEs and sites, and publish or resolve incidents from the inspector, MCP (`manage_status_incident`), or CLI (`homebody status-page`).

## Installing & Syncing Plugins

- Press `/` on `/plugins` to search by name, slug, or category.
- Click any plugin to inspect its full syntax-highlighted `homebody-plugin.toml` manifest, exported variables, and volumes before installing.
- Click **Sync Official** on `/plugins` to pull official manifest updates from the Homebody registry (`/api/plugins/registry`).

## Auto-Upgrade Policies

Every plugin-installed service supports an **Auto-Upgrade** policy in its **Settings** tab:

- **Manual**: Only upgrade when you click **Upgrade** in the inspector.
- **Patch & Minor**: Automatically roll out compatible minor and patch updates.
- **All (including Major)**: Automatically adopt major version upgrades.

## Next Step

Build your own container or lifecycle-hook plugin in five minutes: [Building Community Plugins](/docs/creating-plugins).
