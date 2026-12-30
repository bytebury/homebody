# Plugins & Plugin Hub

Homebody's **Plugin Hub** (`/plugins`) ships 1-click official services and host-native plugins, and supports installing community plugins from declarative `homebody-plugin.toml` manifests.

Want to build and share your own? Read the full [Building Community Plugins](/docs/creating-plugins) guide.

## Zero-Container Native Plugins

These official plugins run natively inside the Homebody binary with zero extra Docker containers:

| Slug | Plugin | Guide |
| --- | --- | --- |
| `worm-audit` | Audit Log (WORM) | Permanent Write-Once Read-Many legal audit ledger with SHA-256 chaining, search, and exports ([Guide](/docs/worm-audit)) |
| `load-balancer` | Load Balancer | Native L7 traffic routing, weighted/canary splits, path rules, and health checks ([Guide](/docs/load-balancer)) |
| `cron-runner` | Cron Scheduler | Native UTC scheduler for one-shot service commands and HTTP requests with encrypted headers ([Guide](/docs/cron-scheduler)) |
| `status-page` | Status Page & Uptime | Uptime monitoring, 30-day bars, incidents, and dark/light SVG badges ([Guide](/docs/status-page)) |
| `telemetry` | Traffic & Latency Telemetry | Real-user HTTP latency (avg/p95), RPS, and 2xx/4xx/5xx tracking ([Guide](/docs/telemetry)) |
| `homebody-builds` | Homebody Builds | Remote Docker build offloading for Raspberry Pis and small VPSes ([Guide](/docs/homebody-builds)) |
| `homebody-backups` | Homebody Backups | Automated AES-256-GCM encrypted snapshots and 1-click restores ([Guide](/docs/databases-and-backups)) |

## Built-In Container Plugins

| Slug | Name | Description |
| --- | --- | --- |
| `postgres-18` | PostgreSQL 18 | Latest PostgreSQL 18 (`postgres:18-alpine`) with persistent `/var/lib/postgresql` volume |
| `postgres` | PostgreSQL 17 (Deprecated) | Legacy PostgreSQL 17 (`postgres:17-alpine`); new projects should use `postgres-18` |
| `redis` | Redis 7 | In-memory cache and queue (`redis:7-alpine`) with AOF persistence |
| `sqlite` | SQLite | Lightweight embedded SQL database volume with WAL mode and optional Litestream backups |
| `minio` | MinIO Object Storage | S3-compatible object storage on your own hardware |
| `oci-registry` | Private OCI Registry | Local Docker/OCI container image registry |
| `tailscale` | Tailscale Private Mesh | Private WireGuard MagicDNS remote access |
| `wireguard` | WireGuard VPN (QR) | Self-hosted WireGuard VPN with QR code pairing |
| `cloudflare-tunnel` | Cloudflare Tunnel | Outbound HTTPS tunnel behind any router or CGNAT |

You can install multiple instances of the same plugin in a single project (for example two separate Cron jobs or two PostgreSQL databases).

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
