use crate::domain::plugin::UpsertPlugin;
use crate::domain::value_objects::orchestrator::PluginSourceKind;
use crate::domain::value_objects::plugin_manifest::PluginManifest;
use crate::domain::value_objects::slug::Slug;

const BUILTIN_MANIFESTS: &[&str] = &[
    r#"[plugin]
slug = "homebody-backups"
name = "Homebody Backups"
version = "1.0.0"
author = "homebody"
description = "Automated AES-256-GCM encrypted snapshots and 1-click restores for PostgreSQL, SQLite, Redis, and container volumes, stored on local disk or Cloudflare R2 / S3 with automatic retention pruning."
category = "storage"
icon = "archive"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/backups"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/backups"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "homebody-builds"
name = "Homebody Builds"
version = "1.0.0"
author = "homebody"
description = "Offload Docker image builds to serverless GitHub Actions runners (or a remote BuildKit host) and auto-pull + zero-downtime deploy onto small boxes like Raspberry Pis and $4 VPSes."
category = "runtime"
icon = "hammer"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/builds"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/builds"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "telemetry"
name = "Traffic & Latency Telemetry"
version = "1.0.0"
author = "homebody"
description = "Attach real-time HTTP latency (avg & p95), requests/min, and 2xx/4xx/5xx error tracking to your published services with zero synthetic polling."
category = "observability"
icon = "activity"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/telemetry-proxy"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/telemetry-proxy"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "status-page"
name = "Status Page & Uptime"
version = "1.0.0"
author = "homebody"
description = "Zero-container uptime monitoring and public Hearth/Daylight status page. Auto-tracks attached services, skips deploys and sleeping apps, fires outage alerts, and serves 30-day uptime bars at /status/<slug>."
category = "observability"
icon = "activity"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/status-page"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/status-page"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "load-balancer"
name = "Load Balancer"
version = "1.0.0"
author = "homebody"
description = "Zero-container native L7 load balancer. Split traffic across replicas or canary services, route by path prefix (/api vs /), run active health checks with automatic ejection, and fail over to backup backends."
category = "networking"
icon = "scale"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/load-balancer"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/load-balancer"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "worm-audit"
name = "Audit Log (WORM)"
version = "1.0.0"
author = "homebody"
description = "Zero-container Write-Once Read-Many (WORM) legal audit ledger. Automatically captures platform events and optional HTTP mutations, accepts write-only app and webhook events, seals every record forever in a verifiable SHA-256 + HMAC hash chain, and exports legal JSONL, CSV, and verification bundles."
category = "observability"
icon = "shield"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/worm-audit"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/worm-audit"
timeout_secs = 5
"#,
    r#"[plugin]
slug = "postgres-18"
name = "PostgreSQL 18"
version = "18.7.0"
author = "homebody"
description = "Recommended PostgreSQL 18 relational database with automatic credentials, persistent versioned storage, built-in table browser, and encrypted backups."
category = "database"
icon = "database"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "postgres:18-alpine"
internal_port = 5432
volumes = ["/var/lib/postgresql"]
healthcheck = "pg_isready -U homebody"

[runtime.default_env]
POSTGRES_DB = "{{DB_NAME}}"
POSTGRES_USER = "homebody"
POSTGRES_PASSWORD = "{{DB_PASSWORD}}"

[[config]]
key = "DB_NAME"
label = "Database Name"
field_type = "string"
default = "app"
required = true
description = "Initial database created on first boot."

[[config]]
key = "DB_PASSWORD"
label = "Database Password"
field_type = "secret"
default = ""
required = false
description = "Auto-generated securely if left blank."

[[exports]]
key = "DATABASE_URL"
template = "postgres://homebody:{{DB_PASSWORD}}@{{INTERNAL_HOST}}:{{PORT}}/{{DB_NAME}}"
description = "Full PostgreSQL connection string wired into sibling services."

[[exports]]
key = "PGHOST"
template = "{{INTERNAL_HOST}}"
description = "Internal DNS hostname inside the environment network."

[[hooks]]
event = "post_deploy"
runtime = "wasm"
target = "oci://ghcr.io/homebody-sh/hooks/pg-readiness:0.1.0"
timeout_secs = 20
"#,
    r#"[plugin]
slug = "postgres"
name = "PostgreSQL 17"
version = "17.2.1"
author = "homebody"
description = "Legacy PostgreSQL 17 database. Existing deployments keep receiving 17.x patches safely; use PostgreSQL 18 for new projects."
category = "database"
icon = "database"
repository = "https://github.com/homebody-sh/plugins"
deprecated = true
deprecated_by = "postgres-18"

[runtime]
image = "postgres:17-alpine"
internal_port = 5432
volumes = ["/var/lib/postgresql/data"]
healthcheck = "pg_isready -U homebody"

[runtime.default_env]
POSTGRES_DB = "{{DB_NAME}}"
POSTGRES_USER = "homebody"
POSTGRES_PASSWORD = "{{DB_PASSWORD}}"

[[config]]
key = "DB_NAME"
label = "Database Name"
field_type = "string"
default = "app"
required = true
description = "Initial database created on first boot."

[[config]]
key = "DB_PASSWORD"
label = "Database Password"
field_type = "secret"
default = ""
required = false
description = "Auto-generated securely if left blank."

[[exports]]
key = "DATABASE_URL"
template = "postgres://homebody:{{DB_PASSWORD}}@{{INTERNAL_HOST}}:{{PORT}}/{{DB_NAME}}"
description = "Full PostgreSQL connection string wired into sibling services."

[[exports]]
key = "PGHOST"
template = "{{INTERNAL_HOST}}"
description = "Internal DNS hostname inside the environment network."

[[hooks]]
event = "post_deploy"
runtime = "wasm"
target = "oci://ghcr.io/homebody-sh/hooks/pg-readiness:0.1.0"
timeout_secs = 20
"#,
    r#"[plugin]
slug = "redis"
name = "Redis 7"
version = "7.4.0"
author = "homebody"
description = "Fast in-memory cache, pub/sub broker, and job queue with append-only persistence."
category = "cache"
icon = "bolt"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "redis:7-alpine"
internal_port = 6379
command = ["sh", "-c", "if [ -n \"${REDIS_PASSWORD:-}\" ]; then exec docker-entrypoint.sh redis-server --appendonly yes --requirepass \"$REDIS_PASSWORD\"; else exec docker-entrypoint.sh redis-server --appendonly yes; fi"]
volumes = ["/data"]
healthcheck = "redis-cli ping"

[runtime.default_env]
REDIS_PASSWORD = "{{REDIS_PASSWORD}}"

[[config]]
key = "REDIS_PASSWORD"
label = "Auth Password"
field_type = "secret"
default = ""
required = false
description = "Auto-generated securely if left blank."

[[exports]]
key = "REDIS_URL"
template = "redis://:{{REDIS_PASSWORD}}@{{INTERNAL_HOST}}:{{PORT}}/0"
description = "Authenticated Redis URI."
"#,
    r#"[plugin]
slug = "caddy-proxy"
name = "Caddy Edge Proxy"
version = "2.9.0"
author = "homebody"
description = "Zero-config reverse proxy with automatic Let's Encrypt HTTPS and custom domain routing for self-hosted deployments."
category = "networking"
icon = "globe"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "caddy:2-alpine"
internal_port = 80
volumes = ["/data", "/config"]
healthcheck = "caddy version"

[runtime.default_env]
CADDY_ADMIN = "0.0.0.0:2019"
ACME_EMAIL = "{{ACME_EMAIL}}"

[[config]]
key = "ACME_EMAIL"
label = "ACME TLS Email"
field_type = "string"
default = "ops@example.com"
required = true
description = "Contact email used for automatic Let's Encrypt certificates."

[[exports]]
key = "EDGE_ADMIN_URL"
template = "http://{{INTERNAL_HOST}}:2019"
description = "Internal Caddy Admin API used by Homebody to sync routes."

[[hooks]]
event = "post_deploy"
runtime = "wasm"
target = "oci://ghcr.io/homebody-sh/hooks/caddy-route-sync:0.1.0"
timeout_secs = 10
"#,
    r#"[plugin]
slug = "minio"
name = "MinIO Object Storage"
version = "2025.2.0"
author = "homebody"
description = "S3-compatible object storage bucket server so self-hosted apps never need external S3."
category = "storage"
icon = "archive"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "minio/minio:latest"
internal_port = 9000
command = ["server", "/data", "--console-address", ":9001"]
volumes = ["/data"]

[runtime.default_env]
MINIO_ROOT_USER = "{{ACCESS_KEY}}"
MINIO_ROOT_PASSWORD = "{{SECRET_KEY}}"

[[config]]
key = "ACCESS_KEY"
label = "Root Access Key"
field_type = "string"
default = "homebody"
required = true

[[config]]
key = "SECRET_KEY"
label = "Root Secret Key"
field_type = "secret"
default = ""
required = false
description = "Auto-generated securely if left blank."

[[exports]]
key = "S3_ENDPOINT"
template = "http://{{INTERNAL_HOST}}:{{PORT}}"
description = "S3-compatible API endpoint."

[[exports]]
key = "S3_ACCESS_KEY_ID"
template = "{{ACCESS_KEY}}"

[[exports]]
key = "S3_SECRET_ACCESS_KEY"
template = "{{SECRET_KEY}}"
"#,
    r#"[plugin]
slug = "oci-registry"
name = "Private OCI Registry"
version = "2.8.3"
author = "homebody"
description = "In-house Docker/OCI container image registry for storing builds locally without Docker Hub limits."
category = "runtime"
icon = "layers"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "registry:2"
internal_port = 5000
volumes = ["/var/lib/registry"]

[runtime.default_env]
REGISTRY_STORAGE_DELETE_ENABLED = "true"

[[exports]]
key = "OCI_REGISTRY_URL"
template = "{{INTERNAL_HOST}}:{{PORT}}"
description = "Private registry endpoint for local builds and pulls."
"#,
    r#"[plugin]
slug = "cron-runner"
name = "Cron Scheduler"
version = "1.0.0"
author = "homebody"
description = "Lightweight in-house cron runner that invokes internal service endpoints or container jobs on a schedule."
category = "runtime"
icon = "clock"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "crazymax/yacron:latest"
internal_port = 8080

[runtime.default_env]
CRON_SCHEDULE = "{{SCHEDULE}}"
CRON_TARGET_URL = "{{TARGET_URL}}"

[[config]]
key = "SCHEDULE"
label = "Cron Expression"
field_type = "string"
default = "*/5 * * * *"
required = true
description = "Standard 5-field cron expression."

[[config]]
key = "TARGET_URL"
label = "Target Endpoint"
field_type = "string"
default = "http://api.homebody.internal:8080/internal/tick"
required = true
description = "Internal URL invoked on every schedule tick."
"#,
    r#"[plugin]
slug = "tailscale"
name = "Tailscale Private Mesh"
version = "1.80.0"
author = "homebody"
description = "Zero-port private HTTPS remote access to your home server and project services from web and mobile over WireGuard MagicDNS."
category = "networking"
icon = "shield"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "tailscale/tailscale:stable"
internal_port = 41641
volumes = ["/var/lib/tailscale"]

[runtime.default_env]
TS_AUTHKEY = "{{TS_AUTHKEY}}"
TS_HOSTNAME = "{{TS_HOSTNAME}}"
TS_STATE_DIR = "/var/lib/tailscale"
TS_USERSPACE = "true"

[[config]]
key = "TS_AUTHKEY"
label = "Tailscale Auth Key"
field_type = "secret"
default = ""
required = true
description = "Reusable or ephemeral auth key from your Tailscale Admin Console."

[[config]]
key = "TS_HOSTNAME"
label = "MagicDNS Hostname"
field_type = "string"
default = "homebody-stack"
required = true
description = "Private hostname reachable inside your tailnet (e.g. https://homebody-stack.your-tailnet.ts.net)."

[[exports]]
key = "TAILSCALE_HOST"
template = "{{TS_HOSTNAME}}.ts.net"
description = "Private MagicDNS hostname for reaching this environment from web & mobile."
"#,
    r#"[plugin]
slug = "sqlite"
name = "SQLite"
version = "3.47.0"
author = "homebody"
description = "Zero-overhead embedded SQLite database volume with WAL mode and optional Litestream continuous backups to MinIO or local storage."
category = "database"
icon = "database"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "litestream/litestream:0.3"
internal_port = 9090
volumes = ["/data", "/backups"]

[runtime.default_env]
SQLITE_DB_PATH = "/data/{{DB_FILENAME}}"
SQLITE_JOURNAL_MODE = "{{JOURNAL_MODE}}"
LITESTREAM_REPLICA_URL = "{{BACKUP_URL}}"

[[config]]
key = "DB_FILENAME"
label = "Database Filename"
field_type = "string"
default = "app.db"
required = true
description = "SQLite file created inside the persistent /data volume."

[[config]]
key = "JOURNAL_MODE"
label = "Journal Mode"
field_type = "string"
default = "WAL"
required = true
description = "WAL enables concurrent reads alongside writes with crash-safe recovery."

[[config]]
key = "BACKUP_URL"
label = "Continuous Backup Target"
field_type = "string"
default = "file:///backups/app.db"
required = false
description = "Local path or MinIO/S3 URL for continuous Litestream WAL replication."

[[exports]]
key = "DATABASE_URL"
template = "sqlite:///data/{{DB_FILENAME}}?mode=rwc"
description = "SQLite connection URI wired into sibling services sharing the volume."

[[exports]]
key = "SQLITE_PATH"
template = "/data/{{DB_FILENAME}}"
description = "Mounted filesystem path to the SQLite database file."

[[hooks]]
event = "pre_deploy"
runtime = "wasm"
target = "oci://ghcr.io/homebody-sh/hooks/sqlite-wal-checkpoint:0.1.0"
timeout_secs = 15
"#,
    r#"[plugin]
slug = "wireguard"
name = "WireGuard VPN (QR)"
version = "14.0.0"
author = "homebody"
description = "100% self-hosted $0 WireGuard VPN with built-in QR code pairing for iOS, Android, and desktop, with zero third-party servers."
category = "networking"
icon = "shield"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "ghcr.io/wg-easy/wg-easy:14"
internal_port = 51821
volumes = ["/etc/wireguard"]

[runtime.default_env]
WG_HOST = "{{PUBLIC_HOST}}"
WG_PORT = "51820"
WG_DEFAULT_DNS = "1.1.1.1"
PASSWORD_HASH = "{{ADMIN_PASSWORD_HASH}}"

[[config]]
key = "PUBLIC_HOST"
label = "Public IP or DDNS Hostname"
field_type = "string"
default = "home.example.com"
required = true
description = "External hostname or IP your phone connects to over UDP 51820."

[[config]]
key = "ADMIN_PASSWORD_HASH"
label = "Web QR UI Password Hash"
field_type = "secret"
default = ""
required = false
description = "Optional bcrypt hash to lock the local WireGuard QR management UI."

[[exports]]
key = "WIREGUARD_UI_URL"
template = "http://{{INTERNAL_HOST}}:{{PORT}}"
description = "Internal WireGuard QR code management URL."
"#,
    r#"[plugin]
slug = "cloudflare-tunnel"
name = "Cloudflare Tunnel"
version = "2025.2.0"
author = "homebody"
description = "$0 zero-port outbound HTTPS tunnel to your home server with automatic trusted TLS for mobile PWA & Web Push behind any router or CGNAT."
category = "networking"
icon = "globe"
repository = "https://github.com/homebody-sh/plugins"

[runtime]
image = "cloudflare/cloudflared:latest"
internal_port = 2000
command = ["tunnel", "--no-autoupdate", "run"]

[runtime.default_env]
TUNNEL_TOKEN = "{{TUNNEL_TOKEN}}"

[[config]]
key = "TUNNEL_TOKEN"
label = "Cloudflare Tunnel Token"
field_type = "secret"
default = ""
required = true
description = "Free Zero Trust tunnel token from dash.teams.cloudflare.com."

[[exports]]
key = "CLOUDFLARE_TUNNEL_ENABLED"
template = "true"
description = "Signals sibling services that outbound Cloudflare Tunnel ingress is active."
"#,
];

pub fn catalog() -> Vec<UpsertPlugin> {
    BUILTIN_MANIFESTS
        .iter()
        .map(|raw| {
            let manifest =
                PluginManifest::parse(raw).expect("built-in plugin manifest must always be valid");
            UpsertPlugin {
                owner_user_id: None,
                slug: Slug::parse(&manifest.plugin.slug).expect("valid built-in slug"),
                name: manifest.plugin.name,
                version: manifest.plugin.version,
                author: manifest.plugin.author,
                description: manifest.plugin.description,
                category: manifest.plugin.category,
                source_kind: PluginSourceKind::Builtin,
                source_url: manifest.plugin.repository,
                icon: manifest.plugin.icon,
                manifest_toml: (*raw).to_string(),
                is_official: true,
                enabled: true,
                approval_status: "approved".to_string(),
                pixel_logo_svg: String::new(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_plugins_parse_cleanly() {
        let items = catalog();
        assert_eq!(items.len(), 17);
        assert!(items.iter().any(|p| p.slug.as_str() == "homebody-backups"));
        assert!(items.iter().any(|p| p.slug.as_str() == "homebody-builds"));
        assert!(items.iter().any(|p| p.slug.as_str() == "telemetry"));
        assert!(items.iter().any(|p| p.slug.as_str() == "status-page"));
        assert!(items.iter().any(|p| p.slug.as_str() == "load-balancer"));
        assert!(items.iter().any(|p| p.slug.as_str() == "worm-audit"));
        assert!(items.iter().any(|p| p.slug.as_str() == "postgres-18"));
        assert!(items.iter().any(|p| p.slug.as_str() == "postgres"));
        let pg17 = items
            .iter()
            .find(|p| p.slug.as_str() == "postgres")
            .unwrap();
        let pg17_manifest = PluginManifest::parse(&pg17.manifest_toml).unwrap();
        assert!(pg17_manifest.plugin.deprecated);
        assert_eq!(pg17_manifest.plugin.deprecated_by, "postgres-18");
        assert!(items.iter().any(|p| p.slug.as_str() == "sqlite"));
        assert!(items.iter().any(|p| p.slug.as_str() == "caddy-proxy"));
        assert!(items.iter().any(|p| p.slug.as_str() == "oci-registry"));
        assert!(items.iter().any(|p| p.slug.as_str() == "tailscale"));
        assert!(items.iter().any(|p| p.slug.as_str() == "wireguard"));
        assert!(items.iter().any(|p| p.slug.as_str() == "cloudflare-tunnel"));
    }
}
