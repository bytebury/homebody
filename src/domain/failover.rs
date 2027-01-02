//! Domain models and queries for **Homebody Insurance** (Pro automatic
//! cloud failover and seamless DB hand-off for linked self-hosted servers).
//!
//! Models own their own SQL (no repository layer). All synced service
//! manifests (including resolved env vars) are encrypted at rest with
//! AES-256-GCM via `crate::infra::encryption`.

use crate::infra::encryption;
use crate::prelude::*;
use chrono::{DateTime, Utc};
use sqlx::{Executor, PgPool};
use std::collections::BTreeMap;

pub const MIN_FAILOVER_GRACE_SECS: i32 = 60;
pub const MAX_FAILOVER_GRACE_SECS: i32 = 900;
pub const MIN_SNAPSHOT_INTERVAL_MINS: i32 = 1;
pub const MAX_SNAPSHOT_INTERVAL_MINS: i32 = 1440;
/// Seconds a recovered home server must send steady heartbeats before
/// transitioning from `active` to `node_recovered`.
pub const FAILBACK_RECOVERY_STEADY_SECS: i64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailoverState {
    #[default]
    Standby,
    FailingOver,
    Active,
    NodeRecovered,
    FailingBack,
    Error,
}

impl FailoverState {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "failing_over" => Self::FailingOver,
            "active" => Self::Active,
            "node_recovered" => Self::NodeRecovered,
            "failing_back" => Self::FailingBack,
            "error" => Self::Error,
            _ => Self::Standby,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standby => "standby",
            Self::FailingOver => "failing_over",
            Self::Active => "active",
            Self::NodeRecovered => "node_recovered",
            Self::FailingBack => "failing_back",
            Self::Error => "error",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Standby => "Standby",
            Self::FailingOver => "Failing Over...",
            Self::Active => "Active on Cloud",
            Self::NodeRecovered => "Home Back Online",
            Self::FailingBack => "Handing Off DB...",
            Self::Error => "Insurance Error",
        }
    }

    pub fn badge_class(&self) -> &'static str {
        match self {
            Self::Standby => "badge-neutral",
            Self::FailingOver | Self::FailingBack => "badge-warning",
            Self::Active => "badge-warning",
            Self::NodeRecovered => "badge-success",
            Self::Error => "badge-danger",
        }
    }

    pub fn is_cloud_active(&self) -> bool {
        matches!(
            self,
            Self::FailingOver | Self::Active | Self::NodeRecovered | Self::FailingBack
        )
    }
}

/// Encrypted standby manifest pushed by a self-hosted Homebody server whenever
/// its running services change (or periodically while Cloud Failover is enabled).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FailoverManifest {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub services: Vec<FailoverServiceSpec>,
}

impl FailoverManifest {
    pub fn has_databases(&self) -> bool {
        self.services.iter().any(|s| s.is_database)
    }

    pub fn encrypt(&self) -> Result<String> {
        let json = serde_json::to_string(self).map_err(|e| {
            AppError::Internal(format!("Failed serializing failover manifest: {e}"))
        })?;
        encryption::encrypt(&json)
    }

    pub fn decrypt(ciphertext: &str) -> Result<Self> {
        if ciphertext.trim().is_empty() {
            return Ok(Self::default());
        }
        let plain = encryption::decrypt(ciphertext)?;
        serde_json::from_str(&plain)
            .map_err(|e| AppError::Internal(format!("Invalid failover manifest payload: {e}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverServiceSpec {
    /// Stable key identifying this service on the home server:
    /// `{project_slug}/{env_slug}/{service_slug}`.
    pub source_service_key: String,
    pub project_slug: String,
    pub env_slug: String,
    pub service_slug: String,
    pub service_name: String,
    /// `"git" | "image" | "plugin"`
    pub source_kind: String,
    #[serde(default)]
    pub plugin_slug: Option<String>,
    #[serde(default)]
    pub image: String,
    /// Optional pre-pushed standby image ref (e.g. `ghcr.io/...` or ECR URI)
    /// for 5-10s failover without rebuilding from Git.
    #[serde(default)]
    pub standby_image: String,
    #[serde(default)]
    pub git_repo: String,
    #[serde(default)]
    pub git_branch: String,
    #[serde(default)]
    pub start_command: String,
    #[serde(default = "default_port")]
    pub internal_port: i32,
    #[serde(default)]
    pub env_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    /// `*.homebody.nexus` hostnames routed to this service on the home node.
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub is_database: bool,
    /// `"postgres" | "sqlite" | "redis" | "volume"` when stateful.
    #[serde(default)]
    pub backup_engine: Option<String>,
}

fn default_port() -> i32 {
    8080
}

#[derive(Debug, Clone)]
pub struct ConnectNodeFailoverState {
    pub node_id: PrimaryKey,
    pub user_id: Option<PrimaryKey>,
    pub slug: String,
    pub name: String,
    pub tunnel_id: String,
    pub routes_json: String,
    pub last_seen_at: DateTime<Utc>,
    pub failover_enabled: bool,
    pub failover_grace_secs: i32,
    pub failover_snapshot_interval_mins: i32,
    pub failover_auto_failback: bool,
    pub failover_state: FailoverState,
    pub failover_manifest_encrypted: String,
    pub failover_project_id: Option<PrimaryKey>,
    pub failover_recovered_since: Option<DateTime<Utc>>,
}

impl ConnectNodeFailoverState {
    pub fn manifest(&self) -> FailoverManifest {
        FailoverManifest::decrypt(&self.failover_manifest_encrypted).unwrap_or_default()
    }

    pub fn seconds_since_last_seen(&self, now: DateTime<Utc>) -> i64 {
        (now - self.last_seen_at).num_seconds().max(0)
    }

    pub fn is_past_grace_window(&self, now: DateTime<Utc>) -> bool {
        self.seconds_since_last_seen(now)
            >= i64::from(self.failover_grace_secs.max(MIN_FAILOVER_GRACE_SECS))
    }

    pub async fn find_by_node_id(db: &PgPool, node_id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query!(
            r#"
            SELECT id, user_id, slug, name, tunnel_id, routes_json,
                   last_seen_at, failover_enabled, failover_grace_secs,
                   failover_snapshot_interval_mins, failover_auto_failback,
                   failover_state, failover_manifest_encrypted,
                   failover_project_id, failover_recovered_since
              FROM connect_nodes
             WHERE id = $1
            "#,
            node_id
        )
        .fetch_optional(db)
        .await?;
        Ok(row.map(|r| Self {
            node_id: r.id,
            user_id: r.user_id,
            slug: r.slug,
            name: r.name,
            tunnel_id: r.tunnel_id,
            routes_json: r.routes_json,
            last_seen_at: r.last_seen_at,
            failover_enabled: r.failover_enabled,
            failover_grace_secs: r.failover_grace_secs,
            failover_snapshot_interval_mins: r.failover_snapshot_interval_mins,
            failover_auto_failback: r.failover_auto_failback,
            failover_state: FailoverState::parse(&r.failover_state),
            failover_manifest_encrypted: r.failover_manifest_encrypted,
            failover_project_id: r.failover_project_id,
            failover_recovered_since: r.failover_recovered_since,
        }))
    }

    /// Lists all linked nodes that have Cloud Failover enabled or currently in
    /// an active/transitional failover state (for the 30s Cloud watchdog).
    pub async fn list_for_watchdog(db: &PgPool) -> Result<Vec<Self>> {
        let rows = sqlx::query!(
            r#"
            SELECT id, user_id, slug, name, tunnel_id, routes_json,
                   last_seen_at, failover_enabled, failover_grace_secs,
                   failover_snapshot_interval_mins, failover_auto_failback,
                   failover_state, failover_manifest_encrypted,
                   failover_project_id, failover_recovered_since
              FROM connect_nodes
             WHERE user_id IS NOT NULL
               AND (failover_enabled = TRUE OR failover_state <> 'standby')
             ORDER BY id ASC
            "#
        )
        .fetch_all(db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| Self {
                node_id: r.id,
                user_id: r.user_id,
                slug: r.slug,
                name: r.name,
                tunnel_id: r.tunnel_id,
                routes_json: r.routes_json,
                last_seen_at: r.last_seen_at,
                failover_enabled: r.failover_enabled,
                failover_grace_secs: r.failover_grace_secs,
                failover_snapshot_interval_mins: r.failover_snapshot_interval_mins,
                failover_auto_failback: r.failover_auto_failback,
                failover_state: FailoverState::parse(&r.failover_state),
                failover_manifest_encrypted: r.failover_manifest_encrypted,
                failover_project_id: r.failover_project_id,
                failover_recovered_since: r.failover_recovered_since,
            })
            .collect())
    }

    pub async fn update_settings(
        db: &PgPool,
        node_id: PrimaryKey,
        enabled: bool,
        grace_secs: i32,
        snapshot_interval_mins: i32,
        auto_failback: bool,
    ) -> Result<()> {
        let grace = grace_secs.clamp(MIN_FAILOVER_GRACE_SECS, MAX_FAILOVER_GRACE_SECS);
        let interval =
            snapshot_interval_mins.clamp(MIN_SNAPSHOT_INTERVAL_MINS, MAX_SNAPSHOT_INTERVAL_MINS);
        sqlx::query!(
            r#"
            UPDATE connect_nodes
               SET failover_enabled = $2,
                   failover_grace_secs = $3,
                   failover_snapshot_interval_mins = $4,
                   failover_auto_failback = $5,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            node_id,
            enabled,
            grace,
            interval,
            auto_failback,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Records a 30s heartbeat from a linked home server. If the node is
    /// currently failed over on Cloud (`active`), starts tracking steady
    /// recovery and transitions to `node_recovered` once steady.
    pub async fn record_heartbeat(db: &PgPool, node_id: PrimaryKey) -> Result<Option<Self>> {
        let _ = sqlx::query!(
            r#"
            UPDATE connect_nodes
               SET last_seen_at = NOW(),
                   failover_recovered_since = CASE
                       WHEN failover_state = 'active' THEN COALESCE(failover_recovered_since, NOW())
                       WHEN failover_state = 'node_recovered' THEN COALESCE(failover_recovered_since, NOW())
                       ELSE failover_recovered_since
                   END,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            node_id,
        )
        .execute(db)
        .await?;
        Self::find_by_node_id(db, node_id).await
    }

    pub async fn clear_encrypted_manifest(db: &PgPool, node_id: PrimaryKey) -> Result<()> {
        sqlx::query!(
            r#"
            UPDATE connect_nodes
               SET failover_manifest_encrypted = '',
                   failover_manifest_synced_at = NULL,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            node_id,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn save_encrypted_manifest(
        db: &PgPool,
        node_id: PrimaryKey,
        encrypted_manifest: &str,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            UPDATE connect_nodes
               SET failover_manifest_encrypted = $2,
                   failover_manifest_synced_at = NOW(),
                   last_seen_at = NOW(),
                   updated_at = NOW()
             WHERE id = $1
            "#,
            node_id,
            encrypted_manifest,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    /// Atomically transitions `failover_state` only when it currently matches
    /// one of `expected_from`, preventing concurrent watchdog ticks from
    /// double-triggering failover or failback.
    pub async fn transition_state(
        db: &PgPool,
        node_id: PrimaryKey,
        expected_from: &[FailoverState],
        next_state: FailoverState,
        status_message: &str,
        last_error: &str,
    ) -> Result<bool> {
        let allowed: Vec<&str> = expected_from.iter().map(FailoverState::as_str).collect();
        let next_str = next_state.as_str();
        let set_activated = next_state == FailoverState::Active;
        let clear_runtime = next_state == FailoverState::Standby;
        let res = sqlx::query!(
            r#"
            UPDATE connect_nodes
               SET failover_state = $3,
                   failover_status_message = $4,
                   failover_last_error = $5,
                   failover_activated_at = CASE
                       WHEN $6 THEN NOW()
                       WHEN $7 THEN NULL
                       ELSE failover_activated_at
                   END,
                   failover_recovered_since = CASE
                       WHEN $7 THEN NULL
                       ELSE failover_recovered_since
                   END,
                   updated_at = NOW()
             WHERE id = $1
               AND failover_state = ANY($2)
            "#,
            node_id,
            &allowed as &[&str],
            next_str,
            status_message,
            last_error,
            set_activated,
            clear_runtime,
        )
        .execute(db)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_failover_project_id<'e, E>(
        exec: E,
        node_id: PrimaryKey,
        project_id: Option<PrimaryKey>,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE connect_nodes SET failover_project_id = $2, updated_at = NOW() WHERE id = $1",
            node_id,
            project_id,
        )
        .execute(exec)
        .await?;
        Ok(())
    }
}

/// Compact summary attached to `ConnectNodeSummary` for rendering on `/connect`
/// and Dashboard without decrypting full env vars.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeFailoverSummary {
    pub enabled: bool,
    pub grace_secs: i32,
    pub snapshot_interval_mins: i32,
    pub auto_failback: bool,
    pub state: FailoverState,
    pub status_message: String,
    pub last_error: String,
    pub synced_service_count: usize,
    pub synced_db_count: usize,
    pub snapshot_count: i64,
    pub snapshot_total_bytes: i64,
    pub manifest_synced_at: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
}

impl NodeFailoverSummary {
    pub fn snapshot_size_label(&self) -> String {
        let b = self.snapshot_total_bytes.max(0) as f64;
        if b < 1024.0 {
            format!("{} B", self.snapshot_total_bytes.max(0))
        } else if b < 1024.0 * 1024.0 {
            format!("{:.1} KB", b / 1024.0)
        } else {
            format!("{:.1} MB", b / (1024.0 * 1024.0))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverSnapshot {
    pub id: PrimaryKey,
    pub connect_node_id: PrimaryKey,
    pub source_service_key: String,
    pub engine: String,
    pub storage_backend: String,
    pub storage_key: String,
    pub size_bytes: i64,
    pub sha256_hex: String,
    pub direction: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct UpsertFailoverSnapshot<'a> {
    pub connect_node_id: PrimaryKey,
    pub source_service_key: &'a str,
    pub engine: &'a str,
    pub storage_backend: &'a str,
    pub storage_key: &'a str,
    pub size_bytes: i64,
    pub sha256_hex: &'a str,
    pub direction: &'a str,
}

impl FailoverSnapshot {
    pub async fn upsert_latest(db: &PgPool, input: UpsertFailoverSnapshot<'_>) -> Result<Self> {
        let row = sqlx::query_as!(
            Self,
            r#"
            INSERT INTO connect_failover_snapshots (
                connect_node_id, source_service_key, engine, storage_backend,
                storage_key, size_bytes, sha256_hex, direction
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (connect_node_id, source_service_key, direction) DO UPDATE SET
                engine = EXCLUDED.engine,
                storage_backend = EXCLUDED.storage_backend,
                storage_key = EXCLUDED.storage_key,
                size_bytes = EXCLUDED.size_bytes,
                sha256_hex = EXCLUDED.sha256_hex,
                updated_at = NOW()
            RETURNING id, connect_node_id, source_service_key, engine, storage_backend,
                      storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
            "#,
            input.connect_node_id,
            input.source_service_key,
            input.engine,
            input.storage_backend,
            input.storage_key,
            input.size_bytes,
            input.sha256_hex,
            input.direction,
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_id_for_node(
        db: &PgPool,
        id: PrimaryKey,
        connect_node_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            Self,
            r#"
            SELECT id, connect_node_id, source_service_key, engine, storage_backend,
                   storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
              FROM connect_failover_snapshots
             WHERE id = $1 AND connect_node_id = $2
            "#,
            id,
            connect_node_id,
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn list_for_node(
        db: &PgPool,
        connect_node_id: PrimaryKey,
        direction: &str,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            Self,
            r#"
            SELECT id, connect_node_id, source_service_key, engine, storage_backend,
                   storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
              FROM connect_failover_snapshots
             WHERE connect_node_id = $1 AND direction = $2
             ORDER BY source_service_key ASC
            "#,
            connect_node_id,
            direction,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn delete_all_for_node(
        db: &PgPool,
        connect_node_id: PrimaryKey,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            Self,
            r#"
            DELETE FROM connect_failover_snapshots
             WHERE connect_node_id = $1
            RETURNING id, connect_node_id, source_service_key, engine, storage_backend,
                      storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
            "#,
            connect_node_id,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Removes `standby` snapshot rows whose `source_service_key` is no longer
    /// present in `active_db_keys` (e.g. after a database is deleted on the
    /// home server) and returns them so their storage blobs can be deleted.
    pub async fn delete_stale_standby_for_node(
        db: &PgPool,
        connect_node_id: PrimaryKey,
        active_db_keys: &[String],
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            Self,
            r#"
            DELETE FROM connect_failover_snapshots
             WHERE connect_node_id = $1
               AND direction = 'standby'
               AND NOT (source_service_key = ANY($2))
            RETURNING id, connect_node_id, source_service_key, engine, storage_backend,
                      storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
            "#,
            connect_node_id,
            active_db_keys,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    pub async fn delete_for_node_direction(
        db: &PgPool,
        connect_node_id: PrimaryKey,
        direction: &str,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query_as!(
            Self,
            r#"
            DELETE FROM connect_failover_snapshots
             WHERE connect_node_id = $1 AND direction = $2
            RETURNING id, connect_node_id, source_service_key, engine, storage_backend,
                      storage_key, size_bytes, sha256_hex, direction, created_at, updated_at
            "#,
            connect_node_id,
            direction,
        )
        .fetch_all(db)
        .await?;
        Ok(rows)
    }

    /// Batch-loads standby snapshot counts & total sizes per `connect_node_id`
    /// in a single SQL query (zero N+1 queries on `/connect` or Dashboard).
    pub async fn standby_stats_for_nodes(
        db: &PgPool,
        node_ids: &[PrimaryKey],
    ) -> Result<std::collections::HashMap<PrimaryKey, (i64, i64)>> {
        if node_ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let rows = sqlx::query!(
            r#"
            SELECT connect_node_id,
                   COUNT(*)::BIGINT AS "cnt!",
                   COALESCE(SUM(size_bytes), 0)::BIGINT AS "total_bytes!"
              FROM connect_failover_snapshots
             WHERE connect_node_id = ANY($1)
               AND direction = 'standby'
             GROUP BY connect_node_id
            "#,
            node_ids,
        )
        .fetch_all(db)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| (r.connect_node_id, (r.cnt, r.total_bytes)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failover_state_roundtrips_and_classifies_active() {
        for state in [
            FailoverState::Standby,
            FailoverState::FailingOver,
            FailoverState::Active,
            FailoverState::NodeRecovered,
            FailoverState::FailingBack,
            FailoverState::Error,
        ] {
            assert_eq!(FailoverState::parse(state.as_str()), state);
        }
        assert!(!FailoverState::Standby.is_cloud_active());
        assert!(!FailoverState::Error.is_cloud_active());
        assert!(FailoverState::Active.is_cloud_active());
        assert!(FailoverState::NodeRecovered.is_cloud_active());
    }

    #[test]
    fn failover_manifest_encrypts_and_decrypts_cleanly() {
        let mut env = BTreeMap::new();
        env.insert(
            "DATABASE_URL".into(),
            "postgres://secret@pg:5432/app".into(),
        );
        let manifest = FailoverManifest {
            version: 1,
            services: vec![FailoverServiceSpec {
                source_service_key: "demo/production/web".into(),
                project_slug: "demo".into(),
                env_slug: "production".into(),
                service_slug: "web".into(),
                service_name: "Web".into(),
                source_kind: "git".into(),
                plugin_slug: None,
                image: String::new(),
                standby_image: "ghcr.io/user/web:latest".into(),
                git_repo: "https://github.com/user/web".into(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                env_vars: env,
                volumes: Vec::new(),
                hostnames: vec!["web.homebody.nexus".into()],
                is_database: false,
                backup_engine: None,
            }],
        };
        let enc = manifest.encrypt().unwrap();
        assert!(!enc.contains("secret"));
        assert!(!enc.contains("DATABASE_URL"));
        let dec = FailoverManifest::decrypt(&enc).unwrap();
        assert_eq!(dec.services.len(), 1);
        assert_eq!(
            dec.services[0]
                .env_vars
                .get("DATABASE_URL")
                .map(String::as_str),
            Some("postgres://secret@pg:5432/app")
        );
    }
}
