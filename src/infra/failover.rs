//! **Homebody Insurance** (Cloud Failover): Pro opt-in automatic power-outage
//! and ISP-outage shield for linked self-hosted Homebody servers.
//!
//! - **Self-hosted home box** runs [`start_home_sync_loop`]: sends a 30s
//!   heartbeat to `homebody.cloud`, pushes an AES-256-GCM encrypted standby
//!   manifest whenever services change, periodically uploads encrypted DB
//!   snapshots (keeping only the 1 latest snapshot per service), flushes a
//!   final snapshot on graceful shutdown, and cleanly imports failback DB dumps
//!   (stopping and restarting local apps around the import) when recovering.
//! - **Homebody Cloud** runs [`start_cloud_watchdog`]: detects when an insured
//!   Pro home server goes offline past its grace window (double-checked against
//!   the live tunnel), spins up DBs (restoring snapshots) + apps on Fleet
//!   (rewriting internal DB hostnames), flips `*.homebody.nexus` traffic to the
//!   Fleet tunnel, and orchestrates a zero-data-loss DB hand-off when the home
//!   box returns.

use crate::domain::environment::Environment;
use crate::domain::failover::{
    ConnectNodeFailoverState, FAILBACK_RECOVERY_STEADY_SECS, FailoverManifest, FailoverServiceSpec,
    FailoverSnapshot, FailoverState, UpsertFailoverSnapshot,
};
use crate::domain::fleet::{FleetNode, ServiceFleetTarget};
use crate::domain::notification_event::AlertEvent;
use crate::domain::plugin::Plugin;
use crate::domain::project::{CreateProject, Project};
use crate::domain::service::{CreateService, Service};
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{
    AutoUpgradePolicy, ServiceSourceKind, ServiceStatus,
};
use crate::domain::value_objects::slug::Slug;
use crate::infra::backups::{self, BackupEngine, BackupStorageBackend};
use crate::infra::{alerts, cloudflare, connect, fleet};
use crate::prelude::*;
use chrono::Utc;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

const MAX_FAILOVER_SNAPSHOT_BYTES: usize = 128 * 1024 * 1024; // 128 MiB per standby DB snapshot
const MAX_FAILOVER_MANIFEST_SERVICES: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingFailbackSnapshot {
    pub id: PrimaryKey,
    pub source_service_key: String,
    pub engine: String,
    pub size_bytes: i64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailoverHeartbeatResponse {
    pub ok: bool,
    pub failover_enabled: bool,
    pub snapshot_interval_mins: i32,
    pub failover_state: String,
    #[serde(default)]
    pub pending_failback_snapshots: Vec<PendingFailbackSnapshot>,
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn failover_http_client() -> Result<reqwest::Client> {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("homebody-failover/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("failed to build failover HTTP client")
    });
    Ok(CLIENT.clone())
}

fn sanitize_key_component(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    if clean.is_empty() {
        "svc".to_string()
    } else {
        clean
    }
}

fn validate_service_key(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.contains("..")
        || trimmed.starts_with('/')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'/' | b'.'))
    {
        return Err(AppError::BadRequest("Invalid failover service key.".into()));
    }
    Ok(trimmed.to_string())
}

// ============================================================================
// Relay API Handlers (called by self-hosted home boxes via /api/connect/node/*)
// ============================================================================

pub async fn handle_node_heartbeat(
    db: &PgPool,
    node_id: PrimaryKey,
) -> Result<FailoverHeartbeatResponse> {
    let Some(state) = ConnectNodeFailoverState::record_heartbeat(db, node_id).await? else {
        return Err(AppError::NotFound("Connected node not found.".into()));
    };

    let pending_failback_snapshots = if state.failover_state == FailoverState::FailingBack {
        FailoverSnapshot::list_for_node(db, node_id, "failback")
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|s| PendingFailbackSnapshot {
                id: s.id,
                source_service_key: s.source_service_key,
                engine: s.engine,
                size_bytes: s.size_bytes,
                sha256_hex: s.sha256_hex,
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(FailoverHeartbeatResponse {
        ok: true,
        failover_enabled: state.failover_enabled,
        snapshot_interval_mins: state.failover_snapshot_interval_mins,
        failover_state: state.failover_state.as_str().to_string(),
        pending_failback_snapshots,
    })
}

pub async fn handle_manifest_upload(
    db: &PgPool,
    node_id: PrimaryKey,
    mut manifest: FailoverManifest,
) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected node not found.".into()));
    };
    if !state.failover_enabled {
        return Err(AppError::Forbidden(
            "Homebody Insurance is not enabled for this server.".into(),
        ));
    }
    if manifest.services.len() > MAX_FAILOVER_MANIFEST_SERVICES {
        manifest.services.truncate(MAX_FAILOVER_MANIFEST_SERVICES);
    }
    // Validate service keys and restrict synced hostnames strictly to routes
    // actually owned by this Connect node (prevents cross-tenant DNS takeover).
    let owned_hosts: std::collections::HashSet<String> =
        serde_json::from_str::<Vec<connect::NodeRoute>>(&state.routes_json)
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.hostname.trim().to_ascii_lowercase())
            .collect();
    for svc in &mut manifest.services {
        svc.source_service_key = validate_service_key(&svc.source_service_key)?;
        svc.hostnames
            .retain(|h| owned_hosts.contains(&h.trim().to_ascii_lowercase()));
    }
    let encrypted = manifest.encrypt()?;
    ConnectNodeFailoverState::save_encrypted_manifest(db, node_id, &encrypted).await?;

    // Prune standby snapshots for databases that were removed on the home box
    // (only while in Standby so we never drop snapshots mid-failover).
    if state.failover_state == FailoverState::Standby {
        let active_db_keys: Vec<String> = manifest
            .services
            .iter()
            .filter(|s| s.is_database)
            .map(|s| s.source_service_key.clone())
            .collect();
        if let Ok(stale) =
            FailoverSnapshot::delete_stale_standby_for_node(db, node_id, &active_db_keys).await
        {
            for snap in stale {
                let backend = BackupStorageBackend::parse(&snap.storage_backend);
                let _ = backups::delete_failover_blob(db, backend, &snap.storage_key).await;
            }
        }
    }
    Ok(())
}

pub async fn handle_standby_snapshot_upload(
    db: &PgPool,
    node_id: PrimaryKey,
    raw_service_key: &str,
    raw_engine: &str,
    bytes: &[u8],
) -> Result<FailoverSnapshot> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected node not found.".into()));
    };
    if !state.failover_enabled {
        return Err(AppError::Forbidden(
            "Homebody Insurance is not enabled for this server.".into(),
        ));
    }
    if bytes.is_empty() || bytes.len() > MAX_FAILOVER_SNAPSHOT_BYTES {
        return Err(AppError::BadRequest(
            "Standby snapshot must be between 1 byte and 128 MiB.".into(),
        ));
    }
    let service_key = validate_service_key(raw_service_key)?;
    let engine = BackupEngine::parse(raw_engine);
    let safe_slug = sanitize_key_component(&service_key);
    let blob_key = format!(
        "failover/node-{node_id}/standby-{safe_slug}.{}.enc",
        engine.file_ext()
    );
    let (backend, stored_key) = backups::write_failover_blob(db, &blob_key, bytes).await?;
    let sha256_hex = sha256_bytes_hex(bytes);
    FailoverSnapshot::upsert_latest(
        db,
        UpsertFailoverSnapshot {
            connect_node_id: node_id,
            source_service_key: &service_key,
            engine: engine.as_str(),
            storage_backend: backend.as_str(),
            storage_key: &stored_key,
            size_bytes: bytes.len() as i64,
            sha256_hex: &sha256_hex,
            direction: "standby",
        },
    )
    .await
}

pub async fn handle_failback_snapshot_download(
    db: &PgPool,
    node_id: PrimaryKey,
    snapshot_id: PrimaryKey,
) -> Result<Vec<u8>> {
    let Some(snap) = FailoverSnapshot::find_by_id_for_node(db, snapshot_id, node_id).await? else {
        return Err(AppError::NotFound("Failback snapshot not found.".into()));
    };
    if snap.direction != "failback" {
        return Err(AppError::Forbidden(
            "Snapshot is not a pending failback dump.".into(),
        ));
    }
    let backend = BackupStorageBackend::parse(&snap.storage_backend);
    backups::read_failover_blob(db, backend, &snap.storage_key).await
}

pub async fn handle_failback_ack(db: &PgPool, node_id: PrimaryKey) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected node not found.".into()));
    };
    if state.failover_state != FailoverState::FailingBack {
        return Ok(());
    }
    complete_failback_cutover(db, &state).await
}

// ============================================================================
// User Controls (Pro-only, strictly authorized to node owner)
// ============================================================================

/// Deletes all stored Homebody Insurance snapshot blobs (standby + failback)
/// and their DB rows for `node_id`. Called automatically when Insurance is
/// disabled or a linked server is unlinked/disconnected so no orphan blobs
/// linger in S3/R2 or on disk.
pub async fn purge_node_failover_snapshots(db: &PgPool, node_id: PrimaryKey) -> usize {
    let Ok(deleted) = FailoverSnapshot::delete_all_for_node(db, node_id).await else {
        return 0;
    };
    let count = deleted.len();
    for snap in deleted {
        let backend = BackupStorageBackend::parse(&snap.storage_backend);
        if let Err(err) = backups::delete_failover_blob(db, backend, &snap.storage_key).await {
            tracing::warn!(
                node_id,
                snapshot_id = snap.id,
                error = %err,
                "failed deleting failover snapshot blob during cleanup"
            );
        }
    }
    count
}

pub async fn update_node_failover_settings(
    db: &PgPool,
    user: &User,
    node_id: PrimaryKey,
    enabled: bool,
    grace_secs: i32,
    snapshot_interval_mins: i32,
    auto_failback: bool,
) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected server not found.".into()));
    };
    if state.user_id != Some(user.id) && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only the server owner can configure Homebody Insurance.".into(),
        ));
    }
    if enabled && !user.is_pro() && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Homebody Insurance is a Pro feature. Upgrade to Pro to enable automatic cloud failover."
                .into(),
        ));
    }
    if !enabled && state.failover_state.is_cloud_active() {
        return Err(AppError::Conflict(
            "Fail back to your home server before disabling Homebody Insurance.".into(),
        ));
    }
    ConnectNodeFailoverState::update_settings(
        db,
        node_id,
        enabled,
        grace_secs,
        snapshot_interval_mins,
        auto_failback,
    )
    .await?;
    if !enabled {
        let _ = ConnectNodeFailoverState::clear_encrypted_manifest(db, node_id).await;
        let _ = purge_node_failover_snapshots(db, node_id).await;
    }
    Ok(())
}

pub async fn trigger_manual_failover(
    db: &Arc<PgPool>,
    user: &User,
    node_id: PrimaryKey,
) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db.as_ref(), node_id).await? else {
        return Err(AppError::NotFound("Connected server not found.".into()));
    };
    if state.user_id != Some(user.id) && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only the server owner can trigger Homebody Insurance failover.".into(),
        ));
    }
    if !user.is_pro() && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Homebody Insurance requires a Pro plan.".into(),
        ));
    }
    if !state.failover_enabled {
        return Err(AppError::BadRequest(
            "Enable Homebody Insurance for this server first.".into(),
        ));
    }
    if state.failover_manifest_encrypted.trim().is_empty() {
        return Err(AppError::Conflict(
            "Waiting for your home server's first standby sync (runs automatically every 15s)."
                .into(),
        ));
    }
    let bg_db = Arc::clone(db);
    tokio::spawn(async move {
        if let Err(err) = activate_failover(bg_db.as_ref(), node_id, true).await {
            tracing::warn!(node_id, error = %err, "manual Cloud Failover activation failed");
        }
    });
    Ok(())
}

pub async fn trigger_manual_failback(
    db: &Arc<PgPool>,
    user: &User,
    node_id: PrimaryKey,
) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db.as_ref(), node_id).await? else {
        return Err(AppError::NotFound("Connected server not found.".into()));
    };
    if state.user_id != Some(user.id) && !user.is_admin() {
        return Err(AppError::Forbidden(
            "Only the server owner can fail back this server.".into(),
        ));
    }
    if !matches!(
        state.failover_state,
        FailoverState::Active
            | FailoverState::NodeRecovered
            | FailoverState::FailingBack
            | FailoverState::Error
    ) {
        return Err(AppError::Conflict(
            "This server is not currently failed over to Homebody Cloud.".into(),
        ));
    }
    let bg_db = Arc::clone(db);
    tokio::spawn(async move {
        if let Err(err) = initiate_failback(bg_db.as_ref(), node_id).await {
            tracing::warn!(node_id, error = %err, "Cloud Failover failback failed");
        }
    });
    Ok(())
}

// ============================================================================
// Self-Hosted Home Server Background Sync Loop
// ============================================================================

#[derive(Debug, Clone)]
struct SnapshotSyncState {
    last_synced_at: Instant,
    last_fingerprint: Option<String>,
    last_sha256: String,
}

static HOME_LAST_MANIFEST_HASH: LazyLock<Mutex<(String, Option<Instant>)>> =
    LazyLock::new(|| Mutex::new((String::new(), None)));

static HOME_LAST_SNAPSHOT_STATE: LazyLock<Mutex<HashMap<String, SnapshotSyncState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Decides whether a standby DB snapshot should be captured on the current
/// 15-second home sync tick.
///
/// - `interval_mins <= 1` ("Near real-time"): triggers on every 15s tick when
///   the DB write fingerprint changed (or when probing is unavailable), and
///   stays completely idle when the fingerprint is unchanged (with a 10-minute
///   safety refresh).
/// - `interval_mins > 1`: enforces the configured minute cadence and still
///   skips redundant dumps when the DB fingerprint is unchanged.
fn should_capture_standby_snapshot(
    interval_mins: i32,
    prev: Option<&SnapshotSyncState>,
    now: Instant,
    current_fingerprint: Option<&str>,
) -> bool {
    let Some(prev) = prev else {
        return true;
    };
    let elapsed = now.saturating_duration_since(prev.last_synced_at);
    let fingerprint_unchanged = match (current_fingerprint, prev.last_fingerprint.as_deref()) {
        (Some(cur), Some(old)) if !cur.is_empty() => cur == old,
        _ => false,
    };

    if interval_mins <= 1 {
        if fingerprint_unchanged {
            return elapsed >= Duration::from_secs(600);
        }
        return true;
    }

    let cadence = Duration::from_secs((interval_mins as u64) * 60);
    if elapsed < cadence {
        return false;
    }
    !fingerprint_unchanged || elapsed >= cadence.saturating_mul(4).max(Duration::from_secs(1800))
}

/// Starts the lightweight 15-second heartbeat, standby manifest sync,
/// change-driven DB snapshot uploader, and failback DB restore worker on
/// self-hosted servers.
pub fn start_home_sync_loop(db: Arc<PgPool>) {
    tokio::spawn(async move {
        // Brief startup delay so local containers and tunnels come up first.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if connect::is_relay_enabled() {
                // Relay hub doesn't act as a self-hosted client.
                continue;
            }
            if let Err(err) = home_sync_tick(db.as_ref()).await {
                tracing::debug!(error = %err, "home failover sync tick skipped");
            }
        }
    });
}

/// Best-effort pre-shutdown snapshot flush called during graceful `SIGTERM` /
/// `Ctrl+C` shutdown on self-hosted servers so planned reboots or UPS shutdowns
/// push the freshest possible DB snapshots concurrently right before going offline.
pub async fn flush_failover_snapshots_on_shutdown(db: &PgPool) {
    if connect::is_relay_enabled() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(20), async {
        let Ok(Some(hc)) = connect::load_client(db).await else {
            return;
        };
        let Ok(client) = failover_http_client() else {
            return;
        };
        let base = hc.relay_url.trim_end_matches('/').to_string();
        let token = hc.node_token.clone();
        let hb_url = format!("{base}/api/connect/node/heartbeat");
        let Ok(resp) = client.post(&hb_url).bearer_auth(&token).send().await else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Ok(hb) = resp.json::<FailoverHeartbeatResponse>().await else {
            return;
        };
        if !hb.failover_enabled || hb.failover_state != FailoverState::Standby.as_str() {
            return;
        }
        let Ok((manifest, db_targets, _)) = build_local_failover_manifest(db).await else {
            return;
        };
        let manifest_url = format!("{base}/api/connect/node/failover/manifest");
        let _ = client
            .put(&manifest_url)
            .bearer_auth(&token)
            .json(&manifest)
            .send()
            .await;

        let mut tasks = tokio::task::JoinSet::new();
        for (service_key, engine, container, env_vars) in db_targets {
            let client = client.clone();
            let base = base.clone();
            let token = token.clone();
            tasks.spawn(async move {
                if let Ok(bytes) =
                    backups::dump_container_bytes_for_failover(engine, &container, &env_vars).await
                    && !bytes.is_empty()
                    && bytes.len() <= MAX_FAILOVER_SNAPSHOT_BYTES
                {
                    let encoded_key: String =
                        url::form_urlencoded::byte_serialize(service_key.as_bytes()).collect();
                    let snap_url = format!(
                        "{base}/api/connect/node/failover/snapshots?service_key={encoded_key}&engine={}",
                        engine.as_str()
                    );
                    let _ = client
                        .put(&snap_url)
                        .bearer_auth(&token)
                        .header("Content-Type", "application/octet-stream")
                        .body(bytes)
                        .send()
                        .await;
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

async fn home_sync_tick(db: &PgPool) -> Result<()> {
    let Some(hc) = connect::load_client(db).await? else {
        return Ok(());
    };
    let client = failover_http_client()?;
    let base = hc.relay_url.trim_end_matches('/');

    // 1. Send lightweight heartbeat to homebody.cloud.
    let hb_url = format!("{base}/api/connect/node/heartbeat");
    let resp = client
        .post(&hb_url)
        .bearer_auth(&hc.node_token)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Heartbeat failed: {}", e.without_url())))?;
    if !resp.status().is_success() {
        return Ok(());
    }
    let hb: FailoverHeartbeatResponse = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Invalid heartbeat response: {e}")))?;

    // 2. If Homebody Insurance initiated a stateful failback, download & import
    //    each failback DB dump locally (pausing local apps around the import)
    //    and acknowledge so traffic flips back home only once DBs are live!
    if !hb.pending_failback_snapshots.is_empty() {
        apply_pending_failback_snapshots(
            db,
            &client,
            base,
            &hc.node_token,
            &hb.pending_failback_snapshots,
        )
        .await;
        return Ok(());
    }

    if !hb.failover_enabled {
        return Ok(());
    }

    // Never overwrite Cloud standby snapshots with stale local home DB data
    // while Homebody Cloud is actively serving traffic or handing off.
    if FailoverState::parse(&hb.failover_state).is_cloud_active() {
        return Ok(());
    }

    // 3. Build & push standby manifest if changed (or every 10 minutes).
    let (manifest, db_targets, _) = build_local_failover_manifest(db).await?;
    let manifest_json = serde_json::to_string(&manifest).unwrap_or_default();
    let manifest_hash = sha256_bytes_hex(manifest_json.as_bytes());
    let should_push_manifest = {
        let guard = HOME_LAST_MANIFEST_HASH
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.0 != manifest_hash
            || guard
                .1
                .is_none_or(|ts| ts.elapsed() >= Duration::from_secs(600))
    };
    if should_push_manifest {
        let manifest_url = format!("{base}/api/connect/node/failover/manifest");
        if let Ok(r) = client
            .put(&manifest_url)
            .bearer_auth(&hc.node_token)
            .json(&manifest)
            .send()
            .await
            && r.status().is_success()
        {
            let mut guard = HOME_LAST_MANIFEST_HASH
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = (manifest_hash, Some(Instant::now()));
        }
    }

    // 4. Dump & upload encrypted standby snapshots for stateful DBs whenever
    //    their write fingerprint changes (near real-time on 1-min setting) or
    //    the configured cadence elapses, skipping byte-identical uploads.
    let now = Instant::now();
    for (service_key, engine, container, env_vars) in db_targets {
        let fingerprint =
            backups::probe_container_change_fingerprint(engine, &container, &env_vars).await;
        let prev = {
            let guard = HOME_LAST_SNAPSHOT_STATE
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.get(&service_key).cloned()
        };
        if !should_capture_standby_snapshot(
            hb.snapshot_interval_mins,
            prev.as_ref(),
            now,
            fingerprint.as_deref(),
        ) {
            continue;
        }
        match backups::dump_container_bytes_for_failover(engine, &container, &env_vars).await {
            Ok(bytes) if !bytes.is_empty() && bytes.len() <= MAX_FAILOVER_SNAPSHOT_BYTES => {
                // Re-probe after dumping so Redis `SAVE` (which resets
                // `rdb_changes_since_last_save` and bumps `rdb_last_save_time`)
                // does not trigger a second redundant dump on the next tick.
                let post_fingerprint =
                    backups::probe_container_change_fingerprint(engine, &container, &env_vars)
                        .await
                        .or(fingerprint);
                let sha = sha256_bytes_hex(&bytes);
                if prev.as_ref().is_some_and(|p| p.last_sha256 == sha) {
                    HOME_LAST_SNAPSHOT_STATE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(
                            service_key,
                            SnapshotSyncState {
                                last_synced_at: Instant::now(),
                                last_fingerprint: post_fingerprint,
                                last_sha256: sha,
                            },
                        );
                    continue;
                }
                let encoded_key: String =
                    url::form_urlencoded::byte_serialize(service_key.as_bytes()).collect();
                let snap_url = format!(
                    "{base}/api/connect/node/failover/snapshots?service_key={encoded_key}&engine={}",
                    engine.as_str()
                );
                if let Ok(r) = client
                    .put(&snap_url)
                    .bearer_auth(&hc.node_token)
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes)
                    .send()
                    .await
                    && r.status().is_success()
                {
                    HOME_LAST_SNAPSHOT_STATE
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(
                            service_key,
                            SnapshotSyncState {
                                last_synced_at: Instant::now(),
                                last_fingerprint: post_fingerprint,
                                last_sha256: sha,
                            },
                        );
                }
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(
                    service_key = %service_key,
                    error = %err,
                    "standby failover snapshot dump failed"
                );
            }
        }
    }

    Ok(())
}

type LocalDbTarget = (String, BackupEngine, String, BTreeMap<String, String>);
/// Local non-database app container scoped to `(project_slug, env_slug)` so we
/// can cleanly pause and restart apps around a failback DB import.
type LocalAppContainer = (String, String, String);

async fn build_local_failover_manifest(
    db: &PgPool,
) -> Result<(FailoverManifest, Vec<LocalDbTarget>, Vec<LocalAppContainer>)> {
    let projects = Project::list_all(db).await?;
    let mut specs = Vec::new();
    let mut db_targets = Vec::new();
    let mut app_containers = Vec::new();

    for project in projects {
        let envs = Environment::list_for_project(db, project.id).await?;
        for env in envs {
            let services = Service::list_for_environment(db, env.id).await?;
            let service_ids: Vec<PrimaryKey> = services.iter().map(|s| s.id).collect();
            let domains_map = Service::list_domains_for_services(db, &service_ids)
                .await
                .unwrap_or_default();

            for svc in &services {
                if svc.is_native_builtin_plugin()
                    || svc.is_scheduled_for_deletion()
                    || svc.status != ServiceStatus::Running
                    || svc.build_only
                {
                    continue;
                }
                let resolved = svc.resolve_env_vars(&services);
                let hostnames: Vec<String> = domains_map
                    .get(&svc.id)
                    .into_iter()
                    .flatten()
                    .filter(|d| d.provider == "connect")
                    .map(|d| d.hostname.clone())
                    .collect();

                let (plugin_slug, volumes) = if let Some(pid) = svc.plugin_id {
                    match Plugin::find_by_id(db, pid).await {
                        Ok(p) => {
                            let vols = p
                                .parsed_manifest()
                                .ok()
                                .and_then(|m| m.runtime)
                                .map(|rt| rt.volumes)
                                .unwrap_or_default();
                            (Some(p.slug.to_string()), vols)
                        }
                        Err(_) => (None, Vec::new()),
                    }
                } else {
                    (None, Vec::new())
                };

                let is_database = svc.is_database_service();
                let backup_engine = if is_database {
                    Some(BackupEngine::detect(svc).as_str().to_string())
                } else {
                    None
                };
                let source_service_key = format!(
                    "{}/{}/{}",
                    project.slug.as_str(),
                    env.slug.as_str(),
                    svc.slug.as_str()
                );

                // If the service has a remote prebuilt image (e.g. pushed to ghcr.io,
                // ECR, or Docker Hub), reuse it as the standby image for 5-10s failover.
                let mut standby_image = if svc.source_kind == ServiceSourceKind::Image
                    || (!svc.image.trim().is_empty() && !svc.image.starts_with("hb-build/"))
                {
                    svc.image.clone()
                } else {
                    String::new()
                };
                if standby_image.is_empty()
                    && let Some(last_built) =
                        crate::infra::builds::load_last_built_image(db, svc.id).await
                    && !last_built.starts_with("hb-build/")
                {
                    standby_image = last_built;
                }

                if is_database
                    && let Some(ref eng_str) = backup_engine
                    && !svc.runtime_id.trim().is_empty()
                {
                    db_targets.push((
                        source_service_key.clone(),
                        BackupEngine::parse(eng_str),
                        svc.runtime_id.clone(),
                        resolved.resolved.clone(),
                    ));
                } else if !is_database && !svc.runtime_id.trim().is_empty() {
                    app_containers.push((
                        project.slug.to_string(),
                        env.slug.to_string(),
                        svc.runtime_id.clone(),
                    ));
                }

                let source_kind = match svc.source_kind {
                    ServiceSourceKind::Git => "git",
                    ServiceSourceKind::Image => "image",
                    ServiceSourceKind::Plugin => "plugin",
                };

                specs.push(FailoverServiceSpec {
                    source_service_key,
                    project_slug: project.slug.to_string(),
                    env_slug: env.slug.to_string(),
                    service_slug: svc.slug.to_string(),
                    service_name: svc.name.clone(),
                    source_kind: source_kind.to_string(),
                    plugin_slug,
                    image: svc.image.clone(),
                    standby_image,
                    git_repo: svc.git_repo.clone(),
                    git_branch: svc.git_branch.clone(),
                    start_command: svc.start_command.clone(),
                    internal_port: svc.internal_port,
                    env_vars: resolved.resolved,
                    volumes,
                    hostnames,
                    is_database,
                    backup_engine,
                });
            }
        }
    }

    Ok((
        FailoverManifest {
            version: 1,
            services: specs,
        },
        db_targets,
        app_containers,
    ))
}

async fn docker_stop_container(container: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new("docker")
            .args(["stop", "-t", "10", container])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status(),
    )
    .await;
}

async fn docker_start_container(container: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new("docker")
            .args(["start", container])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status(),
    )
    .await;
}

struct LocalFailbackDbTarget {
    service_id: PrimaryKey,
    source_service_key: String,
    engine: BackupEngine,
    container: String,
    env_vars: BTreeMap<String, String>,
}

struct LocalFailbackAppTarget {
    service_id: PrimaryKey,
    project_slug: String,
    env_slug: String,
    container: String,
}

/// Lists ALL local non-deleted DB and app containers (including containers
/// that are currently stopped after a power-outage reboot) so failback can
/// start stopped DB containers, restore them, reboot them cleanly, and then
/// start the dependent apps.
async fn list_local_failback_targets(
    db: &PgPool,
) -> Result<(Vec<LocalFailbackDbTarget>, Vec<LocalFailbackAppTarget>)> {
    let projects = Project::list_all(db).await?;
    let mut db_targets = Vec::new();
    let mut app_containers = Vec::new();

    for project in projects {
        let envs = Environment::list_for_project(db, project.id).await?;
        for env in envs {
            let services = Service::list_for_environment(db, env.id).await?;
            for svc in &services {
                if svc.is_native_builtin_plugin()
                    || svc.is_scheduled_for_deletion()
                    || svc.build_only
                    || svc.runtime_id.trim().is_empty()
                {
                    continue;
                }
                if svc.is_database_service() {
                    let resolved = svc.resolve_env_vars(&services);
                    let source_service_key = format!(
                        "{}/{}/{}",
                        project.slug.as_str(),
                        env.slug.as_str(),
                        svc.slug.as_str()
                    );
                    db_targets.push(LocalFailbackDbTarget {
                        service_id: svc.id,
                        source_service_key,
                        engine: BackupEngine::detect(svc),
                        container: svc.runtime_id.clone(),
                        env_vars: resolved.resolved,
                    });
                } else {
                    app_containers.push(LocalFailbackAppTarget {
                        service_id: svc.id,
                        project_slug: project.slug.to_string(),
                        env_slug: env.slug.to_string(),
                        container: svc.runtime_id.clone(),
                    });
                }
            }
        }
    }

    Ok((db_targets, app_containers))
}

async fn apply_pending_failback_snapshots(
    db: &PgPool,
    client: &reqwest::Client,
    base: &str,
    node_token: &str,
    pending: &[PendingFailbackSnapshot],
) {
    let (db_targets, app_containers) = match list_local_failback_targets(db).await {
        Ok(res) => res,
        Err(_) => return,
    };
    let target_map: HashMap<String, LocalFailbackDbTarget> = db_targets
        .into_iter()
        .map(|t| (t.source_service_key.clone(), t))
        .collect();

    struct VerifiedFailbackRestore {
        service_id: PrimaryKey,
        service_key: String,
        engine: BackupEngine,
        container: String,
        env_vars: BTreeMap<String, String>,
        bytes: Vec<u8>,
    }

    // 1. Pre-verify every target exists and download + SHA-256 validate EVERY
    //    failback dump BEFORE pausing apps or mutating any local database, so
    //    a network glitch never leaves a multi-DB app partially restored.
    let mut verified_restores: Vec<VerifiedFailbackRestore> = Vec::with_capacity(pending.len());
    for snap in pending {
        let Some(target) = target_map.get(&snap.source_service_key) else {
            tracing::warn!(
                service_key = %snap.source_service_key,
                "local DB container not found for failback restore"
            );
            return;
        };
        let dl_url = format!("{base}/api/connect/node/failover/failback/{}", snap.id);
        let resp = match client.get(&dl_url).bearer_auth(node_token).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => return,
        };
        let Ok(bytes) = resp.bytes().await else {
            return;
        };
        let actual_sha = sha256_bytes_hex(&bytes);
        if !snap.sha256_hex.is_empty() && actual_sha != snap.sha256_hex {
            tracing::warn!(
                snapshot_id = snap.id,
                "failback snapshot SHA-256 mismatch; aborting restore"
            );
            return;
        }
        verified_restores.push(VerifiedFailbackRestore {
            service_id: target.service_id,
            service_key: snap.source_service_key.clone(),
            engine: target.engine,
            container: target.container.clone(),
            env_vars: target.env_vars.clone(),
            bytes: bytes.to_vec(),
        });
    }

    // 2. Pause local app containers sharing a project/env with any pending
    //    failback database so no open connections hold locks or serve stale
    //    pools during the DB import and reboot.
    let affected_scopes: std::collections::HashSet<(String, String)> = pending
        .iter()
        .filter_map(|s| {
            let mut parts = s.source_service_key.splitn(3, '/');
            let p = parts.next()?.to_string();
            let e = parts.next()?.to_string();
            Some((p, e))
        })
        .collect();
    let paused_apps: Vec<LocalFailbackAppTarget> = app_containers
        .into_iter()
        .filter(|app| affected_scopes.contains(&(app.project_slug.clone(), app.env_slug.clone())))
        .collect();

    for app in &paused_apps {
        docker_stop_container(&app.container).await;
    }

    // 3. Ensure each local DB container is started (handles power-loss reboots
    //    where a DB container came back stopped), restore the verified dump,
    //    cleanly reboot the DB container, and verify readiness before moving on.
    let mut all_ok = true;
    for item in &verified_restores {
        docker_start_container(&item.container).await;
        match backups::restore_container_bytes_for_failover(
            item.engine,
            &item.container,
            &item.env_vars,
            &item.bytes,
        )
        .await
        {
            Ok(()) => {
                let _ = Service::update_runtime_state(
                    db,
                    item.service_id,
                    ServiceStatus::Running,
                    &item.container,
                    false,
                )
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    service_key = %item.service_key,
                    error = %err,
                    "failed restoring failback DB snapshot locally"
                );
                all_ok = false;
            }
        }
    }

    // 4. Restart dependent local app containers now that DBs are rebooted and ready.
    for app in &paused_apps {
        docker_start_container(&app.container).await;
        let _ = Service::update_runtime_state(
            db,
            app.service_id,
            ServiceStatus::Running,
            &app.container,
            false,
        )
        .await;
    }

    if all_ok {
        let ack_url = format!("{base}/api/connect/node/failover/failback/ack");
        if let Ok(r) = client.post(&ack_url).bearer_auth(node_token).send().await
            && r.status().is_success()
        {
            // Force a fresh standby baseline once the home server resumes Standby.
            HOME_LAST_SNAPSHOT_STATE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }
}

// ============================================================================
// Homebody Cloud Watchdog, Failover Cutover & Safe Failback
// ============================================================================

/// Starts the 30-second Cloud Failover watchdog on `homebody.cloud` (no-op on
/// self-hosted servers).
pub fn start_cloud_watchdog(db: Arc<PgPool>) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let caps = crate::infra::capabilities::current();
            if !connect::is_relay_enabled() || !caps.cloud_compute_enabled {
                continue;
            }
            if let Err(err) = cloud_watchdog_tick(&db).await {
                tracing::debug!(error = %err, "cloud failover watchdog tick error");
            }
        }
    });
}

async fn cloud_watchdog_tick(db: &Arc<PgPool>) -> Result<()> {
    let nodes = ConnectNodeFailoverState::list_for_watchdog(db.as_ref()).await?;
    if nodes.is_empty() {
        return Ok(());
    }
    let cf = cloudflare::load_config(db.as_ref()).await.ok().flatten();
    let now = Utc::now();

    for node in nodes {
        let Some(owner_id) = node.user_id else {
            continue;
        };
        match node.failover_state {
            FailoverState::Standby if node.failover_enabled => {
                if !node.is_past_grace_window(now)
                    || node.failover_manifest_encrypted.trim().is_empty()
                {
                    continue;
                }
                let Ok(owner) = User::find_by_id(db.as_ref(), owner_id).await else {
                    continue;
                };
                if (!owner.is_pro() && !owner.is_admin())
                    || crate::domain::billing::UserBillingAccount::is_suspended(
                        db.as_ref(),
                        owner_id,
                    )
                    .await
                {
                    continue;
                }
                // Confirm the home server's tunnel is actually down before
                // triggering failover so transient heartbeat blips never flap.
                if crate::infra::edge_tunnel::is_edge_tunnel_id(&node.tunnel_id) {
                    if crate::infra::edge_tunnel::is_tunnel_connected(
                        crate::infra::edge_tunnel::TunnelKey::Connect(node.node_id),
                    ) {
                        continue;
                    }
                } else if let Some(ref cf_cfg) = cf
                    && let Some(status) =
                        cloudflare::check_tunnel_status(cf_cfg, &node.tunnel_id).await
                    && status == "healthy"
                {
                    continue;
                }
                let bg_db = Arc::clone(db);
                let nid = node.node_id;
                tokio::spawn(async move {
                    if let Err(err) = activate_failover(bg_db.as_ref(), nid, false).await {
                        tracing::warn!(node_id = nid, error = %err, "auto Cloud Failover failed");
                    }
                });
            }
            FailoverState::Active => {
                // If home server has been sending steady heartbeats for >= 90s,
                // mark it recovered (and auto-failback if stateless or opted-in).
                let recent_hb = node.seconds_since_last_seen(now) <= 60;
                if !recent_hb && node.failover_recovered_since.is_some() {
                    let _ = sqlx::query!(
                        "UPDATE connect_nodes SET failover_recovered_since = NULL WHERE id = $1 AND failover_state = 'active'",
                        node.node_id,
                    )
                    .execute(db.as_ref())
                    .await;
                }
                let steady_recovered = node.failover_recovered_since.is_some_and(|since| {
                    (now - since).num_seconds() >= FAILBACK_RECOVERY_STEADY_SECS
                });
                if recent_hb && steady_recovered {
                    let manifest = node.manifest();
                    let has_dbs = manifest.has_databases();
                    let moved = ConnectNodeFailoverState::transition_state(
                        db.as_ref(),
                        node.node_id,
                        &[FailoverState::Active],
                        FailoverState::NodeRecovered,
                        if has_dbs && !node.failover_auto_failback {
                            "Home server is back online. Click Fail Back & Sync DB to return traffic home."
                        } else {
                            "Home server is back online. Initiating automatic failback..."
                        },
                        "",
                    )
                    .await
                    .unwrap_or(false);
                    if moved {
                        let _ = alerts::emit_for_user_now(
                            db.as_ref(),
                            owner_id,
                            AlertEvent::ServiceRecovered,
                            "Home server is back online",
                            &format!(
                                "'{}' reconnected cleanly. Open Self-Host to fail back from Homebody Cloud.",
                                node.name
                            ),
                            "/connect",
                            &format!("failover-recovered-{}-{}", node.node_id, now.timestamp() / 300),
                        )
                        .await;
                        if !has_dbs || node.failover_auto_failback {
                            let bg_db = Arc::clone(db);
                            let nid = node.node_id;
                            tokio::spawn(async move {
                                if let Err(err) = initiate_failback(bg_db.as_ref(), nid).await {
                                    tracing::warn!(node_id = nid, error = %err, "auto failback failed");
                                }
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Activates Cloud Failover for `node_id`: spins up standby databases (restoring
/// their latest encrypted snapshots) + web/app services on a single Cloud Fleet
/// compute node (bare-metal first, EC2 overflow) and cuts over `*.homebody.nexus`
/// DNS routes from the offline home tunnel to the live Fleet tunnel.
pub async fn activate_failover(db: &PgPool, node_id: PrimaryKey, manual: bool) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected server not found.".into()));
    };
    let Some(owner_id) = state.user_id else {
        return Err(AppError::BadRequest("Server has no owner.".into()));
    };
    let claimed = ConnectNodeFailoverState::transition_state(
        db,
        node_id,
        &[FailoverState::Standby, FailoverState::Error],
        FailoverState::FailingOver,
        "Spinning up standby services on Homebody Cloud...",
        "",
    )
    .await?;
    if !claimed {
        return Ok(());
    }

    let res = activate_failover_inner(db, &state, owner_id, manual).await;
    if let Err(ref err) = res {
        let msg = err.to_string();
        let _ = ConnectNodeFailoverState::transition_state(
            db,
            node_id,
            &[FailoverState::FailingOver],
            FailoverState::Error,
            "Failover failed",
            &msg,
        )
        .await;
    }
    res
}

async fn activate_failover_inner(
    db: &PgPool,
    state: &ConnectNodeFailoverState,
    owner_id: PrimaryKey,
    manual: bool,
) -> Result<()> {
    let manifest = state.manifest();
    if manifest.services.is_empty() {
        return Err(AppError::Conflict(
            "No running services were synced in the failover manifest yet.".into(),
        ));
    }

    let caps = crate::infra::capabilities::current();
    let Some(fleet_node) =
        FleetNode::select_best_node(db, None, 512, caps.require_strict_compute_nodes).await?
    else {
        return Err(AppError::Conflict(
            "No Cloud compute servers are online yet to absorb failover.".into(),
        ));
    };

    // 1. Ensure a dedicated managed failover project + production environment
    //    owned by the user so metering, limits, and logs work seamlessly.
    let project = ensure_failover_project(db, state, owner_id).await?;
    let env = ensure_production_environment(db, project.id).await?;

    // Split manifest into databases first, then web/app services.
    let (dbs, apps): (Vec<&FailoverServiceSpec>, Vec<&FailoverServiceSpec>) =
        manifest.services.iter().partition(|s| s.is_database);

    // Map each `(project_slug, env_slug)`'s original service slugs to their
    // namespaced Cloud failover slugs so app connection strings (`DATABASE_URL`,
    // `REDIS_URL`, `PGHOST`, `*.homebody.internal`) reach the restored Cloud DBs.
    let mut slug_maps: HashMap<(String, String), BTreeMap<String, String>> = HashMap::new();
    for spec in &manifest.services {
        slug_maps
            .entry((spec.project_slug.clone(), spec.env_slug.clone()))
            .or_default()
            .insert(spec.service_slug.clone(), namespaced_failover_slug(spec));
    }

    let owner_gh_token = crate::infra::source_picker::resolve_github_token_for_project(
        db,
        Some(owner_id),
        owner_id,
        false,
    )
    .await;

    let snapshots = FailoverSnapshot::list_for_node(db, state.node_id, "standby")
        .await
        .unwrap_or_default();
    let snap_by_key: HashMap<String, FailoverSnapshot> = snapshots
        .into_iter()
        .map(|s| (s.source_service_key.clone(), s))
        .collect();

    // 2. Provision & boot all backing databases first on `fleet_node`, then
    //    restore each DB's latest encrypted standby snapshot (which reboots
    //    the DB container cleanly and verifies readiness before returning).
    let mut deployed_services: Vec<(Service, &FailoverServiceSpec)> = Vec::new();
    for spec in dbs {
        let svc = upsert_failover_service(db, &project, &env, spec, &spec.env_vars).await?;
        let _ = ServiceFleetTarget::replace_for_service(db, svc.id, &[fleet_node.id], 1).await;
        let _ = fleet::enqueue_service_deploy(db, &project, &env, &svc, None, &spec.env_vars, None)
            .await;
        wait_for_fleet_target_running(db, svc.id, fleet_node.id, Duration::from_secs(90)).await?;
        let refreshed = Service::find_by_id(db, svc.id).await?;
        if let Some(snap) = snap_by_key.get(&spec.source_service_key)
            && let Some(ref eng) = spec.backup_engine
        {
            fleet::run_remote_db_restore(
                db,
                &fleet::RemoteDbSnapshotTarget {
                    project: &project,
                    env: &env,
                    service: &refreshed,
                    env_vars: &spec.env_vars,
                    engine: eng,
                    failover_node_id: state.node_id,
                },
                snap.id,
            )
            .await?;
            // Confirm the Fleet node still reports the rebooted DB container healthy
            // before starting any app containers that depend on it.
            wait_for_fleet_target_running(db, svc.id, fleet_node.id, Duration::from_secs(45))
                .await?;
        }
        deployed_services.push((refreshed, spec));
    }

    // 3. Provision & boot all app/web services on the SAME `fleet_node` with
    //    rewritten internal DB hostnames so apps talk to the restored Cloud DBs!
    let cf = cloudflare::load_config(db).await.ok().flatten();
    let mut cutover_hosts = 0usize;
    for spec in apps {
        let rewritten_env = slug_maps
            .get(&(spec.project_slug.clone(), spec.env_slug.clone()))
            .map(|m| rewrite_env_vars_for_failover(&spec.env_vars, m))
            .unwrap_or_else(|| spec.env_vars.clone());
        let svc = upsert_failover_service(db, &project, &env, spec, &rewritten_env).await?;
        let _ = ServiceFleetTarget::replace_for_service(db, svc.id, &[fleet_node.id], 1).await;
        let _ = fleet::enqueue_service_deploy(
            db,
            &project,
            &env,
            &svc,
            None,
            &rewritten_env,
            owner_gh_token.clone(),
        )
        .await;
        wait_for_fleet_target_running(db, svc.id, fleet_node.id, Duration::from_secs(120)).await?;
        let refreshed = Service::find_by_id(db, svc.id).await?;

        // 4. Cut over each `*.homebody.nexus` hostname owned by this home node
        //    to the live Cloud Fleet tunnel (instant in-memory Edge route flip
        //    when on Edge Tunnel, or Cloudflare CNAME cutover for legacy nodes).
        cutover_hosts += attach_failover_routes_for_service(
            db,
            cf.as_ref(),
            &fleet_node,
            &refreshed,
            &spec.hostnames,
        )
        .await;
        deployed_services.push((refreshed, spec));
    }

    let summary = format!(
        "Failed over {} service(s) ({cutover_hosts} route(s) active on Homebody Cloud)",
        deployed_services.len()
    );
    let _ = ConnectNodeFailoverState::transition_state(
        db,
        state.node_id,
        &[FailoverState::FailingOver],
        FailoverState::Active,
        &summary,
        "",
    )
    .await;

    let _ = alerts::emit_for_user_now(
        db,
        owner_id,
        AlertEvent::ServiceDown,
        if manual {
            "Homebody Insurance activated"
        } else {
            "Home server offline: Homebody Insurance activated"
        },
        &format!("'{}': {summary}.", state.name),
        "/connect",
        &format!(
            "failover-active-{}-{}",
            state.node_id,
            Utc::now().timestamp() / 300
        ),
    )
    .await;

    Ok(())
}

/// Initiates safe failback to the home server. For stateful nodes with DBs,
/// freezes Cloud app writes, dumps each Cloud DB to a `direction = 'failback'`
/// encrypted snapshot, and waits for the home server to download, restore, and
/// ack before flipping DNS back and stopping Cloud containers.
pub async fn initiate_failback(db: &PgPool, node_id: PrimaryKey) -> Result<()> {
    let Some(state) = ConnectNodeFailoverState::find_by_node_id(db, node_id).await? else {
        return Err(AppError::NotFound("Connected server not found.".into()));
    };
    let claimed = ConnectNodeFailoverState::transition_state(
        db,
        node_id,
        &[
            FailoverState::Active,
            FailoverState::NodeRecovered,
            FailoverState::FailingBack,
            FailoverState::Error,
        ],
        FailoverState::FailingBack,
        "Freezing Cloud writes and preparing database hand-off to your home server...",
        "",
    )
    .await?;
    if !claimed {
        return Ok(());
    }

    let manifest = state.manifest();
    if !manifest.has_databases() {
        return complete_failback_cutover(db, &state).await;
    }

    let Some(project_id) = state.failover_project_id else {
        return complete_failback_cutover(db, &state).await;
    };
    let Ok(project) = Project::find_by_id(db, project_id).await else {
        return complete_failback_cutover(db, &state).await;
    };
    let env = ensure_production_environment(db, project.id).await?;
    let cloud_services = Service::list_for_environment(db, env.id).await?;

    // 1. Remove Fleet ingress routes and stop ALL non-DB Cloud app containers,
    //    waiting until Fleet confirms they are stopped so zero writes land in
    //    the Cloud DB during the final dump. Track stopped apps so we can roll
    //    back cleanly and keep Cloud serving if a DB dump fails.
    let mut stopped_apps: Vec<&Service> = Vec::new();
    let mut stopped_app_ids = Vec::new();
    for svc in &cloud_services {
        if !svc.is_database_service() {
            fleet::cleanup_service_fleet_routes(db, svc.id).await;
            fleet::enqueue_service_stop(db, &project, &env, svc, None).await;
            let _ = Service::update_runtime_state(
                db,
                svc.id,
                ServiceStatus::Stopped,
                &svc.runtime_id,
                false,
            )
            .await;
            stopped_app_ids.push(svc.id);
            stopped_apps.push(svc);
        }
    }
    wait_for_fleet_targets_stopped(db, &stopped_app_ids, Duration::from_secs(45)).await;

    // 2. Capture fresh failback DB dumps from every running Cloud DB (matching
    //    the namespaced Cloud failover slug so every backing DB is dumped).
    let mut dumped = 0usize;
    let db_specs: Vec<&FailoverServiceSpec> =
        manifest.services.iter().filter(|s| s.is_database).collect();
    for spec in &db_specs {
        let Some(svc) = find_cloud_service_for_spec(&cloud_services, spec) else {
            let msg = format!(
                "Cloud failover database container for '{}' was not found; rolled back Cloud apps so traffic stays online.",
                spec.service_name
            );
            rollback_stopped_cloud_apps(db, &state, &project, &env, &manifest, &stopped_apps).await;
            let _ = ConnectNodeFailoverState::transition_state(
                db,
                node_id,
                &[FailoverState::FailingBack],
                FailoverState::Active,
                "Failback aborted; Cloud apps restored",
                &msg,
            )
            .await;
            return Err(AppError::Internal(msg));
        };
        let Some(ref engine) = spec.backup_engine else {
            continue;
        };
        if let Err(err) = fleet::run_remote_db_dump(
            db,
            &fleet::RemoteDbSnapshotTarget {
                project: &project,
                env: &env,
                service: svc,
                env_vars: &spec.env_vars,
                engine,
                failover_node_id: state.node_id,
            },
            &spec.source_service_key,
        )
        .await
        {
            let msg = format!(
                "Failback DB dump failed for {} ({err}); rolled back Cloud apps so traffic stays online.",
                spec.service_name
            );
            rollback_stopped_cloud_apps(db, &state, &project, &env, &manifest, &stopped_apps).await;
            let _ = ConnectNodeFailoverState::transition_state(
                db,
                node_id,
                &[FailoverState::FailingBack],
                FailoverState::Active,
                "Failback aborted; Cloud apps restored",
                &msg,
            )
            .await;
            return Err(err);
        }
        dumped += 1;
    }

    if dumped == 0 {
        return complete_failback_cutover(db, &state).await;
    }

    let _ = ConnectNodeFailoverState::transition_state(
        db,
        node_id,
        &[FailoverState::FailingBack],
        FailoverState::FailingBack,
        &format!(
            "Captured {dumped} Cloud database dump(s); waiting for home server to import and confirm..."
        ),
        "",
    )
    .await;
    Ok(())
}

/// Completes failback cutover: flips `*.homebody.nexus` CNAMEs back to the home
/// server's Cloudflare Tunnel, removes temporary Fleet ingress routes, stops
/// all Cloud failover containers (halting Cloud billing), and resets state to
/// `standby`.
async fn complete_failback_cutover(db: &PgPool, state: &ConnectNodeFailoverState) -> Result<()> {
    let manifest = state.manifest();
    let cf = cloudflare::load_config(db).await.ok().flatten();
    let home_cname_target = format!("{}.cfargotunnel.com", state.tunnel_id);

    // 1. Stop all Cloud failover services and remove temporary Fleet routes
    //    FIRST so Fleet routes cannot overlap with restored Connect routes.
    if let Some(project_id) = state.failover_project_id
        && let Ok(project) = Project::find_by_id(db, project_id).await
        && let Ok(env) = ensure_production_environment(db, project.id).await
        && let Ok(services) = Service::list_for_environment(db, env.id).await
    {
        for svc in services {
            fleet::enqueue_service_stop(db, &project, &env, &svc, None).await;
            fleet::cleanup_service_fleet_routes(db, svc.id).await;
            let _ = Service::update_runtime_state(
                db,
                svc.id,
                ServiceStatus::Stopped,
                &svc.runtime_id,
                false,
            )
            .await;
        }
    }

    // 2. Repoint all failover hostnames back to the home server tunnel.
    if crate::infra::edge_tunnel::is_edge_tunnel_id(&state.tunnel_id) {
        if let Ok(node) = crate::infra::connect::relay_find_node_by_id(db, state.node_id).await {
            let routes = node.routes();
            crate::infra::edge_tunnel::sync_connect_node_routes(
                node.id,
                &node.dashboard_hostname,
                node.local_port,
                &routes,
            );
        }
    } else if let Some(ref cf_cfg) = cf
        && !cf_cfg.default_zone_id.is_empty()
    {
        for spec in &manifest.services {
            for hostname in &spec.hostnames {
                let _ = cloudflare::repoint_dns_cname(
                    cf_cfg,
                    &cf_cfg.default_zone_id,
                    hostname,
                    &home_cname_target,
                )
                .await;
            }
        }
    }

    // 3. Clean up temporary failback dump blobs.
    if let Ok(deleted) =
        FailoverSnapshot::delete_for_node_direction(db, state.node_id, "failback").await
    {
        for snap in deleted {
            let backend = BackupStorageBackend::parse(&snap.storage_backend);
            let _ = backups::delete_failover_blob(db, backend, &snap.storage_key).await;
        }
    }

    let _ = ConnectNodeFailoverState::transition_state(
        db,
        state.node_id,
        &[
            FailoverState::FailingBack,
            FailoverState::NodeRecovered,
            FailoverState::Active,
        ],
        FailoverState::Standby,
        "Hand-off complete. Traffic is back on your home server and Cloud standby is stopped ($0).",
        "",
    )
    .await;

    if let Some(owner_id) = state.user_id {
        let _ = alerts::emit_for_user_now(
            db,
            owner_id,
            AlertEvent::ServiceRecovered,
            "Homebody Insurance hand-off complete",
            &format!(
                "Traffic and databases for '{}' are back on your home server and Cloud standby containers are stopped.",
                state.name
            ),
            "/connect",
            &format!("failback-done-{}-{}", state.node_id, Utc::now().timestamp() / 60),
        )
        .await;
    }

    Ok(())
}

async fn ensure_production_environment(db: &PgPool, project_id: PrimaryKey) -> Result<Environment> {
    let envs = Environment::list_for_project(db, project_id).await?;
    if let Some(prod) = envs.iter().find(|e| e.is_production) {
        return Ok(prod.clone());
    }
    if let Some(first) = envs.into_iter().next() {
        return Ok(first);
    }
    let slug = Slug::parse("production")?;
    Environment::create(db, project_id, "Production", &slug, true).await
}

async fn ensure_failover_project(
    db: &PgPool,
    state: &ConnectNodeFailoverState,
    owner_id: PrimaryKey,
) -> Result<Project> {
    if let Some(pid) = state.failover_project_id
        && let Ok(existing) = Project::find_by_id(db, pid).await
    {
        return Ok(existing);
    }
    let slug_str = format!("failover-{}", state.slug);
    let slug = Slug::from_name(&slug_str)?;
    let project = Project::create(
        db,
        &CreateProject {
            user_id: owner_id,
            team_id: None,
            slug,
            name: format!("Insurance · {}", state.name),
            description: format!("Managed Homebody Insurance standby for '{}'", state.name),
            logo: "server".to_string(),
            auto_deploy: false,
            pr_environments: false,
            cdn_caching: false,
        },
    )
    .await?;
    ConnectNodeFailoverState::set_failover_project_id(db, state.node_id, Some(project.id)).await?;
    Ok(project)
}

fn namespaced_failover_slug(spec: &FailoverServiceSpec) -> String {
    let key_hash = &crate::domain::worm_audit::sha256_hex(spec.source_service_key.as_bytes())[..6];
    let base: String = spec
        .service_slug
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(36)
        .collect();
    let base = base.trim_matches('-');
    if base.is_empty() {
        format!("svc-{key_hash}")
    } else {
        format!("{base}-{key_hash}")
    }
}

fn find_cloud_service_for_spec<'a>(
    cloud_services: &'a [Service],
    spec: &FailoverServiceSpec,
) -> Option<&'a Service> {
    let target_slug = namespaced_failover_slug(spec);
    cloud_services
        .iter()
        .find(|s| s.slug.as_str() == target_slug)
        .or_else(|| {
            cloud_services
                .iter()
                .find(|s| s.slug.as_str() == spec.service_slug)
        })
}

/// Rewrites internal service hostnames inside `env_vars` from original home-box
/// slugs to their namespaced Cloud failover slugs within the same
/// `(project_slug, env_slug)` scope.
fn rewrite_env_vars_for_failover(
    env_vars: &BTreeMap<String, String>,
    slug_map: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    env_vars
        .iter()
        .map(|(key, val)| {
            let mut next = val.clone();
            let is_host_key = key == "PGHOST"
                || key == "DB_HOST"
                || key == "REDIS_HOST"
                || key.ends_with("_HOST");
            for (orig, namespaced) in slug_map {
                if orig == namespaced {
                    continue;
                }
                if is_host_key && next.trim() == orig.as_str() {
                    next = namespaced.clone();
                    continue;
                }
                let orig_internal = format!("{orig}.homebody.internal");
                let ns_internal = format!("{namespaced}.homebody.internal");
                if next.contains(&orig_internal) {
                    next = next.replace(&orig_internal, &ns_internal);
                }
                for (prefix, suffix) in [("@", ":"), ("//", ":"), ("@", "/"), ("//", "/")] {
                    let needle = format!("{prefix}{orig}{suffix}");
                    if next.contains(&needle) {
                        let repl = format!("{prefix}{namespaced}{suffix}");
                        next = next.replace(&needle, &repl);
                    }
                }
            }
            (key.clone(), next)
        })
        .collect()
}

async fn wait_for_fleet_targets_stopped(
    db: &PgPool,
    service_ids: &[PrimaryKey],
    timeout: Duration,
) {
    if service_ids.is_empty() {
        return;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(targets) = ServiceFleetTarget::list_for_services(db, service_ids).await {
            let any_running = targets
                .iter()
                .any(|t| t.status == "running" || t.status == "deploying");
            if !any_running {
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn upsert_failover_service(
    db: &PgPool,
    project: &Project,
    env: &Environment,
    spec: &FailoverServiceSpec,
    effective_env_vars: &BTreeMap<String, String>,
) -> Result<Service> {
    let existing = Service::list_for_environment(db, env.id).await?;
    let target_slug = namespaced_failover_slug(spec);
    let effective_image = if !spec.standby_image.trim().is_empty() {
        spec.standby_image.trim().to_string()
    } else {
        spec.image.trim().to_string()
    };
    let effective_source_kind = if spec.is_database || spec.source_kind == "plugin" {
        ServiceSourceKind::Plugin
    } else if !effective_image.is_empty() {
        ServiceSourceKind::Image
    } else {
        ServiceSourceKind::Git
    };

    if let Some(svc) = find_cloud_service_for_spec(&existing, spec) {
        let _ = Service::update_env_vars(db, svc.id, effective_env_vars).await;
        let _ = Service::update_source(
            db,
            svc.id,
            effective_source_kind,
            &effective_image,
            &spec.git_repo,
            &spec.git_branch,
            spec.internal_port,
        )
        .await;
        let _ = Service::update_start_command(db, svc.id, &spec.start_command).await;
        return Service::find_by_id(db, svc.id).await;
    }

    let plugin_id = if let Some(ref pslug) = spec.plugin_slug {
        Plugin::find_by_slug(db, pslug).await.ok().map(|p| p.id)
    } else {
        None
    };

    Service::create(
        db,
        &CreateService {
            project_id: project.id,
            environment_id: env.id,
            plugin_id,
            plugin_version: String::new(),
            auto_upgrade: AutoUpgradePolicy::Manual,
            slug: Slug::from_name(&target_slug)?,
            name: spec.service_name.clone(),
            source_kind: effective_source_kind,
            image: effective_image,
            git_repo: spec.git_repo.clone(),
            git_branch: if spec.git_branch.is_empty() {
                "main".to_string()
            } else {
                spec.git_branch.clone()
            },
            start_command: spec.start_command.clone(),
            internal_port: spec.internal_port,
            public_domain: String::new(),
            env_vars: effective_env_vars.clone(),
            plugin_config_json: String::new(),
        },
    )
    .await
}

async fn wait_for_fleet_target_running(
    db: &PgPool,
    service_id: PrimaryKey,
    fleet_node_id: PrimaryKey,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(target)) = ServiceFleetTarget::find(db, service_id, fleet_node_id).await {
            if target.status == "running" && !target.runtime_ref.trim().is_empty() {
                return Ok(());
            }
            if target.status == "failed" {
                let err = if target.last_error.is_empty() {
                    "Standby container failed to start on Homebody Cloud.".to_string()
                } else {
                    target.last_error
                };
                return Err(AppError::Internal(err));
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(AppError::Internal(
        "Timed out waiting for standby container to become healthy on Homebody Cloud.".into(),
    ))
}

async fn attach_failover_routes_for_service(
    db: &PgPool,
    cf: Option<&cloudflare::CloudflareConfig>,
    fleet_node: &FleetNode,
    service: &Service,
    hostnames: &[String],
) -> usize {
    if !fleet_node.has_tunnel() || hostnames.is_empty() {
        return 0;
    }
    let target = ServiceFleetTarget::find(db, service.id, fleet_node.id)
        .await
        .ok()
        .flatten();
    let mut attached = 0usize;
    if fleet_node.tunnel_provider == "edge" {
        let port = target
            .as_ref()
            .and_then(|t| u16::try_from(t.local_port).ok())
            .unwrap_or(0);
        if port > 0 {
            for hostname in hostnames {
                crate::infra::edge_tunnel::set_route(
                    hostname,
                    vec![crate::infra::edge_tunnel::EdgeRouteTarget {
                        tunnel: crate::infra::edge_tunnel::TunnelKey::Fleet(fleet_node.id),
                        local_port: port,
                        service_id: Some(service.id),
                    }],
                );
                let url = format!("https://{hostname}");
                let _ =
                    Service::upsert_domain(db, service.id, hostname, &url, "fleet_named", "edge")
                        .await;
                attached += 1;
            }
        }
    } else if let Some(cf_cfg) = cf
        && fleet_node.tunnel_provider == "cloudflare"
    {
        let port = resolve_fleet_target_port(cf_cfg, fleet_node, target.as_ref()).await;
        if port > 0 {
            let local_target = format!("http://127.0.0.1:{port}");
            let zone_id = if !cf_cfg.default_zone_id.is_empty() {
                cf_cfg.default_zone_id.as_str()
            } else {
                fleet_node.tunnel_zone_id.as_str()
            };
            for hostname in hostnames {
                if let Ok(url) = cloudflare::publish_hostname_on_tunnel(
                    cf_cfg,
                    &fleet_node.tunnel_id,
                    zone_id,
                    hostname,
                    &local_target,
                )
                .await
                {
                    let _ = Service::upsert_domain(
                        db,
                        service.id,
                        hostname,
                        &url,
                        "fleet_named",
                        zone_id,
                    )
                    .await;
                    attached += 1;
                }
            }
        }
    }
    attached
}

/// Restarts Cloud failover app containers and re-attaches their ingress routes
/// if a failback DB dump fails, so Cloud keeps serving traffic instead of
/// dropping offline during an aborted hand-off.
async fn rollback_stopped_cloud_apps(
    db: &PgPool,
    state: &ConnectNodeFailoverState,
    project: &Project,
    env: &Environment,
    manifest: &FailoverManifest,
    stopped_apps: &[&Service],
) {
    if stopped_apps.is_empty() {
        return;
    }
    let owner_gh_token = if let Some(owner_id) = state.user_id {
        crate::infra::source_picker::resolve_github_token_for_project(
            db,
            Some(owner_id),
            owner_id,
            false,
        )
        .await
    } else {
        None
    };
    let cf = cloudflare::load_config(db).await.ok().flatten();
    for svc in stopped_apps {
        let targets = ServiceFleetTarget::list_for_service(db, svc.id)
            .await
            .unwrap_or_default();
        let Some(fleet_node_id) = targets.first().map(|t| t.fleet_node_id) else {
            continue;
        };
        let _ = fleet::enqueue_service_deploy(
            db,
            project,
            env,
            svc,
            None,
            &svc.env_vars,
            owner_gh_token.clone(),
        )
        .await;
        if wait_for_fleet_target_running(db, svc.id, fleet_node_id, Duration::from_secs(90))
            .await
            .is_ok()
            && let Ok(Some(fleet_node)) = FleetNode::find_by_id(db, fleet_node_id).await
            && let Ok(refreshed) = Service::find_by_id(db, svc.id).await
            && let Some(spec) = manifest.services.iter().find(|s| {
                namespaced_failover_slug(s) == svc.slug.as_str()
                    || s.service_slug == svc.slug.as_str()
            })
        {
            let _ = Service::update_runtime_state(
                db,
                refreshed.id,
                ServiceStatus::Running,
                &refreshed.runtime_id,
                false,
            )
            .await;
            let _ = attach_failover_routes_for_service(
                db,
                cf.as_ref(),
                &fleet_node,
                &refreshed,
                &spec.hostnames,
            )
            .await;
        }
    }
}

async fn resolve_fleet_target_port(
    cf: &cloudflare::CloudflareConfig,
    node: &FleetNode,
    target: Option<&ServiceFleetTarget>,
) -> u16 {
    let Some(t) = target else {
        return 0;
    };
    let cached = fleet::lookup_reported_port(node.id, &t.runtime_ref);
    if cached > 0 {
        return cached;
    }
    if let Some(existing_host) = cloudflare::hostname_from_url(&t.public_url)
        && let Some(port) =
            cloudflare::lookup_tunnel_ingress_port(cf, &node.tunnel_id, &existing_host).await
    {
        return port;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::{AuthProvider, CreateUser, Role, User};

    #[sqlx::test]
    async fn failover_enforces_pro_gating_idor_hostname_isolation_and_snapshot_roundtrip(
        pool: PgPool,
    ) {
        let free_owner = User::create(
            &pool,
            &CreateUser {
                country_id: None,
                region_id: None,
                city_id: None,
                email: "free-failover@example.com".into(),
                first_name: "Free".into(),
                last_name: Some("Owner".into()),
                full_name: "Free Owner".into(),
                role: Role::Free,
                verified: true,
                auth_provider: AuthProvider::Email,
                locked: false,
                last_known_ip: "127.0.0.1".into(),
                image_url: "/assets/images/avatars/pixel-01.svg".into(),
            },
        )
        .await
        .unwrap();

        let pro_owner = User::create(
            &pool,
            &CreateUser {
                country_id: None,
                region_id: None,
                city_id: None,
                email: "pro-failover@example.com".into(),
                first_name: "Pro".into(),
                last_name: Some("Owner".into()),
                full_name: "Pro Owner".into(),
                role: Role::Professional,
                verified: true,
                auth_provider: AuthProvider::Email,
                locked: false,
                last_known_ip: "127.0.0.1".into(),
                image_url: "/assets/images/avatars/pixel-02.svg".into(),
            },
        )
        .await
        .unwrap();

        let outsider = User::create(
            &pool,
            &CreateUser {
                country_id: None,
                region_id: None,
                city_id: None,
                email: "outsider-failover@example.com".into(),
                first_name: "Other".into(),
                last_name: Some("User".into()),
                full_name: "Other User".into(),
                role: Role::Professional,
                verified: true,
                auth_provider: AuthProvider::Email,
                locked: false,
                last_known_ip: "127.0.0.1".into(),
                image_url: "/assets/images/avatars/pixel-03.svg".into(),
            },
        )
        .await
        .unwrap();

        let routes_json = serde_json::to_string(&vec![connect::NodeRoute {
            hostname: "myapp.homebody.nexus".into(),
            local_target: "http://127.0.0.1:3000".into(),
        }])
        .unwrap();

        let free_node_id: PrimaryKey = sqlx::query_scalar!(
            r#"
            INSERT INTO connect_nodes (
                user_id, slug, name, tunnel_id, tunnel_name,
                dashboard_hostname, token_hash, routes_json
            )
            VALUES ($1, 'free-box', 'Free Box', 'tun-free-1', 'hb-free', 'free-box.homebody.nexus', 'hash-free-1', $2)
            RETURNING id
            "#,
            free_owner.id,
            &routes_json,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        let pro_node_id: PrimaryKey = sqlx::query_scalar!(
            r#"
            INSERT INTO connect_nodes (
                user_id, slug, name, tunnel_id, tunnel_name,
                dashboard_hostname, token_hash, routes_json
            )
            VALUES ($1, 'pro-box', 'Pro Box', 'tun-pro-1', 'hb-pro', 'pro-box.homebody.nexus', 'hash-pro-1', $2)
            RETURNING id
            "#,
            pro_owner.id,
            &routes_json,
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        // 1. Free users cannot enable Pro Cloud Failover.
        let free_err =
            update_node_failover_settings(&pool, &free_owner, free_node_id, true, 120, 15, false)
                .await
                .unwrap_err();
        assert!(matches!(free_err, AppError::Forbidden(_)));

        // 2. Outsider Pro user cannot configure another user's server (IDOR protection).
        let idor_err =
            update_node_failover_settings(&pool, &outsider, pro_node_id, true, 120, 15, false)
                .await
                .unwrap_err();
        assert!(matches!(idor_err, AppError::Forbidden(_)));

        // 3. Pro owner can enable failover cleanly.
        update_node_failover_settings(&pool, &pro_owner, pro_node_id, true, 90, 10, true)
            .await
            .unwrap();
        let hb = handle_node_heartbeat(&pool, pro_node_id).await.unwrap();
        assert!(hb.failover_enabled);
        assert_eq!(hb.snapshot_interval_mins, 10);
        assert_eq!(hb.failover_state, "standby");

        // 4. Manifest upload strips unowned hostnames (prevents cross-tenant DNS takeover).
        let manifest = FailoverManifest {
            version: 1,
            services: vec![FailoverServiceSpec {
                source_service_key: "app/production/web".into(),
                project_slug: "app".into(),
                env_slug: "production".into(),
                service_slug: "web".into(),
                service_name: "Web".into(),
                source_kind: "image".into(),
                plugin_slug: None,
                image: "nginx:alpine".into(),
                standby_image: "nginx:alpine".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                start_command: String::new(),
                internal_port: 80,
                env_vars: BTreeMap::from([("SECRET".into(), "top-secret".into())]),
                volumes: Vec::new(),
                hostnames: vec![
                    "myapp.homebody.nexus".into(),
                    "victim.homebody.nexus".into(),
                ],
                is_database: false,
                backup_engine: None,
            }],
        };
        handle_manifest_upload(&pool, pro_node_id, manifest)
            .await
            .unwrap();

        let state = ConnectNodeFailoverState::find_by_node_id(&pool, pro_node_id)
            .await
            .unwrap()
            .unwrap();
        assert!(!state.failover_manifest_encrypted.contains("top-secret"));
        let decoded = state.manifest();
        assert_eq!(
            decoded.services[0].hostnames,
            vec!["myapp.homebody.nexus".to_string()]
        );

        // 5. Encrypted standby snapshot upload overwrites cleanly & roundtrips bytes.
        let snap1 = handle_standby_snapshot_upload(
            &pool,
            pro_node_id,
            "app/production/postgres-18",
            "postgres",
            b"PGDMP-v1-test-payload",
        )
        .await
        .unwrap();
        let snap2 = handle_standby_snapshot_upload(
            &pool,
            pro_node_id,
            "app/production/postgres-18",
            "postgres",
            b"PGDMP-v2-newer-payload",
        )
        .await
        .unwrap();
        assert_eq!(snap1.id, snap2.id);
        let stored = backups::read_failover_blob(
            &pool,
            BackupStorageBackend::parse(&snap2.storage_backend),
            &snap2.storage_key,
        )
        .await
        .unwrap();
        assert_eq!(stored, b"PGDMP-v2-newer-payload");

        // 6. Removing a DB from the manifest prunes its stale standby snapshot + blob.
        let snap_keep = handle_standby_snapshot_upload(
            &pool,
            pro_node_id,
            "app/production/redis",
            "redis",
            b"REDIS0011-test",
        )
        .await
        .unwrap();
        let manifest_only_redis = FailoverManifest {
            version: 1,
            services: vec![FailoverServiceSpec {
                source_service_key: "app/production/redis".into(),
                project_slug: "app".into(),
                env_slug: "production".into(),
                service_slug: "redis".into(),
                service_name: "Redis".into(),
                source_kind: "plugin".into(),
                plugin_slug: None,
                image: "redis:7-alpine".into(),
                standby_image: "redis:7-alpine".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                start_command: String::new(),
                internal_port: 6379,
                env_vars: BTreeMap::new(),
                volumes: Vec::new(),
                hostnames: Vec::new(),
                is_database: true,
                backup_engine: Some("redis".into()),
            }],
        };
        handle_manifest_upload(&pool, pro_node_id, manifest_only_redis)
            .await
            .unwrap();
        let remaining = FailoverSnapshot::list_for_node(&pool, pro_node_id, "standby")
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, snap_keep.id);
        assert!(
            backups::read_failover_blob(
                &pool,
                BackupStorageBackend::parse(&snap2.storage_backend),
                &snap2.storage_key,
            )
            .await
            .is_err(),
            "stale postgres standby blob should be deleted when removed from manifest"
        );

        // 7. Disabling Insurance automatically purges all remaining standby blobs & manifest.
        update_node_failover_settings(&pool, &pro_owner, pro_node_id, false, 90, 10, true)
            .await
            .unwrap();
        assert!(
            FailoverSnapshot::list_for_node(&pool, pro_node_id, "standby")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            backups::read_failover_blob(
                &pool,
                BackupStorageBackend::parse(&snap_keep.storage_backend),
                &snap_keep.storage_key,
            )
            .await
            .is_err(),
            "disabling Insurance must delete stored standby blobs"
        );
        let disabled_state = ConnectNodeFailoverState::find_by_node_id(&pool, pro_node_id)
            .await
            .unwrap()
            .unwrap();
        assert!(disabled_state.failover_manifest_encrypted.is_empty());
    }

    #[test]
    fn rewrites_internal_db_hostnames_to_namespaced_failover_slugs() {
        let env_vars = BTreeMap::from([
            (
                "DATABASE_URL".into(),
                "postgres://app:secret@postgres.homebody.internal:5432/mydb".into(),
            ),
            ("REDIS_URL".into(), "redis://cache:6379/0".into()),
            ("PGHOST".into(), "postgres".into()),
            ("EXTERNAL_API".into(), "https://api.example.com/v1".into()),
        ]);
        let slug_map = BTreeMap::from([
            ("postgres".into(), "postgres-a1b2c3".into()),
            ("cache".into(), "cache-d4e5f6".into()),
        ]);

        let rewritten = rewrite_env_vars_for_failover(&env_vars, &slug_map);
        assert_eq!(
            rewritten.get("DATABASE_URL").map(String::as_str),
            Some("postgres://app:secret@postgres-a1b2c3.homebody.internal:5432/mydb")
        );
        assert_eq!(
            rewritten.get("REDIS_URL").map(String::as_str),
            Some("redis://cache-d4e5f6:6379/0")
        );
        assert_eq!(
            rewritten.get("PGHOST").map(String::as_str),
            Some("postgres-a1b2c3")
        );
        assert_eq!(
            rewritten.get("EXTERNAL_API").map(String::as_str),
            Some("https://api.example.com/v1")
        );
    }

    #[sqlx::test]
    async fn failback_lookup_matches_namespaced_cloud_database_service(pool: PgPool) {
        use crate::domain::user::Role;
        use crate::test_support::insert_user;

        let owner = insert_user(
            &pool,
            "insurance-db@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                slug: Slug::from_name("insurance-test-box").unwrap(),
                name: "Insurance · Test Box".into(),
                description: "test".into(),
                logo: "server".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = ensure_production_environment(&pool, project.id)
            .await
            .unwrap();

        let db_spec = FailoverServiceSpec {
            source_service_key: "shop/production/postgres".into(),
            project_slug: "shop".into(),
            env_slug: "production".into(),
            service_slug: "postgres".into(),
            service_name: "PostgreSQL".into(),
            source_kind: "plugin".into(),
            plugin_slug: None,
            image: "postgres:18-alpine".into(),
            standby_image: "postgres:18-alpine".into(),
            git_repo: String::new(),
            git_branch: String::new(),
            start_command: String::new(),
            internal_port: 5432,
            env_vars: BTreeMap::from([("POSTGRES_DB".into(), "shop".into())]),
            volumes: Vec::new(),
            hostnames: Vec::new(),
            is_database: true,
            backup_engine: Some("postgres".into()),
        };

        let created = upsert_failover_service(&pool, &project, &env, &db_spec, &db_spec.env_vars)
            .await
            .unwrap();
        assert_eq!(created.slug.as_str(), namespaced_failover_slug(&db_spec));
        assert_ne!(created.slug.as_str(), db_spec.service_slug);

        let cloud_services = Service::list_for_environment(&pool, env.id).await.unwrap();
        let matched = find_cloud_service_for_spec(&cloud_services, &db_spec)
            .expect("failback must locate the namespaced Cloud DB service");
        assert_eq!(matched.id, created.id);
    }

    #[test]
    fn change_driven_standby_sync_skips_idle_dbs_and_flushes_immediately_on_writes() {
        let t0 = Instant::now();
        // First run always captures.
        assert!(should_capture_standby_snapshot(
            1,
            None,
            t0,
            Some("0/100:5")
        ));

        let prev = SnapshotSyncState {
            last_synced_at: t0,
            last_fingerprint: Some("0/100:5".into()),
            last_sha256: "abc".into(),
        };

        // Near real-time (1 min setting): skips on 15s tick when unchanged.
        assert!(!should_capture_standby_snapshot(
            1,
            Some(&prev),
            t0 + Duration::from_secs(15),
            Some("0/100:5"),
        ));
        // Near real-time: captures immediately on 15s tick when a write changes the fingerprint.
        assert!(should_capture_standby_snapshot(
            1,
            Some(&prev),
            t0 + Duration::from_secs(15),
            Some("0/108:6"),
        ));
        // Near real-time: safety refresh after 10 minutes even when idle.
        assert!(should_capture_standby_snapshot(
            1,
            Some(&prev),
            t0 + Duration::from_secs(600),
            Some("0/100:5"),
        ));
        // Probe failure falls back to capturing so snapshots never silently stall.
        assert!(should_capture_standby_snapshot(
            1,
            Some(&prev),
            t0 + Duration::from_secs(15),
            None,
        ));

        // 15-minute cadence waits until interval elapses, even if changed.
        assert!(!should_capture_standby_snapshot(
            15,
            Some(&prev),
            t0 + Duration::from_secs(60),
            Some("0/108:6"),
        ));
        // At 15 minutes, skips when unchanged, captures when changed.
        assert!(!should_capture_standby_snapshot(
            15,
            Some(&prev),
            t0 + Duration::from_secs(900),
            Some("0/100:5"),
        ));
        assert!(should_capture_standby_snapshot(
            15,
            Some(&prev),
            t0 + Duration::from_secs(900),
            Some("0/108:6"),
        ));
    }

    #[sqlx::test]
    async fn failback_target_discovery_includes_stopped_local_db_containers(pool: PgPool) {
        use crate::domain::user::Role;
        use crate::test_support::insert_user;

        let owner = insert_user(
            &pool,
            "failback-stopped-db@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            &pool,
            &CreateProject {
                user_id: owner.id,
                team_id: None,
                slug: Slug::from_name("home-shop").unwrap(),
                name: "Home Shop".into(),
                description: String::new(),
                logo: "server".into(),
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env = ensure_production_environment(&pool, project.id)
            .await
            .unwrap();
        let db_svc = Service::create(
            &pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Manual,
                slug: Slug::from_name("postgres").unwrap(),
                name: "Postgres".into(),
                source_kind: ServiceSourceKind::Plugin,
                image: "postgres:18-alpine".into(),
                git_repo: String::new(),
                git_branch: String::new(),
                start_command: String::new(),
                internal_port: 5432,
                public_domain: String::new(),
                env_vars: BTreeMap::from([("POSTGRES_DB".into(), "shop".into())]),
                plugin_config_json: String::new(),
            },
        )
        .await
        .unwrap();
        Service::update_runtime_state(
            &pool,
            db_svc.id,
            ServiceStatus::Stopped,
            "hb-home-shop-postgres",
            false,
        )
        .await
        .unwrap();

        // Standard manifest skips stopped containers, but failback discovery MUST find them.
        let (_, manifest_dbs, _) = build_local_failover_manifest(&pool).await.unwrap();
        assert!(manifest_dbs.is_empty());

        let (failback_dbs, _) = list_local_failback_targets(&pool).await.unwrap();
        assert_eq!(failback_dbs.len(), 1);
        assert_eq!(failback_dbs[0].service_id, db_svc.id);
        assert_eq!(
            failback_dbs[0].source_service_key,
            "home-shop/production/postgres"
        );
        assert_eq!(failback_dbs[0].container, "hb-home-shop-postgres");
    }
}
