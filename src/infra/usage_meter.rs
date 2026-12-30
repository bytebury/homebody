//! Periodic 60-second background resource usage meter.
//!
//! Samples live CPU, RAM, writable disk, and network egress/ingress deltas for
//! every running Docker container service and rolls them into the persistent
//! hourly `usage_buckets` ledger in a single batched upsert.

use crate::domain::service::Service;
use crate::domain::usage::{UsageBucket, UsageSample, truncate_to_hour};
use crate::infra::project_metrics::{self, MeteringContainerSnapshot};
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

const METER_INTERVAL: Duration = Duration::from_secs(60);
const STARTUP_DELAY: Duration = Duration::from_secs(35);
const MAX_SAMPLE_ELAPSED_SECS: f64 = 120.0;

#[derive(Debug, Clone, Copy)]
struct PrevCounter {
    sampled_at: Instant,
    net_ingress_bytes: u64,
    net_egress_bytes: u64,
}

static PREV_COUNTERS: LazyLock<Mutex<HashMap<PrimaryKey, PrevCounter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn start(db: Arc<PgPool>) {
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_DELAY).await;
        let mut ticker = tokio::time::interval(METER_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            crate::infra::aws::maybe_autoscale_fleet(db.as_ref()).await;
            if crate::infra::connect::is_relay_enabled() {
                continue;
            }
            if let Err(err) = collect_and_record_tick(db.as_ref()).await {
                debug!(%err, "usage meter tick skipped");
            }
        }
    });
}

fn compute_deltas(
    service_id: PrimaryKey,
    snap: MeteringContainerSnapshot,
    now: Instant,
    prev_map: &mut HashMap<PrimaryKey, PrevCounter>,
) -> (f64, i64, i64) {
    let prev = prev_map.insert(
        service_id,
        PrevCounter {
            sampled_at: now,
            net_ingress_bytes: snap.net_ingress_bytes,
            net_egress_bytes: snap.net_egress_bytes,
        },
    );

    match prev {
        Some(p) => {
            let elapsed = now
                .saturating_duration_since(p.sampled_at)
                .as_secs_f64()
                .clamp(1.0, MAX_SAMPLE_ELAPSED_SECS);
            // Docker resets container NetIO counters to 0 on container recreate/restart.
            let ingress_delta = if snap.net_ingress_bytes >= p.net_ingress_bytes {
                snap.net_ingress_bytes - p.net_ingress_bytes
            } else {
                snap.net_ingress_bytes
            };
            let egress_delta = if snap.net_egress_bytes >= p.net_egress_bytes {
                snap.net_egress_bytes - p.net_egress_bytes
            } else {
                snap.net_egress_bytes
            };
            (elapsed, ingress_delta as i64, egress_delta as i64)
        }
        // First observation after startup: attribute one nominal tick of compute
        // and 0 network delta so pre-existing lifetime NetIO isn't double-counted.
        None => (METER_INTERVAL.as_secs_f64(), 0, 0),
    }
}

pub async fn collect_and_record_tick(db: &PgPool) -> Result<usize> {
    let targets = Service::list_running_for_metering(db).await?;
    if targets.is_empty() {
        return Ok(0);
    }

    let runtime_ids: Vec<String> = targets.iter().map(|t| t.runtime_id.clone()).collect();
    let Some(snaps) = project_metrics::sample_for_metering(&runtime_ids).await else {
        return Ok(0);
    };

    let now_inst = Instant::now();
    let bucket_hour = truncate_to_hour(Utc::now());
    let mut samples = Vec::with_capacity(targets.len());

    {
        let mut prev_map = PREV_COUNTERS.lock().unwrap_or_else(|e| e.into_inner());
        let active_ids: std::collections::HashSet<PrimaryKey> =
            targets.iter().map(|t| t.service_id).collect();
        prev_map.retain(|id, _| active_ids.contains(id));

        for t in &targets {
            let Some(&snap) = snaps.get(&t.runtime_id) else {
                continue;
            };
            let (elapsed_secs, ingress_bytes, egress_bytes) =
                compute_deltas(t.service_id, snap, now_inst, &mut prev_map);

            // Docker `CPUPerc` reports 100% = 1 full vCPU (1000 millicores).
            let vcpu_millis_seconds = (snap.cpu_pct.max(0.0) * 10.0 * elapsed_secs).round() as i64;
            let memory_mib_seconds =
                ((snap.mem_used_bytes as f64 / (1024.0 * 1024.0)) * elapsed_secs).round() as i64;
            let disk_mib_seconds = ((snap.disk_writable_bytes as f64 / (1024.0 * 1024.0))
                * elapsed_secs)
                .round() as i64;

            samples.push(UsageSample {
                owner_user_id: t.owner_user_id,
                team_id: t.team_id,
                project_id: t.project_id,
                environment_id: t.environment_id,
                service_id: t.service_id,
                service_name: t.service_name.clone(),
                bucket_hour,
                vcpu_millis_seconds,
                memory_mib_seconds,
                disk_mib_seconds,
                egress_bytes,
                ingress_bytes,
                build_seconds: 0,
                sample_count: 1,
            });
        }
    }

    let count = samples.len();
    UsageBucket::record_samples(db, &samples).await?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_monotonic_and_restart_safe_network_deltas() {
        let mut map = HashMap::new();
        let t0 = Instant::now();
        let s1 = MeteringContainerSnapshot {
            cpu_pct: 50.0,
            mem_used_bytes: 256 * 1024 * 1024,
            disk_writable_bytes: 10 * 1024 * 1024,
            net_ingress_bytes: 5_000,
            net_egress_bytes: 12_000,
        };
        // First sample emits 0 network delta (never counts lifetime pre-boot bytes)
        let (elapsed0, in0, out0) = compute_deltas(1, s1, t0, &mut map);
        assert_eq!(elapsed0, 60.0);
        assert_eq!(in0, 0);
        assert_eq!(out0, 0);

        // Normal monotonic increment
        let t1 = t0 + Duration::from_secs(60);
        let s2 = MeteringContainerSnapshot {
            net_ingress_bytes: 7_500,
            net_egress_bytes: 22_000,
            ..s1
        };
        let (elapsed1, in1, out1) = compute_deltas(1, s2, t1, &mut map);
        assert_eq!(elapsed1, 60.0);
        assert_eq!(in1, 2_500);
        assert_eq!(out1, 10_000);

        // Container restarted -> counters reset below previous value
        let t2 = t1 + Duration::from_secs(60);
        let s3 = MeteringContainerSnapshot {
            net_ingress_bytes: 400,
            net_egress_bytes: 900,
            ..s1
        };
        let (elapsed2, in2, out2) = compute_deltas(1, s3, t2, &mut map);
        assert_eq!(elapsed2, 60.0);
        assert_eq!(in2, 400);
        assert_eq!(out2, 900);

        // Long sleep/pause clamps elapsed to MAX_SAMPLE_ELAPSED_SECS
        let t3 = t2 + Duration::from_secs(3600);
        let (elapsed3, _, _) = compute_deltas(1, s3, t3, &mut map);
        assert_eq!(elapsed3, MAX_SAMPLE_ELAPSED_SECS);
    }
}
