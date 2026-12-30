//! Periodic 60-second background resource usage meter.
//!
//! Samples live per-container CPU (preferring exact monotonic nanosecond cgroup
//! counters over 1s `docker stats` extrapolation), RAM, writable disk, and
//! 1-byte monotonic network deltas across all replicas of every running local
//! Docker service, committing state only after the batched Postgres upsert
//! succeeds so no billing ticks are lost or double-counted on scale-downs.

use crate::domain::service::Service;
use crate::domain::usage::{UsageBucket, UsageSample, truncate_to_hour};
use crate::infra::project_metrics::{self, PerContainerMeterSample};
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

const METER_INTERVAL: Duration = Duration::from_secs(60);
const STARTUP_DELAY: Duration = Duration::from_secs(35);
const MAX_SAMPLE_ELAPSED_SECS: f64 = 120.0;

#[derive(Debug, Clone, Copy)]
struct PrevContainerCounter {
    sampled_at: Instant,
    cpu_total_ns: Option<u64>,
    net_ingress_bytes: u64,
    net_egress_bytes: u64,
}

static PREV_COUNTERS: LazyLock<Mutex<HashMap<String, PrevContainerCounter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn start(db: Arc<PgPool>) {
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_DELAY).await;
        let mut ticker = tokio::time::interval(METER_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;
            let db_ref = db.as_ref();
            tokio::join!(
                crate::infra::aws::maybe_autoscale_fleet(db_ref),
                crate::domain::billing::enforce_budgets_and_sync_billing(db_ref),
                async {
                    if crate::infra::capabilities::current().local_docker_workloads_enabled()
                        && let Err(err) = collect_and_record_tick(db_ref).await
                    {
                        debug!(%err, "usage meter tick skipped");
                    }
                }
            );
        }
    });
}

/// Computes `(elapsed_secs, vcpu_millis_seconds, ingress_bytes, egress_bytes)`
/// for a single Docker container ID, returning the next counter state without
/// mutating the global map until DB persistence succeeds.
fn compute_container_deltas(
    prev: Option<PrevContainerCounter>,
    snap: &PerContainerMeterSample,
    now: Instant,
) -> ((f64, i64, i64, i64), PrevContainerCounter) {
    let next = PrevContainerCounter {
        sampled_at: now,
        cpu_total_ns: snap.cpu_total_ns,
        net_ingress_bytes: snap.net_ingress_bytes,
        net_egress_bytes: snap.net_egress_bytes,
    };

    match prev {
        Some(p) => {
            let elapsed = now
                .saturating_duration_since(p.sampled_at)
                .as_secs_f64()
                .clamp(1.0, MAX_SAMPLE_ELAPSED_SECS);
            let vcpu_millis_seconds = match (p.cpu_total_ns, snap.cpu_total_ns) {
                (Some(prev_ns), Some(curr_ns)) if curr_ns >= prev_ns => {
                    // Exact monotonic cgroup CPU delta: 1,000,000 ns = 1 millicore-second.
                    let delta_ms = (curr_ns - prev_ns) as f64 / 1_000_000.0;
                    delta_ms.round() as i64
                }
                (Some(_), Some(curr_ns)) => {
                    // Container restarted and cgroup counter reset below `prev_ns`:
                    // attribute its exact CPU accrued since restart instead of
                    // over-billing `cpu_pct * 60s`.
                    let reset_ms = curr_ns as f64 / 1_000_000.0;
                    reset_ms.round() as i64
                }
                _ => (snap.cpu_pct.max(0.0) * 10.0 * elapsed).round() as i64,
            };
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
            (
                (
                    elapsed,
                    vcpu_millis_seconds.max(0),
                    ingress_delta as i64,
                    egress_delta as i64,
                ),
                next,
            )
        }
        // First observation of a container ID: attribute one nominal tick of
        // compute/RAM/disk and 0 network delta so pre-existing lifetime NetIO
        // is never double-counted after server restarts.
        None => {
            let elapsed = METER_INTERVAL.as_secs_f64();
            let vcpu_millis_seconds = (snap.cpu_pct.max(0.0) * 10.0 * elapsed).round() as i64;
            ((elapsed, vcpu_millis_seconds.max(0), 0, 0), next)
        }
    }
}

pub async fn collect_and_record_tick(db: &PgPool) -> Result<usize> {
    let targets = Service::list_running_for_metering(db).await?;
    if targets.is_empty() {
        return Ok(0);
    }

    let runtime_ids: Vec<String> = targets.iter().map(|t| t.runtime_id.clone()).collect();
    let Some(by_runtime) = project_metrics::sample_containers_for_metering(&runtime_ids).await
    else {
        return Ok(0);
    };

    let now_inst = Instant::now();
    let bucket_hour = truncate_to_hour(Utc::now());
    let prev_snapshot = PREV_COUNTERS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    let mut samples = Vec::with_capacity(targets.len());
    let mut staged_next: HashMap<String, PrevContainerCounter> = HashMap::new();
    let mut active_container_ids: HashSet<String> = HashSet::new();

    for t in &targets {
        let Some(containers) = by_runtime.get(&t.runtime_id) else {
            continue;
        };
        let mut total_vcpu = 0i64;
        let mut total_mem = 0i64;
        let mut total_disk = 0i64;
        let mut total_ingress = 0i64;
        let mut total_egress = 0i64;

        for c in containers {
            active_container_ids.insert(c.container_id.clone());
            let prev = prev_snapshot.get(&c.container_id).copied();
            let ((elapsed_secs, vcpu_ms, din, dout), next_state) =
                compute_container_deltas(prev, c, now_inst);
            staged_next.insert(c.container_id.clone(), next_state);

            total_vcpu = total_vcpu.saturating_add(vcpu_ms);
            total_mem = total_mem.saturating_add(
                ((c.mem_used_bytes as f64 / (1024.0 * 1024.0)) * elapsed_secs).round() as i64,
            );
            total_disk = total_disk.saturating_add(
                ((c.disk_writable_bytes as f64 / (1024.0 * 1024.0)) * elapsed_secs).round() as i64,
            );
            total_ingress = total_ingress.saturating_add(din);
            total_egress = total_egress.saturating_add(dout);
        }

        samples.push(UsageSample {
            owner_user_id: t.owner_user_id,
            team_id: t.team_id,
            project_id: t.project_id,
            environment_id: t.environment_id,
            service_id: t.service_id,
            service_name: t.service_name.clone(),
            bucket_hour,
            vcpu_millis_seconds: total_vcpu,
            memory_mib_seconds: total_mem,
            disk_mib_seconds: total_disk,
            egress_bytes: total_egress,
            ingress_bytes: total_ingress,
            build_seconds: 0,
            sample_count: 1,
        });
    }

    let count = samples.len();
    UsageBucket::record_samples(db, &samples).await?;

    // Commit per-container counters ONLY after the DB write succeeds so a
    // transient Postgres hiccup never drops accrued network/CPU deltas.
    {
        let mut guard = PREV_COUNTERS.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|cid, _| active_container_ids.contains(cid));
        guard.extend(staged_next);
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_exact_monotonic_cpu_and_restart_safe_network_deltas() {
        let t0 = Instant::now();
        let s1 = PerContainerMeterSample {
            container_id: "abc123def456".to_string(),
            container_name: "hb-app-prod-web-blue".to_string(),
            cpu_pct: 50.0,
            cpu_total_ns: Some(10_000_000_000), // 10s CPU total
            mem_used_bytes: 256 * 1024 * 1024,
            mem_pct: 50.0,
            disk_writable_bytes: 10 * 1024 * 1024,
            net_ingress_bytes: 5_000,
            net_egress_bytes: 12_000,
        };
        // First sample emits 0 network delta (never counts lifetime pre-boot bytes)
        let ((elapsed0, vcpu0, in0, out0), c1) = compute_container_deltas(None, &s1, t0);
        assert_eq!(elapsed0, 60.0);
        assert_eq!(vcpu0, 30_000);
        assert_eq!(in0, 0);
        assert_eq!(out0, 0);

        // Normal monotonic increment: exact +15s of CPU time even though instantaneous cpu_pct is 0%
        let t1 = t0 + Duration::from_secs(60);
        let s2 = PerContainerMeterSample {
            cpu_pct: 0.0,
            cpu_total_ns: Some(25_000_000_000), // +15s exact cgroup CPU
            net_ingress_bytes: 7_500,
            net_egress_bytes: 22_000,
            ..s1.clone()
        };
        let ((elapsed1, vcpu1, in1, out1), c2) = compute_container_deltas(Some(c1), &s2, t1);
        assert_eq!(elapsed1, 60.0);
        assert_eq!(vcpu1, 15_000); // exact 15,000 millicore-seconds!
        assert_eq!(in1, 2_500);
        assert_eq!(out1, 10_000);

        // Container restarted -> counters reset below previous value:
        // bills exact 500ms accrued since restart instead of over-billing cpu_pct * 60s.
        let t2 = t1 + Duration::from_secs(60);
        let s3 = PerContainerMeterSample {
            cpu_pct: 25.0,
            cpu_total_ns: Some(500_000_000), // 0.5s since restart
            net_ingress_bytes: 400,
            net_egress_bytes: 900,
            ..s1.clone()
        };
        let ((elapsed2, vcpu2, in2, out2), c3) = compute_container_deltas(Some(c2), &s3, t2);
        assert_eq!(elapsed2, 60.0);
        assert_eq!(vcpu2, 500);
        assert_eq!(in2, 400);
        assert_eq!(out2, 900);

        // Long pause clamps elapsed to MAX_SAMPLE_ELAPSED_SECS
        let t3 = t2 + Duration::from_secs(3600);
        let ((elapsed3, _, _, _), _) = compute_container_deltas(Some(c3), &s3, t3);
        assert_eq!(elapsed3, MAX_SAMPLE_ELAPSED_SECS);
    }
}
