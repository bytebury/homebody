//! Live resource monitoring & usage telemetry for every Homebody project and
//! service:
//! - Container resources from Docker Engine: CPU %, Memory / RAM, Disk Space
//!   (writable + virtual + host free), Network Egress & Ingress (with throughput
//!   rate sparklines), Block I/O, PIDs, and Uptime.
//! - Real user request telemetry recorded passively by the optional `telemetry`
//!   plugin (`app_proxy`): actual user HTTP/API latency (avg & p95 ms),
//!   requests/min, total requests, and 4xx/5xx error counts — zero synthetic
//!   polling!

use crate::domain::service::{Service, ServiceRuntimeSummary};
use crate::domain::value_objects::orchestrator::ServiceStatus;
use crate::prelude::*;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::process::Command;

const HISTORY_CAPACITY: usize = 48;
const TRAFFIC_WINDOW: Duration = Duration::from_secs(300);
const TRAFFIC_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRAFFIC_SAMPLES: usize = 2000;
const DOCKER_CMD_TIMEOUT: Duration = Duration::from_secs(6);
const LOCAL_STATS_FRESH_TTL: Duration = Duration::from_secs(10);
const LOCAL_STATS_STALE_TTL: Duration = Duration::from_secs(60);
const LOCAL_DISK_PS_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy)]
struct SamplePoint {
    at: Instant,
    wall_at: DateTime<Utc>,
    cpu_pct: f64,
    mem_bytes: u64,
    net_egress_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct RequestSample {
    at: Instant,
    wall_at: DateTime<Utc>,
    status: u16,
    latency_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MetricChart {
    pub line_points: String,
    pub area_points: String,
    pub points_json: String,
    pub min_label: String,
    pub avg_label: String,
    pub max_label: String,
    pub latest_label: String,
    pub window_label: String,
    pub sample_count: usize,
}

impl MetricChart {
    pub fn is_empty(&self) -> bool {
        self.line_points.is_empty()
    }
}

#[derive(Default)]
struct TrafficBucket {
    total_lifetime: u64,
    samples: VecDeque<RequestSample>,
    /// Fixed 1-minute sliding counters (`(minute_epoch, total, err_4xx, err_5xx)`)
    /// so high traffic (>2000 reqs/5m) never truncates `requests_per_min` or
    /// drops HTTP 4xx/5xx error counts while latency percentiles stay bounded.
    minute_counts: VecDeque<(u64, u64, u64, u64)>,
}

impl TrafficBucket {
    fn minute_key(at: DateTime<Utc>) -> u64 {
        (at.timestamp().max(0) / 60) as u64
    }

    fn push(&mut self, sample: RequestSample) {
        self.total_lifetime = self.total_lifetime.saturating_add(1);
        self.prune(sample.at, sample.wall_at);
        let mk = Self::minute_key(sample.wall_at);
        let is_4xx = u64::from((400..500).contains(&sample.status));
        let is_5xx = u64::from(sample.status >= 500);
        if let Some(last) = self.minute_counts.back_mut()
            && last.0 == mk
        {
            last.1 = last.1.saturating_add(1);
            last.2 = last.2.saturating_add(is_4xx);
            last.3 = last.3.saturating_add(is_5xx);
        } else {
            self.minute_counts.push_back((mk, 1, is_4xx, is_5xx));
        }
        if self.samples.len() == MAX_TRAFFIC_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    fn prune(&mut self, now: Instant, wall_now: DateTime<Utc>) {
        while let Some(front) = self.samples.front() {
            if now.saturating_duration_since(front.at) > TRAFFIC_WINDOW {
                self.samples.pop_front();
            } else {
                break;
            }
        }
        let cutoff_min = Self::minute_key(wall_now).saturating_sub(5);
        while let Some(&(mk, _, _, _)) = self.minute_counts.front() {
            if mk < cutoff_min {
                self.minute_counts.pop_front();
            } else {
                break;
            }
        }
    }

    fn summarize_light(&mut self, now: Instant) -> TrafficStats {
        let wall_now = Utc::now();
        self.prune(now, wall_now);
        if self.samples.is_empty() && self.minute_counts.is_empty() {
            return TrafficStats {
                total_requests: self.total_lifetime,
                ..Default::default()
            };
        }

        let mut latencies: Vec<u64> = Vec::with_capacity(self.samples.len());
        let mut sum_ms = 0u64;
        let mut sample_reqs_1m = 0u64;
        let mut sample_4xx = 0u64;
        let mut sample_5xx = 0u64;

        for s in &self.samples {
            latencies.push(s.latency_ms);
            sum_ms = sum_ms.saturating_add(s.latency_ms);
            if now.saturating_duration_since(s.at) <= TRAFFIC_RATE_WINDOW {
                sample_reqs_1m += 1;
            }
            if (400..500).contains(&s.status) {
                sample_4xx += 1;
            } else if s.status >= 500 {
                sample_5xx += 1;
            }
        }

        let cur_min = Self::minute_key(wall_now);
        let prev_min = cur_min.saturating_sub(1);
        let secs_into_cur_min = (wall_now.timestamp().rem_euclid(60)) as f64;
        let prev_weight = (60.0 - secs_into_cur_min) / 60.0;
        let mut bucket_recent = 0u64;
        let mut cur_min_reqs = 0u64;
        let mut prev_min_reqs = 0u64;
        let mut bucket_4xx = 0u64;
        let mut bucket_5xx = 0u64;
        for &(mk, total, e4, e5) in &self.minute_counts {
            bucket_recent = bucket_recent.saturating_add(total);
            bucket_4xx = bucket_4xx.saturating_add(e4);
            bucket_5xx = bucket_5xx.saturating_add(e5);
            if mk == cur_min {
                cur_min_reqs = cur_min_reqs.saturating_add(total);
            } else if mk == prev_min {
                prev_min_reqs = prev_min_reqs.saturating_add(total);
            }
        }
        let bucket_reqs_1m =
            cur_min_reqs.saturating_add(((prev_min_reqs as f64) * prev_weight).round() as u64);

        let avg_latency_ms = sum_ms.checked_div(latencies.len() as u64);
        latencies.sort_unstable();
        let p95_idx = ((latencies.len() as f64) * 0.95).ceil() as usize;
        let p95_latency_ms = latencies.get(p95_idx.saturating_sub(1)).copied();

        TrafficStats {
            total_requests: self.total_lifetime,
            recent_requests: bucket_recent.max(self.samples.len() as u64),
            requests_per_min: bucket_reqs_1m.max(sample_reqs_1m),
            avg_latency_ms,
            p95_latency_ms,
            errors_4xx: bucket_4xx.max(sample_4xx),
            errors_5xx: bucket_5xx.max(sample_5xx),
            latency_sparkline: String::new(),
            latency_chart: MetricChart::default(),
        }
    }

    fn summarize(&mut self, now: Instant) -> TrafficStats {
        let mut stats = self.summarize_light(now);
        if self.samples.is_empty() {
            return stats;
        }
        // Keep chronological order for the interactive chart (last 48 real requests)
        let recent_start = self.samples.len().saturating_sub(HISTORY_CAPACITY);
        let chart_samples: Vec<(f64, i64, String)> = self
            .samples
            .iter()
            .skip(recent_start)
            .map(|s| {
                (
                    s.latency_ms as f64,
                    s.wall_at.timestamp_millis(),
                    format!("HTTP {}", s.status),
                )
            })
            .collect();
        let spark_vals: Vec<f64> = chart_samples.iter().map(|(v, _, _)| *v).collect();
        stats.latency_sparkline = sparkline_points(&spark_vals, 120.0, 26.0);
        stats.latency_chart = build_metric_chart(
            &chart_samples,
            format_ms_value,
            format!("last {} reqs", chart_samples.len()),
        );
        stats
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrafficStats {
    pub total_requests: u64,
    pub recent_requests: u64,
    pub requests_per_min: u64,
    pub avg_latency_ms: Option<u64>,
    pub p95_latency_ms: Option<u64>,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub latency_sparkline: String,
    pub latency_chart: MetricChart,
}

type ProjectHistoryMap = HashMap<(PrimaryKey, PrimaryKey), VecDeque<SamplePoint>>;
type ServiceHistoryMap = HashMap<PrimaryKey, VecDeque<SamplePoint>>;
type ProjectTrafficMap = HashMap<(PrimaryKey, PrimaryKey), TrafficBucket>;
type ServiceTrafficMap = HashMap<PrimaryKey, TrafficBucket>;

static PROJECT_HISTORY: LazyLock<Mutex<ProjectHistoryMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SERVICE_HISTORY: LazyLock<Mutex<ServiceHistoryMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROJECT_TRAFFIC: LazyLock<Mutex<ProjectTrafficMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SERVICE_TRAFFIC: LazyLock<Mutex<ServiceTrafficMap>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Evicts cached metrics & traffic buckets for a deleted service so ephemeral
/// PR previews and removed services never leak memory over long uptimes.
pub fn evict_service(service_id: PrimaryKey) {
    if let Ok(mut g) = SERVICE_HISTORY.lock() {
        g.remove(&service_id);
    }
    if let Ok(mut g) = SERVICE_TRAFFIC.lock() {
        g.remove(&service_id);
    }
}

/// Evicts cached metrics & traffic buckets for a deleted environment.
pub fn evict_environment(project_id: PrimaryKey, environment_id: PrimaryKey) {
    if let Ok(mut g) = PROJECT_HISTORY.lock() {
        g.remove(&(project_id, environment_id));
    }
    if let Ok(mut g) = PROJECT_TRAFFIC.lock() {
        g.remove(&(project_id, environment_id));
    }
}

/// Records a real user HTTP/API request observed by Homebody's `telemetry`
/// plugin proxy.
pub fn record_user_request(
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    service_id: PrimaryKey,
    status: u16,
    latency_ms: u64,
) {
    let sample = RequestSample {
        at: Instant::now(),
        wall_at: Utc::now(),
        status,
        latency_ms,
    };
    {
        let mut guard = PROJECT_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 256 {
            guard.retain(|_, b| {
                b.prune(sample.at, sample.wall_at);
                !b.samples.is_empty()
            });
        }
        guard
            .entry((project_id, environment_id))
            .or_default()
            .push(sample);
    }
    {
        let mut guard = SERVICE_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 512 {
            guard.retain(|_, b| {
                b.prune(sample.at, sample.wall_at);
                !b.samples.is_empty()
            });
        }
        guard.entry(service_id).or_default().push(sample);
    }
}

fn read_project_traffic(project_id: PrimaryKey, environment_id: PrimaryKey) -> TrafficStats {
    let mut guard = PROJECT_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get_mut(&(project_id, environment_id))
        .map(|b| b.summarize(Instant::now()))
        .unwrap_or_default()
}

fn read_service_traffic(service_id: PrimaryKey) -> TrafficStats {
    let mut guard = SERVICE_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get_mut(&service_id)
        .map(|b| b.summarize(Instant::now()))
        .unwrap_or_default()
}

fn read_service_traffic_light(service_id: PrimaryKey) -> TrafficStats {
    let mut guard = SERVICE_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get_mut(&service_id)
        .map(|b| b.summarize_light(Instant::now()))
        .unwrap_or_default()
}

/// Returns recent traffic summaries for all services with active observations
/// in the last 5 minutes, used by the background performance alert monitor.
pub fn snapshot_service_traffic_for_alerts() -> Vec<(PrimaryKey, TrafficStats)> {
    let now = Instant::now();
    let mut guard = SERVICE_TRAFFIC.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter_mut()
        .filter_map(|(&service_id, bucket)| {
            let stats = bucket.summarize_light(now);
            (stats.recent_requests > 0).then_some((service_id, stats))
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct HostDiskStats {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f64,
}

impl HostDiskStats {
    pub fn used_human(&self) -> String {
        format_bytes(self.used_bytes)
    }

    pub fn total_human(&self) -> String {
        format_bytes(self.total_bytes)
    }

    pub fn avail_human(&self) -> String {
        format_bytes(self.avail_bytes)
    }
}

#[derive(Debug, Clone)]
pub struct ServiceUsageRow {
    pub service_id: PrimaryKey,
    pub name: String,
    pub slug: String,
    pub status: ServiceStatus,
    pub running: bool,
    pub is_builtin_plugin: bool,
    pub telemetry_enabled: bool,
    pub cpu_pct: f64,
    pub mem_used_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_pct: f64,
    pub disk_writable_bytes: u64,
    pub disk_virtual_bytes: u64,
    pub net_ingress_bytes: u64,
    pub net_egress_bytes: u64,
    pub block_read_bytes: u64,
    pub block_write_bytes: u64,
    pub pids: u32,
    pub uptime: String,
    pub latency_ms: Option<u64>,
    pub p95_latency_ms: Option<u64>,
    pub requests_per_min: u64,
    pub total_requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub cpu_sparkline: String,
    pub mem_sparkline: String,
    pub egress_sparkline: String,
    pub latency_sparkline: String,
    pub cpu_chart: MetricChart,
    pub mem_chart: MetricChart,
    pub egress_chart: MetricChart,
    pub latency_chart: MetricChart,
}

impl ServiceUsageRow {
    pub fn cpu_display(&self) -> String {
        format!("{:.1}%", self.cpu_pct)
    }

    pub fn mem_used_human(&self) -> String {
        format_bytes(self.mem_used_bytes)
    }

    pub fn mem_limit_human(&self) -> String {
        if self.mem_limit_bytes == 0 {
            "-".to_string()
        } else {
            format_bytes(self.mem_limit_bytes)
        }
    }

    pub fn mem_pct_display(&self) -> String {
        format!("{:.1}%", self.mem_pct)
    }

    pub fn mem_bar_width(&self) -> u32 {
        (self.mem_pct.clamp(0.0, 100.0).round() as u32).min(100)
    }

    pub fn disk_writable_human(&self) -> String {
        format_bytes(self.disk_writable_bytes)
    }

    pub fn disk_virtual_human(&self) -> String {
        format_bytes(self.disk_virtual_bytes)
    }

    pub fn net_ingress_human(&self) -> String {
        format_bytes(self.net_ingress_bytes)
    }

    pub fn net_egress_human(&self) -> String {
        format_bytes(self.net_egress_bytes)
    }

    pub fn block_read_human(&self) -> String {
        format_bytes(self.block_read_bytes)
    }

    pub fn block_write_human(&self) -> String {
        format_bytes(self.block_write_bytes)
    }

    pub fn latency_display(&self) -> String {
        match self.latency_ms {
            Some(0) => "<1 ms".to_string(),
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        }
    }

    pub fn p95_display(&self) -> String {
        match self.p95_latency_ms {
            Some(0) => "<1 ms".to_string(),
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectUsageSnapshot {
    pub sampled_at: DateTime<Utc>,
    pub has_telemetry_plugin: bool,
    pub telemetry_service_id: Option<PrimaryKey>,
    pub telemetry_attached_count: usize,
    pub telemetry_enabled: bool,
    pub running_count: usize,
    pub total_services: usize,
    pub total_cpu_pct: f64,
    pub total_mem_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_pct: f64,
    pub total_disk_writable_bytes: u64,
    pub total_disk_virtual_bytes: u64,
    pub total_net_ingress_bytes: u64,
    pub total_net_egress_bytes: u64,
    pub avg_latency_ms: Option<u64>,
    pub p95_latency_ms: Option<u64>,
    pub requests_per_min: u64,
    pub total_requests: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    pub host_disk: Option<HostDiskStats>,
    pub cpu_sparkline: String,
    pub mem_sparkline: String,
    pub egress_sparkline: String,
    pub latency_sparkline: String,
    pub cpu_chart: MetricChart,
    pub mem_chart: MetricChart,
    pub egress_chart: MetricChart,
    pub latency_chart: MetricChart,
    pub services: Vec<ServiceUsageRow>,
    pub docker_available: bool,
}

impl ProjectUsageSnapshot {
    pub fn cpu_display(&self) -> String {
        format!("{:.1}%", self.total_cpu_pct)
    }

    pub fn mem_used_human(&self) -> String {
        format_bytes(self.total_mem_bytes)
    }

    pub fn mem_limit_human(&self) -> String {
        if self.mem_limit_bytes == 0 {
            "-".to_string()
        } else {
            format_bytes(self.mem_limit_bytes)
        }
    }

    pub fn mem_pct_display(&self) -> String {
        format!("{:.1}%", self.mem_pct)
    }

    pub fn mem_bar_width(&self) -> u32 {
        (self.mem_pct.clamp(0.0, 100.0).round() as u32).min(100)
    }

    pub fn disk_writable_human(&self) -> String {
        format_bytes(self.total_disk_writable_bytes)
    }

    pub fn disk_virtual_human(&self) -> String {
        format_bytes(self.total_disk_virtual_bytes)
    }

    pub fn net_ingress_human(&self) -> String {
        format_bytes(self.total_net_ingress_bytes)
    }

    pub fn net_egress_human(&self) -> String {
        format_bytes(self.total_net_egress_bytes)
    }

    pub fn avg_latency_display(&self) -> String {
        match self.avg_latency_ms {
            Some(0) => "<1 ms".to_string(),
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        }
    }

    pub fn p95_display(&self) -> String {
        match self.p95_latency_ms {
            Some(0) => "<1 ms".to_string(),
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        }
    }
}

#[derive(Clone, Deserialize)]
struct RawDockerStats {
    #[serde(rename = "ID", default)]
    id: String,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "CPUPerc")]
    cpu_perc: String,
    #[serde(rename = "MemUsage")]
    mem_usage: String,
    #[serde(rename = "MemPerc")]
    mem_perc: String,
    #[serde(rename = "NetIO")]
    net_io: String,
    #[serde(rename = "BlockIO")]
    block_io: String,
    #[serde(rename = "PIDs")]
    pids: String,
}

#[derive(Clone, Default)]
struct ParsedContainerStats {
    container_id: String,
    container_name: String,
    cpu_pct: f64,
    /// Exact monotonic cumulative CPU time in nanoseconds (when available via
    /// Docker Engine Unix socket `/containers/{id}/stats`), avoiding 1-second
    /// sampling alias spikes in billing calculations.
    cpu_total_ns: Option<u64>,
    mem_used_bytes: u64,
    mem_limit_bytes: u64,
    mem_pct: f64,
    net_ingress_bytes: u64,
    net_egress_bytes: u64,
    block_read_bytes: u64,
    block_write_bytes: u64,
    pids: u32,
}

impl From<&RawDockerStats> for ParsedContainerStats {
    fn from(st: &RawDockerStats) -> Self {
        let (mem_used_bytes, mem_limit_bytes) = parse_size_pair(&st.mem_usage);
        let (net_ingress_bytes, net_egress_bytes) = parse_size_pair(&st.net_io);
        let (block_read_bytes, block_write_bytes) = parse_size_pair(&st.block_io);
        Self {
            container_id: st.id.trim().chars().take(12).collect(),
            container_name: st.name.trim().trim_start_matches('/').to_string(),
            cpu_pct: parse_percent(&st.cpu_perc),
            cpu_total_ns: None,
            mem_used_bytes,
            mem_limit_bytes,
            mem_pct: parse_percent(&st.mem_perc),
            net_ingress_bytes,
            net_egress_bytes,
            block_read_bytes,
            block_write_bytes,
            pids: st.pids.trim().parse::<u32>().unwrap_or(0),
        }
    }
}

#[derive(Clone, Default)]
struct ContainerDiskInfo {
    container_name: String,
    writable_bytes: u64,
    virtual_bytes: u64,
    uptime: String,
}

fn is_hex_container_id(raw: &str) -> bool {
    raw.len() >= 12 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_stat_entry<'a>(
    key: &str,
    stats_map: &'a HashMap<String, ParsedContainerStats>,
) -> Option<&'a ParsedContainerStats> {
    stats_map.get(key).or_else(|| {
        // Only allow prefix fallback on >= 12-char hex container IDs so a
        // stopped `hb-app-prod-api` can never collide with `hb-app-prod-api-worker`.
        if is_hex_container_id(key) {
            let short = &key[..12];
            stats_map.get(short).or_else(|| {
                stats_map
                    .iter()
                    .find(|(k, _)| {
                        is_hex_container_id(k)
                            && (k.starts_with(short) || key.starts_with(k.as_str()))
                    })
                    .map(|(_, v)| v)
            })
        } else {
            None
        }
    })
}

/// Returns the primary container ref plus any active sibling replica container
/// names (`-r2-blue`..`-r8-blue` or `-r2-green`..`-r8-green`) sharing the same
/// blue/green deployment slot.
fn replica_container_refs(runtime_id: &str) -> Vec<String> {
    let rid = runtime_id.trim();
    if rid.is_empty() || rid.starts_with("builtin:") {
        return Vec::new();
    }
    let mut out = vec![rid.to_string()];
    if let Some((stem, color)) = rid
        .strip_suffix("-blue")
        .map(|s| (s, "blue"))
        .or_else(|| rid.strip_suffix("-green").map(|s| (s, "green")))
    {
        for idx in 2..=crate::domain::service::MAX_SERVICE_REPLICAS {
            out.push(format!("{stem}-r{idx}-{color}"));
        }
    }
    out
}

static HOST_TOTAL_RAM_BYTES: LazyLock<u64> = LazyLock::new(|| {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    0
});

fn host_total_ram_bytes() -> u64 {
    *HOST_TOTAL_RAM_BYTES
}

fn aggregate_replica_stats(
    runtime_id: &str,
    stats_map: &HashMap<String, ParsedContainerStats>,
) -> Option<(ParsedContainerStats, usize)> {
    let trimmed = runtime_id.trim();
    // Resolve a 12-char hex container ID to its canonical `-blue`/`-green`
    // container name so sibling replicas `-r2`..`-r8` are always aggregated.
    let canonical = resolve_stat_entry(trimmed, stats_map)
        .map(|s| s.container_name.as_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(trimmed);
    let refs = replica_container_refs(canonical);

    let mut acc = ParsedContainerStats::default();
    let mut seen_ids = std::collections::HashSet::new();
    let mut count = 0usize;
    let host_ram = host_total_ram_bytes();
    let mut sum_limits = 0u64;
    let mut max_limit = 0u64;

    for r in &refs {
        let found = resolve_stat_entry(r.as_str(), stats_map).or_else(|| {
            if r == canonical && canonical != trimmed {
                resolve_stat_entry(trimmed, stats_map)
            } else {
                None
            }
        });
        if let Some(st) = found {
            let dedup_key = if !st.container_id.is_empty() {
                st.container_id.clone()
            } else {
                st.container_name.clone()
            };
            if !dedup_key.is_empty() && !seen_ids.insert(dedup_key) {
                continue;
            }
            count += 1;
            if acc.container_id.is_empty() {
                acc.container_id = st.container_id.clone();
                acc.container_name = st.container_name.clone();
            }
            acc.cpu_pct += st.cpu_pct;
            acc.mem_used_bytes = acc.mem_used_bytes.saturating_add(st.mem_used_bytes);
            sum_limits = sum_limits.saturating_add(st.mem_limit_bytes);
            if st.mem_limit_bytes > max_limit {
                max_limit = st.mem_limit_bytes;
            }
            acc.net_ingress_bytes = acc.net_ingress_bytes.saturating_add(st.net_ingress_bytes);
            acc.net_egress_bytes = acc.net_egress_bytes.saturating_add(st.net_egress_bytes);
            acc.block_read_bytes = acc.block_read_bytes.saturating_add(st.block_read_bytes);
            acc.block_write_bytes = acc.block_write_bytes.saturating_add(st.block_write_bytes);
            acc.pids = acc.pids.saturating_add(st.pids);
        }
    }
    if count == 0 {
        return None;
    }
    // Sum explicit per-replica limits capped at host RAM so 4x 512 MiB replicas
    // display `1.6 GiB / 2.0 GiB (80%)` instead of `312.5%`.
    acc.mem_limit_bytes = if host_ram > 0 {
        sum_limits.min(host_ram)
    } else if count > 1 && max_limit > 0 {
        sum_limits
    } else {
        max_limit
    };
    if acc.mem_limit_bytes > 0 {
        acc.mem_pct = (acc.mem_used_bytes as f64 / acc.mem_limit_bytes as f64) * 100.0;
    }
    Some((acc, count))
}

fn aggregate_replica_disk(
    runtime_id: &str,
    disk_map: &HashMap<String, ContainerDiskInfo>,
) -> Option<ContainerDiskInfo> {
    let trimmed = runtime_id.trim();
    let canonical = disk_map
        .get(trimmed)
        .or_else(|| {
            if is_hex_container_id(trimmed) {
                disk_map.get(&trimmed[..12])
            } else {
                None
            }
        })
        .map(|d| d.container_name.as_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(trimmed);
    let refs = replica_container_refs(canonical);
    let mut acc = ContainerDiskInfo::default();
    let mut found_any = false;
    for r in &refs {
        let entry = disk_map.get(r.as_str()).or_else(|| {
            if r == canonical && canonical != trimmed {
                disk_map.get(trimmed)
            } else {
                None
            }
        });
        if let Some(d) = entry {
            found_any = true;
            acc.writable_bytes = acc.writable_bytes.saturating_add(d.writable_bytes);
            // Shared read-only image layers are stored once on disk across replicas.
            acc.virtual_bytes = acc.virtual_bytes.max(d.virtual_bytes);
            if acc.uptime.is_empty() && !d.uptime.is_empty() {
                acc.uptime = d.uptime.clone();
            }
        }
    }
    found_any.then_some(acc)
}

fn build_service_usage_row(
    svc: &Service,
    stats_map: &HashMap<String, ParsedContainerStats>,
    disk_map: &HashMap<String, ContainerDiskInfo>,
    telemetry_enabled: bool,
) -> ServiceUsageRow {
    let cname = svc.runtime_id.trim();
    let is_builtin_plugin = cname.starts_with("builtin:");
    let parsed = if is_builtin_plugin {
        None
    } else {
        aggregate_replica_stats(cname, stats_map).map(|(st, _)| st)
    };
    let disk = if is_builtin_plugin {
        None
    } else {
        aggregate_replica_disk(cname, disk_map)
    };
    let running = if is_builtin_plugin {
        svc.status == ServiceStatus::Running
    } else {
        parsed.is_some()
    };
    let st = parsed.unwrap_or_default();
    let disk_writable_bytes = disk.as_ref().map(|d| d.writable_bytes).unwrap_or(0);
    let disk_virtual_bytes = disk.as_ref().map(|d| d.virtual_bytes).unwrap_or(0);
    let uptime = if is_builtin_plugin {
        if running {
            "active (built-in)".to_string()
        } else {
            "stopped".to_string()
        }
    } else {
        disk.map(|d| d.uptime)
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "-".to_string())
    };

    let (cpu_chart, mem_chart, egress_chart) = record_and_charts_service(
        svc.id,
        SamplePoint {
            at: Instant::now(),
            wall_at: Utc::now(),
            cpu_pct: st.cpu_pct,
            mem_bytes: st.mem_used_bytes,
            net_egress_bytes: st.net_egress_bytes,
        },
    );
    let traffic = read_service_traffic(svc.id);

    ServiceUsageRow {
        service_id: svc.id,
        name: svc.name.clone(),
        slug: svc.slug.to_string(),
        status: svc.status,
        running,
        is_builtin_plugin,
        telemetry_enabled,
        cpu_pct: st.cpu_pct,
        mem_used_bytes: st.mem_used_bytes,
        mem_limit_bytes: st.mem_limit_bytes,
        mem_pct: st.mem_pct,
        disk_writable_bytes,
        disk_virtual_bytes,
        net_ingress_bytes: st.net_ingress_bytes,
        net_egress_bytes: st.net_egress_bytes,
        block_read_bytes: st.block_read_bytes,
        block_write_bytes: st.block_write_bytes,
        pids: st.pids,
        uptime,
        latency_ms: traffic.avg_latency_ms,
        p95_latency_ms: traffic.p95_latency_ms,
        requests_per_min: traffic.requests_per_min,
        total_requests: traffic.total_requests,
        errors_4xx: traffic.errors_4xx,
        errors_5xx: traffic.errors_5xx,
        cpu_sparkline: cpu_chart.line_points.clone(),
        mem_sparkline: mem_chart.line_points.clone(),
        egress_sparkline: egress_chart.line_points.clone(),
        latency_sparkline: traffic.latency_sparkline,
        cpu_chart,
        mem_chart,
        egress_chart,
        latency_chart: traffic.latency_chart,
    }
}

/// Collects live CPU, RAM, Disk, Network Ingress/Egress, Block I/O, and
/// real user HTTP traffic/latency telemetry (when the `telemetry` plugin is
/// installed) across all services in a project environment.
pub async fn collect_project_usage(
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    services: &[Service],
    telemetry_service_id: Option<PrimaryKey>,
    attached_service_ids: &std::collections::HashSet<PrimaryKey>,
) -> ProjectUsageSnapshot {
    let has_telemetry_plugin = telemetry_service_id.is_some();
    let telemetry_attached_count = attached_service_ids.len();
    let telemetry_enabled = has_telemetry_plugin && telemetry_attached_count > 0;
    let container_refs: Vec<String> = services
        .iter()
        .filter(|s| {
            let rid = s.runtime_id.trim();
            !s.build_only
                && !crate::infra::docker::is_sentinel_runtime_id(rid)
                && crate::infra::docker::validate_runtime_id(rid).is_ok()
        })
        .map(|s| s.runtime_id.trim().to_string())
        .collect();

    let (stats_res, disk_map, host_disk) = tokio::join!(
        fetch_docker_stats(&container_refs),
        fetch_container_disk_and_uptime(&container_refs),
        fetch_host_disk_stats(),
    );

    let (docker_available, stats_map) = match stats_res {
        Ok(map) => (true, map),
        Err(_) => (false, std::sync::Arc::new(HashMap::new())),
    };

    let mut rows = Vec::with_capacity(services.len());
    let mut running_count = 0usize;
    let mut total_cpu_pct = 0.0f64;
    let mut total_mem_bytes = 0u64;
    let mut explicit_mem_limit_sum = 0u64;
    let mut max_mem_limit_bytes = 0u64;
    let mut total_disk_writable_bytes = 0u64;
    let mut total_disk_virtual_bytes = 0u64;
    let mut total_net_ingress_bytes = 0u64;
    let mut total_net_egress_bytes = 0u64;

    for svc in services {
        let row = build_service_usage_row(
            svc,
            stats_map.as_ref(),
            disk_map.as_ref(),
            attached_service_ids.contains(&svc.id),
        );
        if row.running {
            running_count += 1;
        }
        total_cpu_pct += row.cpu_pct;
        total_mem_bytes = total_mem_bytes.saturating_add(row.mem_used_bytes);
        if svc.memory_limit_mb.is_some() {
            explicit_mem_limit_sum = explicit_mem_limit_sum.saturating_add(row.mem_limit_bytes);
        }
        if row.mem_limit_bytes > max_mem_limit_bytes {
            max_mem_limit_bytes = row.mem_limit_bytes;
        }
        total_disk_writable_bytes =
            total_disk_writable_bytes.saturating_add(row.disk_writable_bytes);
        total_disk_virtual_bytes = total_disk_virtual_bytes.saturating_add(row.disk_virtual_bytes);
        total_net_ingress_bytes = total_net_ingress_bytes.saturating_add(row.net_ingress_bytes);
        total_net_egress_bytes = total_net_egress_bytes.saturating_add(row.net_egress_bytes);
        rows.push(row);
    }
    let host_ram = host_total_ram_bytes();
    let mem_limit_bytes = if explicit_mem_limit_sum > 0 {
        if host_ram > 0 {
            explicit_mem_limit_sum.min(host_ram)
        } else {
            explicit_mem_limit_sum
        }
    } else if host_ram > 0 {
        max_mem_limit_bytes.max(host_ram)
    } else {
        max_mem_limit_bytes
    };

    let mem_pct = if mem_limit_bytes > 0 {
        (total_mem_bytes as f64 / mem_limit_bytes as f64) * 100.0
    } else {
        0.0
    };

    let (cpu_chart, mem_chart, egress_chart) = record_and_charts_project(
        (project_id, environment_id),
        SamplePoint {
            at: Instant::now(),
            wall_at: Utc::now(),
            cpu_pct: total_cpu_pct,
            mem_bytes: total_mem_bytes,
            net_egress_bytes: total_net_egress_bytes,
        },
    );
    let project_traffic = read_project_traffic(project_id, environment_id);

    ProjectUsageSnapshot {
        sampled_at: Utc::now(),
        has_telemetry_plugin,
        telemetry_service_id,
        telemetry_attached_count,
        telemetry_enabled,
        running_count,
        total_services: services.len(),
        total_cpu_pct,
        total_mem_bytes,
        mem_limit_bytes,
        mem_pct,
        total_disk_writable_bytes,
        total_disk_virtual_bytes,
        total_net_ingress_bytes,
        total_net_egress_bytes,
        avg_latency_ms: project_traffic.avg_latency_ms,
        p95_latency_ms: project_traffic.p95_latency_ms,
        requests_per_min: project_traffic.requests_per_min,
        total_requests: project_traffic.total_requests,
        errors_4xx: project_traffic.errors_4xx,
        errors_5xx: project_traffic.errors_5xx,
        host_disk,
        cpu_sparkline: cpu_chart.line_points.clone(),
        mem_sparkline: mem_chart.line_points.clone(),
        egress_sparkline: egress_chart.line_points.clone(),
        latency_sparkline: project_traffic.latency_sparkline,
        cpu_chart,
        mem_chart,
        egress_chart,
        latency_chart: project_traffic.latency_chart,
        services: rows,
        docker_available,
    }
}

/// Compact live usage snapshot rendered on each `/projects` card.
#[derive(Debug, Clone, Default)]
pub struct ProjectCardUsage {
    pub running_count: usize,
    pub total_services: usize,
    pub cpu_pct: f64,
    pub mem_used_bytes: u64,
    pub mem_limit_bytes: u64,
    pub mem_pct: f64,
    pub net_egress_bytes: u64,
    pub requests_per_min: u64,
    pub total_requests: u64,
    pub avg_latency_ms: Option<u64>,
    pub errors_5xx: u64,
    pub sampled: bool,
}

impl ProjectCardUsage {
    pub fn cpu_display(&self) -> String {
        format!("{:.1}%", self.cpu_pct)
    }

    pub fn mem_used_human(&self) -> String {
        format_bytes(self.mem_used_bytes)
    }

    pub fn mem_bar_width(&self) -> u32 {
        (self.mem_pct.clamp(0.0, 100.0).round() as u32).min(100)
    }

    pub fn net_egress_human(&self) -> String {
        format_bytes(self.net_egress_bytes)
    }

    pub fn latency_display(&self) -> String {
        match self.avg_latency_ms {
            Some(0) => "<1 ms".to_string(),
            Some(ms) => format!("{ms} ms"),
            None => "-".to_string(),
        }
    }
}

/// Collects compact live usage snapshots for all visible projects in ONE batched
/// `docker stats --no-stream` call + zero-cost in-memory HTTP telemetry reads.
pub async fn collect_project_card_usages(
    summaries: &[ServiceRuntimeSummary],
) -> HashMap<PrimaryKey, ProjectCardUsage> {
    let mut by_project: HashMap<PrimaryKey, Vec<&ServiceRuntimeSummary>> = HashMap::new();
    let mut container_refs: Vec<String> = Vec::new();
    for s in summaries {
        by_project.entry(s.project_id).or_default().push(s);
        let rt = s.runtime_id.trim();
        if !rt.is_empty() && !rt.starts_with("builtin:") {
            container_refs.push(rt.to_string());
        }
    }
    container_refs.sort();
    container_refs.dedup();

    let stats_map = if container_refs.is_empty() {
        Ok(std::sync::Arc::new(HashMap::new()))
    } else {
        tokio::time::timeout(Duration::from_secs(3), fetch_docker_stats(&container_refs))
            .await
            .unwrap_or(Err(()))
    };

    let (docker_ok, stats) = match stats_map {
        Ok(m) => (true, m),
        Err(()) => (false, std::sync::Arc::new(HashMap::new())),
    };

    let local_docker = crate::infra::capabilities::current().local_docker_workloads_enabled();
    let host_ram = host_total_ram_bytes();
    let mut out = HashMap::with_capacity(by_project.len());
    for (project_id, svcs) in by_project {
        let mut usage = ProjectCardUsage {
            total_services: svcs.len(),
            sampled: docker_ok,
            ..Default::default()
        };
        let mut latency_sum = 0u64;
        let mut latency_count = 0u64;
        let mut sum_limits = 0u64;
        let mut max_limit = 0u64;

        for s in svcs {
            let rt = s.runtime_id.trim();
            let is_builtin = rt.starts_with("builtin:");
            let parsed = if local_docker && !rt.is_empty() && !is_builtin {
                aggregate_replica_stats(rt, stats.as_ref()).map(|(st, _)| st)
            } else {
                None
            };

            let running = if is_builtin || !local_docker {
                s.status == ServiceStatus::Running
            } else {
                parsed.is_some()
            };
            if running {
                usage.running_count += 1;
            }
            if let Some(st) = parsed {
                usage.cpu_pct += st.cpu_pct;
                usage.mem_used_bytes = usage.mem_used_bytes.saturating_add(st.mem_used_bytes);
                if st.mem_limit_bytes > 0 {
                    sum_limits = sum_limits.saturating_add(st.mem_limit_bytes);
                    max_limit = max_limit.max(st.mem_limit_bytes);
                }
                usage.net_egress_bytes = usage.net_egress_bytes.saturating_add(st.net_egress_bytes);
            }

            let t = read_service_traffic_light(s.id);
            usage.requests_per_min = usage.requests_per_min.saturating_add(t.requests_per_min);
            usage.total_requests = usage.total_requests.saturating_add(t.total_requests);
            usage.errors_5xx = usage.errors_5xx.saturating_add(t.errors_5xx);
            if let Some(ms) = t.avg_latency_ms {
                let weight = t.recent_requests.max(1);
                latency_sum = latency_sum.saturating_add(ms.saturating_mul(weight));
                latency_count = latency_count.saturating_add(weight);
            }
        }

        usage.mem_limit_bytes = if host_ram > 0 && sum_limits > host_ram {
            host_ram
        } else if sum_limits > 0 {
            sum_limits
        } else {
            max_limit
        };
        if usage.mem_limit_bytes > 0 {
            usage.mem_pct = (usage.mem_used_bytes as f64 / usage.mem_limit_bytes as f64) * 100.0;
        }
        usage.avg_latency_ms = latency_sum.checked_div(latency_count);
        out.insert(project_id, usage);
    }

    out
}

/// Collects live metrics for a single service (used by the Service Inspector
/// `Usage` tab) without polluting project-wide `PROJECT_HISTORY`.
pub async fn collect_service_usage(
    service: &Service,
    _telemetry_service_id: Option<PrimaryKey>,
    is_attached: bool,
) -> (ServiceUsageRow, Option<HostDiskStats>) {
    let rid = service.runtime_id.trim();
    let container_refs: Vec<String> = if !service.build_only
        && !crate::infra::docker::is_sentinel_runtime_id(rid)
        && crate::infra::docker::validate_runtime_id(rid).is_ok()
    {
        vec![rid.to_string()]
    } else {
        Vec::new()
    };

    let (stats_res, disk_map, host_disk) = tokio::join!(
        fetch_docker_stats(&container_refs),
        fetch_container_disk_and_uptime(&container_refs),
        fetch_host_disk_stats(),
    );
    let stats_map = stats_res.unwrap_or_else(|_| std::sync::Arc::new(HashMap::new()));
    let row = build_service_usage_row(service, stats_map.as_ref(), disk_map.as_ref(), is_attached);
    (row, host_disk)
}

struct CachedDockerStats {
    fetched_at: Instant,
    ok: bool,
    map: std::sync::Arc<HashMap<String, ParsedContainerStats>>,
}

struct CachedContainerDisks {
    fetched_at: Instant,
    map: std::sync::Arc<HashMap<String, ContainerDiskInfo>>,
}

static LOCAL_STATS_CACHE: LazyLock<tokio::sync::RwLock<Option<CachedDockerStats>>> =
    LazyLock::new(|| tokio::sync::RwLock::new(None));
static LOCAL_STATS_FETCH_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));
static LOCAL_STATS_BG_REFRESH: AtomicBool = AtomicBool::new(false);

static LOCAL_DISK_PS_CACHE: LazyLock<tokio::sync::Mutex<Option<CachedContainerDisks>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

/// Spawns a non-blocking warm-up of local Docker stats & disk caches at server
/// startup so the very first `/projects` and `/node` requests return immediately.
pub fn warm_caches() {
    tokio::spawn(async {
        let _ = tokio::join!(refresh_local_docker_stats(), fetch_host_disk_stats());
    });
}

/// Returns replica-aggregated `(cpu_pct, mem_pct)` for each requested
/// `runtime_id` from the shared 10s local Docker stats cache (reused by `alerts.rs`).
pub async fn cached_local_replica_cpu_mem(
    runtime_ids: &[String],
) -> Option<HashMap<String, (f64, f64)>> {
    let stats = fetch_local_docker_stats_cached(true).await.ok()?;
    let mut out = HashMap::with_capacity(runtime_ids.len());
    for rid in runtime_ids {
        if let Some((st, _)) = aggregate_replica_stats(rid, stats.as_ref()) {
            out.insert(rid.clone(), (st.cpu_pct, st.mem_pct));
        }
    }
    Some(out)
}

/// Individual Docker container snapshot keyed by exact container ID so
/// `usage_meter` and Fleet agents compute monotonic per-container CPU & network
/// deltas without scale-down phantom egress spikes or replica double-counting.
#[derive(Debug, Clone, Default)]
pub struct PerContainerMeterSample {
    pub container_id: String,
    pub container_name: String,
    pub cpu_pct: f64,
    pub cpu_total_ns: Option<u64>,
    pub mem_used_bytes: u64,
    pub mem_pct: f64,
    pub disk_writable_bytes: u64,
    pub net_ingress_bytes: u64,
    pub net_egress_bytes: u64,
}

/// Samples per-container live metrics (resolving all sibling replicas `1..8`
/// for each `runtime_id`) using exact Docker Engine Unix socket stats when
/// available, with automatic fallback to `docker stats --no-stream`.
pub async fn sample_containers_for_metering(
    runtime_ids: &[String],
) -> Option<HashMap<String, Vec<PerContainerMeterSample>>> {
    if runtime_ids.is_empty() {
        return Some(HashMap::new());
    }
    let (stats_res, disk_map) = tokio::join!(
        fetch_local_docker_stats_cached(false),
        fetch_container_disk_and_uptime(runtime_ids),
    );
    let stats = stats_res.ok()?;
    let mut out: HashMap<String, Vec<PerContainerMeterSample>> =
        HashMap::with_capacity(runtime_ids.len());

    for rid in runtime_ids {
        let trimmed = rid.trim();
        let canonical = resolve_stat_entry(trimmed, stats.as_ref())
            .map(|s| s.container_name.as_str())
            .filter(|n| !n.is_empty())
            .unwrap_or(trimmed);
        let refs = replica_container_refs(canonical);
        let mut seen = std::collections::HashSet::new();
        let mut containers = Vec::new();
        for r in &refs {
            let found = resolve_stat_entry(r.as_str(), stats.as_ref()).or_else(|| {
                if r == canonical && canonical != trimmed {
                    resolve_stat_entry(trimmed, stats.as_ref())
                } else {
                    None
                }
            });
            let Some(st) = found else {
                continue;
            };
            let cid = if !st.container_id.is_empty() {
                st.container_id.clone()
            } else {
                st.container_name.clone()
            };
            if cid.is_empty() || !seen.insert(cid.clone()) {
                continue;
            }
            let disk_writable = disk_map
                .get(st.container_name.as_str())
                .or_else(|| disk_map.get(cid.as_str()))
                .map(|d| d.writable_bytes)
                .unwrap_or(0);
            containers.push(PerContainerMeterSample {
                container_id: cid,
                container_name: st.container_name.clone(),
                cpu_pct: st.cpu_pct,
                cpu_total_ns: st.cpu_total_ns,
                mem_used_bytes: st.mem_used_bytes,
                mem_pct: st.mem_pct,
                disk_writable_bytes: disk_writable,
                net_ingress_bytes: st.net_ingress_bytes,
                net_egress_bytes: st.net_egress_bytes,
            });
        }
        if !containers.is_empty() {
            out.insert(rid.clone(), containers);
        }
    }
    Some(out)
}

async fn refresh_local_docker_stats()
-> std::result::Result<std::sync::Arc<HashMap<String, ParsedContainerStats>>, ()> {
    let _guard = LOCAL_STATS_FETCH_LOCK.lock().await;
    // Double-check if another caller refreshed while we waited for the lock.
    if let Some(cached) = LOCAL_STATS_CACHE.read().await.as_ref()
        && cached.fetched_at.elapsed() < LOCAL_STATS_FRESH_TTL
        && cached.ok
    {
        return Ok(std::sync::Arc::clone(&cached.map));
    }

    match run_docker_stats_cmd().await {
        Ok(m) => {
            let map = std::sync::Arc::new(m);
            *LOCAL_STATS_CACHE.write().await = Some(CachedDockerStats {
                fetched_at: Instant::now(),
                ok: true,
                map: std::sync::Arc::clone(&map),
            });
            Ok(map)
        }
        // Never poison the cache with transient CLI timeouts; preserve any
        // previous healthy snapshot and let the next tick retry immediately.
        Err(()) => Err(()),
    }
}

async fn fetch_local_docker_stats_cached(
    stale_while_revalidate: bool,
) -> std::result::Result<std::sync::Arc<HashMap<String, ParsedContainerStats>>, ()> {
    {
        let guard = LOCAL_STATS_CACHE.read().await;
        if let Some(cached) = guard.as_ref() {
            let age = cached.fetched_at.elapsed();
            if age < LOCAL_STATS_FRESH_TTL {
                return if cached.ok {
                    Ok(std::sync::Arc::clone(&cached.map))
                } else {
                    Err(())
                };
            }
            if stale_while_revalidate && age < LOCAL_STATS_STALE_TTL {
                if LOCAL_STATS_BG_REFRESH
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    tokio::spawn(async {
                        let _ = refresh_local_docker_stats().await;
                        LOCAL_STATS_BG_REFRESH.store(false, Ordering::Release);
                    });
                }
                return if cached.ok {
                    Ok(std::sync::Arc::clone(&cached.map))
                } else {
                    Err(())
                };
            }
        }
    }
    refresh_local_docker_stats().await
}

async fn fetch_docker_stats(
    containers: &[String],
) -> std::result::Result<std::sync::Arc<HashMap<String, ParsedContainerStats>>, ()> {
    if containers.is_empty()
        || !crate::infra::capabilities::current().local_docker_workloads_enabled()
    {
        return Ok(std::sync::Arc::new(HashMap::new()));
    }
    fetch_local_docker_stats_cached(true).await
}

/// Attempts to read exact byte-level RAM, monotonic 1-byte network counters,
/// and monotonic nanosecond CPU time directly from `/var/run/docker.sock` for
/// each running container (eliminating 1s CPU spike aliasing and 3-digit
/// `docker stats` rounding loss). Falls back seamlessly when unavailable.
#[cfg(unix)]
async fn fetch_exact_docker_socket_stats(container_id: &str) -> Option<(u64, u64, u64, u64, u64)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        Duration::from_millis(800),
        tokio::net::UnixStream::connect("/var/run/docker.sock"),
    )
    .await
    .ok()?
    .ok()?;
    // HTTP/1.0 forbids chunked transfer-encoding (RFC 7230), preventing Go's
    // Docker Engine HTTP server from injecting chunk-size lines into large
    // stats JSON responses (>4 KiB).
    let req = format!(
        "GET /containers/{container_id}/stats?stream=false&one-shot=true HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_millis(800), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::with_capacity(8192);
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        stream.take(512 * 1024).read_to_end(&mut buf),
    )
    .await
    .ok()?
    .ok()?;
    let raw = String::from_utf8_lossy(&buf);
    let (headers, body) = raw.split_once("\r\n\r\n")?;
    let status_line = headers.lines().next()?;
    if !status_line.contains(" 200 ") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(body.trim()).ok()?;

    let cpu_total_ns = val.pointer("/cpu_stats/cpu_usage/total_usage")?.as_u64()?;
    let raw_mem = val
        .pointer("/memory_stats/usage")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_mem = val
        .pointer("/memory_stats/stats/inactive_file")
        .or_else(|| val.pointer("/memory_stats/stats/cache"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let mem_used = raw_mem.saturating_sub(cache_mem);
    let mem_limit = val
        .pointer("/memory_stats/limit")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    if let Some(nets) = val.get("networks").and_then(|n| n.as_object()) {
        for iface in nets.values() {
            rx_bytes = rx_bytes
                .saturating_add(iface.get("rx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
            tx_bytes = tx_bytes
                .saturating_add(iface.get("tx_bytes").and_then(|v| v.as_u64()).unwrap_or(0));
        }
    }
    Some((cpu_total_ns, mem_used, mem_limit, rx_bytes, tx_bytes))
}

async fn run_docker_stats_cmd() -> std::result::Result<HashMap<String, ParsedContainerStats>, ()> {
    let mut cmd = Command::new("docker");
    cmd.args(["stats", "--no-stream", "--format", "{{json .}}"])
        .kill_on_drop(true);
    let out = tokio::time::timeout(DOCKER_CMD_TIMEOUT, cmd.output())
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(());
    }
    let mut rows: Vec<(String, String, ParsedContainerStats)> = Vec::new();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(raw) = serde_json::from_str::<RawDockerStats>(trimmed) {
            let parsed = ParsedContainerStats::from(&raw);
            let name_key = raw.name.trim_start_matches('/').to_string();
            let id_key: String = raw.id.trim().chars().take(12).collect();
            rows.push((id_key, name_key, parsed));
        }
    }

    // Enrich `hb-*` containers with bounded concurrency using exact Docker Engine
    // Unix-socket counters (`one-shot=true` returns in <15ms!) for billing-grade accuracy.
    #[cfg(unix)]
    if std::path::Path::new("/var/run/docker.sock").exists() {
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, (id_key, name_key, _)) in rows.iter().enumerate() {
            if name_key.starts_with("hb-") && !id_key.is_empty() {
                let cid = id_key.clone();
                let sem_permit = std::sync::Arc::clone(&sem);
                join_set.spawn(async move {
                    let _permit = sem_permit.acquire_owned().await.ok();
                    (idx, fetch_exact_docker_socket_stats(&cid).await)
                });
            }
        }
        while let Some(Ok((idx, Some((cpu_ns, mem_used, mem_limit, rx, tx))))) =
            join_set.join_next().await
        {
            if let Some((_, _, parsed)) = rows.get_mut(idx) {
                parsed.cpu_total_ns = Some(cpu_ns);
                if mem_used > 0 {
                    parsed.mem_used_bytes = mem_used;
                }
                if mem_limit > 0 {
                    parsed.mem_limit_bytes = mem_limit;
                    parsed.mem_pct = (parsed.mem_used_bytes as f64 / mem_limit as f64) * 100.0;
                }
                parsed.net_ingress_bytes = rx;
                parsed.net_egress_bytes = tx;
            }
        }
    }

    let mut map = HashMap::with_capacity(rows.len() * 2);
    for (id_key, name_key, parsed) in rows {
        if !id_key.is_empty() && id_key != name_key {
            map.insert(id_key, parsed.clone());
        }
        map.insert(name_key, parsed);
    }
    Ok(map)
}

async fn fetch_container_disk_and_uptime(
    containers: &[String],
) -> std::sync::Arc<HashMap<String, ContainerDiskInfo>> {
    if containers.is_empty()
        || !crate::infra::capabilities::current().local_docker_workloads_enabled()
    {
        return std::sync::Arc::new(HashMap::new());
    }

    // `docker ps -a --size` walks overlay2 container layers on disk; cache for
    // 60s on local Docker hosts to protect Raspberry Pi SD-card / eMMC I/O.
    let mut cache = LOCAL_DISK_PS_CACHE.lock().await;
    if let Some(cached) = cache.as_ref()
        && cached.fetched_at.elapsed() < LOCAL_DISK_PS_TTL
    {
        return std::sync::Arc::clone(&cached.map);
    }
    match run_container_disk_ps().await {
        Some(fresh_map) => {
            let fresh = std::sync::Arc::new(fresh_map);
            *cache = Some(CachedContainerDisks {
                fetched_at: Instant::now(),
                map: std::sync::Arc::clone(&fresh),
            });
            fresh
        }
        None => cache
            .as_ref()
            .map(|c| std::sync::Arc::clone(&c.map))
            .unwrap_or_else(|| std::sync::Arc::new(HashMap::new())),
    }
}

async fn run_container_disk_ps() -> Option<HashMap<String, ContainerDiskInfo>> {
    let mut cmd = Command::new("docker");
    cmd.args([
        "ps",
        "-a",
        "--size",
        "--format",
        "{{.ID}}\t{{.Names}}\t{{.Size}}\t{{.Status}}",
    ])
    .kill_on_drop(true);
    let out = tokio::time::timeout(DOCKER_CMD_TIMEOUT, cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split('\t');
        let Some(raw_id) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let short_id: String = raw_id.trim().chars().take(12).collect();
        let name = raw_name.trim().trim_start_matches('/');
        let size_str = parts.next().unwrap_or("");
        let uptime = parts.next().unwrap_or("").trim().to_string();
        let (writable_bytes, virtual_bytes) = parse_docker_ps_size(size_str);
        let info = ContainerDiskInfo {
            container_name: name.to_string(),
            writable_bytes,
            virtual_bytes,
            uptime,
        };
        if !short_id.is_empty() {
            map.insert(short_id, info.clone());
        }
        map.insert(name.to_string(), info);
    }
    Some(map)
}

async fn fetch_host_disk_stats() -> Option<HostDiskStats> {
    let (_host, total_bytes, used_bytes, avail_bytes, _pct) =
        crate::infra::node::cached_root_disk().await?;
    let used_pct = if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    Some(HostDiskStats {
        used_bytes,
        total_bytes,
        avail_bytes,
        used_pct,
    })
}

fn record_and_charts_project(
    key: (PrimaryKey, PrimaryKey),
    point: SamplePoint,
) -> (MetricChart, MetricChart, MetricChart) {
    let mut guard = PROJECT_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() > 256 {
        guard.retain(|_, buf| {
            buf.back().is_some_and(|s| {
                point.at.saturating_duration_since(s.at) <= Duration::from_secs(3600)
            })
        });
    }
    let buf = guard
        .entry(key)
        .or_insert_with(|| VecDeque::with_capacity(HISTORY_CAPACITY));
    if buf.len() == HISTORY_CAPACITY {
        buf.pop_front();
    }
    buf.push_back(point);
    build_resource_charts(buf)
}

fn record_and_charts_service(
    service_id: PrimaryKey,
    point: SamplePoint,
) -> (MetricChart, MetricChart, MetricChart) {
    let mut guard = SERVICE_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() > 512 {
        guard.retain(|_, buf| {
            buf.back().is_some_and(|s| {
                point.at.saturating_duration_since(s.at) <= Duration::from_secs(3600)
            })
        });
    }
    let buf = guard
        .entry(service_id)
        .or_insert_with(|| VecDeque::with_capacity(HISTORY_CAPACITY));
    if buf.len() == HISTORY_CAPACITY {
        buf.pop_front();
    }
    buf.push_back(point);
    build_resource_charts(buf)
}

fn format_window_span(buf: &VecDeque<SamplePoint>) -> String {
    if buf.len() <= 1 {
        return "live sample".to_string();
    }
    let secs = buf
        .back()
        .zip(buf.front())
        .map(|(b, f)| b.at.saturating_duration_since(f.at).as_secs())
        .unwrap_or(0);
    if secs >= 120 {
        format!("last {}m · {} pts", secs / 60, buf.len())
    } else if secs > 0 {
        format!("last {secs}s · {} pts", buf.len())
    } else {
        format!("{} pts", buf.len())
    }
}

fn format_cpu_value(v: f64) -> String {
    format!("{:.1}%", v.max(0.0))
}

fn format_mem_value(v: f64) -> String {
    format_bytes(v.max(0.0).round() as u64)
}

fn format_rate_value(v: f64) -> String {
    format!("{}/s", format_bytes(v.max(0.0).round() as u64))
}

fn format_ms_value(v: f64) -> String {
    let ms = v.max(0.0).round() as u64;
    if ms == 0 {
        "<1 ms".to_string()
    } else {
        format!("{ms} ms")
    }
}

fn build_resource_charts(buf: &VecDeque<SamplePoint>) -> (MetricChart, MetricChart, MetricChart) {
    let window = format_window_span(buf);
    let cpu: Vec<(f64, i64, String)> = buf
        .iter()
        .map(|s| (s.cpu_pct, s.wall_at.timestamp_millis(), String::new()))
        .collect();
    let mem: Vec<(f64, i64, String)> = buf
        .iter()
        .map(|s| {
            (
                s.mem_bytes as f64,
                s.wall_at.timestamp_millis(),
                String::new(),
            )
        })
        .collect();
    let mut egress_rates: Vec<(f64, i64, String)> = Vec::with_capacity(buf.len());
    let mut prev: Option<&SamplePoint> = None;
    for sample in buf {
        let rate = if let Some(p) = prev {
            let dt = sample
                .at
                .saturating_duration_since(p.at)
                .as_secs_f64()
                .max(0.1);
            let delta = sample.net_egress_bytes.saturating_sub(p.net_egress_bytes) as f64;
            delta / dt
        } else {
            0.0
        };
        egress_rates.push((
            rate,
            sample.wall_at.timestamp_millis(),
            format!("total {}", format_bytes(sample.net_egress_bytes)),
        ));
        prev = Some(sample);
    }
    (
        build_metric_chart(&cpu, format_cpu_value, window.clone()),
        build_metric_chart(&mem, format_mem_value, window.clone()),
        build_metric_chart(&egress_rates, format_rate_value, window),
    )
}

/// Builds a full-width interactive SVG chart (`viewBox="0 0 240 56"`) with
/// shaded area fill, min/avg/peak summary labels, and JSON hover coordinates.
pub fn build_metric_chart(
    samples: &[(f64, i64, String)],
    format_val: impl Fn(f64) -> String,
    window_label: String,
) -> MetricChart {
    if samples.is_empty() {
        return MetricChart::default();
    }

    const WIDTH: f64 = 240.0;
    const HEIGHT: f64 = 56.0;
    const PAD_TOP: f64 = 6.0;
    const PAD_BOTTOM: f64 = 4.0;
    let baseline_y = HEIGHT - PAD_BOTTOM;
    let usable_h = (baseline_y - PAD_TOP).max(1.0);

    let min = samples
        .iter()
        .map(|(v, _, _)| *v)
        .fold(f64::INFINITY, f64::min);
    let max = samples
        .iter()
        .map(|(v, _, _)| *v)
        .fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = samples.iter().map(|(v, _, _)| *v).sum();
    let avg = sum / samples.len() as f64;
    let latest = samples.last().map(|(v, _, _)| *v).unwrap_or(0.0);

    // Anchor Y-axis at 0 when non-negative so flat low usage doesn't look maxed out,
    // while still expanding cleanly when max > 0.
    let y_min = 0.0_f64.min(min);
    let y_max = if max <= y_min { y_min + 1.0 } else { max };
    let span = (y_max - y_min).max(0.0001);

    let mut line_coords: Vec<String> = Vec::with_capacity(samples.len());
    let mut json_pts: Vec<serde_json::Value> = Vec::with_capacity(samples.len());

    if samples.len() == 1 {
        let (v, ts, meta) = &samples[0];
        let norm = if max > 0.0 { 0.5 } else { 0.0 };
        let y = baseline_y - norm * usable_h;
        line_coords.push(format!("0.0,{y:.1}"));
        line_coords.push(format!("{WIDTH:.1},{y:.1}"));
        json_pts.push(serde_json::json!({
            "x": (WIDTH * 0.5 * 10.0).round() / 10.0,
            "y": (y * 10.0).round() / 10.0,
            "v": format_val(*v),
            "ts": ts,
            "m": meta,
        }));
    } else {
        let step_x = WIDTH / (samples.len() - 1) as f64;
        for (i, (v, ts, meta)) in samples.iter().enumerate() {
            let x = i as f64 * step_x;
            let norm = if (max - min).abs() < 0.0001 && max > 0.0 {
                0.5
            } else {
                ((*v - y_min) / span).clamp(0.0, 1.0)
            };
            let y = baseline_y - norm * usable_h;
            line_coords.push(format!("{x:.1},{y:.1}"));
            json_pts.push(serde_json::json!({
                "x": (x * 10.0).round() / 10.0,
                "y": (y * 10.0).round() / 10.0,
                "v": format_val(*v),
                "ts": ts,
                "m": meta,
            }));
        }
    }

    let line_points = line_coords.join(" ");
    let area_points = format!("0.0,{baseline_y:.1} {line_points} {WIDTH:.1},{baseline_y:.1}");
    let points_json = serde_json::to_string(&json_pts).unwrap_or_else(|_| "[]".to_string());

    MetricChart {
        line_points,
        area_points,
        points_json,
        min_label: format_val(min),
        avg_label: format_val(avg),
        max_label: format_val(max),
        latest_label: format_val(latest),
        window_label,
        sample_count: samples.len(),
    }
}

/// Converts a series of values into an SVG `<polyline points="...">` string
/// spanning `[0, width]` x `[2, height - 2]`.
pub fn sparkline_points(values: &[f64], width: f64, height: f64) -> String {
    if values.is_empty() {
        return String::new();
    }
    if values.len() == 1 {
        let y = if values[0] > 0.0 {
            (height * 0.5).round()
        } else {
            height - 2.0
        };
        return format!("0,{y:.1} {width:.1},{y:.1}");
    }
    let min = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = (max - min).max(0.0001);
    let pad = 2.0;
    let usable_h = (height - pad * 2.0).max(1.0);
    let step_x = width / (values.len() - 1) as f64;

    values
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let x = i as f64 * step_x;
            let norm = if (max - min).abs() < 0.0001 {
                if max > 0.0 { 0.5 } else { 0.0 }
            } else {
                (v - min) / span
            };
            let y = height - pad - norm * usable_h;
            format!("{x:.1},{y:.1}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_percent(raw: &str) -> f64 {
    raw.trim()
        .trim_end_matches('%')
        .trim()
        .parse::<f64>()
        .unwrap_or(0.0)
}

/// Parses Docker pairs like `"48.2MiB / 31.2GiB"` or `"1.24MB / 3.87kB"`.
pub fn parse_size_pair(raw: &str) -> (u64, u64) {
    let Some((left, right)) = raw.split_once('/') else {
        return (parse_human_bytes(raw), 0);
    };
    (parse_human_bytes(left), parse_human_bytes(right))
}

/// Parses `docker ps --size` strings like `"1.24MB (virtual 42.8MB)"` or `"0B (virtual 12.1MB)"`.
pub fn parse_docker_ps_size(raw: &str) -> (u64, u64) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (0, 0);
    }
    if let Some((left, rest)) = trimmed.split_once("(virtual") {
        let writable = parse_human_bytes(left);
        let virt = parse_human_bytes(rest.trim_end_matches(')'));
        (writable, virt)
    } else {
        let writable = parse_human_bytes(trimmed);
        (writable, writable)
    }
}

/// Parses human-readable SI/IEC byte sizes emitted by Docker CLI (`B`, `kB`, `KiB`, `MB`, `MiB`, `GB`, `GiB`, `TB`, `TiB`).
pub fn parse_human_bytes(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() || s == "--" || s == "N/A" {
        return 0;
    }
    let split_idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].trim().parse().unwrap_or(0.0);
    let unit = s[split_idx..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1024.0,
        "mb" => 1_000_000.0,
        "mib" => 1024.0 * 1024.0,
        "gb" => 1_000_000_000.0,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" => 1_000_000_000_000.0,
        "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    if num <= 0.0 || !num.is_finite() {
        0
    } else {
        (num * mult).round() as u64
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_human_byte_units() {
        assert_eq!(parse_human_bytes("0B"), 0);
        assert_eq!(parse_human_bytes("512B"), 512);
        assert_eq!(parse_human_bytes("1.5kB"), 1_500);
        assert_eq!(parse_human_bytes("1KiB"), 1024);
        assert_eq!(
            parse_human_bytes("48.5MiB"),
            (48.5 * 1024.0 * 1024.0) as u64
        );
        assert_eq!(parse_human_bytes("2GB"), 2_000_000_000);
        assert_eq!(parse_human_bytes("--"), 0);
    }

    #[test]
    fn parses_docker_stat_pairs_and_ps_sizes() {
        let (rx, tx) = parse_size_pair("1.24MB / 3.87kB");
        assert_eq!(rx, 1_240_000);
        assert_eq!(tx, 3_870);

        let (writable, virt) = parse_docker_ps_size("12.5MB (virtual 248MB)");
        assert_eq!(writable, 12_500_000);
        assert_eq!(virt, 248_000_000);
    }

    #[test]
    fn builds_valid_svg_sparklines() {
        assert_eq!(sparkline_points(&[], 120.0, 26.0), "");
        assert_eq!(sparkline_points(&[5.0], 120.0, 26.0), "0,13.0 120.0,13.0");
        assert_eq!(sparkline_points(&[0.0], 120.0, 26.0), "0,24.0 120.0,24.0");
        let pts = sparkline_points(&[0.0, 50.0, 100.0], 120.0, 26.0);
        assert_eq!(pts, "0.0,24.0 60.0,13.0 120.0,2.0");
    }

    #[test]
    fn summarizes_real_user_request_latency_and_errors() {
        let mut bucket = TrafficBucket::default();
        let now = Instant::now();
        for (status, ms) in [(200, 10), (200, 20), (404, 30), (500, 100)] {
            bucket.push(RequestSample {
                at: now,
                wall_at: Utc::now(),
                status,
                latency_ms: ms,
            });
        }
        let stats = bucket.summarize(now);
        assert_eq!(stats.total_requests, 4);
        assert_eq!(stats.requests_per_min, 4);
        assert_eq!(stats.avg_latency_ms, Some(40));
        assert_eq!(stats.p95_latency_ms, Some(100));
        assert_eq!(stats.errors_4xx, 1);
        assert_eq!(stats.errors_5xx, 1);
        assert!(!stats.latency_sparkline.is_empty());
        assert_eq!(stats.latency_chart.sample_count, 4);
        assert_eq!(stats.latency_chart.min_label, "10 ms");
        assert_eq!(stats.latency_chart.max_label, "100 ms");
        assert!(stats.latency_chart.points_json.contains("HTTP 500"));
    }

    #[test]
    fn sliding_minute_rpm_smooths_across_minute_boundaries_and_aggregates_replicas() {
        let mut bucket = TrafficBucket::default();
        let now = Instant::now();
        let wall_now = Utc::now();
        let cur_min = TrafficBucket::minute_key(wall_now);
        // Simulate 120 requests in the previous minute and 10 in the current minute.
        bucket.minute_counts.push_back((cur_min - 1, 120, 2, 1));
        bucket.minute_counts.push_back((cur_min, 10, 0, 0));
        bucket.total_lifetime = 130;

        let stats = bucket.summarize_light(now);
        assert_eq!(stats.recent_requests, 130);
        assert_eq!(stats.errors_4xx, 2);
        assert_eq!(stats.errors_5xx, 1);
        assert!(stats.requests_per_min >= 10 && stats.requests_per_min <= 130);

        // Multi-replica memory aggregation sums per-replica limits cleanly.
        let mut stats_map = HashMap::new();
        let r1 = ParsedContainerStats {
            container_id: "aaaaaaaaaaaa".to_string(),
            container_name: "hb-app-prod-web-blue".to_string(),
            cpu_pct: 12.5,
            mem_used_bytes: 128 * 1024 * 1024,
            mem_limit_bytes: 512 * 1024 * 1024,
            net_egress_bytes: 1_000,
            ..Default::default()
        };
        let r2 = ParsedContainerStats {
            container_id: "bbbbbbbbbbbb".to_string(),
            container_name: "hb-app-prod-web-r2-blue".to_string(),
            cpu_pct: 7.5,
            mem_used_bytes: 128 * 1024 * 1024,
            mem_limit_bytes: 512 * 1024 * 1024,
            net_egress_bytes: 2_000,
            ..Default::default()
        };
        stats_map.insert(r1.container_name.clone(), r1.clone());
        stats_map.insert(r1.container_id.clone(), r1);
        stats_map.insert(r2.container_name.clone(), r2);

        let (agg, count) = aggregate_replica_stats("aaaaaaaaaaaa", &stats_map).unwrap();
        assert_eq!(count, 2);
        assert!((agg.cpu_pct - 20.0).abs() < 0.01);
        assert_eq!(agg.mem_used_bytes, 256 * 1024 * 1024);
        assert_eq!(agg.mem_limit_bytes, 1024 * 1024 * 1024);
        assert!((agg.mem_pct - 25.0).abs() < 0.01);
        assert_eq!(agg.net_egress_bytes, 3_000);
    }
}
