//! Live resource monitoring & usage telemetry for every Homebody project and
//! service: CPU %, Memory / RAM, Disk Space (writable + virtual + host free),
//! Network Egress & Ingress, Block I/O, PIDs, Uptime, and live HTTP/TCP Latency
//! with rolling in-memory sparkline history.

use crate::domain::compute_provider::ComputeProvider;
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::ServiceStatus;
use crate::prelude::*;
use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::task::JoinSet;

const HISTORY_CAPACITY: usize = 48;
const DOCKER_CMD_TIMEOUT: Duration = Duration::from_secs(6);
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, Copy)]
struct SamplePoint {
    at: Instant,
    cpu_pct: f64,
    mem_bytes: u64,
    net_egress_bytes: u64,
    latency_ms: Option<u64>,
}

static PROJECT_HISTORY: LazyLock<Mutex<HashMap<(PrimaryKey, PrimaryKey), VecDeque<SamplePoint>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static SERVICE_HISTORY: LazyLock<Mutex<HashMap<PrimaryKey, VecDeque<SamplePoint>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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

    pub fn bar_width(&self) -> u32 {
        (self.used_pct.clamp(0.0, 100.0).round() as u32).min(100)
    }
}

#[derive(Debug, Clone)]
pub struct ServiceUsageRow {
    pub service_id: PrimaryKey,
    pub name: String,
    pub slug: String,
    pub status: ServiceStatus,
    pub running: bool,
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
    pub probe_kind: String,
    pub cpu_sparkline: String,
    pub mem_sparkline: String,
    pub egress_sparkline: String,
    pub latency_sparkline: String,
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
            "—".to_string()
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
            None => "—".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectUsageSnapshot {
    pub sampled_at: DateTime<Utc>,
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
    pub host_disk: Option<HostDiskStats>,
    pub cpu_sparkline: String,
    pub mem_sparkline: String,
    pub egress_sparkline: String,
    pub latency_sparkline: String,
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
            "—".to_string()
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
            None => "—".to_string(),
        }
    }
}

#[derive(Deserialize)]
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
struct ContainerDiskInfo {
    writable_bytes: u64,
    virtual_bytes: u64,
    uptime: String,
}

fn docker_cmd(provider: Option<&ComputeProvider>) -> Command {
    let mut cmd = Command::new("docker");
    if let Some(p) = provider {
        let endpoint = p.endpoint.trim();
        if !endpoint.is_empty()
            && endpoint != "unix:///var/run/docker.sock"
            && crate::infra::providers::docker::validate_docker_endpoint(endpoint).is_ok()
        {
            cmd.arg("-H").arg(endpoint);
        }
    }
    cmd
}

/// Collects live CPU, RAM, Disk, Network Ingress/Egress, Block I/O, and Latency
/// across all services in a project environment in a single batched pass.
pub async fn collect_project_usage(
    project_id: PrimaryKey,
    environment_id: PrimaryKey,
    provider: Option<&ComputeProvider>,
    services: &[Service],
) -> ProjectUsageSnapshot {
    let container_refs: Vec<String> = services
        .iter()
        .filter(|s| {
            let rid = s.runtime_id.trim();
            !rid.is_empty() && crate::infra::providers::docker::validate_runtime_id(rid).is_ok()
        })
        .map(|s| s.runtime_id.trim().to_string())
        .collect();

    let (stats_res, disk_map, ip_map, host_disk) = tokio::join!(
        fetch_docker_stats(provider, &container_refs),
        fetch_container_disk_and_uptime(provider, &container_refs),
        fetch_container_ips(provider, &container_refs),
        fetch_host_disk_stats(),
    );

    let (docker_available, stats_map) = match stats_res {
        Ok(map) => (true, map),
        Err(_) => (false, HashMap::new()),
    };

    // Probe live HTTP/TCP latency concurrently for every service that has an
    // active endpoint or running container IP.
    let mut probe_set: JoinSet<(PrimaryKey, Option<u64>, String)> = JoinSet::new();
    for svc in services {
        let sid = svc.id;
        let is_running =
            stats_map.contains_key(svc.runtime_id.trim()) || svc.status == ServiceStatus::Running;
        let local_url = svc.local_url.clone();
        let container_ip = ip_map.get(svc.runtime_id.trim()).cloned();
        let port = svc.internal_port;
        probe_set.spawn(async move {
            if !is_running {
                return (sid, None, "stopped".to_string());
            }
            let (ms, kind) = probe_service_latency(&local_url, container_ip.as_deref(), port).await;
            (sid, ms, kind)
        });
    }

    let mut latency_map: HashMap<PrimaryKey, (Option<u64>, String)> = HashMap::new();
    while let Some(Ok((sid, ms, kind))) = probe_set.join_next().await {
        latency_map.insert(sid, (ms, kind));
    }

    let mut rows = Vec::with_capacity(services.len());
    let mut running_count = 0usize;
    let mut total_cpu_pct = 0.0f64;
    let mut total_mem_bytes = 0u64;
    let mut mem_limit_bytes = 0u64;
    let mut total_disk_writable_bytes = 0u64;
    let mut total_disk_virtual_bytes = 0u64;
    let mut total_net_ingress_bytes = 0u64;
    let mut total_net_egress_bytes = 0u64;
    let mut latency_sum = 0u64;
    let mut latency_count = 0u64;

    for svc in services {
        let cname = svc.runtime_id.trim();
        let raw = stats_map.get(cname);
        let disk = disk_map.get(cname);
        let (latency_ms, probe_kind) = latency_map
            .get(&svc.id)
            .cloned()
            .unwrap_or((None, "—".to_string()));

        let running = raw.is_some();
        if running {
            running_count += 1;
        }

        let (
            cpu_pct,
            mem_used_bytes,
            svc_mem_limit,
            mem_pct,
            net_ingress_bytes,
            net_egress_bytes,
            block_read_bytes,
            block_write_bytes,
            pids,
        ) = if let Some(st) = raw {
            let cpu = parse_percent(&st.cpu_perc);
            let (mu, ml) = parse_size_pair(&st.mem_usage);
            let mp = parse_percent(&st.mem_perc);
            let (ni, ne) = parse_size_pair(&st.net_io);
            let (br, bw) = parse_size_pair(&st.block_io);
            let pids = st.pids.trim().parse::<u32>().unwrap_or(0);
            (cpu, mu, ml, mp, ni, ne, br, bw, pids)
        } else {
            (0.0, 0, 0, 0.0, 0, 0, 0, 0, 0)
        };

        let disk_writable_bytes = disk.map(|d| d.writable_bytes).unwrap_or(0);
        let disk_virtual_bytes = disk.map(|d| d.virtual_bytes).unwrap_or(0);
        let uptime = disk
            .map(|d| d.uptime.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "—".to_string());

        total_cpu_pct += cpu_pct;
        total_mem_bytes = total_mem_bytes.saturating_add(mem_used_bytes);
        if svc_mem_limit > mem_limit_bytes {
            mem_limit_bytes = svc_mem_limit;
        }
        total_disk_writable_bytes = total_disk_writable_bytes.saturating_add(disk_writable_bytes);
        total_disk_virtual_bytes = total_disk_virtual_bytes.saturating_add(disk_virtual_bytes);
        total_net_ingress_bytes = total_net_ingress_bytes.saturating_add(net_ingress_bytes);
        total_net_egress_bytes = total_net_egress_bytes.saturating_add(net_egress_bytes);
        if let Some(ms) = latency_ms {
            latency_sum = latency_sum.saturating_add(ms);
            latency_count += 1;
        }

        let (cpu_spark, mem_spark, egress_spark, lat_spark) = record_and_sparkline_service(
            svc.id,
            SamplePoint {
                at: Instant::now(),
                cpu_pct,
                mem_bytes: mem_used_bytes,
                net_egress_bytes,
                latency_ms,
            },
        );

        rows.push(ServiceUsageRow {
            service_id: svc.id,
            name: svc.name.clone(),
            slug: svc.slug.to_string(),
            status: svc.status,
            running,
            cpu_pct,
            mem_used_bytes,
            mem_limit_bytes: svc_mem_limit,
            mem_pct,
            disk_writable_bytes,
            disk_virtual_bytes,
            net_ingress_bytes,
            net_egress_bytes,
            block_read_bytes,
            block_write_bytes,
            pids,
            uptime,
            latency_ms,
            probe_kind,
            cpu_sparkline: cpu_spark,
            mem_sparkline: mem_spark,
            egress_sparkline: egress_spark,
            latency_sparkline: lat_spark,
        });
    }

    let mem_pct = if mem_limit_bytes > 0 {
        (total_mem_bytes as f64 / mem_limit_bytes as f64) * 100.0
    } else {
        0.0
    };
    let avg_latency_ms = latency_sum.checked_div(latency_count);

    let (cpu_sparkline, mem_sparkline, egress_sparkline, latency_sparkline) =
        record_and_sparkline_project(
            (project_id, environment_id),
            SamplePoint {
                at: Instant::now(),
                cpu_pct: total_cpu_pct,
                mem_bytes: total_mem_bytes,
                net_egress_bytes: total_net_egress_bytes,
                latency_ms: avg_latency_ms,
            },
        );

    ProjectUsageSnapshot {
        sampled_at: Utc::now(),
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
        avg_latency_ms,
        host_disk,
        cpu_sparkline,
        mem_sparkline,
        egress_sparkline,
        latency_sparkline,
        services: rows,
        docker_available,
    }
}

/// Collects live metrics for a single service (used by the Service Inspector
/// `Usage` tab).
pub async fn collect_service_usage(
    provider: Option<&ComputeProvider>,
    service: &Service,
) -> (ServiceUsageRow, Option<HostDiskStats>) {
    let snap = collect_project_usage(
        service.project_id,
        service.environment_id,
        provider,
        std::slice::from_ref(service),
    )
    .await;
    let row = snap.services.into_iter().next().unwrap_or(ServiceUsageRow {
        service_id: service.id,
        name: service.name.clone(),
        slug: service.slug.to_string(),
        status: service.status,
        running: false,
        cpu_pct: 0.0,
        mem_used_bytes: 0,
        mem_limit_bytes: 0,
        mem_pct: 0.0,
        disk_writable_bytes: 0,
        disk_virtual_bytes: 0,
        net_ingress_bytes: 0,
        net_egress_bytes: 0,
        block_read_bytes: 0,
        block_write_bytes: 0,
        pids: 0,
        uptime: "—".to_string(),
        latency_ms: None,
        probe_kind: "—".to_string(),
        cpu_sparkline: String::new(),
        mem_sparkline: String::new(),
        egress_sparkline: String::new(),
        latency_sparkline: String::new(),
    });
    (row, snap.host_disk)
}

async fn fetch_docker_stats(
    provider: Option<&ComputeProvider>,
    containers: &[String],
) -> std::result::Result<HashMap<String, RawDockerStats>, ()> {
    if containers.is_empty() {
        return Ok(HashMap::new());
    }
    let mut cmd = docker_cmd(provider);
    cmd.args(["stats", "--no-stream", "--format", "{{json .}}"]);
    for c in containers {
        cmd.arg(c);
    }
    let out = tokio::time::timeout(DOCKER_CMD_TIMEOUT, cmd.output())
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(());
    }
    let mut map = HashMap::new();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<RawDockerStats>(trimmed) {
            let name_key = parsed.name.trim_start_matches('/').to_string();
            let id_key: String = parsed.id.trim().chars().take(12).collect();
            if !id_key.is_empty() && id_key != name_key {
                map.insert(
                    id_key,
                    RawDockerStats {
                        id: parsed.id.clone(),
                        name: parsed.name.clone(),
                        cpu_perc: parsed.cpu_perc.clone(),
                        mem_usage: parsed.mem_usage.clone(),
                        mem_perc: parsed.mem_perc.clone(),
                        net_io: parsed.net_io.clone(),
                        block_io: parsed.block_io.clone(),
                        pids: parsed.pids.clone(),
                    },
                );
            }
            map.insert(name_key, parsed);
        }
    }
    Ok(map)
}

async fn fetch_container_disk_and_uptime(
    provider: Option<&ComputeProvider>,
    containers: &[String],
) -> HashMap<String, ContainerDiskInfo> {
    let mut map = HashMap::new();
    if containers.is_empty() {
        return map;
    }
    let mut cmd = docker_cmd(provider);
    cmd.args([
        "ps",
        "-a",
        "--size",
        "--format",
        "{{.ID}}\t{{.Names}}\t{{.Size}}\t{{.Status}}",
    ]);
    let Ok(Ok(out)) = tokio::time::timeout(DOCKER_CMD_TIMEOUT, cmd.output()).await else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let wanted: std::collections::HashSet<&str> = containers.iter().map(String::as_str).collect();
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
        if !wanted.contains(name) && !wanted.contains(short_id.as_str()) {
            continue;
        }
        let size_str = parts.next().unwrap_or("");
        let uptime = parts.next().unwrap_or("").trim().to_string();
        let (writable_bytes, virtual_bytes) = parse_docker_ps_size(size_str);
        let info = ContainerDiskInfo {
            writable_bytes,
            virtual_bytes,
            uptime,
        };
        if !short_id.is_empty() {
            map.insert(short_id, info.clone());
        }
        map.insert(name.to_string(), info);
    }
    map
}

async fn fetch_container_ips(
    provider: Option<&ComputeProvider>,
    containers: &[String],
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if containers.is_empty() {
        return map;
    }
    let mut cmd = docker_cmd(provider);
    cmd.args([
        "inspect",
        "--format",
        "{{.Id}}\t{{.Name}}\t{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
    ]);
    for c in containers {
        cmd.arg(c);
    }
    let Ok(Ok(out)) = tokio::time::timeout(DOCKER_CMD_TIMEOUT, cmd.output()).await else {
        return map;
    };
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.splitn(3, '\t');
        let Some(raw_id) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let Some(raw_ips) = parts.next() else {
            continue;
        };
        let short_id: String = raw_id.trim().chars().take(12).collect();
        let name = raw_name.trim().trim_start_matches('/');
        if let Some(ip) = raw_ips.split_whitespace().find(|s| !s.is_empty()) {
            if !short_id.is_empty() {
                map.insert(short_id, ip.to_string());
            }
            map.insert(name.to_string(), ip.to_string());
        }
    }
    map
}

async fn fetch_host_disk_stats() -> Option<HostDiskStats> {
    let out = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("df").args(["-k", "/"]).output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let data_line = text.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kb = cols[1].parse::<u64>().ok()?;
    let used_kb = cols[2].parse::<u64>().ok()?;
    let avail_kb = cols[3].parse::<u64>().ok()?;
    let total_bytes = total_kb.saturating_mul(1024);
    let used_bytes = used_kb.saturating_mul(1024);
    let avail_bytes = avail_kb.saturating_mul(1024);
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

async fn probe_service_latency(
    local_url: &str,
    container_ip: Option<&str>,
    internal_port: i32,
) -> (Option<u64>, String) {
    let url = local_url.trim();
    if url.starts_with("http://") || url.starts_with("https://") {
        if let Ok(client) = reqwest::Client::builder()
            .timeout(PROBE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
        {
            // Use HEAD instead of GET so polling latency never downloads response
            // bodies or artificially inflates the container's Net Egress counter.
            let started = Instant::now();
            if let Ok(resp) = client.head(url).send().await {
                let ms = started.elapsed().as_millis() as u64;
                return (Some(ms), format!("HTTP {}", resp.status().as_u16()));
            }
        }
    }

    if let Some(ip) = container_ip
        && internal_port > 0
    {
        let addr = format!("{ip}:{internal_port}");
        let started = Instant::now();
        if let Ok(Ok(_stream)) =
            tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(&addr)).await
        {
            let ms = started.elapsed().as_millis() as u64;
            return (Some(ms), format!("TCP :{internal_port}"));
        }
    }

    (None, "—".to_string())
}

fn record_and_sparkline_project(
    key: (PrimaryKey, PrimaryKey),
    point: SamplePoint,
) -> (String, String, String, String) {
    let mut guard = PROJECT_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    let buf = guard
        .entry(key)
        .or_insert_with(|| VecDeque::with_capacity(HISTORY_CAPACITY));
    if buf.len() == HISTORY_CAPACITY {
        buf.pop_front();
    }
    buf.push_back(point);
    build_sparklines(buf)
}

fn record_and_sparkline_service(
    service_id: PrimaryKey,
    point: SamplePoint,
) -> (String, String, String, String) {
    let mut guard = SERVICE_HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    let buf = guard
        .entry(service_id)
        .or_insert_with(|| VecDeque::with_capacity(HISTORY_CAPACITY));
    if buf.len() == HISTORY_CAPACITY {
        buf.pop_front();
    }
    buf.push_back(point);
    build_sparklines(buf)
}

fn build_sparklines(buf: &VecDeque<SamplePoint>) -> (String, String, String, String) {
    let cpu: Vec<f64> = buf.iter().map(|s| s.cpu_pct).collect();
    let mem: Vec<f64> = buf.iter().map(|s| s.mem_bytes as f64).collect();
    // Plot egress throughput rate (bytes/sec delta between samples) rather than
    // the cumulative container counter, so idle containers stay flat instead of
    // ramping upward.
    let mut egress_rates: Vec<f64> = Vec::with_capacity(buf.len());
    let mut prev: Option<&SamplePoint> = None;
    for sample in buf {
        if let Some(p) = prev {
            let dt = sample
                .at
                .saturating_duration_since(p.at)
                .as_secs_f64()
                .max(0.1);
            let delta = sample.net_egress_bytes.saturating_sub(p.net_egress_bytes) as f64;
            egress_rates.push(delta / dt);
        } else {
            egress_rates.push(0.0);
        }
        prev = Some(sample);
    }
    let lat: Vec<f64> = buf
        .iter()
        .filter_map(|s| s.latency_ms.map(|m| m as f64))
        .collect();
    (
        sparkline_points(&cpu, 120.0, 26.0),
        sparkline_points(&mem, 120.0, 26.0),
        sparkline_points(&egress_rates, 120.0, 26.0),
        sparkline_points(&lat, 120.0, 26.0),
    )
}

/// Converts a series of values into an SVG `<polyline points="...">` string
/// spanning `[0, width]` x `[2, height - 2]`.
pub fn sparkline_points(values: &[f64], width: f64, height: f64) -> String {
    if values.is_empty() {
        return String::new();
    }
    if values.len() == 1 {
        let mid_y = (height * 0.5).round();
        return format!("0,{mid_y:.1} {width:.1},{mid_y:.1}");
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
        let pts = sparkline_points(&[0.0, 50.0, 100.0], 120.0, 26.0);
        assert_eq!(pts, "0.0,24.0 60.0,13.0 120.0,2.0");
    }
}
