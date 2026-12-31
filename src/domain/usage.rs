//! Persistent hourly Usage Ledger for Homebody projects and services.
//!
//! Collects durable CPU, RAM, writable disk, network egress/ingress, and build
//! time rollups into Postgres (`usage_buckets`). Runs for free self-hosted
//! installations (giving users monthly per-project/per-service usage history)
//! and is designed to feed future cloud billing meters via `billed_at`.

use crate::prelude::*;
use chrono::{Datelike, TimeZone, Timelike};
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub struct UsageSample {
    pub owner_user_id: PrimaryKey,
    pub team_id: Option<PrimaryKey>,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub service_name: String,
    pub bucket_hour: DateTime<Utc>,
    /// `vCPU * 1000 * seconds` (1.0 vCPU for 1 hour = 3,600,000).
    pub vcpu_millis_seconds: i64,
    /// `MiB * seconds` (1 GiB for 1 hour = 3,686,400).
    pub memory_mib_seconds: i64,
    /// Writable container disk `MiB * seconds` (1 GiB for 1 hour = 3,686,400).
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub sample_count: i32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServiceUsagePeriodRow {
    pub service_id: Option<PrimaryKey>,
    pub service_name: String,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub sample_count: i64,
}

impl ServiceUsagePeriodRow {
    pub fn is_deleted(&self) -> bool {
        self.service_id.is_none()
    }

    pub fn vcpu_hours(&self) -> f64 {
        self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0
    }

    pub fn memory_gib_hours(&self) -> f64 {
        self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn disk_gib_hours(&self) -> f64 {
        self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(self.vcpu_hours(), "vCPU-hr")
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(self.memory_gib_hours(), "GiB-hr")
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(self.disk_gib_hours(), "GiB-hr")
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageSummary {
    pub period_label: String,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub sample_count: i64,
    pub services: Vec<ServiceUsagePeriodRow>,
}

impl UsageSummary {
    pub fn has_data(&self) -> bool {
        self.sample_count > 0 || self.build_seconds > 0 || self.egress_bytes > 0
    }

    pub fn vcpu_hours(&self) -> f64 {
        self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0
    }

    pub fn memory_gib_hours(&self) -> f64 {
        self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn disk_gib_hours(&self) -> f64 {
        self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(self.vcpu_hours(), "vCPU-hr")
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(self.memory_gib_hours(), "GiB-hr")
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(self.disk_gib_hours(), "GiB-hr")
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn ingress_human(&self) -> String {
        format_usage_bytes(self.ingress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }
}

pub fn truncate_to_hour(dt: DateTime<Utc>) -> DateTime<Utc> {
    dt.with_minute(0)
        .and_then(|d| d.with_second(0))
        .and_then(|d| d.with_nanosecond(0))
        .unwrap_or(dt)
}

/// Returns `(start_of_month_utc, now, "Month YYYY")` for the active UTC billing
/// month.
pub fn current_month_window(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>, String) {
    let start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .unwrap_or(now);
    let label = now.format("%B %Y").to_string();
    (start, now, label)
}

/// Resolves a query period (`"this-month"`, `"last-month"`, or `"30d"`) into
/// `(canonical_key, since_inclusive, until_inclusive, display_label)`.
pub fn usage_period_window(
    period: &str,
    now: DateTime<Utc>,
) -> (&'static str, DateTime<Utc>, DateTime<Utc>, String) {
    match period.trim() {
        "last-month" => {
            let (prev_year, prev_month) = if now.month() == 1 {
                (now.year() - 1, 12)
            } else {
                (now.year(), now.month() - 1)
            };
            let start = Utc
                .with_ymd_and_hms(prev_year, prev_month, 1, 0, 0, 0)
                .single()
                .unwrap_or(now);
            let this_month_start = Utc
                .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
                .single()
                .unwrap_or(now);
            let end = this_month_start - chrono::Duration::seconds(1);
            let label = start.format("%B %Y").to_string();
            ("last-month", start, end, label)
        }
        "30d" => {
            let start = truncate_to_hour(now - chrono::Duration::days(30));
            ("30d", start, now, "Last 30 days".to_string())
        }
        _ => {
            let (start, end, label) = current_month_window(now);
            ("this-month", start, end, label)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProjectUsagePeriodRow {
    pub project_id: PrimaryKey,
    pub project_name: String,
    pub project_slug: String,
    pub team_name: Option<String>,
    pub is_deleted: bool,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub sample_count: i64,
}

impl ProjectUsagePeriodRow {
    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(
            self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0,
            "vCPU-hr",
        )
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectUsageRowCost {
    pub row: ProjectUsagePeriodRow,
    pub cost: crate::domain::billing::UsageCostBreakdown,
    pub share_pct: u32,
    pub bar_width: u32,
    pub share_display: String,
}

impl ProjectUsageRowCost {
    pub fn has_cost(&self) -> bool {
        self.cost.total_microdollars > 0
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AccountUsageSummary {
    pub period_key: String,
    pub period_label: String,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub sample_count: i64,
    pub projects: Vec<ProjectUsagePeriodRow>,
}

impl AccountUsageSummary {
    pub fn has_data(&self) -> bool {
        self.sample_count > 0 || self.build_seconds > 0 || self.egress_bytes > 0
    }

    pub fn vcpu_hours(&self) -> f64 {
        self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0
    }

    pub fn memory_gib_hours(&self) -> f64 {
        self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn disk_gib_hours(&self) -> f64 {
        self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0)
    }

    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(self.vcpu_hours(), "vCPU-hr")
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(self.memory_gib_hours(), "GiB-hr")
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(self.disk_gib_hours(), "GiB-hr")
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn ingress_human(&self) -> String {
        format_usage_bytes(self.ingress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }

    /// Projects annotated with estimated cloud cost and relative share, sorted
    /// by highest dollar impact first so the most expensive (or highest-savings)
    /// projects appear at the top.
    pub fn projects_with_cost(
        &self,
        pricing: &crate::domain::billing::BillingPricingConfig,
    ) -> Vec<ProjectUsageRowCost> {
        let mut items: Vec<(
            ProjectUsagePeriodRow,
            crate::domain::billing::UsageCostBreakdown,
            f64,
        )> = self
            .projects
            .iter()
            .cloned()
            .map(|row| {
                let cost = pricing.estimate_cost(
                    row.vcpu_millis_seconds,
                    row.memory_mib_seconds,
                    row.disk_mib_seconds,
                    row.egress_bytes,
                    row.build_seconds,
                );
                let (wc, wm, wd, we, wb) = resource_weight_units(
                    row.vcpu_millis_seconds,
                    row.memory_mib_seconds,
                    row.disk_mib_seconds,
                    row.egress_bytes,
                    row.build_seconds,
                );
                (row, cost, wc + wm + wd + we + wb)
            })
            .collect();

        items.sort_by(|a, b| {
            b.1.total_microdollars
                .cmp(&a.1.total_microdollars)
                .then_with(|| b.0.vcpu_millis_seconds.cmp(&a.0.vcpu_millis_seconds))
                .then_with(|| b.0.memory_mib_seconds.cmp(&a.0.memory_mib_seconds))
                .then_with(|| b.0.build_seconds.cmp(&a.0.build_seconds))
                .then_with(|| a.0.project_name.cmp(&b.0.project_name))
        });

        let total_cost_micro: i128 = items
            .iter()
            .map(|(_, c, _)| i128::from(c.total_microdollars.max(0)))
            .sum();
        let total_weight: f64 = items.iter().map(|(_, _, w)| *w).sum();

        items
            .into_iter()
            .map(|(row, cost, w)| {
                let share = if total_cost_micro > 0 {
                    (cost.total_microdollars.max(0) as f64 / total_cost_micro as f64) * 100.0
                } else if total_weight > 0.0 {
                    (w / total_weight) * 100.0
                } else {
                    0.0
                };
                let share_pct = share.round().clamp(0.0, 100.0) as u32;
                let has_share = if total_cost_micro > 0 {
                    cost.total_microdollars > 0
                } else {
                    w > 0.0
                };
                let bar_width = if has_share { share_pct.max(2) } else { 0 };
                let share_display = if has_share && share < 1.0 {
                    "<1%".to_string()
                } else {
                    format!("{share_pct}%")
                };
                ProjectUsageRowCost {
                    row,
                    cost,
                    share_pct,
                    bar_width,
                    share_display,
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyUsageBar {
    pub date_label: String,
    pub hit_x: String,
    pub hit_width: String,
    pub bar_x: String,
    pub bar_width: String,
    pub compute_y: String,
    pub compute_h: String,
    pub memory_y: String,
    pub memory_h: String,
    pub has_compute: bool,
    pub has_memory: bool,
    pub compute_tooltip: String,
    pub memory_tooltip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceMixSegment {
    pub label: &'static str,
    pub value_display: String,
    pub cost_display: String,
    pub pct_display: String,
    pub color: &'static str,
    pub x: String,
    pub width: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProjectServiceBreakdownRow {
    pub environment_name: String,
    pub service_id: Option<PrimaryKey>,
    pub service_name: String,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub build_seconds: i64,
    pub cost: crate::domain::billing::UsageCostBreakdown,
    pub share_pct: u32,
    pub share_display: String,
    pub bar_width: u32,
}

impl ProjectServiceBreakdownRow {
    pub fn is_deleted(&self) -> bool {
        self.service_id.is_none()
    }

    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(
            self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0,
            "vCPU-hr",
        )
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ProjectUsageDetail {
    pub project_id: PrimaryKey,
    pub project_name: String,
    pub period_label: String,
    pub has_data: bool,
    pub vcpu_millis_seconds: i64,
    pub memory_mib_seconds: i64,
    pub disk_mib_seconds: i64,
    pub egress_bytes: i64,
    pub ingress_bytes: i64,
    pub build_seconds: i64,
    pub cost: crate::domain::billing::UsageCostBreakdown,
    pub build_is_free: bool,
    pub mix_by_cost: bool,
    pub first_day_label: String,
    pub last_day_label: String,
    pub peak_compute_label: String,
    pub peak_memory_label: String,
    pub daily_bars: Vec<DailyUsageBar>,
    pub mix_segments: Vec<ResourceMixSegment>,
    pub services: Vec<ProjectServiceBreakdownRow>,
}

impl ProjectUsageDetail {
    pub fn vcpu_hours_display(&self) -> String {
        format_resource_hours(
            self.vcpu_millis_seconds.max(0) as f64 / 3_600_000.0,
            "vCPU-hr",
        )
    }

    pub fn memory_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn disk_gib_hours_display(&self) -> String {
        format_resource_hours(
            self.disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0),
            "GiB-hr",
        )
    }

    pub fn egress_human(&self) -> String {
        format_usage_bytes(self.egress_bytes.max(0) as u64)
    }

    pub fn ingress_human(&self) -> String {
        format_usage_bytes(self.ingress_bytes.max(0) as u64)
    }

    pub fn build_minutes_display(&self) -> String {
        format_build_duration(self.build_seconds.max(0))
    }
}

/// Relative resource-unit weighting (approximates cloud compute/RAM/disk/egress/build
/// cost proportions so bars visibly show what drives usage on free self-hosted
/// instances and map directly onto real billing weights in Phase 3).
fn resource_weight_units(
    vcpu_millis_seconds: i64,
    memory_mib_seconds: i64,
    disk_mib_seconds: i64,
    egress_bytes: i64,
    build_seconds: i64,
) -> (f64, f64, f64, f64, f64) {
    let vcpu_hr = vcpu_millis_seconds.max(0) as f64 / 3_600_000.0;
    let mem_gib_hr = memory_mib_seconds.max(0) as f64 / (1024.0 * 3600.0);
    let disk_gib_hr = disk_mib_seconds.max(0) as f64 / (1024.0 * 3600.0);
    let egress_gib = egress_bytes.max(0) as f64 / (1024.0 * 1024.0 * 1024.0);
    let build_min = build_seconds.max(0) as f64 / 60.0;

    (
        vcpu_hr * 28.0,
        mem_gib_hr * 14.0,
        disk_gib_hr * 0.35,
        egress_gib * 50.0,
        build_min * 5.0,
    )
}

fn format_resource_hours(hours: f64, unit: &str) -> String {
    if hours <= 0.0 {
        format!("0 {unit}")
    } else if hours < 0.01 {
        format!("<0.01 {unit}")
    } else if hours < 10.0 {
        format!("{hours:.2} {unit}")
    } else if hours < 100.0 {
        format!("{hours:.1} {unit}")
    } else {
        format!("{:.0} {unit}", hours)
    }
}

fn format_build_duration(seconds: i64) -> String {
    if seconds <= 0 {
        return "0s".to_string();
    }
    if seconds < 60 {
        return format!("{seconds}s");
    }
    let mins = seconds / 60;
    let rem_s = seconds % 60;
    if mins >= 60 {
        let hrs = mins / 60;
        let rem_m = mins % 60;
        format!("{hrs}h {rem_m}m {rem_s}s")
    } else {
        format!("{mins}m {rem_s}s")
    }
}

fn format_usage_bytes(bytes: u64) -> String {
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
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub struct UsageBucket;

impl UsageBucket {
    /// Atomically upserts a batch of hourly usage deltas in a single query.
    /// Pre-aggregates any duplicate `(project_id, environment_id, service_id, bucket_hour)`
    /// keys in memory first so Postgres `ON CONFLICT DO UPDATE` never hits
    /// `SQLSTATE 21000` ("cannot affect row a second time").
    pub async fn record_samples(db: &PgPool, samples: &[UsageSample]) -> Result<()> {
        if samples.is_empty() {
            return Ok(());
        }

        let mut merged: std::collections::BTreeMap<
            (PrimaryKey, PrimaryKey, PrimaryKey, DateTime<Utc>),
            UsageSample,
        > = std::collections::BTreeMap::new();
        for s in samples {
            let hour = truncate_to_hour(s.bucket_hour);
            let key = (s.project_id, s.environment_id, s.service_id, hour);
            merged
                .entry(key)
                .and_modify(|e| {
                    e.owner_user_id = s.owner_user_id;
                    e.team_id = s.team_id;
                    if !s.service_name.is_empty() {
                        e.service_name = s.service_name.clone();
                    }
                    e.vcpu_millis_seconds = e
                        .vcpu_millis_seconds
                        .saturating_add(s.vcpu_millis_seconds.max(0));
                    e.memory_mib_seconds = e
                        .memory_mib_seconds
                        .saturating_add(s.memory_mib_seconds.max(0));
                    e.disk_mib_seconds =
                        e.disk_mib_seconds.saturating_add(s.disk_mib_seconds.max(0));
                    e.egress_bytes = e.egress_bytes.saturating_add(s.egress_bytes.max(0));
                    e.ingress_bytes = e.ingress_bytes.saturating_add(s.ingress_bytes.max(0));
                    e.build_seconds = e.build_seconds.saturating_add(s.build_seconds.max(0));
                    e.sample_count = e.sample_count.saturating_add(s.sample_count.max(0));
                })
                .or_insert_with(|| UsageSample {
                    bucket_hour: hour,
                    vcpu_millis_seconds: s.vcpu_millis_seconds.max(0),
                    memory_mib_seconds: s.memory_mib_seconds.max(0),
                    disk_mib_seconds: s.disk_mib_seconds.max(0),
                    egress_bytes: s.egress_bytes.max(0),
                    ingress_bytes: s.ingress_bytes.max(0),
                    build_seconds: s.build_seconds.max(0),
                    sample_count: s.sample_count.max(0),
                    ..s.clone()
                });
        }

        let deduped: Vec<UsageSample> = merged.into_values().collect();
        let mut owner_ids: Vec<PrimaryKey> = Vec::with_capacity(deduped.len());
        let mut team_ids: Vec<Option<PrimaryKey>> = Vec::with_capacity(deduped.len());
        let mut project_ids: Vec<PrimaryKey> = Vec::with_capacity(deduped.len());
        let mut env_ids: Vec<PrimaryKey> = Vec::with_capacity(deduped.len());
        let mut service_ids: Vec<PrimaryKey> = Vec::with_capacity(deduped.len());
        let mut service_names = Vec::with_capacity(deduped.len());
        let mut bucket_hours = Vec::with_capacity(deduped.len());
        let mut vcpus = Vec::with_capacity(deduped.len());
        let mut mems = Vec::with_capacity(deduped.len());
        let mut disks = Vec::with_capacity(deduped.len());
        let mut egress = Vec::with_capacity(deduped.len());
        let mut ingress = Vec::with_capacity(deduped.len());
        let mut builds = Vec::with_capacity(deduped.len());
        let mut counts = Vec::with_capacity(deduped.len());

        for s in &deduped {
            owner_ids.push(s.owner_user_id);
            team_ids.push(s.team_id);
            project_ids.push(s.project_id);
            env_ids.push(s.environment_id);
            service_ids.push(s.service_id);
            service_names.push(s.service_name.clone());
            bucket_hours.push(s.bucket_hour);
            vcpus.push(s.vcpu_millis_seconds);
            mems.push(s.memory_mib_seconds);
            disks.push(s.disk_mib_seconds);
            egress.push(s.egress_bytes);
            ingress.push(s.ingress_bytes);
            builds.push(s.build_seconds);
            counts.push(s.sample_count);
        }

        sqlx::query(
            r#"
            INSERT INTO usage_buckets (
                owner_user_id, team_id, project_id, environment_id,
                service_id, project_name, environment_name, service_name,
                bucket_hour,
                vcpu_millis_seconds, memory_mib_seconds, disk_mib_seconds,
                egress_bytes, ingress_bytes, build_seconds, sample_count,
                updated_at
            )
            SELECT p.user_id,
                   p.team_id,
                   p.id,
                   e.id,
                   s.id,
                   p.name,
                   e.name,
                   COALESCE(NULLIF(s.name, ''), t.service_name),
                   t.bucket_hour,
                   t.vcpu_millis_seconds,
                   t.memory_mib_seconds,
                   t.disk_mib_seconds,
                   t.egress_bytes,
                   t.ingress_bytes,
                   t.build_seconds,
                   t.sample_count,
                   NOW()
              FROM UNNEST(
                $1::INTEGER[],
                $2::INTEGER[],
                $3::INTEGER[],
                $4::INTEGER[],
                $5::INTEGER[],
                $6::TEXT[],
                $7::TIMESTAMPTZ[],
                $8::BIGINT[],
                $9::BIGINT[],
                $10::BIGINT[],
                $11::BIGINT[],
                $12::BIGINT[],
                $13::BIGINT[],
                $14::INTEGER[]
              ) AS t(
                owner_user_id, team_id, project_id, environment_id,
                service_id, service_name, bucket_hour,
                vcpu_millis_seconds, memory_mib_seconds, disk_mib_seconds,
                egress_bytes, ingress_bytes, build_seconds, sample_count
              )
              JOIN projects p ON p.id = t.project_id
              JOIN environments e ON e.id = t.environment_id AND e.project_id = p.id
              JOIN services s ON s.id = t.service_id AND s.environment_id = e.id
            ON CONFLICT (project_id, environment_id, service_id, bucket_hour)
            DO UPDATE SET
                owner_user_id = EXCLUDED.owner_user_id,
                team_id = EXCLUDED.team_id,
                project_name = EXCLUDED.project_name,
                environment_name = EXCLUDED.environment_name,
                service_name = EXCLUDED.service_name,
                vcpu_millis_seconds = usage_buckets.vcpu_millis_seconds + EXCLUDED.vcpu_millis_seconds,
                memory_mib_seconds = usage_buckets.memory_mib_seconds + EXCLUDED.memory_mib_seconds,
                disk_mib_seconds = usage_buckets.disk_mib_seconds + EXCLUDED.disk_mib_seconds,
                egress_bytes = usage_buckets.egress_bytes + EXCLUDED.egress_bytes,
                ingress_bytes = usage_buckets.ingress_bytes + EXCLUDED.ingress_bytes,
                build_seconds = usage_buckets.build_seconds + EXCLUDED.build_seconds,
                sample_count = usage_buckets.sample_count + EXCLUDED.sample_count,
                updated_at = NOW()
            "#,
        )
        .bind(&owner_ids)
        .bind(&team_ids)
        .bind(&project_ids)
        .bind(&env_ids)
        .bind(&service_ids)
        .bind(&service_names)
        .bind(&bucket_hours)
        .bind(&vcpus)
        .bind(&mems)
        .bind(&disks)
        .bind(&egress)
        .bind(&ingress)
        .bind(&builds)
        .bind(&counts)
        .execute(db)
        .await?;

        Ok(())
    }

    pub async fn record_build_seconds(
        db: &PgPool,
        project: &crate::domain::project::Project,
        service: &crate::domain::service::Service,
        build_seconds: i64,
    ) -> Result<()> {
        if build_seconds <= 0 {
            return Ok(());
        }
        let sample = UsageSample {
            owner_user_id: project.user_id,
            team_id: project.team_id,
            project_id: project.id,
            environment_id: service.environment_id,
            service_id: service.id,
            service_name: service.name.clone(),
            bucket_hour: truncate_to_hour(Utc::now()),
            vcpu_millis_seconds: 0,
            memory_mib_seconds: 0,
            disk_mib_seconds: 0,
            egress_bytes: 0,
            ingress_bytes: 0,
            build_seconds,
            sample_count: 0,
        };
        Self::record_samples(db, &[sample]).await
    }

    pub async fn summarize_for_project_env<'e, E>(
        exec: E,
        project_id: PrimaryKey,
        environment_id: PrimaryKey,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_label: impl Into<String>,
    ) -> Result<UsageSummary>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query!(
            r#"
            SELECT ub.service_id,
                   COALESCE(s.name, NULLIF(ub.service_name, ''), 'Deleted service') AS "service_name!",
                   COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                   COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                   COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                   COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress_bytes!",
                   COALESCE(SUM(ub.ingress_bytes), 0)::BIGINT AS "ingress_bytes!",
                   COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "build_seconds!",
                   COALESCE(SUM(ub.sample_count), 0)::BIGINT AS "sample_count!"
              FROM usage_buckets ub
              LEFT JOIN services s ON s.id = ub.service_id
             WHERE ub.project_id = $1
               AND ub.environment_id = $2
               AND ub.bucket_hour >= $3
               AND ub.bucket_hour <= $4
             GROUP BY ub.service_id, COALESCE(s.name, NULLIF(ub.service_name, ''), 'Deleted service')
             ORDER BY COALESCE(SUM(ub.vcpu_millis_seconds), 0) DESC,
                      COALESCE(SUM(ub.memory_mib_seconds), 0) DESC,
                      COALESCE(SUM(ub.build_seconds), 0) DESC
            "#,
            project_id,
            environment_id,
            since,
            until,
        )
        .fetch_all(exec)
        .await?;

        let mut summary = UsageSummary {
            period_label: period_label.into(),
            ..Default::default()
        };
        for r in rows {
            summary.vcpu_millis_seconds = summary
                .vcpu_millis_seconds
                .saturating_add(r.vcpu_millis_seconds);
            summary.memory_mib_seconds = summary
                .memory_mib_seconds
                .saturating_add(r.memory_mib_seconds);
            summary.disk_mib_seconds = summary.disk_mib_seconds.saturating_add(r.disk_mib_seconds);
            summary.egress_bytes = summary.egress_bytes.saturating_add(r.egress_bytes);
            summary.ingress_bytes = summary.ingress_bytes.saturating_add(r.ingress_bytes);
            summary.build_seconds = summary.build_seconds.saturating_add(r.build_seconds);
            summary.sample_count = summary.sample_count.saturating_add(r.sample_count);
            summary.services.push(ServiceUsagePeriodRow {
                service_id: r.service_id,
                service_name: r.service_name,
                vcpu_millis_seconds: r.vcpu_millis_seconds,
                memory_mib_seconds: r.memory_mib_seconds,
                disk_mib_seconds: r.disk_mib_seconds,
                egress_bytes: r.egress_bytes,
                ingress_bytes: r.ingress_bytes,
                build_seconds: r.build_seconds,
                sample_count: r.sample_count,
            });
        }
        Ok(summary)
    }

    pub async fn summarize_for_service<'e, E>(
        exec: E,
        service_id: PrimaryKey,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_label: impl Into<String>,
    ) -> Result<UsageSummary>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let r = sqlx::query!(
            r#"
            SELECT COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                   COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                   COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                   COALESCE(SUM(egress_bytes), 0)::BIGINT AS "egress_bytes!",
                   COALESCE(SUM(ingress_bytes), 0)::BIGINT AS "ingress_bytes!",
                   COALESCE(SUM(build_seconds), 0)::BIGINT AS "build_seconds!",
                   COALESCE(SUM(sample_count), 0)::BIGINT AS "sample_count!"
              FROM usage_buckets
             WHERE service_id = $1
               AND bucket_hour >= $2
               AND bucket_hour <= $3
            "#,
            service_id,
            since,
            until,
        )
        .fetch_one(exec)
        .await?;

        Ok(UsageSummary {
            period_label: period_label.into(),
            vcpu_millis_seconds: r.vcpu_millis_seconds,
            memory_mib_seconds: r.memory_mib_seconds,
            disk_mib_seconds: r.disk_mib_seconds,
            egress_bytes: r.egress_bytes,
            ingress_bytes: r.ingress_bytes,
            build_seconds: r.build_seconds,
            sample_count: r.sample_count,
            services: Vec::new(),
        })
    }

    pub async fn summarize_for_project<'e, E>(
        exec: E,
        project_id: PrimaryKey,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_label: impl Into<String>,
    ) -> Result<UsageSummary>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let r = sqlx::query!(
            r#"
            SELECT COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                   COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                   COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                   COALESCE(SUM(egress_bytes), 0)::BIGINT AS "egress_bytes!",
                   COALESCE(SUM(ingress_bytes), 0)::BIGINT AS "ingress_bytes!",
                   COALESCE(SUM(build_seconds), 0)::BIGINT AS "build_seconds!",
                   COALESCE(SUM(sample_count), 0)::BIGINT AS "sample_count!"
              FROM usage_buckets
             WHERE project_id = $1
               AND bucket_hour >= $2
               AND bucket_hour <= $3
            "#,
            project_id,
            since,
            until,
        )
        .fetch_one(exec)
        .await?;

        Ok(UsageSummary {
            period_label: period_label.into(),
            vcpu_millis_seconds: r.vcpu_millis_seconds,
            memory_mib_seconds: r.memory_mib_seconds,
            disk_mib_seconds: r.disk_mib_seconds,
            egress_bytes: r.egress_bytes,
            ingress_bytes: r.ingress_bytes,
            build_seconds: r.build_seconds,
            sample_count: r.sample_count,
            services: Vec::new(),
        })
    }

    pub async fn summarize_for_projects<'e, E>(
        exec: E,
        visible_projects: &[crate::domain::project::Project],
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_key: &str,
        period_label: impl Into<String>,
    ) -> Result<AccountUsageSummary>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let mut summary = AccountUsageSummary {
            period_key: period_key.to_string(),
            period_label: period_label.into(),
            ..Default::default()
        };
        if visible_projects.is_empty() {
            return Ok(summary);
        }

        let project_ids: Vec<PrimaryKey> = visible_projects.iter().map(|p| p.id).collect();
        let rows = sqlx::query!(
            r#"
            SELECT p.id AS project_id,
                   t.name AS "team_name?",
                   COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                   COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                   COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                   COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress_bytes!",
                   COALESCE(SUM(ub.ingress_bytes), 0)::BIGINT AS "ingress_bytes!",
                   COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "build_seconds!",
                   COALESCE(SUM(ub.sample_count), 0)::BIGINT AS "sample_count!"
              FROM projects p
              LEFT JOIN teams t ON t.id = p.team_id
              LEFT JOIN usage_buckets ub
                ON ub.project_id = p.id
               AND ub.bucket_hour >= $2
               AND ub.bucket_hour <= $3
             WHERE p.id = ANY($1)
             GROUP BY p.id, t.name
            "#,
            &project_ids,
            since,
            until,
        )
        .fetch_all(exec)
        .await?;

        let mut by_id: std::collections::HashMap<PrimaryKey, _> =
            rows.into_iter().map(|r| (r.project_id, r)).collect();

        let mut project_rows = Vec::with_capacity(visible_projects.len());
        for p in visible_projects {
            let r = by_id.remove(&p.id);
            let (vcpu, mem, disk, egress, ingress, builds, samples, team_name) = match r {
                Some(row) => (
                    row.vcpu_millis_seconds,
                    row.memory_mib_seconds,
                    row.disk_mib_seconds,
                    row.egress_bytes,
                    row.ingress_bytes,
                    row.build_seconds,
                    row.sample_count,
                    row.team_name,
                ),
                None => (0, 0, 0, 0, 0, 0, 0, None),
            };
            summary.vcpu_millis_seconds = summary.vcpu_millis_seconds.saturating_add(vcpu);
            summary.memory_mib_seconds = summary.memory_mib_seconds.saturating_add(mem);
            summary.disk_mib_seconds = summary.disk_mib_seconds.saturating_add(disk);
            summary.egress_bytes = summary.egress_bytes.saturating_add(egress);
            summary.ingress_bytes = summary.ingress_bytes.saturating_add(ingress);
            summary.build_seconds = summary.build_seconds.saturating_add(builds);
            summary.sample_count = summary.sample_count.saturating_add(samples);
            project_rows.push(ProjectUsagePeriodRow {
                project_id: p.id,
                project_name: p.name.clone(),
                project_slug: p.slug.to_string(),
                team_name,
                is_deleted: false,
                vcpu_millis_seconds: vcpu,
                memory_mib_seconds: mem,
                disk_mib_seconds: disk,
                egress_bytes: egress,
                ingress_bytes: ingress,
                build_seconds: builds,
                sample_count: samples,
            });
        }

        project_rows.sort_by(|a, b| {
            b.vcpu_millis_seconds
                .cmp(&a.vcpu_millis_seconds)
                .then_with(|| b.memory_mib_seconds.cmp(&a.memory_mib_seconds))
                .then_with(|| b.build_seconds.cmp(&a.build_seconds))
                .then_with(|| a.project_name.cmp(&b.project_name))
        });
        summary.projects = project_rows;
        Ok(summary)
    }

    /// Account-wide usage summary for `/usage` and the dashboard, including
    /// both active visible projects and deleted projects (`project_id IS NULL`)
    /// owned by the caller or belonging to teams they are a member of so
    /// deleted projects never vanish from usage totals or spend breakdowns.
    pub async fn summarize_for_user(
        db: &PgPool,
        user_id: PrimaryKey,
        visible_projects: &[crate::domain::project::Project],
        visible_team_ids: &[PrimaryKey],
        window: (DateTime<Utc>, DateTime<Utc>),
        period_key: &str,
        period_label: impl Into<String>,
    ) -> Result<AccountUsageSummary> {
        let (since, until) = window;
        let mut summary = Self::summarize_for_projects(
            db,
            visible_projects,
            since,
            until,
            period_key,
            period_label,
        )
        .await?;

        let deleted_rows = sqlx::query!(
            r#"
            SELECT COALESCE(NULLIF(ub.project_name, ''), 'Deleted project') AS "project_name!",
                   t.name AS "team_name?",
                   COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
                   COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "mem!",
                   COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk!",
                   COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress!",
                   COALESCE(SUM(ub.ingress_bytes), 0)::BIGINT AS "ingress!",
                   COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "builds!",
                   COALESCE(SUM(ub.sample_count), 0)::BIGINT AS "samples!"
              FROM usage_buckets ub
              LEFT JOIN teams t ON t.id = ub.team_id
             WHERE ub.project_id IS NULL
               AND (ub.owner_user_id = $1 OR ub.team_id = ANY($2))
               AND ub.bucket_hour >= $3
               AND ub.bucket_hour <= $4
             GROUP BY COALESCE(NULLIF(ub.project_name, ''), 'Deleted project'), ub.team_id, t.name
            "#,
            user_id,
            visible_team_ids,
            since,
            until,
        )
        .fetch_all(db)
        .await?;

        for r in deleted_rows {
            if r.samples <= 0 && r.builds <= 0 && r.egress <= 0 && r.vcpu <= 0 && r.mem <= 0 {
                continue;
            }
            summary.vcpu_millis_seconds = summary.vcpu_millis_seconds.saturating_add(r.vcpu);
            summary.memory_mib_seconds = summary.memory_mib_seconds.saturating_add(r.mem);
            summary.disk_mib_seconds = summary.disk_mib_seconds.saturating_add(r.disk);
            summary.egress_bytes = summary.egress_bytes.saturating_add(r.egress);
            summary.ingress_bytes = summary.ingress_bytes.saturating_add(r.ingress);
            summary.build_seconds = summary.build_seconds.saturating_add(r.builds);
            summary.sample_count = summary.sample_count.saturating_add(r.samples);
            summary.projects.push(ProjectUsagePeriodRow {
                project_id: 0,
                project_name: r.project_name,
                project_slug: String::new(),
                team_name: r.team_name,
                is_deleted: true,
                vcpu_millis_seconds: r.vcpu,
                memory_mib_seconds: r.mem,
                disk_mib_seconds: r.disk,
                egress_bytes: r.egress,
                ingress_bytes: r.ingress,
                build_seconds: r.builds,
                sample_count: r.samples,
            });
        }

        summary.projects.sort_by(|a, b| {
            b.vcpu_millis_seconds
                .cmp(&a.vcpu_millis_seconds)
                .then_with(|| b.memory_mib_seconds.cmp(&a.memory_mib_seconds))
                .then_with(|| b.build_seconds.cmp(&a.build_seconds))
                .then_with(|| a.project_name.cmp(&b.project_name))
        });

        Ok(summary)
    }

    /// Batched current-month usage totals keyed by `team_id` (1 SQL query for
    /// `/teams`, zero N+1 queries) so organizations can compare spend across
    /// every team at a glance.
    pub async fn current_month_totals_by_teams(
        db: &PgPool,
        team_ids: &[PrimaryKey],
    ) -> Result<std::collections::HashMap<PrimaryKey, (i64, i64, i64, i64, i64)>> {
        let mut out = std::collections::HashMap::new();
        if team_ids.is_empty() {
            return Ok(out);
        }
        let (since, until, _) = current_month_window(Utc::now());
        let rows = sqlx::query!(
            r#"
            SELECT CASE WHEN ub.project_id IS NOT NULL THEN p.team_id ELSE ub.team_id END AS "team_id!",
                   COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
                   COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "mem!",
                   COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk!",
                   COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress!",
                   COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "builds!"
              FROM usage_buckets ub
              LEFT JOIN projects p ON p.id = ub.project_id
             WHERE (CASE WHEN ub.project_id IS NOT NULL THEN p.team_id ELSE ub.team_id END) = ANY($1)
               AND ub.bucket_hour >= $2
               AND ub.bucket_hour <= $3
             GROUP BY CASE WHEN ub.project_id IS NOT NULL THEN p.team_id ELSE ub.team_id END
            "#,
            team_ids,
            since,
            until,
        )
        .fetch_all(db)
        .await?;

        for r in rows {
            out.insert(r.team_id, (r.vcpu, r.mem, r.disk, r.egress, r.builds));
        }
        Ok(out)
    }

    /// Summarizes all usage belonging to a specific team for a period (covering
    /// both active team projects and any deleted projects whose historical
    /// buckets retain `team_id = $1`).
    pub async fn summarize_for_team(
        db: &PgPool,
        team_id: PrimaryKey,
        team_projects: &[crate::domain::project::Project],
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_key: &str,
        period_label: impl Into<String>,
    ) -> Result<AccountUsageSummary> {
        let mut summary =
            Self::summarize_for_projects(db, team_projects, since, until, period_key, period_label)
                .await?;

        // Also fold in historical usage from deleted projects (`project_id IS NULL`)
        // that belonged to this team so deleted projects never drop off a team's bill
        // or its per-project usage breakdown.
        let deleted_rows = sqlx::query!(
            r#"
            SELECT COALESCE(NULLIF(ub.project_name, ''), 'Deleted project') AS "project_name!",
                   t.name AS "team_name?",
                   COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
                   COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "mem!",
                   COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk!",
                   COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress!",
                   COALESCE(SUM(ub.ingress_bytes), 0)::BIGINT AS "ingress!",
                   COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "builds!",
                   COALESCE(SUM(ub.sample_count), 0)::BIGINT AS "samples!"
              FROM usage_buckets ub
              LEFT JOIN teams t ON t.id = ub.team_id
             WHERE ub.team_id = $1
               AND ub.project_id IS NULL
               AND ub.bucket_hour >= $2
               AND ub.bucket_hour <= $3
             GROUP BY COALESCE(NULLIF(ub.project_name, ''), 'Deleted project'), t.name
            "#,
            team_id,
            since,
            until,
        )
        .fetch_all(db)
        .await?;

        for deleted in deleted_rows {
            if deleted.samples <= 0
                && deleted.builds <= 0
                && deleted.egress <= 0
                && deleted.vcpu <= 0
                && deleted.mem <= 0
            {
                continue;
            }
            summary.vcpu_millis_seconds = summary.vcpu_millis_seconds.saturating_add(deleted.vcpu);
            summary.memory_mib_seconds = summary.memory_mib_seconds.saturating_add(deleted.mem);
            summary.disk_mib_seconds = summary.disk_mib_seconds.saturating_add(deleted.disk);
            summary.egress_bytes = summary.egress_bytes.saturating_add(deleted.egress);
            summary.ingress_bytes = summary.ingress_bytes.saturating_add(deleted.ingress);
            summary.build_seconds = summary.build_seconds.saturating_add(deleted.builds);
            summary.sample_count = summary.sample_count.saturating_add(deleted.samples);
            summary.projects.push(ProjectUsagePeriodRow {
                project_id: 0,
                project_name: deleted.project_name,
                project_slug: String::new(),
                team_name: deleted.team_name,
                is_deleted: true,
                vcpu_millis_seconds: deleted.vcpu,
                memory_mib_seconds: deleted.mem,
                disk_mib_seconds: deleted.disk,
                egress_bytes: deleted.egress,
                ingress_bytes: deleted.ingress,
                build_seconds: deleted.builds,
                sample_count: deleted.samples,
            });
        }

        summary.projects.sort_by(|a, b| {
            b.vcpu_millis_seconds
                .cmp(&a.vcpu_millis_seconds)
                .then_with(|| b.memory_mib_seconds.cmp(&a.memory_mib_seconds))
                .then_with(|| b.build_seconds.cmp(&a.build_seconds))
                .then_with(|| a.project_name.cmp(&b.project_name))
        });

        Ok(summary)
    }

    pub async fn detail_for_project(
        db: &PgPool,
        project: &crate::domain::project::Project,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        period_label: impl Into<String>,
        pricing: &crate::domain::billing::BillingPricingConfig,
    ) -> Result<ProjectUsageDetail> {
        let (daily_rows, service_rows) = tokio::join!(
            sqlx::query!(
                r#"
                SELECT DATE_TRUNC('day', bucket_hour, 'UTC') AS "day!",
                       COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                       COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                       COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                       COALESCE(SUM(egress_bytes), 0)::BIGINT AS "egress_bytes!",
                       COALESCE(SUM(build_seconds), 0)::BIGINT AS "build_seconds!"
                  FROM usage_buckets
                 WHERE project_id = $1
                   AND bucket_hour >= $2
                   AND bucket_hour <= $3
                 GROUP BY DATE_TRUNC('day', bucket_hour, 'UTC')
                 ORDER BY DATE_TRUNC('day', bucket_hour, 'UTC') ASC
                "#,
                project.id,
                since,
                until,
            )
            .fetch_all(db),
            sqlx::query!(
                r#"
                SELECT COALESCE(e.name, NULLIF(ub.environment_name, ''), 'Deleted environment') AS "environment_name!",
                       ub.service_id,
                       COALESCE(s.name, NULLIF(ub.service_name, ''), 'Deleted service') AS "service_name!",
                       COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu_millis_seconds!",
                       COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "memory_mib_seconds!",
                       COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk_mib_seconds!",
                       COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress_bytes!",
                       COALESCE(SUM(ub.ingress_bytes), 0)::BIGINT AS "ingress_bytes!",
                       COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "build_seconds!"
                  FROM usage_buckets ub
                  LEFT JOIN environments e ON e.id = ub.environment_id
                  LEFT JOIN services s ON s.id = ub.service_id
                 WHERE ub.project_id = $1
                   AND ub.bucket_hour >= $2
                   AND ub.bucket_hour <= $3
                 GROUP BY ub.environment_id,
                          COALESCE(e.name, NULLIF(ub.environment_name, ''), 'Deleted environment'),
                          ub.service_id,
                          COALESCE(s.name, NULLIF(ub.service_name, ''), 'Deleted service')
                "#,
                project.id,
                since,
                until,
            )
            .fetch_all(db),
        );

        let daily_rows = daily_rows?;
        let service_rows = service_rows?;

        // Index daily rows by UTC calendar date (NaiveDate) so every day in the
        // selected period gets a bar slot on the timeline.
        let mut by_day: std::collections::HashMap<chrono::NaiveDate, (i64, i64, i64, i64, i64)> =
            std::collections::HashMap::with_capacity(daily_rows.len());
        for r in daily_rows {
            by_day.insert(
                r.day.date_naive(),
                (
                    r.vcpu_millis_seconds,
                    r.memory_mib_seconds,
                    r.disk_mib_seconds,
                    r.egress_bytes,
                    r.build_seconds,
                ),
            );
        }

        let start_day = since.date_naive();
        let end_day = until.date_naive().max(start_day);
        let mut days = Vec::new();
        let mut cur = start_day;
        while cur <= end_day && days.len() < 35 {
            days.push(cur);
            cur = match cur.succ_opt() {
                Some(next) => next,
                None => break,
            };
        }

        // Peak daily values for Y-axis scaling.
        let mut peak_compute_score = 0.0f64;
        let mut peak_vcpu_hr = 0.0f64;
        let mut peak_build_secs = 0i64;
        let mut peak_mem_gib_hr = 0.0f64;
        for d in &days {
            if let Some(&(vcpu_ms, mem_ms, _disk_ms, _egress, builds)) = by_day.get(d) {
                let vcpu_hr = vcpu_ms.max(0) as f64 / 3_600_000.0;
                // Give build seconds small visual weight if a day only ran builds so
                // build-only projects still render visible bars.
                let compute_score = vcpu_hr + (builds.max(0) as f64 / 3600.0);
                if compute_score > peak_compute_score {
                    peak_compute_score = compute_score;
                }
                if vcpu_hr > peak_vcpu_hr {
                    peak_vcpu_hr = vcpu_hr;
                }
                if builds > peak_build_secs {
                    peak_build_secs = builds;
                }
                let mem_hr = mem_ms.max(0) as f64 / (1024.0 * 3600.0);
                if mem_hr > peak_mem_gib_hr {
                    peak_mem_gib_hr = mem_hr;
                }
            }
        }

        let n = days.len().max(1) as f64;
        let chart_w = 300.0f64;
        let chart_h = 56.0f64;
        let baseline_y = 60.0f64;
        let slot_w = chart_w / n;
        let bar_w = (slot_w * 0.68).clamp(2.5, 14.0);
        let pad_x = (slot_w - bar_w) / 2.0;

        let mut daily_bars = Vec::with_capacity(days.len());
        for (idx, d) in days.iter().enumerate() {
            let (vcpu_ms, mem_ms, disk_ms, egress, builds) =
                by_day.get(d).copied().unwrap_or((0, 0, 0, 0, 0));
            let vcpu_hr = vcpu_ms.max(0) as f64 / 3_600_000.0;
            let mem_hr = mem_ms.max(0) as f64 / (1024.0 * 3600.0);
            let compute_score = vcpu_hr + (builds.max(0) as f64 / 3600.0);
            let day_cost = pricing.estimate_cost(vcpu_ms, mem_ms, disk_ms, egress, builds);

            let has_compute = vcpu_ms > 0 || builds > 0;
            let compute_h = if has_compute && peak_compute_score > 0.0 {
                ((compute_score / peak_compute_score) * chart_h).clamp(3.0, chart_h)
            } else {
                0.0
            };
            let has_memory = mem_ms > 0;
            let memory_h = if has_memory && peak_mem_gib_hr > 0.0 {
                ((mem_hr / peak_mem_gib_hr) * chart_h).clamp(3.0, chart_h)
            } else {
                0.0
            };

            let date_label = d.format("%b %-d").to_string();
            let compute_tooltip = if builds > 0 {
                format!(
                    "{date_label}: {} ({}) · {} builds · {} day total",
                    format_resource_hours(vcpu_hr, "vCPU-hr"),
                    day_cost.compute_display(),
                    format_build_duration(builds),
                    day_cost.total_precise_display(),
                )
            } else if day_cost.total_microdollars > 0 {
                format!(
                    "{date_label}: {} ({}) · {} day total",
                    format_resource_hours(vcpu_hr, "vCPU-hr"),
                    day_cost.compute_display(),
                    day_cost.total_precise_display(),
                )
            } else {
                format!(
                    "{date_label}: {} ($0.00)",
                    format_resource_hours(vcpu_hr, "vCPU-hr")
                )
            };
            let memory_tooltip = if egress > 0 {
                format!(
                    "{date_label}: {} ({}) · {} egress ({})",
                    format_resource_hours(mem_hr, "GiB-hr"),
                    day_cost.memory_display(),
                    format_usage_bytes(egress.max(0) as u64),
                    day_cost.egress_display(),
                )
            } else {
                format!(
                    "{date_label}: {} ({})",
                    format_resource_hours(mem_hr, "GiB-hr"),
                    day_cost.memory_display(),
                )
            };

            let hit_x = idx as f64 * slot_w;
            daily_bars.push(DailyUsageBar {
                date_label,
                hit_x: format!("{hit_x:.2}"),
                hit_width: format!("{slot_w:.2}"),
                bar_x: format!("{:.2}", hit_x + pad_x),
                bar_width: format!("{bar_w:.2}"),
                compute_y: format!("{:.2}", baseline_y - compute_h),
                compute_h: format!("{compute_h:.2}"),
                memory_y: format!("{:.2}", baseline_y - memory_h),
                memory_h: format!("{memory_h:.2}"),
                has_compute,
                has_memory,
                compute_tooltip,
                memory_tooltip,
            });
        }

        // Compute per-service costs/shares and project-wide resource/cost mix.
        let mut tot_vcpu = 0i64;
        let mut tot_mem = 0i64;
        let mut tot_disk = 0i64;
        let mut tot_egress = 0i64;
        let mut tot_ingress = 0i64;
        let mut tot_builds = 0i64;
        let mut scored_services = Vec::with_capacity(service_rows.len());
        let mut total_weight = 0.0f64;

        for r in service_rows {
            tot_vcpu = tot_vcpu.saturating_add(r.vcpu_millis_seconds);
            tot_mem = tot_mem.saturating_add(r.memory_mib_seconds);
            tot_disk = tot_disk.saturating_add(r.disk_mib_seconds);
            tot_egress = tot_egress.saturating_add(r.egress_bytes);
            tot_ingress = tot_ingress.saturating_add(r.ingress_bytes);
            tot_builds = tot_builds.saturating_add(r.build_seconds);

            let svc_cost = pricing.estimate_cost(
                r.vcpu_millis_seconds,
                r.memory_mib_seconds,
                r.disk_mib_seconds,
                r.egress_bytes,
                r.build_seconds,
            );
            let (wc, wm, wd, we, wb) = resource_weight_units(
                r.vcpu_millis_seconds,
                r.memory_mib_seconds,
                r.disk_mib_seconds,
                r.egress_bytes,
                r.build_seconds,
            );
            let w = wc + wm + wd + we + wb;
            total_weight += w;
            scored_services.push((r, svc_cost, w));
        }

        let project_cost =
            pricing.estimate_cost(tot_vcpu, tot_mem, tot_disk, tot_egress, tot_builds);
        let total_svc_cost_micro: i128 = scored_services
            .iter()
            .map(|(_, c, _)| i128::from(c.total_microdollars.max(0)))
            .sum();
        let use_cost_shares = total_svc_cost_micro > 0;

        scored_services.sort_by(|a, b| {
            if use_cost_shares {
                b.1.total_microdollars
                    .cmp(&a.1.total_microdollars)
                    .then_with(|| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal))
                    .then_with(|| a.0.service_name.cmp(&b.0.service_name))
            } else {
                b.2.partial_cmp(&a.2)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.0.service_name.cmp(&b.0.service_name))
            }
        });

        let mut services = Vec::with_capacity(scored_services.len());
        for (r, svc_cost, w) in scored_services {
            let share = if use_cost_shares {
                (svc_cost.total_microdollars.max(0) as f64 / total_svc_cost_micro as f64) * 100.0
            } else if total_weight > 0.0 {
                (w / total_weight) * 100.0
            } else {
                0.0
            };
            let pct = share.round().clamp(0.0, 100.0) as u32;
            let has_share = if use_cost_shares {
                svc_cost.total_microdollars > 0
            } else {
                w > 0.0
            };
            let bar_width = if has_share { pct.max(2) } else { 0 };
            let share_display = if has_share && share < 1.0 {
                "<1%".to_string()
            } else {
                format!("{pct}%")
            };
            services.push(ProjectServiceBreakdownRow {
                environment_name: r.environment_name,
                service_id: r.service_id,
                service_name: r.service_name,
                vcpu_millis_seconds: r.vcpu_millis_seconds,
                memory_mib_seconds: r.memory_mib_seconds,
                disk_mib_seconds: r.disk_mib_seconds,
                egress_bytes: r.egress_bytes,
                build_seconds: r.build_seconds,
                cost: svc_cost,
                share_pct: pct,
                share_display,
                bar_width,
            });
        }

        // Proportional bar across the 5 metered dimensions weighted by real dollar
        // cost when non-zero (falling back to resource weights for free-build-only
        // projects so they still show a meaningful breakdown).
        let mix_by_cost = project_cost.total_microdollars > 0;
        let (wc, wm, wd, we, wb) = if mix_by_cost {
            (
                project_cost.compute_microdollars.max(0) as f64,
                project_cost.memory_microdollars.max(0) as f64,
                project_cost.disk_microdollars.max(0) as f64,
                project_cost.egress_microdollars.max(0) as f64,
                project_cost.build_microdollars.max(0) as f64,
            )
        } else {
            resource_weight_units(tot_vcpu, tot_mem, tot_disk, tot_egress, tot_builds)
        };
        let mix_total = wc + wm + wd + we + wb;
        let raw_mix = [
            (
                "Compute",
                format_resource_hours(tot_vcpu.max(0) as f64 / 3_600_000.0, "vCPU-hr"),
                project_cost.compute_display(),
                "var(--hb-success)",
                wc,
            ),
            (
                "Memory",
                format_resource_hours(tot_mem.max(0) as f64 / (1024.0 * 3600.0), "GiB-hr"),
                project_cost.memory_display(),
                "var(--hb-info)",
                wm,
            ),
            (
                "Disk",
                format_resource_hours(tot_disk.max(0) as f64 / (1024.0 * 3600.0), "GiB-hr"),
                project_cost.disk_display(),
                "var(--hb-amber)",
                wd,
            ),
            (
                "Egress",
                format_usage_bytes(tot_egress.max(0) as u64),
                project_cost.egress_display(),
                "var(--hb-accent)",
                we,
            ),
            (
                "Builds",
                format_build_duration(tot_builds),
                if pricing.build_microdollars_per_min == 0 {
                    "Free".to_string()
                } else {
                    project_cost.build_display()
                },
                "var(--hb-sleep)",
                wb,
            ),
        ];
        let mut mix_segments = Vec::new();
        if mix_total > 0.0 {
            let mut cursor_x = 0.0f64;
            for (label, value_display, cost_display, color, w) in raw_mix {
                if w <= 0.0 {
                    continue;
                }
                let remaining = (100.0 - cursor_x).max(0.0);
                if remaining <= 0.0 {
                    break;
                }
                let share = (w / mix_total) * 100.0;
                let width = share.max(0.8).min(remaining);
                let pct_display = if share < 1.0 {
                    "<1%".to_string()
                } else {
                    format!("{:.0}%", share.round())
                };
                mix_segments.push(ResourceMixSegment {
                    label,
                    value_display,
                    cost_display,
                    pct_display,
                    color,
                    x: format!("{cursor_x:.2}"),
                    width: format!("{width:.2}"),
                });
                cursor_x = (cursor_x + width).min(100.0);
            }
        }

        let peak_compute_label = if peak_vcpu_hr > 0.0 {
            format_resource_hours(peak_vcpu_hr, "vCPU-hr")
        } else if peak_build_secs > 0 {
            format!("{} builds", format_build_duration(peak_build_secs))
        } else {
            "0 vCPU-hr".to_string()
        };
        let peak_memory_label = format_resource_hours(peak_mem_gib_hr, "GiB-hr");
        let has_data = mix_total > 0.0
            || tot_vcpu > 0
            || tot_mem > 0
            || tot_disk > 0
            || tot_egress > 0
            || tot_builds > 0;

        Ok(ProjectUsageDetail {
            project_id: project.id,
            project_name: project.name.clone(),
            period_label: period_label.into(),
            has_data,
            vcpu_millis_seconds: tot_vcpu,
            memory_mib_seconds: tot_mem,
            disk_mib_seconds: tot_disk,
            egress_bytes: tot_egress,
            ingress_bytes: tot_ingress,
            build_seconds: tot_builds,
            cost: project_cost,
            build_is_free: pricing.build_microdollars_per_min == 0,
            mix_by_cost,
            first_day_label: days
                .first()
                .map(|d| d.format("%b %-d").to_string())
                .unwrap_or_default(),
            last_day_label: days
                .last()
                .map(|d| d.format("%b %-d").to_string())
                .unwrap_or_default(),
            peak_compute_label,
            peak_memory_label,
            daily_bars,
            mix_segments,
            services,
        })
    }

    pub async fn prune_older_than_days<'e, E>(exec: E, days: i32) -> Result<u64>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let cutoff = Utc::now() - chrono::Duration::days(i64::from(days.max(30)));
        let res = sqlx::query!("DELETE FROM usage_buckets WHERE bucket_hour < $1", cutoff)
            .execute(exec)
            .await?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::environment::Environment;
    use crate::domain::project::{CreateProject, Project};
    use crate::domain::service::{CreateService, Service};
    use crate::domain::user::Role;
    use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
    use crate::domain::value_objects::slug::Slug;
    use std::collections::BTreeMap;

    #[test]
    fn projects_with_cost_sorts_by_dollar_impact_and_computes_shares() {
        let pricing = crate::domain::billing::BillingPricingConfig::default();
        let summary = AccountUsageSummary {
            projects: vec![
                ProjectUsagePeriodRow {
                    project_id: 1,
                    project_name: "idle-app".to_string(),
                    project_slug: "idle-app".to_string(),
                    ..Default::default()
                },
                ProjectUsagePeriodRow {
                    project_id: 2,
                    project_name: "cpu-light-mem-heavy".to_string(),
                    project_slug: "cpu-light-mem-heavy".to_string(),
                    vcpu_millis_seconds: 3_600_000 / 10, // 0.1 vCPU-hr ($0.0025)
                    memory_mib_seconds: 3_686_400 * 6,   // 6 GiB-hr ($0.0750)
                    ..Default::default()
                },
                ProjectUsagePeriodRow {
                    project_id: 3,
                    project_name: "cpu-heavier-mem-light".to_string(),
                    project_slug: "cpu-heavier-mem-light".to_string(),
                    vcpu_millis_seconds: 3_600_000, // 1.0 vCPU-hr ($0.0250)
                    memory_mib_seconds: 3_686_400,  // 1 GiB-hr ($0.0125)
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let rows = summary.projects_with_cost(&pricing);
        assert_eq!(rows.len(), 3);
        // Sorted by dollar cost descending ($0.0775 > $0.0375 > $0.00)
        assert_eq!(rows[0].row.project_name, "cpu-light-mem-heavy");
        assert_eq!(rows[1].row.project_name, "cpu-heavier-mem-light");
        assert_eq!(rows[2].row.project_name, "idle-app");

        assert!(rows[0].has_cost());
        assert_eq!(rows[0].cost.total_precise_display(), "$0.08");
        assert_eq!(rows[0].share_pct, 67);
        assert_eq!(rows[0].share_display, "67%");

        assert!(rows[1].has_cost());
        assert_eq!(rows[1].cost.total_precise_display(), "$0.04");
        assert_eq!(rows[1].share_pct, 33);

        assert!(!rows[2].has_cost());
        assert_eq!(rows[2].cost.total_precise_display(), "$0.00");
        assert_eq!(rows[2].share_pct, 0);
        assert_eq!(rows[2].bar_width, 0);
    }

    #[test]
    fn formats_usage_units_cleanly() {
        let mut s = UsageSummary {
            period_label: "December 2026".to_string(),
            vcpu_millis_seconds: 3_600_000 * 2 + 1_800_000, // 2.5 vCPU-hr
            memory_mib_seconds: 1024 * 3600 * 4,            // 4.0 GiB-hr
            disk_mib_seconds: 512 * 3600,                   // 0.5 GiB-hr
            egress_bytes: 1_572_864,                        // 1.5 MiB
            ingress_bytes: 2048,                            // 2 KiB
            build_seconds: 135,                             // 2m 15s
            sample_count: 120,
            services: Vec::new(),
        };
        assert!(s.has_data());
        assert_eq!(s.vcpu_hours_display(), "2.50 vCPU-hr");
        assert_eq!(s.memory_gib_hours_display(), "4.00 GiB-hr");
        assert_eq!(s.disk_gib_hours_display(), "0.50 GiB-hr");
        assert_eq!(s.egress_human(), "1.5 MiB");
        assert_eq!(s.ingress_human(), "2 KiB");
        assert_eq!(s.build_minutes_display(), "2m 15s");

        s.build_seconds = 0;
        assert_eq!(s.build_minutes_display(), "0s");

        s.build_seconds = 45;
        assert_eq!(s.build_minutes_display(), "45s");

        s.build_seconds = 120;
        assert_eq!(s.build_minutes_display(), "2m 0s");

        s.build_seconds = 3660;
        assert_eq!(s.build_minutes_display(), "1h 1m 0s");

        s.build_seconds = 3665;
        assert_eq!(s.build_minutes_display(), "1h 1m 5s");

        // Verify year rollover for last-month in January
        let jan = Utc.with_ymd_and_hms(2027, 1, 15, 12, 0, 0).unwrap();
        let (key, start, end, label) = usage_period_window("last-month", jan);
        assert_eq!(key, "last-month");
        assert_eq!(start.year(), 2026);
        assert_eq!(start.month(), 12);
        assert_eq!(start.day(), 1);
        assert_eq!(end.year(), 2026);
        assert_eq!(end.month(), 12);
        assert_eq!(end.day(), 31);
        assert_eq!(label, "December 2026");
    }

    #[sqlx::test]
    async fn records_accumulates_and_preserves_usage_after_service_deletion(db: PgPool) {
        let user = crate::test_support::insert_user(
            &db,
            "usage-test@example.com",
            Role::Free,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            &db,
            &CreateProject {
                user_id: user.id,
                name: "Meter App".to_string(),
                slug: Slug::parse("meter-app").unwrap(),
                description: String::new(),
                logo: "rocket".to_string(),
                team_id: None,
                auto_deploy: false,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let prod_slug = Slug::parse("prod").unwrap();
        let env = Environment::create(&db, project.id, "Production", &prod_slug, true)
            .await
            .unwrap();
        let svc = Service::create(
            &db,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: "API".to_string(),
                slug: Slug::parse("api").unwrap(),
                source_kind: ServiceSourceKind::Image,
                image: "nginx:alpine".to_string(),
                git_repo: String::new(),
                git_branch: "main".to_string(),
                start_command: String::new(),
                internal_port: 80,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".to_string(),
            },
        )
        .await
        .unwrap();

        let now = Utc::now();
        let (since, until, label) = current_month_window(now);
        let sample = UsageSample {
            owner_user_id: user.id,
            team_id: None,
            project_id: project.id,
            environment_id: env.id,
            service_id: svc.id,
            service_name: svc.name.clone(),
            bucket_hour: now,
            vcpu_millis_seconds: 30_000,
            memory_mib_seconds: 15_360,
            disk_mib_seconds: 6_144,
            egress_bytes: 500_000,
            ingress_bytes: 120_000,
            build_seconds: 0,
            sample_count: 1,
        };

        // Two samples in the same hour accumulate atomically
        UsageBucket::record_samples(&db, std::slice::from_ref(&sample))
            .await
            .unwrap();
        UsageBucket::record_samples(&db, std::slice::from_ref(&sample))
            .await
            .unwrap();
        UsageBucket::record_build_seconds(&db, &project, &svc, 42)
            .await
            .unwrap();

        let svc_sum = UsageBucket::summarize_for_service(&db, svc.id, since, until, &label)
            .await
            .unwrap();
        assert_eq!(svc_sum.vcpu_millis_seconds, 60_000);
        assert_eq!(svc_sum.memory_mib_seconds, 30_720);
        assert_eq!(svc_sum.egress_bytes, 1_000_000);
        assert_eq!(svc_sum.build_seconds, 42);
        assert_eq!(svc_sum.sample_count, 2);

        // Deleting the service preserves its accrued monthly usage via ON DELETE SET NULL
        Service::delete(&db, svc.id).await.unwrap();
        let env_sum =
            UsageBucket::summarize_for_project_env(&db, project.id, env.id, since, until, &label)
                .await
                .unwrap();
        assert_eq!(env_sum.vcpu_millis_seconds, 60_000);
        assert_eq!(env_sum.build_seconds, 42);
        assert_eq!(env_sum.services.len(), 1);
        assert!(env_sum.services[0].is_deleted());
        assert_eq!(env_sum.services[0].service_name, "API");

        // Account-wide summary aggregates across visible projects and never leaks others
        let acct_sum = UsageBucket::summarize_for_projects(
            &db,
            std::slice::from_ref(&project),
            since,
            until,
            "this-month",
            &label,
        )
        .await
        .unwrap();
        assert_eq!(acct_sum.vcpu_millis_seconds, 60_000);
        assert_eq!(acct_sum.build_seconds, 42);
        assert_eq!(acct_sum.projects.len(), 1);
        assert_eq!(acct_sum.projects[0].project_id, project.id);

        // Expandable project detail produces daily bars, mix segments, cost breakdown, and 100% service share
        let pricing = crate::domain::billing::BillingPricingConfig::default();
        let cost_rows = acct_sum.projects_with_cost(&pricing);
        assert_eq!(cost_rows.len(), 1);
        assert!(cost_rows[0].has_cost());
        assert_eq!(cost_rows[0].share_pct, 100);
        assert_eq!(cost_rows[0].cost.total_precise_display(), "<$0.01");

        let detail = UsageBucket::detail_for_project(&db, &project, since, until, &label, &pricing)
            .await
            .unwrap();
        assert!(detail.has_data);
        assert!(detail.mix_by_cost);
        assert!(detail.cost.total_microdollars > 0);
        assert_eq!(detail.vcpu_millis_seconds, 60_000);
        assert_eq!(detail.build_seconds, 42);
        assert!(!detail.daily_bars.is_empty());
        assert!(!detail.mix_segments.is_empty());
        assert_eq!(detail.services.len(), 1);
        assert_eq!(detail.services[0].share_pct, 100);
        assert!(detail.services[0].cost.total_microdollars > 0);
        assert!(detail.services[0].is_deleted());

        // Deleting the entire project preserves its accrued usage for the owner
        // in `summarize_for_user` without leaking it to other users.
        let outsider = crate::test_support::insert_user(
            &db,
            "usage-outsider@example.com",
            Role::Free,
            "127.0.0.1",
        )
        .await;
        Project::delete(&db, project.id).await.unwrap();
        let after_delete = UsageBucket::summarize_for_user(
            &db,
            user.id,
            &[],
            &[],
            (since, until),
            "this-month",
            &label,
        )
        .await
        .unwrap();
        assert_eq!(after_delete.vcpu_millis_seconds, 60_000);
        assert_eq!(after_delete.build_seconds, 42);
        assert_eq!(after_delete.projects.len(), 1);
        assert!(after_delete.projects[0].is_deleted);
        assert_eq!(after_delete.projects[0].project_name, "Meter App");

        let outsider_sum = UsageBucket::summarize_for_user(
            &db,
            outsider.id,
            &[],
            &[],
            (since, until),
            "this-month",
            &label,
        )
        .await
        .unwrap();
        assert_eq!(outsider_sum.vcpu_millis_seconds, 0);
        assert!(outsider_sum.projects.is_empty());
    }

    #[sqlx::test]
    async fn team_usage_tracks_deleted_and_reassigned_projects_and_survives_deleted_services_in_batch(
        db: PgPool,
    ) {
        use crate::domain::environment::Environment;
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::team::Team;
        use crate::domain::user::Role;
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use crate::test_support::insert_user;
        use std::collections::BTreeMap;

        let owner = insert_user(
            &db,
            "team-usage@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let team_a = Team::create(&db, &owner, "Alpha", "rocket").await.unwrap();
        let team_b = Team::create(&db, &owner, "Beta", "bolt").await.unwrap();

        let mk_proj = |name: &str, slug: &str, tid: PrimaryKey| CreateProject {
            user_id: owner.id,
            name: name.to_string(),
            slug: Slug::parse(slug).unwrap(),
            description: String::new(),
            logo: "rocket".to_string(),
            team_id: Some(tid),
            auto_deploy: false,
            pr_environments: false,
            cdn_caching: false,
        };
        let proj_stay = Project::create(&db, &mk_proj("Stay", "stay-app", team_a.id))
            .await
            .unwrap();
        let proj_move = Project::create(&db, &mk_proj("Move", "move-app", team_a.id))
            .await
            .unwrap();
        let proj_del = Project::create(&db, &mk_proj("Doomed", "doomed-app", team_a.id))
            .await
            .unwrap();

        let env_stay = Environment::create(
            &db,
            proj_stay.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();
        let env_move = Environment::create(
            &db,
            proj_move.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();
        let env_del = Environment::create(
            &db,
            proj_del.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();

        let mk_svc = |pid: PrimaryKey, eid: PrimaryKey, slug: &str| CreateService {
            project_id: pid,
            environment_id: eid,
            plugin_id: None,
            plugin_version: String::new(),
            auto_upgrade: AutoUpgradePolicy::Security,
            name: slug.to_string(),
            slug: Slug::parse(slug).unwrap(),
            source_kind: ServiceSourceKind::Image,
            image: "nginx:alpine".to_string(),
            git_repo: String::new(),
            git_branch: "main".to_string(),
            start_command: String::new(),
            internal_port: 80,
            public_domain: String::new(),
            env_vars: BTreeMap::new(),
            plugin_config_json: "{}".to_string(),
        };
        let svc_stay = Service::create(&db, &mk_svc(proj_stay.id, env_stay.id, "stay-web"))
            .await
            .unwrap();
        let svc_move = Service::create(&db, &mk_svc(proj_move.id, env_move.id, "move-web"))
            .await
            .unwrap();
        let svc_del = Service::create(&db, &mk_svc(proj_del.id, env_del.id, "del-web"))
            .await
            .unwrap();

        let now = Utc::now();
        let (since, until, label) = current_month_window(now);
        // Include a nonexistent service_id (999_999) in the same batch to verify
        // the INNER JOIN skips concurrently deleted services without aborting valid rows.
        UsageBucket::record_samples(
            &db,
            &[
                UsageSample {
                    owner_user_id: owner.id,
                    team_id: Some(team_a.id),
                    project_id: proj_stay.id,
                    environment_id: env_stay.id,
                    service_id: svc_stay.id,
                    service_name: "stay-web".to_string(),
                    bucket_hour: now,
                    vcpu_millis_seconds: 10_000,
                    memory_mib_seconds: 1_000,
                    disk_mib_seconds: 0,
                    egress_bytes: 100,
                    ingress_bytes: 0,
                    build_seconds: 0,
                    sample_count: 1,
                },
                UsageSample {
                    owner_user_id: owner.id,
                    team_id: Some(team_a.id),
                    project_id: proj_move.id,
                    environment_id: env_move.id,
                    service_id: svc_move.id,
                    service_name: "move-web".to_string(),
                    bucket_hour: now,
                    vcpu_millis_seconds: 20_000,
                    memory_mib_seconds: 2_000,
                    disk_mib_seconds: 0,
                    egress_bytes: 200,
                    ingress_bytes: 0,
                    build_seconds: 0,
                    sample_count: 1,
                },
                UsageSample {
                    owner_user_id: owner.id,
                    team_id: Some(team_a.id),
                    project_id: proj_del.id,
                    environment_id: env_del.id,
                    service_id: svc_del.id,
                    service_name: "del-web".to_string(),
                    bucket_hour: now,
                    vcpu_millis_seconds: 30_000,
                    memory_mib_seconds: 3_000,
                    disk_mib_seconds: 0,
                    egress_bytes: 300,
                    ingress_bytes: 0,
                    build_seconds: 0,
                    sample_count: 1,
                },
                UsageSample {
                    owner_user_id: owner.id,
                    team_id: Some(team_a.id),
                    project_id: proj_stay.id,
                    environment_id: env_stay.id,
                    service_id: 999_999,
                    service_name: "vanished".to_string(),
                    bucket_hour: now,
                    vcpu_millis_seconds: 50_000,
                    memory_mib_seconds: 0,
                    disk_mib_seconds: 0,
                    egress_bytes: 0,
                    ingress_bytes: 0,
                    build_seconds: 0,
                    sample_count: 1,
                },
            ],
        )
        .await
        .unwrap();

        // Reassign proj_move from Team A -> Team B, and delete proj_del!
        sqlx::query!(
            "UPDATE projects SET team_id = $2 WHERE id = $1",
            proj_move.id,
            team_b.id
        )
        .execute(&db)
        .await
        .unwrap();
        Project::delete(&db, proj_del.id).await.unwrap();

        // Team A should have proj_stay (10k) + deleted proj_del (30k) = 40k vcpu (NOT proj_move!).
        // Team B should have reassigned proj_move = 20k vcpu.
        let by_team = UsageBucket::current_month_totals_by_teams(&db, &[team_a.id, team_b.id])
            .await
            .unwrap();
        assert_eq!(by_team.get(&team_a.id).unwrap().0, 40_000);
        assert_eq!(by_team.get(&team_b.id).unwrap().0, 20_000);

        let team_a_projects = Project::list_for_team(&db, team_a.id).await.unwrap();
        let sum_a = UsageBucket::summarize_for_team(
            &db,
            team_a.id,
            &team_a_projects,
            since,
            until,
            "this-month",
            &label,
        )
        .await
        .unwrap();
        assert_eq!(sum_a.vcpu_millis_seconds, 40_000);
        assert_eq!(sum_a.egress_bytes, 400);
    }
}
