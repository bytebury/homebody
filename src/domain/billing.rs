//! Phase 3 & 4 Cloud Compute Billing, Usage Pricing, Credits, Spend Limits,
//! Budget Alerts, Stripe Billing Meters Sync, Anti-Abuse Quotas, and Admin
//! Tenant Kill Switch.
//!
//! Pricing is computed in exact integer micro-dollars (`$0.000001`) so there is
//! zero floating-point drift across monthly billing rollups, credit settlement,
//! and Stripe Billing Meter events.

use crate::domain::environment::Environment;
use crate::domain::notification_event::AlertEvent;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::domain::usage::{current_month_window, truncate_to_hour};
use crate::domain::user::{Role, User};
use crate::prelude::*;
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

static LAST_SETTLEMENT_AT: LazyLock<Mutex<Option<Instant>>> = LazyLock::new(|| Mutex::new(None));
const SETTLEMENT_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize)]
pub struct BillingPricingConfig {
    /// Micro-dollars ($0.000001) per vCPU-hour (default 25,000 = $0.0250/vCPU-hr = $18/mo).
    pub vcpu_microdollars_per_hr: i64,
    /// Micro-dollars per GiB-hour of RAM (default 12,500 = $0.0125/GiB-hr = $9/mo).
    pub memory_microdollars_per_gib_hr: i64,
    /// Micro-dollars per GiB-hour of writable disk (default 210 = $0.00021/GiB-hr = $0.15/mo).
    pub disk_microdollars_per_gib_hr: i64,
    /// Micro-dollars per GiB of outbound egress (default 45,000 = $0.045/GiB).
    pub egress_microdollars_per_gib: i64,
    /// Micro-dollars per build minute (default 0 = free builds, rate-limited by deploys/hr).
    pub build_microdollars_per_min: i64,
    /// Default one-time starter credit balance in cents (default 500 = $5.00).
    pub free_trial_credit_cents: i64,
    /// Monthly included Cloud Compute usage credit for Professional plans in
    /// cents (default 500 = $5.00/mo, resets each UTC month).
    pub pro_monthly_credit_cents: i64,
    /// Default monthly soft spend warning limit in cents (default 2500 = $25.00).
    pub default_soft_limit_cents: i64,
    /// Default monthly hard spend cap in cents (default 5000 = $50.00).
    pub default_hard_limit_cents: i64,
    /// When true on Cloud Compute, free accounts without remaining credits or
    /// an active paid subscription cannot launch cloud workloads.
    pub require_payment_method_for_cloud: bool,
    pub max_cloud_services_free: i32,
    pub max_cloud_services_pro: i32,
    pub max_builds_per_hour_free: i32,
    pub max_builds_per_hour_pro: i32,
    /// Optional Stripe Billing Meter `event_name` (e.g. `homebody_cloud_usage`).
    pub stripe_meter_event_name: String,
}

impl Default for BillingPricingConfig {
    fn default() -> Self {
        Self {
            vcpu_microdollars_per_hr: 25_000,
            memory_microdollars_per_gib_hr: 12_500,
            disk_microdollars_per_gib_hr: 210,
            egress_microdollars_per_gib: 45_000,
            build_microdollars_per_min: 0,
            free_trial_credit_cents: 500,
            pro_monthly_credit_cents: 500,
            default_soft_limit_cents: 2_500,
            default_hard_limit_cents: 5_000,
            require_payment_method_for_cloud: true,
            max_cloud_services_free: 3,
            max_cloud_services_pro: 25,
            max_builds_per_hour_free: 10,
            max_builds_per_hour_pro: 60,
            stripe_meter_event_name: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageCostBreakdown {
    pub compute_microdollars: i64,
    pub memory_microdollars: i64,
    pub disk_microdollars: i64,
    pub egress_microdollars: i64,
    pub build_microdollars: i64,
    pub total_microdollars: i64,
    pub total_cents: i64,
}

impl UsageCostBreakdown {
    pub fn total_display(&self) -> String {
        format_cents(self.total_cents)
    }

    pub fn total_precise_display(&self) -> String {
        format_microdollars(self.total_microdollars)
    }

    pub fn compute_display(&self) -> String {
        format_microdollars(self.compute_microdollars)
    }

    pub fn memory_display(&self) -> String {
        format_microdollars(self.memory_microdollars)
    }

    pub fn disk_display(&self) -> String {
        format_microdollars(self.disk_microdollars)
    }

    pub fn egress_display(&self) -> String {
        format_microdollars(self.egress_microdollars)
    }

    pub fn build_display(&self) -> String {
        format_microdollars(self.build_microdollars)
    }
}

pub fn format_cents(cents: i64) -> String {
    let neg = cents < 0;
    let abs = cents.unsigned_abs();
    let dollars = abs / 100;
    let rem = abs % 100;
    if neg {
        format!("-${dollars}.{rem:02}")
    } else {
        format!("${dollars}.{rem:02}")
    }
}

pub fn format_whole_or_cents(cents: i64) -> String {
    if cents % 100 == 0 {
        let neg = cents < 0;
        let dollars = cents.unsigned_abs() / 100;
        if neg {
            format!("-${dollars}")
        } else {
            format!("${dollars}")
        }
    } else {
        format_cents(cents)
    }
}

pub fn format_microdollars(micro: i64) -> String {
    let cents = (micro.max(0) + 5_000) / 10_000;
    if micro > 0 && cents == 0 {
        "<$0.01".to_string()
    } else {
        format_cents(cents)
    }
}

impl BillingPricingConfig {
    /// Computes exact integer micro-dollar cost breakdown across all 5 metered
    /// dimensions using `i128` intermediate math (zero overflow, zero float drift).
    pub fn estimate_cost(
        &self,
        vcpu_millis_seconds: i64,
        memory_mib_seconds: i64,
        disk_mib_seconds: i64,
        egress_bytes: i64,
        build_seconds: i64,
    ) -> UsageCostBreakdown {
        let vcpu_ms = i128::from(vcpu_millis_seconds.max(0));
        let mem_ms = i128::from(memory_mib_seconds.max(0));
        let disk_ms = i128::from(disk_mib_seconds.max(0));
        let egress_b = i128::from(egress_bytes.max(0));
        let build_s = i128::from(build_seconds.max(0));

        // 1 vCPU-hr = 3,600,000 vcpu_millis_seconds
        let compute_micro =
            (vcpu_ms * i128::from(self.vcpu_microdollars_per_hr.max(0))) / 3_600_000;
        // 1 GiB-hr = 1024 * 3600 = 3,686,400 mib_seconds
        let memory_micro =
            (mem_ms * i128::from(self.memory_microdollars_per_gib_hr.max(0))) / 3_686_400;
        let disk_micro =
            (disk_ms * i128::from(self.disk_microdollars_per_gib_hr.max(0))) / 3_686_400;
        // 1 GiB = 1,073,741,824 bytes
        let egress_micro =
            (egress_b * i128::from(self.egress_microdollars_per_gib.max(0))) / 1_073_741_824;
        // 1 build-min = 60 seconds
        let build_micro = (build_s * i128::from(self.build_microdollars_per_min.max(0))) / 60;

        let total_micro = (compute_micro + memory_micro + disk_micro + egress_micro + build_micro)
            .min(i128::from(i64::MAX)) as i64;
        let total_cents = (total_micro.saturating_add(5_000)) / 10_000;

        UsageCostBreakdown {
            compute_microdollars: compute_micro.min(i128::from(i64::MAX)) as i64,
            memory_microdollars: memory_micro.min(i128::from(i64::MAX)) as i64,
            disk_microdollars: disk_micro.min(i128::from(i64::MAX)) as i64,
            egress_microdollars: egress_micro.min(i128::from(i64::MAX)) as i64,
            build_microdollars: build_micro.min(i128::from(i64::MAX)) as i64,
            total_microdollars: total_micro,
            total_cents,
        }
    }

    pub fn vcpu_rate_dollars_display(&self) -> String {
        format!("{:.4}", self.vcpu_microdollars_per_hr as f64 / 1_000_000.0)
    }

    pub fn memory_rate_dollars_display(&self) -> String {
        format!(
            "{:.4}",
            self.memory_microdollars_per_gib_hr as f64 / 1_000_000.0
        )
    }

    pub fn disk_rate_dollars_display(&self) -> String {
        format!(
            "{:.5}",
            self.disk_microdollars_per_gib_hr as f64 / 1_000_000.0
        )
    }

    pub fn egress_rate_dollars_display(&self) -> String {
        format!(
            "{:.3}",
            self.egress_microdollars_per_gib as f64 / 1_000_000.0
        )
    }

    pub fn build_rate_dollars_display(&self) -> String {
        format!(
            "{:.4}",
            self.build_microdollars_per_min as f64 / 1_000_000.0
        )
    }

    pub fn free_trial_credit_display(&self) -> String {
        format_whole_or_cents(self.free_trial_credit_cents)
    }

    pub fn pro_monthly_credit_display(&self) -> String {
        format_whole_or_cents(self.pro_monthly_credit_cents)
    }

    pub fn default_soft_limit_display(&self) -> String {
        format_whole_or_cents(self.default_soft_limit_cents)
    }

    pub fn default_hard_limit_display(&self) -> String {
        format_whole_or_cents(self.default_hard_limit_cents)
    }

    pub async fn load<'e, E>(exec: E) -> Result<Self>
    where
        E: Executor<'e, Database = Postgres>,
    {
        let row = sqlx::query!(
            r#"
            SELECT vcpu_microdollars_per_hr,
                   memory_microdollars_per_gib_hr,
                   disk_microdollars_per_gib_hr,
                   egress_microdollars_per_gib,
                   build_microdollars_per_min,
                   free_trial_credit_cents,
                   pro_monthly_credit_cents,
                   default_soft_limit_cents,
                   default_hard_limit_cents,
                   require_payment_method_for_cloud,
                   max_cloud_services_free,
                   max_cloud_services_pro,
                   max_builds_per_hour_free,
                   max_builds_per_hour_pro,
                   stripe_meter_event_name
              FROM billing_pricing_config
             WHERE id = 1
            "#
        )
        .fetch_optional(exec)
        .await?;

        Ok(match row {
            Some(r) => Self {
                vcpu_microdollars_per_hr: r.vcpu_microdollars_per_hr,
                memory_microdollars_per_gib_hr: r.memory_microdollars_per_gib_hr,
                disk_microdollars_per_gib_hr: r.disk_microdollars_per_gib_hr,
                egress_microdollars_per_gib: r.egress_microdollars_per_gib,
                build_microdollars_per_min: r.build_microdollars_per_min,
                free_trial_credit_cents: r.free_trial_credit_cents,
                pro_monthly_credit_cents: r.pro_monthly_credit_cents,
                default_soft_limit_cents: r.default_soft_limit_cents,
                default_hard_limit_cents: r.default_hard_limit_cents,
                require_payment_method_for_cloud: r.require_payment_method_for_cloud,
                max_cloud_services_free: r.max_cloud_services_free,
                max_cloud_services_pro: r.max_cloud_services_pro,
                max_builds_per_hour_free: r.max_builds_per_hour_free,
                max_builds_per_hour_pro: r.max_builds_per_hour_pro,
                stripe_meter_event_name: r.stripe_meter_event_name,
            },
            None => Self::default(),
        })
    }

    pub async fn save(&self, db: &PgPool) -> Result<()> {
        let meter_event = self.stripe_meter_event_name.trim();
        if !meter_event.is_empty()
            && (meter_event.len() > 80
                || !meter_event
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
        {
            return Err(AppError::BadRequest(
                "Stripe meter event name may only contain letters, numbers, underscores, and hyphens."
                    .into(),
            ));
        }
        sqlx::query!(
            r#"
            INSERT INTO billing_pricing_config (
                id,
                vcpu_microdollars_per_hr,
                memory_microdollars_per_gib_hr,
                disk_microdollars_per_gib_hr,
                egress_microdollars_per_gib,
                build_microdollars_per_min,
                free_trial_credit_cents,
                pro_monthly_credit_cents,
                default_soft_limit_cents,
                default_hard_limit_cents,
                require_payment_method_for_cloud,
                max_cloud_services_free,
                max_cloud_services_pro,
                max_builds_per_hour_free,
                max_builds_per_hour_pro,
                stripe_meter_event_name,
                updated_at
            )
            VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW())
            ON CONFLICT (id) DO UPDATE SET
                vcpu_microdollars_per_hr = EXCLUDED.vcpu_microdollars_per_hr,
                memory_microdollars_per_gib_hr = EXCLUDED.memory_microdollars_per_gib_hr,
                disk_microdollars_per_gib_hr = EXCLUDED.disk_microdollars_per_gib_hr,
                egress_microdollars_per_gib = EXCLUDED.egress_microdollars_per_gib,
                build_microdollars_per_min = EXCLUDED.build_microdollars_per_min,
                free_trial_credit_cents = EXCLUDED.free_trial_credit_cents,
                pro_monthly_credit_cents = EXCLUDED.pro_monthly_credit_cents,
                default_soft_limit_cents = EXCLUDED.default_soft_limit_cents,
                default_hard_limit_cents = EXCLUDED.default_hard_limit_cents,
                require_payment_method_for_cloud = EXCLUDED.require_payment_method_for_cloud,
                max_cloud_services_free = EXCLUDED.max_cloud_services_free,
                max_cloud_services_pro = EXCLUDED.max_cloud_services_pro,
                max_builds_per_hour_free = EXCLUDED.max_builds_per_hour_free,
                max_builds_per_hour_pro = EXCLUDED.max_builds_per_hour_pro,
                stripe_meter_event_name = EXCLUDED.stripe_meter_event_name,
                updated_at = NOW()
            "#,
            self.vcpu_microdollars_per_hr.clamp(0, 10_000_000),
            self.memory_microdollars_per_gib_hr.clamp(0, 10_000_000),
            self.disk_microdollars_per_gib_hr.clamp(0, 1_000_000),
            self.egress_microdollars_per_gib.clamp(0, 10_000_000),
            self.build_microdollars_per_min.clamp(0, 10_000_000),
            self.free_trial_credit_cents.clamp(0, 100_000_000),
            self.pro_monthly_credit_cents.clamp(0, 100_000_000),
            self.default_soft_limit_cents.clamp(100, 100_000_000),
            self.default_hard_limit_cents.clamp(100, 100_000_000),
            self.require_payment_method_for_cloud,
            self.max_cloud_services_free.clamp(0, 500),
            self.max_cloud_services_pro.clamp(1, 5000),
            self.max_builds_per_hour_free.clamp(1, 500),
            self.max_builds_per_hour_pro.clamp(1, 5000),
            meter_event,
        )
        .execute(db)
        .await?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UserBillingAccount {
    pub user_id: PrimaryKey,
    pub credit_balance_cents: i64,
    pub pro_credit_month: String,
    pub pro_credit_used_cents: i64,
    pub soft_spend_limit_cents: Option<i64>,
    pub hard_spend_limit_cents: Option<i64>,
    pub cloud_compute_suspended: bool,
    pub suspended_reason: String,
    pub alert_soft_sent_month: String,
    pub alert_hard_sent_month: String,
}

impl UserBillingAccount {
    pub fn default_view(user_id: PrimaryKey, pricing: &BillingPricingConfig) -> Self {
        Self {
            user_id,
            credit_balance_cents: pricing.free_trial_credit_cents,
            pro_credit_month: String::new(),
            pro_credit_used_cents: 0,
            soft_spend_limit_cents: None,
            hard_spend_limit_cents: None,
            cloud_compute_suspended: false,
            suspended_reason: String::new(),
            alert_soft_sent_month: String::new(),
            alert_hard_sent_month: String::new(),
        }
    }

    /// Remaining monthly included Pro credit for UTC month `ym` (`YYYY-MM`).
    /// Non-Pro accounts receive 0; Pro accounts automatically receive a fresh
    /// monthly allowance on month rollover without hoarding unused credits.
    pub fn remaining_pro_monthly_credit_cents(
        &self,
        role: &Role,
        pricing: &BillingPricingConfig,
        ym: &str,
    ) -> i64 {
        if *role != Role::Professional || pricing.pro_monthly_credit_cents <= 0 {
            return 0;
        }
        let used = if self.pro_credit_month == ym {
            self.pro_credit_used_cents.max(0)
        } else {
            0
        };
        pricing.pro_monthly_credit_cents.saturating_sub(used).max(0)
    }

    pub fn effective_soft_limit_cents(&self, pricing: &BillingPricingConfig) -> i64 {
        self.soft_spend_limit_cents
            .unwrap_or(pricing.default_soft_limit_cents)
            .max(0)
    }

    pub fn effective_hard_limit_cents(&self, pricing: &BillingPricingConfig) -> i64 {
        self.hard_spend_limit_cents
            .unwrap_or(pricing.default_hard_limit_cents)
            .max(0)
    }

    /// Loads or initializes a user's billing account (granting the configured
    /// one-time `free_trial_credit_cents` on first creation with an audit row).
    pub async fn ensure_for_user(db: &PgPool, user_id: PrimaryKey) -> Result<Self> {
        if let Some(existing) = Self::find_for_user(db, user_id).await? {
            return Ok(existing);
        }
        let pricing = BillingPricingConfig::load(db).await?;
        let inserted = sqlx::query!(
            r#"
            INSERT INTO user_billing_accounts (user_id, credit_balance_cents)
            VALUES ($1, $2)
            ON CONFLICT (user_id) DO NOTHING
            RETURNING user_id
            "#,
            user_id,
            pricing.free_trial_credit_cents,
        )
        .fetch_optional(db)
        .await?;

        if inserted.is_some() && pricing.free_trial_credit_cents > 0 {
            let ref_key = format!("trial-credit-u{user_id}");
            let _ = BillingLedgerEntry::record(
                db,
                user_id,
                "trial_credit",
                pricing.free_trial_credit_cents,
                "Included Cloud Compute starter credit",
                &ref_key,
            )
            .await;
        }

        Self::find_for_user(db, user_id)
            .await?
            .ok_or_else(|| AppError::Internal("Could not load user billing account.".into()))
    }

    pub async fn find_for_user<'e, E>(exec: E, user_id: PrimaryKey) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = Postgres>,
    {
        let row = sqlx::query!(
            r#"
            SELECT user_id,
                   credit_balance_cents,
                   pro_credit_month,
                   pro_credit_used_cents,
                   soft_spend_limit_cents,
                   hard_spend_limit_cents,
                   cloud_compute_suspended,
                   suspended_reason,
                   alert_soft_sent_month,
                   alert_hard_sent_month
              FROM user_billing_accounts
             WHERE user_id = $1
            "#,
            user_id,
        )
        .fetch_optional(exec)
        .await?;

        Ok(row.map(|r| Self {
            user_id: r.user_id,
            credit_balance_cents: r.credit_balance_cents,
            pro_credit_month: r.pro_credit_month,
            pro_credit_used_cents: r.pro_credit_used_cents,
            soft_spend_limit_cents: r.soft_spend_limit_cents,
            hard_spend_limit_cents: r.hard_spend_limit_cents,
            cloud_compute_suspended: r.cloud_compute_suspended,
            suspended_reason: r.suspended_reason,
            alert_soft_sent_month: r.alert_soft_sent_month,
            alert_hard_sent_month: r.alert_hard_sent_month,
        }))
    }

    pub async fn is_suspended(db: &PgPool, user_id: PrimaryKey) -> bool {
        sqlx::query_scalar!(
            "SELECT cloud_compute_suspended FROM user_billing_accounts WHERE user_id = $1",
            user_id
        )
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
    }

    pub async fn update_spend_limits(
        db: &PgPool,
        user: &User,
        soft_cents: i64,
        hard_cents: i64,
    ) -> Result<()> {
        let soft = soft_cents.clamp(100, 100_000_000);
        let hard = hard_cents.clamp(soft, 100_000_000);
        let acct = Self::ensure_for_user(db, user.id).await?;

        // Auto-resume ONLY when the account was paused specifically by a user
        // monthly hard cap (never admin suspension or starter-credit exhaustion)
        // AND the user is eligible to run workloads.
        let auto_resume = if acct.cloud_compute_suspended
            && acct.suspended_reason.starts_with("Monthly spend limit (")
        {
            let pricing = BillingPricingConfig::load(db).await?;
            let (vcpu, mem, disk, egress, builds) = current_month_owner_usage(db, user.id).await?;
            let current_spend = pricing
                .estimate_cost(vcpu, mem, disk, egress, builds)
                .total_cents;
            let unbilled_spend = unbilled_owner_cost_cents(db, user.id, &pricing).await?;
            let eligible = user.is_pro()
                || user.is_admin()
                || !pricing.require_payment_method_for_cloud
                || acct.credit_balance_cents > unbilled_spend;
            eligible && hard > current_spend
        } else {
            false
        };

        sqlx::query!(
            r#"
            UPDATE user_billing_accounts
               SET soft_spend_limit_cents = $2,
                   hard_spend_limit_cents = $3,
                   cloud_compute_suspended = CASE WHEN $4 THEN FALSE ELSE cloud_compute_suspended END,
                   suspended_reason = CASE WHEN $4 THEN '' ELSE suspended_reason END,
                   updated_at = NOW()
             WHERE user_id = $1
            "#,
            user.id,
            soft,
            hard,
            auto_resume,
        )
        .execute(db)
        .await?;

        Ok(())
    }

    /// Atomically adjusts a user's credit balance under a `FOR UPDATE` row lock
    /// and writes the exact applied delta (`new_balance - old_balance`) to the
    /// audit ledger so balances and ledger rows never diverge on negative clamps.
    pub async fn adjust_credits(
        db: &PgPool,
        user_id: PrimaryKey,
        delta_cents: i64,
        reason: &str,
    ) -> Result<()> {
        if delta_cents == 0 {
            return Err(AppError::BadRequest(
                "Credit adjustment must be non-zero.".into(),
            ));
        }
        Self::ensure_for_user(db, user_id).await?;
        let mut tx = db.begin().await?;
        let old_balance: i64 = sqlx::query_scalar!(
            "SELECT credit_balance_cents FROM user_billing_accounts WHERE user_id = $1 FOR UPDATE",
            user_id,
        )
        .fetch_one(&mut *tx)
        .await?;

        let new_balance = old_balance.saturating_add(delta_cents).max(0);
        let actual_delta = new_balance - old_balance;

        sqlx::query!(
            r#"
            UPDATE user_billing_accounts
               SET credit_balance_cents = $2,
                   updated_at = NOW()
             WHERE user_id = $1
            "#,
            user_id,
            new_balance,
        )
        .execute(&mut *tx)
        .await?;

        if actual_delta != 0 {
            let desc = if reason.trim().is_empty() {
                if actual_delta > 0 {
                    "Admin credit grant"
                } else {
                    "Admin credit adjustment"
                }
            } else {
                reason.trim()
            };
            sqlx::query!(
                r#"
                INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
                VALUES ($1, 'admin_credit', $2, $3, '')
                "#,
                user_id,
                actual_delta,
                desc,
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_suspended(
        db: &PgPool,
        user_id: PrimaryKey,
        suspended: bool,
        reason: &str,
    ) -> Result<()> {
        Self::ensure_for_user(db, user_id).await?;
        let clean_reason = if suspended {
            if reason.trim().is_empty() {
                "Suspended by platform administrator."
            } else {
                reason.trim()
            }
        } else {
            ""
        };
        sqlx::query!(
            r#"
            UPDATE user_billing_accounts
               SET cloud_compute_suspended = $2,
                   suspended_reason = $3,
                   updated_at = NOW()
             WHERE user_id = $1
            "#,
            user_id,
            suspended,
            clean_reason,
        )
        .execute(db)
        .await?;

        let kind = if suspended { "suspension" } else { "resume" };
        let desc = if suspended {
            format!("Cloud Compute suspended: {clean_reason}")
        } else {
            "Cloud Compute resumed".to_string()
        };
        let _ = BillingLedgerEntry::record(db, user_id, kind, 0, &desc, "").await;
        Ok(())
    }

    /// Automatically clears a `"Starter credits exhausted..."` suspension when a
    /// user upgrades to a paid plan so their Cloud Compute access resumes
    /// immediately without admin intervention.
    pub async fn resume_if_starter_credits_exhausted(
        db: &PgPool,
        user_id: PrimaryKey,
    ) -> Result<bool> {
        let res = sqlx::query!(
            r#"
            UPDATE user_billing_accounts
               SET cloud_compute_suspended = FALSE,
                   suspended_reason = '',
                   updated_at = NOW()
             WHERE user_id = $1
               AND cloud_compute_suspended = TRUE
               AND suspended_reason LIKE 'Starter credits exhausted%'
            "#,
            user_id,
        )
        .execute(db)
        .await?;
        if res.rows_affected() > 0 {
            let _ = BillingLedgerEntry::record(
                db,
                user_id,
                "resume",
                0,
                "Cloud Compute resumed automatically after upgrading to Pro",
                "",
            )
            .await;
            return Ok(true);
        }
        Ok(false)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BillingLedgerEntry {
    pub id: i64,
    pub user_id: PrimaryKey,
    pub kind: String,
    pub amount_cents: i64,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

impl BillingLedgerEntry {
    pub fn amount_display(&self) -> String {
        if self.amount_cents > 0 {
            format!("+{}", format_cents(self.amount_cents))
        } else {
            format_cents(self.amount_cents)
        }
    }

    pub async fn record(
        db: &PgPool,
        user_id: PrimaryKey,
        kind: &str,
        amount_cents: i64,
        description: &str,
        reference_key: &str,
    ) -> Result<()> {
        sqlx::query!(
            r#"
            INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (reference_key) WHERE reference_key <> '' DO NOTHING
            "#,
            user_id,
            kind,
            amount_cents,
            description,
            reference_key,
        )
        .execute(db)
        .await?;
        Ok(())
    }

    pub async fn list_recent_for_user(
        db: &PgPool,
        user_id: PrimaryKey,
        limit: i64,
    ) -> Result<Vec<Self>> {
        let rows = sqlx::query!(
            r#"
            SELECT id, user_id, kind, amount_cents, description, created_at
              FROM billing_ledger
             WHERE user_id = $1
             ORDER BY created_at DESC
             LIMIT $2
            "#,
            user_id,
            limit.clamp(1, 50),
        )
        .fetch_all(db)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| Self {
                id: r.id,
                user_id: r.user_id,
                kind: r.kind,
                amount_cents: r.amount_cents,
                description: r.description,
                created_at: r.created_at,
            })
            .collect())
    }
}

/// Sums ALL usage accrued by `owner_user_id` in the active UTC billing month,
/// including rows from deleted projects, environments, or services so deleting
/// resources can never erase a bill.
pub async fn current_month_owner_usage<'e, E>(
    exec: E,
    owner_user_id: PrimaryKey,
) -> Result<(i64, i64, i64, i64, i64)>
where
    E: Executor<'e, Database = Postgres>,
{
    let (since, until, _) = current_month_window(Utc::now());
    let r = sqlx::query!(
        r#"
        SELECT COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
               COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS "mem!",
               COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS "disk!",
               COALESCE(SUM(egress_bytes), 0)::BIGINT AS "egress!",
               COALESCE(SUM(build_seconds), 0)::BIGINT AS "builds!"
          FROM usage_buckets
         WHERE owner_user_id = $1
           AND bucket_hour >= $2
           AND bucket_hour <= $3
        "#,
        owner_user_id,
        since,
        until,
    )
    .fetch_one(exec)
    .await?;
    Ok((r.vcpu, r.mem, r.disk, r.egress, r.builds))
}

/// Sums ALL unsettled (`billed_at IS NULL`) usage accrued by `owner_user_id`
/// across all time so starter credits are compared against true unbilled spend
/// (and never silently reset at month rollover).
pub async fn unbilled_owner_cost_cents<'e, E>(
    exec: E,
    owner_user_id: PrimaryKey,
    pricing: &BillingPricingConfig,
) -> Result<i64>
where
    E: Executor<'e, Database = Postgres>,
{
    let r = sqlx::query!(
        r#"
        SELECT COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
               COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS "mem!",
               COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS "disk!",
               COALESCE(SUM(egress_bytes), 0)::BIGINT AS "egress!",
               COALESCE(SUM(build_seconds), 0)::BIGINT AS "builds!"
          FROM usage_buckets
         WHERE owner_user_id = $1
           AND billed_at IS NULL
        "#,
        owner_user_id,
    )
    .fetch_one(exec)
    .await?;
    Ok(pricing
        .estimate_cost(r.vcpu, r.mem, r.disk, r.egress, r.builds)
        .total_cents)
}

#[derive(Debug, Clone, Serialize)]
pub struct AccountBillingOverview {
    pub period_label: String,
    pub cost: UsageCostBreakdown,
    pub credit_balance_cents: i64,
    pub pro_monthly_credit_total_cents: i64,
    pub pro_monthly_credit_remaining_cents: i64,
    pub remaining_credit_cents: i64,
    pub net_due_cents: i64,
    pub soft_limit_cents: i64,
    pub hard_limit_cents: i64,
    pub cloud_compute_suspended: bool,
    pub suspended_reason: String,
    pub ledger: Vec<BillingLedgerEntry>,
}

impl AccountBillingOverview {
    pub fn credit_display(&self) -> String {
        format_cents(self.credit_balance_cents)
    }

    pub fn pro_monthly_credit_total_display(&self) -> String {
        format_whole_or_cents(self.pro_monthly_credit_total_cents)
    }

    pub fn pro_monthly_credit_remaining_display(&self) -> String {
        format_cents(self.pro_monthly_credit_remaining_cents)
    }

    pub fn remaining_credit_display(&self) -> String {
        format_cents(self.remaining_credit_cents)
    }

    pub fn net_due_display(&self) -> String {
        format_cents(self.net_due_cents)
    }

    pub fn soft_limit_dollars(&self) -> i64 {
        (self.soft_limit_cents / 100).max(1)
    }

    pub fn hard_limit_dollars(&self) -> i64 {
        (self.hard_limit_cents / 100).max(1)
    }

    pub fn soft_limit_display(&self) -> String {
        format_cents(self.soft_limit_cents)
    }

    pub fn hard_limit_display(&self) -> String {
        format_cents(self.hard_limit_cents)
    }
}

/// Loads a user's billing overview using an already-loaded `pricing` config.
/// When `ensure_account` is `false` (e.g. non-Cloud-Compute read views), never
/// writes a `user_billing_accounts` row or trial credit ledger entry on `GET`.
pub async fn load_account_billing_overview(
    db: &PgPool,
    user_id: PrimaryKey,
    role: &Role,
    pricing: &BillingPricingConfig,
    ensure_account: bool,
) -> Result<AccountBillingOverview> {
    let now = Utc::now();
    let (month_start, _, period_label) = current_month_window(now);
    let ym = now.format("%Y-%m").to_string();
    let (acct_res, usage_res, unbilled_res, settled_res, ledger_res) = tokio::join!(
        async {
            if ensure_account {
                UserBillingAccount::ensure_for_user(db, user_id).await
            } else {
                Ok(UserBillingAccount::find_for_user(db, user_id)
                    .await?
                    .unwrap_or_else(|| UserBillingAccount::default_view(user_id, pricing)))
            }
        },
        current_month_owner_usage(db, user_id),
        unbilled_owner_cost_cents(db, user_id, pricing),
        sqlx::query_scalar!(
            r#"
            SELECT COALESCE(SUM(ABS(amount_cents)), 0)::BIGINT AS "settled!"
              FROM billing_ledger
             WHERE user_id = $1
               AND kind = 'stripe_meter_sync'
               AND created_at >= $2
            "#,
            user_id,
            month_start,
        )
        .fetch_one(db),
        BillingLedgerEntry::list_recent_for_user(db, user_id, 10),
    );
    let acct = acct_res?;
    let (vcpu, mem, disk, egress, builds) = usage_res?;
    let unbilled_cents = unbilled_res?;
    let settled_this_month_cents = settled_res.unwrap_or(0).max(0);
    let cost = pricing.estimate_cost(vcpu, mem, disk, egress, builds);
    let pro_monthly_credit_total_cents = if *role == Role::Professional {
        pricing.pro_monthly_credit_cents.max(0)
    } else {
        0
    };
    let pro_monthly_avail = acct.remaining_pro_monthly_credit_cents(role, pricing, &ym);
    let unbilled_after_pro = unbilled_cents.saturating_sub(pro_monthly_avail).max(0);
    let pro_monthly_credit_remaining_cents =
        pro_monthly_avail.saturating_sub(unbilled_cents).max(0);
    let persistent_remaining_cents = acct
        .credit_balance_cents
        .saturating_sub(unbilled_after_pro)
        .max(0);
    let remaining_credit_cents =
        pro_monthly_credit_remaining_cents.saturating_add(persistent_remaining_cents);
    let net_due_cents = settled_this_month_cents.saturating_add(
        unbilled_after_pro
            .saturating_sub(acct.credit_balance_cents)
            .max(0),
    );
    let soft_limit_cents = acct.effective_soft_limit_cents(pricing);
    let hard_limit_cents = acct.effective_hard_limit_cents(pricing);

    Ok(AccountBillingOverview {
        period_label,
        cost,
        credit_balance_cents: acct.credit_balance_cents,
        pro_monthly_credit_total_cents,
        pro_monthly_credit_remaining_cents,
        remaining_credit_cents,
        net_due_cents,
        soft_limit_cents,
        hard_limit_cents,
        cloud_compute_suspended: acct.cloud_compute_suspended,
        suspended_reason: acct.suspended_reason,
        ledger: ledger_res.unwrap_or_default(),
    })
}

/// Phase 4 transactional pre-deploy anti-abuse & budget gate enforced INSIDE
/// `deploy_service_inner`'s DB transaction under a per-owner advisory lock so
/// concurrent deploys can never race past `max_cloud_services` or
/// `max_builds_per_hour`, and in-flight `'building'`/`'deploying'` services are
/// counted accurately.
pub async fn check_cloud_compute_deploy_allowed_tx(
    tx: &mut Transaction<'_, Postgres>,
    actor: &User,
    owner_user_id: PrimaryKey,
    service: &Service,
) -> Result<()> {
    let caps = crate::infra::capabilities::current();
    if !caps.cloud_compute_enabled || actor.is_admin() {
        return Ok(());
    }
    check_cloud_compute_deploy_allowed_tx_inner(tx, actor, owner_user_id, service).await
}

pub(crate) async fn check_cloud_compute_deploy_allowed_tx_inner(
    tx: &mut Transaction<'_, Postgres>,
    actor: &User,
    owner_user_id: PrimaryKey,
    service: &Service,
) -> Result<()> {
    if actor.is_admin() {
        return Ok(());
    }

    // Serialize deploy quota checks per billing owner inside the transaction.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('cloud-deploy-quota'), $1)")
        .bind(owner_user_id)
        .execute(&mut **tx)
        .await?;

    let owner = if owner_user_id == actor.id {
        actor.clone()
    } else {
        User::find_by_id(&mut **tx, owner_user_id).await?
    };
    if owner.is_admin() {
        return Ok(());
    }

    let pricing = BillingPricingConfig::load(&mut **tx).await?;
    let acct = match UserBillingAccount::find_for_user(&mut **tx, owner.id).await? {
        Some(a) => a,
        None => {
            sqlx::query!(
                r#"
                INSERT INTO user_billing_accounts (user_id, credit_balance_cents)
                VALUES ($1, $2)
                ON CONFLICT (user_id) DO NOTHING
                "#,
                owner.id,
                pricing.free_trial_credit_cents,
            )
            .execute(&mut **tx)
            .await?;
            if pricing.free_trial_credit_cents > 0 {
                let ref_key = format!("trial-credit-u{}", owner.id);
                sqlx::query!(
                    r#"
                    INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
                    VALUES ($1, 'trial_credit', $2, 'Included Cloud Compute starter credit', $3)
                    ON CONFLICT (reference_key) WHERE reference_key <> '' DO NOTHING
                    "#,
                    owner.id,
                    pricing.free_trial_credit_cents,
                    ref_key,
                )
                .execute(&mut **tx)
                .await?;
            }
            UserBillingAccount::find_for_user(&mut **tx, owner.id)
                .await?
                .unwrap_or_else(|| UserBillingAccount::default_view(owner.id, &pricing))
        }
    };

    if acct.cloud_compute_suspended {
        let reason = if acct.suspended_reason.is_empty() {
            "Deployments are currently suspended for this account."
        } else {
            &acct.suspended_reason
        };
        return Err(AppError::Forbidden(format!(
            "{reason} Visit /usage to review credits and spend limits."
        )));
    }

    let (vcpu, mem, disk, egress, builds) = current_month_owner_usage(&mut **tx, owner.id).await?;
    let spend_cents = pricing
        .estimate_cost(vcpu, mem, disk, egress, builds)
        .total_cents;
    let unbilled_cents = unbilled_owner_cost_cents(&mut **tx, owner.id, &pricing).await?;

    let is_paid = owner.role == Role::Professional;
    let remaining_credits = acct.credit_balance_cents.saturating_sub(unbilled_cents);
    if pricing.require_payment_method_for_cloud && !is_paid && remaining_credits <= 0 {
        return Err(AppError::Forbidden(
            "Deployments require an active Professional plan or available starter credits. Visit /upgrade to add a payment method."
                .into(),
        ));
    }

    let hard_limit = acct.effective_hard_limit_cents(&pricing);
    if hard_limit > 0 && spend_cents >= hard_limit {
        return Err(AppError::Forbidden(format!(
            "Monthly spend limit ({}) reached. Increase your hard spend limit on /usage to resume deploys.",
            format_cents(hard_limit)
        )));
    }

    // Active Cloud Compute service quota: counts `running`, `building`, AND
    // `deploying` services (`s.id <> $2` allows redeploying an already-active
    // service while still blocking when `max_services == 0`).
    let max_services = if is_paid {
        pricing.max_cloud_services_pro
    } else {
        pricing.max_cloud_services_free
    };
    let active_count: i64 = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*)::BIGINT
          FROM services s
          JOIN projects p ON p.id = s.project_id
         WHERE p.user_id = $1
           AND s.id <> $2
           AND s.status IN ('running', 'building', 'deploying')
           AND s.scheduled_delete_at IS NULL
           AND s.runtime_id NOT LIKE 'builtin:%'
        "#,
        owner.id,
        service.id,
    )
    .fetch_one(&mut **tx)
    .await?
    .unwrap_or(0);
    if active_count >= i64::from(max_services) {
        return Err(AppError::Forbidden(format!(
            "Active service limit reached ({active_count}/{max_services}). Stop an unused service or upgrade on /upgrade."
        )));
    }

    // Rolling 1-hour deploy/build rate quota.
    let max_builds_hr = if is_paid {
        pricing.max_builds_per_hour_pro
    } else {
        pricing.max_builds_per_hour_free
    };
    let recent_deploys: i64 = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*)::BIGINT
          FROM deployments d
          JOIN services s ON s.id = d.service_id
          JOIN projects p ON p.id = s.project_id
         WHERE p.user_id = $1
           AND d.created_at >= NOW() - INTERVAL '1 hour'
        "#,
        owner.id,
    )
    .fetch_one(&mut **tx)
    .await?
    .unwrap_or(0);
    if recent_deploys >= i64::from(max_builds_hr) {
        return Err(AppError::TooManyRequests(format!(
            "Hourly deploy quota reached ({recent_deploys}/{max_builds_hr} deploys in the last hour). Please wait a few minutes before deploying again."
        )));
    }

    Ok(())
}

/// Non-transactional wrapper used by non-deploy entry points (e.g. `wake_service`).
pub async fn check_cloud_compute_deploy_allowed(
    db: &PgPool,
    actor: &User,
    owner_user_id: PrimaryKey,
    service: &Service,
) -> Result<()> {
    let mut tx = db.begin().await?;
    check_cloud_compute_deploy_allowed_tx(&mut tx, actor, owner_user_id, service).await?;
    tx.commit().await?;
    Ok(())
}

/// Immediately stops every active/in-flight Cloud Compute service owned by
/// `user_id` (`running`, `deploying`, `building`, `sleeping`), cancels queued
/// `fleet_deploy_jobs` (wiping encrypted secrets), cleans up Fleet routes, and
/// stops local Docker slots if hybrid mode is active. Uses a single batched
/// query instead of nested project/env/service loops.
pub async fn stop_all_user_cloud_services(db: &PgPool, user_id: PrimaryKey) -> Result<usize> {
    let rows = sqlx::query!(
        r#"
        SELECT s.id AS service_id,
               s.project_id,
               s.environment_id
          FROM services s
          JOIN projects p ON p.id = s.project_id
         WHERE p.user_id = $1
           AND s.status IN ('running', 'deploying', 'building', 'sleeping')
           AND s.runtime_id NOT LIKE 'builtin:%'
        "#,
        user_id,
    )
    .fetch_all(db)
    .await?;
    if rows.is_empty() {
        return Ok(0);
    }

    let service_ids: Vec<PrimaryKey> = rows.iter().map(|r| r.service_id).collect();
    // Cancel all queued Fleet deploy jobs immediately and wipe encrypted specs.
    let _ = sqlx::query!(
        r#"
        UPDATE fleet_deploy_jobs
           SET status = 'cancelled',
               spec_json_encrypted = '',
               error_message = 'Cancelled: account Cloud Compute suspended',
               updated_at = NOW()
         WHERE service_id = ANY($1)
           AND status = 'queued'
        "#,
        &service_ids,
    )
    .execute(db)
    .await;

    let local_docker = crate::infra::capabilities::current().local_docker_workloads_enabled();
    let driver = crate::infra::docker::DockerDriver;
    let mut stopped = 0usize;

    for r in rows {
        let (proj_res, env_res, svc_res) = tokio::join!(
            Project::find_by_id(db, r.project_id),
            Environment::find_by_id(db, r.environment_id),
            Service::find_by_id(db, r.service_id),
        );
        let (Ok(project), Ok(env), Ok(svc)) = (proj_res, env_res, svc_res) else {
            continue;
        };
        if svc.is_native_builtin_plugin() {
            continue;
        }
        crate::infra::fleet::cleanup_service_fleet_routes(db, svc.id).await;
        crate::infra::fleet::enqueue_service_stop(db, &project, &env, &svc, None).await;
        if local_docker {
            let _ = driver
                .stop_all_slots(
                    project.slug.as_str(),
                    env.slug.as_str(),
                    svc.slug.as_str(),
                    &svc.runtime_id,
                )
                .await;
        }
        let _ = Service::update_runtime_state(
            db,
            svc.id,
            crate::domain::value_objects::orchestrator::ServiceStatus::Stopped,
            &svc.runtime_id,
            false,
        )
        .await;
        stopped += 1;
    }
    Ok(stopped)
}

/// Periodic 60s Phase 3 background budget enforcer + suspended-account sweeper
/// Background enforcement loop (runs every minute):
/// - Soft-limit warning alert (once per month)
/// - Hard-limit / starter-credit exhaustion enforcement (stops Cloud Compute services + alerts)
/// - Closed-hour credit settlement & Stripe Billing Meters sync
pub async fn enforce_budgets_and_sync_billing(db: &PgPool) {
    if !crate::infra::capabilities::current().cloud_compute_enabled {
        return;
    }
    let should_settle = {
        let last = LAST_SETTLEMENT_AT.lock().unwrap_or_else(|e| e.into_inner());
        last.is_none_or(|ts| ts.elapsed() >= SETTLEMENT_INTERVAL)
    };
    if should_settle {
        *LAST_SETTLEMENT_AT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }
    enforce_budgets_and_sync_billing_inner(db, should_settle).await;
}

pub(crate) async fn enforce_budgets_and_sync_billing_inner(db: &PgPool, run_settlement: bool) {
    let Ok(pricing) = BillingPricingConfig::load(db).await else {
        return;
    };
    let now = Utc::now();
    let (since, until, _) = current_month_window(now);
    let ym = now.format("%Y-%m").to_string();

    // 0. Auto-resume accounts suspended solely for a prior calendar month's
    //    monthly spend cap once the new billing month rolls over (provided
    //    current-month spend is below their cap and they have a paid plan or
    //    remaining starter credits).
    if let Ok(rollover_candidates) = sqlx::query!(
        r#"
        SELECT uba.user_id,
               u.role AS "role!: Role",
               uba.credit_balance_cents,
               uba.hard_spend_limit_cents
          FROM user_billing_accounts uba
          JOIN users u ON u.id = uba.user_id
         WHERE uba.cloud_compute_suspended = TRUE
           AND uba.suspended_reason LIKE 'Monthly spend limit (%'
           AND COALESCE(uba.alert_hard_sent_month, '') <> $1
        "#,
        &ym,
    )
    .fetch_all(db)
    .await
    {
        for cand in rollover_candidates {
            let is_paid = cand.role == Role::Professional || cand.role == Role::Admin;
            let hard_limit = cand
                .hard_spend_limit_cents
                .unwrap_or(pricing.default_hard_limit_cents)
                .max(0);
            let (m_vcpu, m_mem, m_disk, m_egress, m_builds) =
                current_month_owner_usage(db, cand.user_id)
                    .await
                    .unwrap_or((0, 0, 0, 0, 0));
            let month_cost = pricing.estimate_cost(m_vcpu, m_mem, m_disk, m_egress, m_builds);
            let unbilled_cents = unbilled_owner_cost_cents(db, cand.user_id, &pricing)
                .await
                .unwrap_or(0);
            let has_funding = is_paid
                || !pricing.require_payment_method_for_cloud
                || unbilled_cents < cand.credit_balance_cents;
            let under_hard_cap = hard_limit == 0 || month_cost.total_cents < hard_limit;
            if has_funding && under_hard_cap {
                let _ = UserBillingAccount::set_suspended(db, cand.user_id, false, "").await;
            }
        }
    }

    // 1. Sweep any already-suspended users who still have an active/in-flight
    //    service (e.g., a deploy that finished just after suspension).
    if let Ok(stragglers) = sqlx::query_scalar!(
        r#"
        SELECT DISTINCT p.user_id
          FROM user_billing_accounts uba
          JOIN projects p ON p.user_id = uba.user_id
          JOIN services s ON s.project_id = p.id
         WHERE uba.cloud_compute_suspended = TRUE
           AND s.status IN ('running', 'deploying', 'building')
           AND s.runtime_id NOT LIKE 'builtin:%'
        "#
    )
    .fetch_all(db)
    .await
    {
        for uid in stragglers {
            let _ = stop_all_user_cloud_services(db, uid).await;
        }
    }

    // 2. Batch-aggregate current month & unbilled usage joined with billing
    //    account state (zero N+1 queries!).
    let Ok(rows) = sqlx::query!(
        r#"
        WITH month_usage AS (
            SELECT owner_user_id,
                   COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS vcpu,
                   COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS mem,
                   COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS disk,
                   COALESCE(SUM(egress_bytes), 0)::BIGINT AS egress,
                   COALESCE(SUM(build_seconds), 0)::BIGINT AS builds
              FROM usage_buckets
             WHERE bucket_hour >= $1
               AND bucket_hour <= $2
             GROUP BY owner_user_id
        ),
        unbilled_usage AS (
            SELECT owner_user_id,
                   COALESCE(SUM(vcpu_millis_seconds), 0)::BIGINT AS vcpu,
                   COALESCE(SUM(memory_mib_seconds), 0)::BIGINT AS mem,
                   COALESCE(SUM(disk_mib_seconds), 0)::BIGINT AS disk,
                   COALESCE(SUM(egress_bytes), 0)::BIGINT AS egress,
                   COALESCE(SUM(build_seconds), 0)::BIGINT AS builds
              FROM usage_buckets
             WHERE billed_at IS NULL
             GROUP BY owner_user_id
        )
        SELECT m.owner_user_id,
               u.role AS "role!: Role",
               m.vcpu AS "m_vcpu!",
               m.mem AS "m_mem!",
               m.disk AS "m_disk!",
               m.egress AS "m_egress!",
               m.builds AS "m_builds!",
               COALESCE(ub.vcpu, 0)::BIGINT AS "u_vcpu!",
               COALESCE(ub.mem, 0)::BIGINT AS "u_mem!",
               COALESCE(ub.disk, 0)::BIGINT AS "u_disk!",
               COALESCE(ub.egress, 0)::BIGINT AS "u_egress!",
               COALESCE(ub.builds, 0)::BIGINT AS "u_builds!",
               uba.credit_balance_cents AS "credit_balance_cents?",
               uba.soft_spend_limit_cents AS "soft_spend_limit_cents?",
               uba.hard_spend_limit_cents AS "hard_spend_limit_cents?",
               COALESCE(uba.cloud_compute_suspended, FALSE) AS "suspended!",
               COALESCE(uba.alert_soft_sent_month, '') AS "alert_soft_month!",
               COALESCE(uba.alert_hard_sent_month, '') AS "alert_hard_month!"
          FROM month_usage m
          JOIN users u ON u.id = m.owner_user_id
          LEFT JOIN unbilled_usage ub ON ub.owner_user_id = m.owner_user_id
          LEFT JOIN user_billing_accounts uba ON uba.user_id = m.owner_user_id
         WHERE u.role <> 'admin'
        "#,
        since,
        until,
    )
    .fetch_all(db)
    .await
    else {
        return;
    };

    for r in rows {
        let credit_balance = r
            .credit_balance_cents
            .unwrap_or(pricing.free_trial_credit_cents);
        let soft_limit = r
            .soft_spend_limit_cents
            .unwrap_or(pricing.default_soft_limit_cents)
            .max(0);
        let hard_limit = r
            .hard_spend_limit_cents
            .unwrap_or(pricing.default_hard_limit_cents)
            .max(0);

        let month_cost = pricing.estimate_cost(r.m_vcpu, r.m_mem, r.m_disk, r.m_egress, r.m_builds);
        let unbilled_cost =
            pricing.estimate_cost(r.u_vcpu, r.u_mem, r.u_disk, r.u_egress, r.u_builds);
        let is_paid = r.role == Role::Professional;
        let credits_exhausted = pricing.require_payment_method_for_cloud
            && !is_paid
            && unbilled_cost.total_cents >= credit_balance;

        let hit_hard =
            (hard_limit > 0 && month_cost.total_cents >= hard_limit) || credits_exhausted;
        if hit_hard && !r.suspended {
            let reason = if credits_exhausted {
                format!(
                    "Starter credits exhausted ({} used of {} credit).",
                    format_cents(unbilled_cost.total_cents),
                    format_cents(credit_balance)
                )
            } else {
                format!(
                    "Monthly spend limit ({}) reached ({}).",
                    format_cents(hard_limit),
                    format_cents(month_cost.total_cents)
                )
            };
            let _ = UserBillingAccount::set_suspended(db, r.owner_user_id, true, &reason).await;
            let stopped = stop_all_user_cloud_services(db, r.owner_user_id)
                .await
                .unwrap_or(0);
            if r.alert_hard_month != ym {
                let _ = sqlx::query!(
                    "UPDATE user_billing_accounts SET alert_hard_sent_month = $2, updated_at = NOW() WHERE user_id = $1",
                    r.owner_user_id,
                    &ym,
                )
                .execute(db)
                .await;
                let _ = crate::infra::alerts::emit_for_user_now(
                    db,
                    r.owner_user_id,
                    AlertEvent::BudgetExceeded,
                    "Spend limit reached",
                    &format!("{reason} Stopped {stopped} running service(s)."),
                    "/usage",
                    &format!("budget-hard-{}-{ym}", r.owner_user_id),
                )
                .await;
            }
            continue;
        }

        let warn_threshold = if !is_paid && pricing.require_payment_method_for_cloud {
            (credit_balance * 80 / 100).max(1)
        } else if soft_limit > 0 {
            soft_limit
        } else {
            (hard_limit * 80 / 100).max(1)
        };
        let tracked_spend = if !is_paid && pricing.require_payment_method_for_cloud {
            unbilled_cost.total_cents
        } else {
            month_cost.total_cents
        };
        if tracked_spend >= warn_threshold && r.alert_soft_month != ym {
            let _ = UserBillingAccount::ensure_for_user(db, r.owner_user_id).await;
            let _ = sqlx::query!(
                "UPDATE user_billing_accounts SET alert_soft_sent_month = $2, updated_at = NOW() WHERE user_id = $1",
                r.owner_user_id,
                &ym,
            )
            .execute(db)
            .await;
            let _ = crate::infra::alerts::emit_for_user_now(
                db,
                r.owner_user_id,
                AlertEvent::BudgetWarning,
                "Spend warning",
                &format!(
                    "Your usage reached {} (warning threshold: {}, hard cap: {}).",
                    format_cents(tracked_spend),
                    format_cents(warn_threshold),
                    format_cents(hard_limit)
                ),
                "/usage",
                &format!("budget-soft-{}-{ym}", r.owner_user_id),
            )
            .await;
        }
    }

    // 3. Periodic closed-hour credit settlement & Stripe Billing Meters sync.
    if run_settlement {
        let _ = settle_closed_hours_and_sync_stripe(db, &pricing).await;
    }
}

/// Settles closed unbilled usage buckets (`bucket_hour < current_hour - 5m`)
/// grouped per owner so:
/// 1. Sub-cent hours accumulate across hours until `>= 1 cent` (zero revenue loss).
/// 2. Starter / admin credits are deducted atomically FIRST (one-time credits
///    never silently reset at month rollover, and paid users never get billed
///    in Stripe for credit-covered usage).
/// 3. Free-tier users settle against their credits and mark `billed_at` cleanly
///    so they NEVER starve paid customers in Stripe sync!
async fn settle_closed_hours_and_sync_stripe(
    db: &PgPool,
    pricing: &BillingPricingConfig,
) -> Result<usize> {
    let closed_before = truncate_to_hour(Utc::now() - chrono::Duration::minutes(5));

    // Bulk-mark admin closed buckets billed in 1 query.
    let _ = sqlx::query!(
        r#"
        UPDATE usage_buckets ub
           SET billed_at = NOW()
          FROM users u
         WHERE ub.owner_user_id = u.id
           AND u.role = 'admin'
           AND ub.billed_at IS NULL
           AND ub.bucket_hour < $1
        "#,
        closed_before,
    )
    .execute(db)
    .await;

    let rows = sqlx::query!(
        r#"
        SELECT ub.owner_user_id,
               u.role AS "role!: Role",
               u.stripe_customer_id,
               MAX(ub.bucket_hour) AS "max_hour!",
               COALESCE(SUM(ub.vcpu_millis_seconds), 0)::BIGINT AS "vcpu!",
               COALESCE(SUM(ub.memory_mib_seconds), 0)::BIGINT AS "mem!",
               COALESCE(SUM(ub.disk_mib_seconds), 0)::BIGINT AS "disk!",
               COALESCE(SUM(ub.egress_bytes), 0)::BIGINT AS "egress!",
               COALESCE(SUM(ub.build_seconds), 0)::BIGINT AS "builds!"
          FROM usage_buckets ub
          JOIN users u ON u.id = ub.owner_user_id
         WHERE ub.billed_at IS NULL
           AND ub.bucket_hour < $1
           AND u.role <> 'admin'
         GROUP BY ub.owner_user_id, u.role, u.stripe_customer_id
         LIMIT 200
        "#,
        closed_before,
    )
    .fetch_all(db)
    .await?;

    if rows.is_empty() {
        return Ok(0);
    }

    let meter_event = pricing.stripe_meter_event_name.trim();
    let stripe_key = std::env::var("STRIPE_SECRET_KEY")
        .unwrap_or_default()
        .trim()
        .to_string();
    let stripe_ready = !meter_event.is_empty() && !stripe_key.is_empty();
    let client = crate::infra::plugins::hooks::trusted_http_client();
    let ym = Utc::now().format("%Y-%m").to_string();
    let mut settled = 0usize;

    for r in rows {
        let cost = pricing.estimate_cost(r.vcpu, r.mem, r.disk, r.egress, r.builds);
        // Leave sub-cent accumulated hours unbilled until they reach >= $0.01 so
        // tiny containers accumulate accurately without rounding away to $0.00.
        if cost.total_cents <= 0 {
            continue;
        }

        let acct = UserBillingAccount::ensure_for_user(db, r.owner_user_id).await?;
        // Consume expiring monthly included Pro credit first, then persistent
        // starter/bonus credits, then bill only net overage to Stripe.
        let avail_pro_monthly = acct.remaining_pro_monthly_credit_cents(&r.role, pricing, &ym);
        let applied_pro_monthly = avail_pro_monthly.min(cost.total_cents).max(0);
        let after_pro_monthly = cost.total_cents.saturating_sub(applied_pro_monthly).max(0);
        let applied_credit = acct.credit_balance_cents.min(after_pro_monthly).max(0);
        let billable_cents = after_pro_monthly.saturating_sub(applied_credit).max(0);
        let window_ts = r.max_hour.timestamp();
        let identifier = format!("hb-u{}-thru-{window_ts}", r.owner_user_id);

        // Paid customer with net billable amount > 0: emit Stripe meter event
        // first (idempotent via `identifier`) before marking buckets billed.
        if billable_cents > 0 && r.role == Role::Professional {
            if !stripe_ready {
                continue;
            }
            let decrypted_cust =
                crate::infra::encryption::decrypt_opt(r.stripe_customer_id.as_deref())
                    .ok()
                    .flatten()
                    .filter(|s| !s.trim().is_empty());
            let Some(cust_id) = decrypted_cust else {
                continue;
            };

            let value_str = billable_cents.to_string();
            let ts_str = window_ts.to_string();
            let resp = client
                .post("https://api.stripe.com/v1/billing/meter_events")
                .bearer_auth(&stripe_key)
                .form(&[
                    ("event_name", meter_event),
                    ("identifier", identifier.as_str()),
                    ("timestamp", ts_str.as_str()),
                    ("payload[stripe_customer_id]", cust_id.trim()),
                    ("payload[value]", value_str.as_str()),
                ])
                .send()
                .await;

            match resp {
                Ok(res) if res.status().is_success() => {}
                Ok(res) => {
                    warn!(
                        user_id = r.owner_user_id,
                        status = %res.status(),
                        "Stripe Billing Meter event submission returned non-2xx"
                    );
                    continue;
                }
                Err(err) => {
                    warn!(
                        user_id = r.owner_user_id,
                        error = %err.without_url(),
                        "Stripe Billing Meter network error"
                    );
                    continue;
                }
            }
        } else if billable_cents > 0 && r.role != Role::Professional && applied_credit == 0 {
            // Free user with 0 remaining credits whose overage is already handled
            // by hard-cap suspension: mark closed buckets settled so they never
            // starve paid customers in the `LIMIT 200` window.
        }

        // Atomically deduct applied credits, record ledger entries, and mark
        // closed buckets `billed_at = NOW()` inside one transaction.
        let mut tx = db.begin().await?;
        if applied_pro_monthly > 0 || applied_credit > 0 {
            let locked = sqlx::query!(
                r#"
                SELECT credit_balance_cents, pro_credit_month, pro_credit_used_cents
                  FROM user_billing_accounts
                 WHERE user_id = $1
                   FOR UPDATE
                "#,
                r.owner_user_id,
            )
            .fetch_one(&mut *tx)
            .await?;

            let mut new_credit_balance = locked.credit_balance_cents;
            let mut new_pro_month = locked.pro_credit_month;
            let mut new_pro_used = locked.pro_credit_used_cents;

            if applied_pro_monthly > 0 && r.role == Role::Professional {
                let base_used = if new_pro_month == ym {
                    new_pro_used.max(0)
                } else {
                    0
                };
                let fresh_avail = pricing
                    .pro_monthly_credit_cents
                    .saturating_sub(base_used)
                    .max(0);
                let actual_pro = fresh_avail.min(applied_pro_monthly).max(0);
                if actual_pro > 0 {
                    new_pro_month = ym.clone();
                    new_pro_used = base_used.saturating_add(actual_pro);
                    let pro_ref = format!("{identifier}-pro-credit");
                    let desc = format!(
                        "Applied Pro included monthly credit through {}",
                        r.max_hour.format("%Y-%m-%d %H:00 UTC")
                    );
                    sqlx::query!(
                        r#"
                        INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
                        VALUES ($1, 'pro_credit_applied', $2, $3, $4)
                        ON CONFLICT (reference_key) WHERE reference_key <> '' DO NOTHING
                        "#,
                        r.owner_user_id,
                        -actual_pro,
                        desc,
                        pro_ref,
                    )
                    .execute(&mut *tx)
                    .await?;
                }
            }

            if applied_credit > 0 {
                let actual_deduct = new_credit_balance.min(applied_credit).max(0);
                if actual_deduct > 0 {
                    new_credit_balance -= actual_deduct;
                    let credit_ref = format!("{identifier}-credit");
                    let desc = format!(
                        "Applied credits to cloud usage through {}",
                        r.max_hour.format("%Y-%m-%d %H:00 UTC")
                    );
                    sqlx::query!(
                        r#"
                        INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
                        VALUES ($1, 'credit_applied', $2, $3, $4)
                        ON CONFLICT (reference_key) WHERE reference_key <> '' DO NOTHING
                        "#,
                        r.owner_user_id,
                        -actual_deduct,
                        desc,
                        credit_ref,
                    )
                    .execute(&mut *tx)
                    .await?;
                }
            }

            sqlx::query!(
                r#"
                UPDATE user_billing_accounts
                   SET credit_balance_cents = $2,
                       pro_credit_month = $3,
                       pro_credit_used_cents = $4,
                       updated_at = NOW()
                 WHERE user_id = $1
                "#,
                r.owner_user_id,
                new_credit_balance,
                new_pro_month,
                new_pro_used,
            )
            .execute(&mut *tx)
            .await?;
        }
        if billable_cents > 0 && r.role == Role::Professional && stripe_ready {
            let desc = format!(
                "Synced net cloud usage through {} to Stripe meter",
                r.max_hour.format("%Y-%m-%d %H:00 UTC")
            );
            sqlx::query!(
                r#"
                INSERT INTO billing_ledger (user_id, kind, amount_cents, description, reference_key)
                VALUES ($1, 'stripe_meter_sync', $2, $3, $4)
                ON CONFLICT (reference_key) WHERE reference_key <> '' DO NOTHING
                "#,
                r.owner_user_id,
                -billable_cents,
                desc,
                identifier,
            )
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query!(
            r#"
            UPDATE usage_buckets
               SET billed_at = NOW()
             WHERE owner_user_id = $1
               AND bucket_hour <= $2
               AND billed_at IS NULL
            "#,
            r.owner_user_id,
            r.max_hour,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        settled += 1;
    }

    Ok(settled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_exact_integer_microdollar_costs_with_zero_float_drift() {
        let pricing = BillingPricingConfig::default();
        let cost = pricing.estimate_cost(3_600_000, 3_686_400, 3_686_400, 1_073_741_824, 600);
        assert_eq!(cost.compute_microdollars, 25_000);
        assert_eq!(cost.memory_microdollars, 12_500);
        assert_eq!(cost.disk_microdollars, 210);
        assert_eq!(cost.egress_microdollars, 45_000);
        assert_eq!(cost.build_microdollars, 0);
        assert_eq!(cost.total_microdollars, 82_710);
        assert_eq!(cost.total_cents, 8);
        assert_eq!(cost.total_display(), "$0.08");
        assert_eq!(cost.total_precise_display(), "$0.08");

        let tiny = pricing.estimate_cost(10_000, 0, 0, 0, 0);
        assert!(tiny.total_microdollars > 0);
        assert_eq!(tiny.total_display(), "$0.00");
        assert_eq!(tiny.total_precise_display(), "<$0.01");
    }

    #[test]
    fn formats_cents_and_microdollars_cleanly() {
        assert_eq!(format_cents(0), "$0.00");
        assert_eq!(format_cents(500), "$5.00");
        assert_eq!(format_cents(2549), "$25.49");
        assert_eq!(format_cents(-125), "-$1.25");
        assert_eq!(format_microdollars(0), "$0.00");
        assert_eq!(format_microdollars(1200), "<$0.01");
        assert_eq!(format_microdollars(25_000), "$0.03");
    }

    async fn seed_service(
        pool: &PgPool,
        owner: &User,
        slug: &str,
        status: &str,
    ) -> (PrimaryKey, PrimaryKey, Service) {
        use crate::domain::project::{CreateProject, Project};
        use crate::domain::service::{CreateService, Service};
        use crate::domain::value_objects::orchestrator::{AutoUpgradePolicy, ServiceSourceKind};
        use crate::domain::value_objects::slug::Slug;
        use std::collections::BTreeMap;

        let project = Project::create(
            pool,
            &CreateProject {
                user_id: owner.id,
                name: format!("Proj {slug}"),
                slug: Slug::parse(slug).unwrap(),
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
        let env = Environment::create(
            pool,
            project.id,
            "Production",
            &Slug::parse("prod").unwrap(),
            true,
        )
        .await
        .unwrap();
        let svc = Service::create(
            pool,
            &CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: String::new(),
                auto_upgrade: AutoUpgradePolicy::Security,
                name: format!("Svc {slug}"),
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
            },
        )
        .await
        .unwrap();
        sqlx::query!(
            "UPDATE services SET status = $2, runtime_id = $3 WHERE id = $1",
            svc.id,
            status,
            format!("hb-{slug}-prod-svc-blue"),
        )
        .execute(pool)
        .await
        .unwrap();
        let svc = Service::find_by_id(pool, svc.id).await.unwrap();
        (project.id, env.id, svc)
    }

    #[sqlx::test]
    async fn credits_ledger_clamping_and_spend_limit_auto_resume_guards(pool: PgPool) {
        use crate::test_support::insert_user;

        let free_user = insert_user(&pool, "bill-free@example.com", Role::Free, "127.0.0.1").await;
        let pro_user = insert_user(
            &pool,
            "bill-pro@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;

        // 1. Starter credit minting is strictly idempotent (never double-granted).
        let a1 = UserBillingAccount::ensure_for_user(&pool, free_user.id)
            .await
            .unwrap();
        let a2 = UserBillingAccount::ensure_for_user(&pool, free_user.id)
            .await
            .unwrap();
        assert_eq!(a1.credit_balance_cents, 500);
        assert_eq!(a2.credit_balance_cents, 500);
        let ledger = BillingLedgerEntry::list_recent_for_user(&pool, free_user.id, 10)
            .await
            .unwrap();
        assert_eq!(ledger.len(), 1);
        assert_eq!(ledger[0].amount_cents, 500);

        // 2. Negative credit adjustment clamps at $0 and records exact clamped delta (-$5.00, not -$9.00).
        UserBillingAccount::adjust_credits(&pool, free_user.id, -900, "Clawback")
            .await
            .unwrap();
        let clamped = UserBillingAccount::find_for_user(&pool, free_user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(clamped.credit_balance_cents, 0);
        let ledger = BillingLedgerEntry::list_recent_for_user(&pool, free_user.id, 10)
            .await
            .unwrap();
        assert_eq!(ledger[0].amount_cents, -500);

        // 3. Raising monthly spend limits MUST NOT bypass admin suspension or starter credit exhaustion.
        UserBillingAccount::set_suspended(&pool, free_user.id, true, "Admin kill switch: abuse")
            .await
            .unwrap();
        UserBillingAccount::update_spend_limits(&pool, &free_user, 50_000, 100_000)
            .await
            .unwrap();
        assert!(UserBillingAccount::is_suspended(&pool, free_user.id).await);

        UserBillingAccount::set_suspended(
            &pool,
            free_user.id,
            true,
            "Starter credits exhausted ($5.00 used of $5.00 credit).",
        )
        .await
        .unwrap();
        UserBillingAccount::update_spend_limits(&pool, &free_user, 50_000, 100_000)
            .await
            .unwrap();
        assert!(UserBillingAccount::is_suspended(&pool, free_user.id).await);

        // 4. Raising monthly spend limit DOES auto-resume a Pro user paused only by their own hard cap.
        UserBillingAccount::set_suspended(
            &pool,
            pro_user.id,
            true,
            "Monthly spend limit ($10.00) reached ($10.05).",
        )
        .await
        .unwrap();
        UserBillingAccount::update_spend_limits(&pool, &pro_user, 2000, 5000)
            .await
            .unwrap();
        assert!(!UserBillingAccount::is_suspended(&pool, pro_user.id).await);
    }

    #[sqlx::test]
    async fn deploy_quota_gate_enforces_credits_active_service_cap_and_rate_limit(pool: PgPool) {
        use crate::test_support::insert_user;

        let free_user = insert_user(&pool, "quota-free@example.com", Role::Free, "127.0.0.1").await;
        let pro_user = insert_user(
            &pool,
            "quota-pro@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let mut pricing = BillingPricingConfig::load(&pool).await.unwrap();
        pricing.max_cloud_services_free = 1;
        pricing.max_builds_per_hour_free = 2;
        pricing.require_payment_method_for_cloud = true;
        pricing.save(&pool).await.unwrap();

        // Free user with starter credits and 0 active services is allowed.
        let (_, _, svc1) = seed_service(&pool, &free_user, "q-svc-1", "stopped").await;
        let (_, _, svc2) = seed_service(&pool, &free_user, "q-svc-2", "stopped").await;
        {
            let mut tx = pool.begin().await.unwrap();
            assert!(
                check_cloud_compute_deploy_allowed_tx_inner(
                    &mut tx,
                    &free_user,
                    free_user.id,
                    &svc1
                )
                .await
                .is_ok()
            );
            tx.rollback().await.unwrap();
        }

        // Once svc1 is building/running, deploying svc2 exceeds max_cloud_services_free = 1,
        // while re-deploying svc1 itself is still allowed.
        sqlx::query!(
            "UPDATE services SET status = 'building' WHERE id = $1",
            svc1.id
        )
        .execute(&pool)
        .await
        .unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            assert!(
                check_cloud_compute_deploy_allowed_tx_inner(
                    &mut tx,
                    &free_user,
                    free_user.id,
                    &svc1
                )
                .await
                .is_ok()
            );
            let err = check_cloud_compute_deploy_allowed_tx_inner(
                &mut tx,
                &free_user,
                free_user.id,
                &svc2,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("(1/1)"));
            tx.rollback().await.unwrap();
        }

        // Draining credits to $0 blocks Free user deploys when payment gate is ON,
        // while Pro user with $0 credits can still deploy.
        UserBillingAccount::adjust_credits(&pool, free_user.id, -500, "Drained")
            .await
            .unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            let err = check_cloud_compute_deploy_allowed_tx_inner(
                &mut tx,
                &free_user,
                free_user.id,
                &svc1,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("starter credits"));
            tx.rollback().await.unwrap();
        }

        let (_, _, pro_svc) = seed_service(&pool, &pro_user, "q-pro-1", "stopped").await;
        UserBillingAccount::ensure_for_user(&pool, pro_user.id)
            .await
            .unwrap();
        UserBillingAccount::adjust_credits(&pool, pro_user.id, -500, "Drained")
            .await
            .unwrap();
        {
            let mut tx = pool.begin().await.unwrap();
            assert!(
                check_cloud_compute_deploy_allowed_tx_inner(
                    &mut tx,
                    &pro_user,
                    pro_user.id,
                    &pro_svc
                )
                .await
                .is_ok()
            );
            tx.rollback().await.unwrap();
        }

        // Hourly deploy rate limit blocks once 2 recent deployments exist for free_user.
        UserBillingAccount::adjust_credits(&pool, free_user.id, 500, "Restore")
            .await
            .unwrap();
        for _ in 0..2 {
            sqlx::query!(
                "INSERT INTO deployments (service_id, status, summary, logs) VALUES ($1, 'succeeded', 'ok', '')",
                svc1.id
            )
            .execute(&pool)
            .await
            .unwrap();
        }
        {
            let mut tx = pool.begin().await.unwrap();
            let err = check_cloud_compute_deploy_allowed_tx_inner(
                &mut tx,
                &free_user,
                free_user.id,
                &svc1,
            )
            .await
            .unwrap_err();
            assert!(err.to_string().contains("Hourly deploy quota reached"));
            tx.rollback().await.unwrap();
        }
    }

    #[sqlx::test]
    async fn enforcement_suspends_on_credit_exhaustion_cancels_jobs_and_settles_subcent_hours(
        pool: PgPool,
    ) {
        use crate::domain::fleet::{FleetDeployJob, FleetNode};
        use crate::domain::usage::{UsageBucket, UsageSample};
        use crate::test_support::insert_user;

        let free_user = insert_user(&pool, "enf-free@example.com", Role::Free, "127.0.0.1").await;
        let subcent_user =
            insert_user(&pool, "enf-subcent@example.com", Role::Free, "127.0.0.1").await;

        let (p_id, e_id, s_svc) = seed_service(&pool, &free_user, "enf-svc", "running").await;
        let (sp_id, se_id, ss_svc) = seed_service(&pool, &subcent_user, "sub-svc", "running").await;
        let s_id = s_svc.id;
        let ss_id = ss_svc.id;

        // Enqueue a queued Fleet job with an encrypted spec for free_user so we
        // verify suspension cancels it and wipes `spec_json_encrypted`.
        let node = FleetNode::create(
            &pool,
            "AWS Worker 1",
            "us-east",
            "",
            "hash-enf-test-node",
            "hb_node_enf",
        )
        .await
        .unwrap();
        let queued_job = FleetDeployJob::enqueue(
            &pool,
            node.id,
            s_id,
            None,
            "deploy",
            "enc:v1:secret-payload",
        )
        .await
        .unwrap();

        // Give free_user $5.40 worth of closed usage (120 GiB egress @ $0.045/GiB) -> exceeds $5.00 starter credit.
        let closed_hour = truncate_to_hour(Utc::now() - chrono::Duration::hours(2));
        UsageBucket::record_samples(
            &pool,
            &[UsageSample {
                owner_user_id: free_user.id,
                team_id: None,
                project_id: p_id,
                environment_id: e_id,
                service_id: s_id,
                service_name: "enf-svc".to_string(),
                bucket_hour: closed_hour,
                vcpu_millis_seconds: 0,
                memory_mib_seconds: 0,
                disk_mib_seconds: 0,
                egress_bytes: 120 * 1_073_741_824,
                ingress_bytes: 0,
                build_seconds: 0,
                sample_count: 1,
            }],
        )
        .await
        .unwrap();

        // Give subcent_user 3 separate closed hours each worth $0.004 (total $0.012 -> 1 cent when accumulated!).
        // 1 GiB egress = $0.045 = 45,000 microdollars -> 95,443,718 bytes ~= 4,000 microdollars ($0.004).
        let sub_samples: Vec<UsageSample> = (2..=4)
            .map(|hrs_ago| UsageSample {
                owner_user_id: subcent_user.id,
                team_id: None,
                project_id: sp_id,
                environment_id: se_id,
                service_id: ss_id,
                service_name: "sub-svc".to_string(),
                bucket_hour: truncate_to_hour(Utc::now() - chrono::Duration::hours(hrs_ago)),
                vcpu_millis_seconds: 0,
                memory_mib_seconds: 0,
                disk_mib_seconds: 0,
                egress_bytes: 95_443_718,
                ingress_bytes: 0,
                build_seconds: 0,
                sample_count: 1,
            })
            .collect();
        UsageBucket::record_samples(&pool, &sub_samples)
            .await
            .unwrap();

        enforce_budgets_and_sync_billing_inner(&pool, true).await;

        // 1. free_user is suspended for starter credit exhaustion, service stopped, queued job cancelled & wiped.
        let free_acct = UserBillingAccount::find_for_user(&pool, free_user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(free_acct.cloud_compute_suspended);
        assert!(
            free_acct
                .suspended_reason
                .starts_with("Starter credits exhausted")
        );
        // Credits were atomically deducted to $0 during settlement.
        assert_eq!(free_acct.credit_balance_cents, 0);

        let svc_status: String =
            sqlx::query_scalar!("SELECT status FROM services WHERE id = $1", s_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(svc_status, "stopped");

        let job = sqlx::query!(
            "SELECT status, spec_json_encrypted FROM fleet_deploy_jobs WHERE id = $1",
            queued_job.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(job.status, "cancelled");
        assert!(job.spec_json_encrypted.is_empty());

        // 2. subcent_user's 3 sub-cent hours accumulated to 1 cent and settled cleanly against credits!
        let sub_acct = UserBillingAccount::find_for_user(&pool, subcent_user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(!sub_acct.cloud_compute_suspended);
        assert_eq!(sub_acct.credit_balance_cents, 499);
        let unbilled_left: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*)::BIGINT FROM usage_buckets WHERE owner_user_id = $1 AND billed_at IS NULL",
            subcent_user.id,
        )
        .fetch_one(&pool)
        .await
        .unwrap()
        .unwrap_or(0);
        assert_eq!(unbilled_left, 0);
    }

    #[test]
    fn pricing_display_helpers_format_whole_and_fractional_amounts() {
        assert_eq!(format_whole_or_cents(500), "$5");
        assert_eq!(format_whole_or_cents(2_500), "$25");
        assert_eq!(format_whole_or_cents(550), "$5.50");
        assert_eq!(format_whole_or_cents(-100), "-$1");
        assert_eq!(format_whole_or_cents(-125), "-$1.25");

        let cfg = BillingPricingConfig::default();
        assert_eq!(cfg.free_trial_credit_display(), "$5");
        assert_eq!(cfg.pro_monthly_credit_display(), "$5");
        assert_eq!(cfg.default_soft_limit_display(), "$25");
        assert_eq!(cfg.default_hard_limit_display(), "$50");
    }

    #[sqlx::test]
    async fn pro_monthly_credit_covers_usage_resets_monthly_and_excludes_free_users(pool: PgPool) {
        use crate::domain::usage::{UsageBucket, UsageSample};
        use crate::test_support::insert_user;

        let pro_user = insert_user(
            &pool,
            "pro-monthly@example.com",
            Role::Professional,
            "127.0.0.1",
        )
        .await;
        let free_user =
            insert_user(&pool, "free-monthly@example.com", Role::Free, "127.0.0.1").await;

        let pricing = BillingPricingConfig::load(&pool).await.unwrap();
        assert_eq!(pricing.pro_monthly_credit_cents, 500);

        // Drain pro_user's one-time starter credit so only the $5/mo Pro included credit remains.
        UserBillingAccount::ensure_for_user(&pool, pro_user.id)
            .await
            .unwrap();
        UserBillingAccount::adjust_credits(&pool, pro_user.id, -500, "Starter credit used")
            .await
            .unwrap();

        let (p_id, e_id, svc) = seed_service(&pool, &pro_user, "pro-credit-svc", "running").await;

        // Record $3.60 of closed usage (80 GiB egress @ $0.045/GiB).
        let h1 = truncate_to_hour(Utc::now() - chrono::Duration::hours(3));
        UsageBucket::record_samples(
            &pool,
            &[UsageSample {
                owner_user_id: pro_user.id,
                team_id: None,
                project_id: p_id,
                environment_id: e_id,
                service_id: svc.id,
                service_name: "pro-credit-svc".to_string(),
                bucket_hour: h1,
                vcpu_millis_seconds: 0,
                memory_mib_seconds: 0,
                disk_mib_seconds: 0,
                egress_bytes: 80 * 1_073_741_824,
                ingress_bytes: 0,
                build_seconds: 0,
                sample_count: 1,
            }],
        )
        .await
        .unwrap();

        // Pre-settlement overview: $1.40 monthly Pro credit left, $0.00 net due.
        let before =
            load_account_billing_overview(&pool, pro_user.id, &Role::Professional, &pricing, false)
                .await
                .unwrap();
        assert_eq!(before.pro_monthly_credit_total_cents, 500);
        assert_eq!(before.pro_monthly_credit_remaining_cents, 140);
        assert_eq!(before.remaining_credit_cents, 140);
        assert_eq!(before.net_due_cents, 0);

        // Settle closed hour: consumes $3.60 from monthly Pro credit without requiring Stripe.
        enforce_budgets_and_sync_billing_inner(&pool, true).await;

        let after =
            load_account_billing_overview(&pool, pro_user.id, &Role::Professional, &pricing, false)
                .await
                .unwrap();
        assert_eq!(after.pro_monthly_credit_remaining_cents, 140);
        assert_eq!(after.remaining_credit_cents, 140);
        assert_eq!(after.net_due_cents, 0);
        assert!(
            after
                .ledger
                .iter()
                .any(|e| e.kind == "pro_credit_applied" && e.amount_cents == -360)
        );

        // Add $2.25 more usage (50 GiB egress): exhausts remaining $1.40 Pro credit and leaves $0.85 net due.
        let h2 = truncate_to_hour(Utc::now() - chrono::Duration::hours(2));
        UsageBucket::record_samples(
            &pool,
            &[UsageSample {
                owner_user_id: pro_user.id,
                team_id: None,
                project_id: p_id,
                environment_id: e_id,
                service_id: svc.id,
                service_name: "pro-credit-svc".to_string(),
                bucket_hour: h2,
                vcpu_millis_seconds: 0,
                memory_mib_seconds: 0,
                disk_mib_seconds: 0,
                egress_bytes: 50 * 1_073_741_824,
                ingress_bytes: 0,
                build_seconds: 0,
                sample_count: 1,
            }],
        )
        .await
        .unwrap();

        let overage =
            load_account_billing_overview(&pool, pro_user.id, &Role::Professional, &pricing, false)
                .await
                .unwrap();
        assert_eq!(overage.pro_monthly_credit_remaining_cents, 0);
        assert_eq!(overage.net_due_cents, 85);

        // Month rollover resets monthly Pro credit cleanly to $5.00 (no hoarding).
        let acct = UserBillingAccount::find_for_user(&pool, pro_user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            acct.remaining_pro_monthly_credit_cents(&Role::Professional, &pricing, "2099-01"),
            500
        );
        // Free accounts never receive monthly Pro credit.
        let free_acct = UserBillingAccount::ensure_for_user(&pool, free_user.id)
            .await
            .unwrap();
        assert_eq!(
            free_acct.remaining_pro_monthly_credit_cents(&Role::Free, &pricing, "2099-01"),
            0
        );
    }
}
