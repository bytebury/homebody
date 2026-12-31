use crate::domain::billing::BillingPricingConfig;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct SaveBillingPricingInput<'a> {
    pub vcpu_dollars_per_hr: f64,
    pub memory_dollars_per_gib_hr: f64,
    pub disk_dollars_per_gib_hr: f64,
    pub egress_dollars_per_gib: f64,
    pub build_dollars_per_min: f64,
    pub free_trial_credit_dollars: i64,
    pub pro_monthly_credit_dollars: i64,
    pub default_soft_limit_dollars: i64,
    pub default_hard_limit_dollars: i64,
    pub require_payment_method_for_cloud: bool,
    pub max_cloud_services_free: i32,
    pub max_cloud_services_pro: i32,
    pub max_builds_per_hour_free: i32,
    pub max_builds_per_hour_pro: i32,
    pub stripe_meter_event_name: &'a str,
}

pub struct SaveBillingPricingUseCase {
    db: SharedDatabase,
}

impl SaveBillingPricingUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        admin: &User,
        input: SaveBillingPricingInput<'_>,
    ) -> Result<BillingPricingConfig> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let to_micro = |dollars: f64| -> i64 {
            if !dollars.is_finite() || dollars < 0.0 {
                0
            } else {
                (dollars.min(10_000.0) * 1_000_000.0).round() as i64
            }
        };
        let soft_dollars = input.default_soft_limit_dollars.clamp(1, 100_000);
        let hard_dollars = input
            .default_hard_limit_dollars
            .clamp(1, 100_000)
            .max(soft_dollars);
        let cfg = BillingPricingConfig {
            vcpu_microdollars_per_hr: to_micro(input.vcpu_dollars_per_hr),
            memory_microdollars_per_gib_hr: to_micro(input.memory_dollars_per_gib_hr),
            disk_microdollars_per_gib_hr: to_micro(input.disk_dollars_per_gib_hr),
            egress_microdollars_per_gib: to_micro(input.egress_dollars_per_gib),
            build_microdollars_per_min: to_micro(input.build_dollars_per_min),
            free_trial_credit_cents: input.free_trial_credit_dollars.clamp(0, 10_000) * 100,
            pro_monthly_credit_cents: input.pro_monthly_credit_dollars.clamp(0, 10_000) * 100,
            default_soft_limit_cents: soft_dollars * 100,
            default_hard_limit_cents: hard_dollars * 100,
            require_payment_method_for_cloud: input.require_payment_method_for_cloud,
            max_cloud_services_free: input.max_cloud_services_free.clamp(0, 500),
            max_cloud_services_pro: input.max_cloud_services_pro.clamp(1, 5000),
            max_builds_per_hour_free: input.max_builds_per_hour_free.clamp(1, 500),
            max_builds_per_hour_pro: input.max_builds_per_hour_pro.clamp(1, 5000),
            stripe_meter_event_name: input.stripe_meter_event_name.trim().to_string(),
        };
        cfg.save(self.db.as_ref()).await?;
        info!(
            user_id = admin.id,
            require_payment = cfg.require_payment_method_for_cloud,
            "updated cloud billing pricing and anti-abuse guardrails"
        );
        Ok(cfg)
    }
}
