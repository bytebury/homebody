-- US-calibrated Cloud Compute defaults (-10% vs Railway, free builds) and
-- recurring monthly included Cloud Compute credit for Professional plans.

ALTER TABLE billing_pricing_config
    ADD COLUMN IF NOT EXISTS pro_monthly_credit_cents BIGINT NOT NULL DEFAULT 500;

ALTER TABLE billing_pricing_config
    ALTER COLUMN vcpu_microdollars_per_hr SET DEFAULT 25000,
    ALTER COLUMN memory_microdollars_per_gib_hr SET DEFAULT 12500,
    ALTER COLUMN disk_microdollars_per_gib_hr SET DEFAULT 210,
    ALTER COLUMN egress_microdollars_per_gib SET DEFAULT 45000,
    ALTER COLUMN build_microdollars_per_min SET DEFAULT 0;

-- Migrate untouched default pricing rows to the new competitive US rates
-- without overwriting custom pricing already saved by an operator.
UPDATE billing_pricing_config
   SET vcpu_microdollars_per_hr = 25000,
       memory_microdollars_per_gib_hr = 12500,
       disk_microdollars_per_gib_hr = 210,
       egress_microdollars_per_gib = 45000,
       build_microdollars_per_min = 0,
       updated_at = NOW()
 WHERE id = 1
   AND vcpu_microdollars_per_hr = 27800
   AND memory_microdollars_per_gib_hr = 13900
   AND disk_microdollars_per_gib_hr = 350
   AND egress_microdollars_per_gib = 50000
   AND build_microdollars_per_min = 5000;

-- Track monthly included Pro credit usage per UTC billing month (YYYY-MM) so
-- Pro plans receive a fresh monthly credit allowance without hoarding across
-- unused months.
ALTER TABLE user_billing_accounts
    ADD COLUMN IF NOT EXISTS pro_credit_month TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS pro_credit_used_cents BIGINT NOT NULL DEFAULT 0;
