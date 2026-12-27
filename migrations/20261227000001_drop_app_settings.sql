-- Remove admin app_settings table (configuration now lives in code and env vars).
-- Keep app_secrets intact for auto-generated encrypted JWT secrets.
DROP TABLE IF EXISTS app_settings;

-- Indexes supporting admin user sorting/activity pulse and daily plan expiration scans.
CREATE INDEX IF NOT EXISTS idx_users_last_seen_at ON users (last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_users_created_at ON users (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_users_plan_expiry_date ON users (plan_expiry_date)
    WHERE plan_expiry_date IS NOT NULL;
