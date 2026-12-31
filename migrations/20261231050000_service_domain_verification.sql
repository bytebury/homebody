-- Track custom domain DNS ownership verification and SSL status so
-- homebody.cloud never routes unverified domains (preventing domain squatting)
-- and both Cloud Compute and self-hosted custom domains show honest setup
-- instructions and live verification status.

ALTER TABLE service_domains
    ADD COLUMN IF NOT EXISTS verification_status TEXT NOT NULL DEFAULT 'active',
    ADD COLUMN IF NOT EXISTS verification_token TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS cf_custom_hostname_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ownership_txt_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ownership_txt_value TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS ssl_status TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;

UPDATE service_domains
   SET verified_at = created_at
 WHERE verified_at IS NULL
   AND verification_status = 'active';

-- Allow multiple services to hold unverified pending claims with separate
-- verification tokens while guaranteeing that at most ONE service can ever
-- hold an active/verified domain (eliminating domain-squatting attacks).
ALTER TABLE service_domains
    DROP CONSTRAINT IF EXISTS service_domains_hostname_key;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'service_domains_service_id_hostname_key'
    ) THEN
        ALTER TABLE service_domains
            ADD CONSTRAINT service_domains_service_id_hostname_key
            UNIQUE (service_id, hostname);
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS idx_service_domains_active_hostname
    ON service_domains (LOWER(hostname))
    WHERE verification_status IN ('verifying_ssl', 'active');
