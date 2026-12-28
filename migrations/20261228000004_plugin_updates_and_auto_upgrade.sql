-- Official plugin security/CVE metadata and per-service auto-upgrade policy.

ALTER TABLE plugins
    ADD COLUMN IF NOT EXISTS is_security_update BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS security_advisory TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS registry_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

ALTER TABLE services
    ADD COLUMN IF NOT EXISTS plugin_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auto_upgrade TEXT NOT NULL DEFAULT 'security'
        CHECK (auto_upgrade IN ('security', 'all', 'manual'));

UPDATE services s
   SET plugin_version = p.version
  FROM plugins p
 WHERE s.plugin_id = p.id
   AND s.plugin_version = '';
