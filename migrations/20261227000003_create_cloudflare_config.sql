-- Singleton Cloudflare API + Tunnel config for 1-click custom HTTPS domains
-- API token is encrypted at rest with AES-256-GCM via crate::infra::encryption.
CREATE TABLE IF NOT EXISTS cloudflare_config (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    api_token_encrypted TEXT NOT NULL,
    account_id TEXT NOT NULL,
    account_name TEXT NOT NULL DEFAULT '',
    tunnel_id TEXT NOT NULL,
    tunnel_name TEXT NOT NULL DEFAULT 'homebody',
    default_zone_id TEXT NOT NULL DEFAULT '',
    default_zone_name TEXT NOT NULL DEFAULT '',
    zones_json TEXT NOT NULL DEFAULT '[]',
    dashboard_url TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Keep ephemeral loopback preview URLs separate from custom HTTPS domains
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS local_url TEXT NOT NULL DEFAULT '';

UPDATE services
SET local_url = public_domain, public_domain = ''
WHERE public_domain LIKE 'http://127.0.0.1:%';
