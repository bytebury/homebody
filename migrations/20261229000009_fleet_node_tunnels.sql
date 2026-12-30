-- Zero-config auto-provisioned Cloudflare / Homebody Connect tunnels for regional Fleet nodes.

ALTER TABLE fleet_nodes
    ADD COLUMN IF NOT EXISTS tunnel_provider TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tunnel_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tunnel_domain TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tunnel_zone_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tunnel_token_encrypted TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS tunnel_api_token_encrypted TEXT NOT NULL DEFAULT '';
