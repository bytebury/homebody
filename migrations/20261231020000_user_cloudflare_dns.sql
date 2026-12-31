-- Per-user encrypted Cloudflare DNS token for 1-click CNAME configuration on
-- Homebody Cloud custom domains (strictly isolated per user_id).
CREATE TABLE IF NOT EXISTS user_cloudflare_dns (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    api_token_encrypted TEXT NOT NULL,
    zones_json TEXT NOT NULL DEFAULT '[]',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
