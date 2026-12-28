-- Homebody Connect: zero-config managed Cloudflare Tunnels on *.homebody.nexus
-- Supports both sides in one binary:
--   1. Relay side (active when HOMEBODY_CONNECT_CF_API_TOKEN is set on homebody.nexus):
--      `connect_nodes` and `connect_device_challenges`
--   2. Host client side (default on self-hosted home servers):
--      `homebody_connect_client` and `homebody_connect_pending`

CREATE TABLE IF NOT EXISTS connect_nodes (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    tunnel_id TEXT NOT NULL UNIQUE,
    tunnel_name TEXT NOT NULL,
    dashboard_hostname TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    routes_json TEXT NOT NULL DEFAULT '[]',
    local_port INTEGER NOT NULL DEFAULT 8080,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connect_nodes_user_id ON connect_nodes (user_id);

CREATE TABLE IF NOT EXISTS connect_device_challenges (
    id SERIAL PRIMARY KEY,
    device_code_hash TEXT NOT NULL UNIQUE,
    user_code TEXT NOT NULL UNIQUE,
    node_name TEXT NOT NULL DEFAULT '',
    local_port INTEGER NOT NULL DEFAULT 8080,
    status TEXT NOT NULL DEFAULT 'pending',
    approved_by_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    node_id INTEGER REFERENCES connect_nodes(id) ON DELETE SET NULL,
    issued_node_token_encrypted TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connect_device_challenges_expires_at
    ON connect_device_challenges (expires_at);

CREATE TABLE IF NOT EXISTS homebody_connect_client (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    relay_url TEXT NOT NULL DEFAULT 'https://homebody.nexus',
    domain TEXT NOT NULL DEFAULT 'homebody.nexus',
    node_id INTEGER NOT NULL,
    node_slug TEXT NOT NULL,
    dashboard_url TEXT NOT NULL,
    node_token_encrypted TEXT NOT NULL,
    tunnel_token_encrypted TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS homebody_connect_pending (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    relay_url TEXT NOT NULL DEFAULT 'https://homebody.nexus',
    device_code_encrypted TEXT NOT NULL,
    user_code TEXT NOT NULL,
    verification_url TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
