-- Optional linking of a self-hosted Homebody Connect node to a homebody.cloud
-- account plus 1-click single-use federated SSO into the linked home server.

ALTER TABLE homebody_connect_client
    ADD COLUMN IF NOT EXISTS linked_account_email TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS connect_node_claims (
    id SERIAL PRIMARY KEY,
    claim_code TEXT NOT NULL UNIQUE,
    node_id INTEGER NOT NULL REFERENCES connect_nodes(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connect_node_claims_expires_at
    ON connect_node_claims (expires_at);

CREATE TABLE IF NOT EXISTS connect_sso_tokens (
    id SERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    node_id INTEGER NOT NULL REFERENCES connect_nodes(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_connect_sso_tokens_expires_at
    ON connect_sso_tokens (expires_at);
