-- Personal Access Tokens (PATs) for the built-in MCP server (/mcp) and future CLI.
-- Raw tokens are never stored; only their SHA-256 digest (`token_hash`) and a short
-- non-secret display prefix (`hb_pat_xxxxxxxx`) are persisted.

CREATE TABLE IF NOT EXISTS api_tokens (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL DEFAULT 'read,write',
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_user_active
    ON api_tokens (user_id, created_at DESC)
    WHERE revoked_at IS NULL;
