-- Persist GitHub OAuth tokens (AES-256-GCM encrypted) across container restarts/upgrades
-- so self-hosted Homebody instances stay signed in to GitHub for repo picking & private clones.
CREATE TABLE IF NOT EXISTS github_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    account TEXT NOT NULL DEFAULT '',
    token_encrypted TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
