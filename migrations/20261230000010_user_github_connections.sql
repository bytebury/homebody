-- Per-user encrypted GitHub connections so every signed-in user (including
-- non-admin users on homebody.cloud) can connect their own GitHub account to
-- browse repos, deploy private repos, and auto-sync push webhooks.
CREATE TABLE IF NOT EXISTS user_github_connections (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    account TEXT NOT NULL DEFAULT '',
    token_encrypted TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usage_buckets_team_hour
    ON usage_buckets (team_id, bucket_hour DESC)
    WHERE team_id IS NOT NULL;
