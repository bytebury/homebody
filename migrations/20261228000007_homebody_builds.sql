-- Node-level configuration for Homebody Builds (serverless GitHub Actions
-- builds or optional remote BuildKit / Docker builder host).
CREATE TABLE IF NOT EXISTS homebody_builds_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    backend TEXT NOT NULL DEFAULT 'github_actions',
    auto_offload_small_host BOOLEAN NOT NULL DEFAULT TRUE,
    remote_builder_endpoint TEXT NOT NULL DEFAULT '',
    remote_registry_prefix TEXT NOT NULL DEFAULT '',
    registry_username TEXT NOT NULL DEFAULT '',
    registry_token_encrypted TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
