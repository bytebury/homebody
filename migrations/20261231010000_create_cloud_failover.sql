-- Pro opt-in Cloud Failover for linked self-hosted Homebody servers.
-- Keeps encrypted standby manifests on `connect_nodes` and only the single
-- latest encrypted DB snapshot per `(connect_node_id, source_service_key, direction)`.

ALTER TABLE connect_nodes
    ADD COLUMN IF NOT EXISTS failover_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS failover_grace_secs INTEGER NOT NULL DEFAULT 120,
    ADD COLUMN IF NOT EXISTS failover_snapshot_interval_mins INTEGER NOT NULL DEFAULT 15,
    ADD COLUMN IF NOT EXISTS failover_auto_failback BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS failover_state TEXT NOT NULL DEFAULT 'standby',
    ADD COLUMN IF NOT EXISTS failover_status_message TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS failover_manifest_encrypted TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS failover_manifest_synced_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS failover_project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS failover_activated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS failover_recovered_since TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS failover_last_error TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_connect_nodes_failover_enabled
    ON connect_nodes (failover_enabled, failover_state)
    WHERE failover_enabled = TRUE;

CREATE TABLE IF NOT EXISTS connect_failover_snapshots (
    id SERIAL PRIMARY KEY,
    connect_node_id INTEGER NOT NULL REFERENCES connect_nodes(id) ON DELETE CASCADE,
    source_service_key TEXT NOT NULL,
    engine TEXT NOT NULL,
    storage_backend TEXT NOT NULL DEFAULT 'local',
    storage_key TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    sha256_hex TEXT NOT NULL DEFAULT '',
    direction TEXT NOT NULL DEFAULT 'standby',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (connect_node_id, source_service_key, direction)
);

CREATE INDEX IF NOT EXISTS idx_connect_failover_snapshots_node
    ON connect_failover_snapshots (connect_node_id, direction);
