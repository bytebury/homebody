-- Cluster-wide Fleet Auto-Enrollment for AWS Auto Scaling Groups & cloud VMs.
-- Nodes boot with a single cluster enrollment token (hb_enroll_...), call
-- POST /api/fleet/enroll with their cloud instance ID, and receive a dedicated
-- per-node hb_node_... token. Reboots / retries are deduplicated by
-- external_instance_id so an ASG instance never creates duplicate Fleet rows.

ALTER TABLE fleet_nodes
    ADD COLUMN IF NOT EXISTS external_instance_id TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX IF NOT EXISTS fleet_nodes_external_instance_id_uidx
    ON fleet_nodes (external_instance_id)
    WHERE external_instance_id <> '';

CREATE TABLE IF NOT EXISTS fleet_enrollment_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    token_hash TEXT NOT NULL DEFAULT '',
    token_prefix TEXT NOT NULL DEFAULT '',
    token_encrypted TEXT NOT NULL DEFAULT '',
    default_region TEXT NOT NULL DEFAULT 'us-east',
    max_nodes INTEGER NOT NULL DEFAULT 20,
    strict_isolation BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
