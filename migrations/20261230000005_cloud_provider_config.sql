-- Admin-configurable Cloud Provider & Cloud Compute settings persisted in Postgres.
-- Overrides 12-factor environment defaults live at runtime without restarting the server.

CREATE TABLE IF NOT EXISTS cloud_provider_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cloud_compute_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cloud_provider TEXT NOT NULL DEFAULT '',
    availability_zone TEXT NOT NULL DEFAULT '',
    strict_isolation BOOLEAN NOT NULL DEFAULT TRUE,
    require_strict_compute_nodes BOOLEAN NOT NULL DEFAULT TRUE,
    container_runtime TEXT NOT NULL DEFAULT '',
    default_cpu_limit_millicores INTEGER,
    default_memory_limit_mb INTEGER,
    default_pids_limit INTEGER,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
