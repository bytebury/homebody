-- Phase 2: Multi-Server / Multi-Region Fleet Nodes, Service Placement, and Deploy Jobs

CREATE TABLE IF NOT EXISTS fleet_nodes (
    id              SERIAL PRIMARY KEY,
    name            TEXT NOT NULL,
    region          TEXT NOT NULL DEFAULT 'us-east',
    token_hash      TEXT NOT NULL UNIQUE,
    token_prefix    TEXT NOT NULL DEFAULT '',
    public_url      TEXT NOT NULL DEFAULT '',
    hostname        TEXT NOT NULL DEFAULT '',
    arch            TEXT NOT NULL DEFAULT '',
    cpu_cores       INTEGER NOT NULL DEFAULT 0,
    ram_mib         BIGINT NOT NULL DEFAULT 0,
    docker_version  TEXT NOT NULL DEFAULT '',
    last_seen_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS service_fleet_targets (
    service_id       INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    fleet_node_id    INTEGER NOT NULL REFERENCES fleet_nodes(id) ON DELETE CASCADE,
    replicas         INTEGER NOT NULL DEFAULT 1,
    status           TEXT NOT NULL DEFAULT 'pending',
    runtime_ref      TEXT NOT NULL DEFAULT '',
    public_url       TEXT NOT NULL DEFAULT '',
    last_error       TEXT NOT NULL DEFAULT '',
    last_deployed_at TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (service_id, fleet_node_id)
);

CREATE INDEX IF NOT EXISTS idx_service_fleet_targets_node
    ON service_fleet_targets (fleet_node_id);

CREATE TABLE IF NOT EXISTS fleet_deploy_jobs (
    id                  SERIAL PRIMARY KEY,
    fleet_node_id       INTEGER NOT NULL REFERENCES fleet_nodes(id) ON DELETE CASCADE,
    service_id          INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    deployment_id       INTEGER REFERENCES deployments(id) ON DELETE SET NULL,
    action              TEXT NOT NULL DEFAULT 'deploy',
    spec_json_encrypted TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL DEFAULT 'queued',
    logs                TEXT NOT NULL DEFAULT '',
    runtime_ref         TEXT NOT NULL DEFAULT '',
    access_url          TEXT NOT NULL DEFAULT '',
    error_message       TEXT NOT NULL DEFAULT '',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_fleet_deploy_jobs_node_status
    ON fleet_deploy_jobs (fleet_node_id, status, created_at);

ALTER TABLE load_balancer_configs
    ADD COLUMN IF NOT EXISTS edge_geo_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS edge_worker_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS edge_route_pattern TEXT NOT NULL DEFAULT '';
