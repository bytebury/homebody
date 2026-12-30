-- Phase 2: Fleet compute node capacity telemetry, provider/AZ metadata,
-- container runtime & strict isolation posture, and workload drain controls.

ALTER TABLE fleet_nodes
    ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS availability_zone TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS free_ram_mib BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS free_disk_mib BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS active_containers INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS max_containers INTEGER NOT NULL DEFAULT 50,
    ADD COLUMN IF NOT EXISTS container_runtime TEXT NOT NULL DEFAULT 'runc',
    ADD COLUMN IF NOT EXISTS strict_isolation BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS accepts_workloads BOOLEAN NOT NULL DEFAULT TRUE;

CREATE INDEX IF NOT EXISTS idx_fleet_nodes_scheduling
    ON fleet_nodes (accepts_workloads, strict_isolation, region, last_seen_at DESC);
