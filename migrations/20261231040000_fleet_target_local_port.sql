-- Persist each Cloud Compute Fleet target's active loopback container port so
-- Homebody Edge Tunnel routes survive control-plane restarts without querying
-- external Cloudflare Tunnel configs.
ALTER TABLE service_fleet_targets
    ADD COLUMN IF NOT EXISTS local_port INTEGER NOT NULL DEFAULT 0;
