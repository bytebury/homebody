-- Native zero-container Load Balancer plugin configuration and weighted/path-routed backends.
-- Designed to support both Phase 1 (local replicas, multi-service canary/weighted splits,
-- path routing, active health checks) and Phase 2 (remote regional fleet backends).

CREATE TABLE IF NOT EXISTS load_balancer_configs (
    id SERIAL PRIMARY KEY,
    service_id INT4 NOT NULL UNIQUE REFERENCES services(id) ON DELETE CASCADE,
    project_id INT4 NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id INT4 NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL DEFAULT 'round_robin',
    health_path TEXT NOT NULL DEFAULT '/',
    health_interval_secs INT4 NOT NULL DEFAULT 15,
    unhealthy_threshold INT4 NOT NULL DEFAULT 3,
    sticky_sessions BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lb_configs_env ON load_balancer_configs(environment_id);

CREATE TABLE IF NOT EXISTS load_balancer_backends (
    id SERIAL PRIMARY KEY,
    config_id INT4 NOT NULL REFERENCES load_balancer_configs(id) ON DELETE CASCADE,
    target_service_id INT4 REFERENCES services(id) ON DELETE CASCADE,
    external_url TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT 'local',
    path_prefix TEXT NOT NULL DEFAULT '/',
    weight INT4 NOT NULL DEFAULT 100,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    is_backup BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_lb_backends_config ON load_balancer_backends(config_id, enabled);
CREATE INDEX IF NOT EXISTS idx_lb_backends_target_service ON load_balancer_backends(target_service_id);
