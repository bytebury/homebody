-- Built-in native Status Page & Uptime Monitor plugin (`status-page`).
-- Stores page config, attached/custom monitors, compact daily rollups, and incidents.

CREATE TABLE IF NOT EXISTS status_pages (
    service_id INTEGER PRIMARY KEY REFERENCES services(id) ON DELETE CASCADE,
    public_slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    subtitle TEXT NOT NULL DEFAULT '',
    is_public BOOLEAN NOT NULL DEFAULT TRUE,
    check_interval_secs INTEGER NOT NULL DEFAULT 60,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_status_pages_public_slug
    ON status_pages (public_slug);

CREATE TABLE IF NOT EXISTS status_page_monitors (
    id SERIAL PRIMARY KEY,
    status_service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    target_service_id INTEGER REFERENCES services(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    probe_url TEXT NOT NULL DEFAULT '',
    probe_path TEXT NOT NULL DEFAULT '/',
    expected_status INTEGER NOT NULL DEFAULT 0,
    current_state TEXT NOT NULL DEFAULT 'unknown',
    last_status_code INTEGER,
    last_latency_ms INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_checked_at TIMESTAMPTZ,
    last_changed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_status_page_monitors_target_unique
    ON status_page_monitors (status_service_id, target_service_id)
    WHERE target_service_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_status_page_monitors_status_service
    ON status_page_monitors (status_service_id, id);

CREATE TABLE IF NOT EXISTS status_page_daily_rollups (
    monitor_id INTEGER NOT NULL REFERENCES status_page_monitors(id) ON DELETE CASCADE,
    day DATE NOT NULL,
    checks_total INTEGER NOT NULL DEFAULT 0,
    checks_ok INTEGER NOT NULL DEFAULT 0,
    checks_degraded INTEGER NOT NULL DEFAULT 0,
    checks_down INTEGER NOT NULL DEFAULT 0,
    latency_sum_ms BIGINT NOT NULL DEFAULT 0,
    latency_samples INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (monitor_id, day)
);

CREATE TABLE IF NOT EXISTS status_page_incidents (
    id SERIAL PRIMARY KEY,
    status_service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'investigating',
    impact TEXT NOT NULL DEFAULT 'minor',
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_status_page_incidents_service_created
    ON status_page_incidents (status_service_id, created_at DESC);
