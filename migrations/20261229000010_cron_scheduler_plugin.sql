-- Native zero-container Cron Scheduler plugin (`builtin:cron`) tables and
-- seamless migration off the broken `crazymax/yacron:latest` image.

CREATE TABLE IF NOT EXISTS cron_jobs (
    id                SERIAL PRIMARY KEY,
    cron_service_id   INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    project_id        INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id    INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    name              TEXT NOT NULL,
    schedule          TEXT NOT NULL,
    job_kind          TEXT NOT NULL DEFAULT 'service_command',
    target_service_id INTEGER REFERENCES services(id) ON DELETE CASCADE,
    command_override  TEXT NOT NULL DEFAULT '',
    http_method       TEXT NOT NULL DEFAULT 'POST',
    http_url          TEXT NOT NULL DEFAULT '',
    timeout_secs      INTEGER NOT NULL DEFAULT 300,
    enabled           BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at       TIMESTAMPTZ,
    last_status       TEXT NOT NULL DEFAULT '',
    last_duration_ms  INTEGER NOT NULL DEFAULT 0,
    last_exit_code    INTEGER,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_cron_service
    ON cron_jobs (cron_service_id, id);

CREATE INDEX IF NOT EXISTS idx_cron_jobs_enabled
    ON cron_jobs (enabled) WHERE enabled = TRUE;

CREATE TABLE IF NOT EXISTS cron_runs (
    id          SERIAL PRIMARY KEY,
    job_id      INTEGER NOT NULL REFERENCES cron_jobs(id) ON DELETE CASCADE,
    trigger     TEXT NOT NULL DEFAULT 'schedule',
    status      TEXT NOT NULL DEFAULT 'running',
    exit_code   INTEGER,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    output      TEXT NOT NULL DEFAULT '',
    started_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_cron_runs_job_started
    ON cron_runs (job_id, started_at DESC);

-- Upgrade existing `cron-runner` plugin catalog rows from the invalid
-- `crazymax/yacron:latest` image to the native zero-container `builtin:cron`.
UPDATE plugins
   SET version = '2.0.0',
       description = 'Zero-container native cron scheduler. Run any service''s start command in a fresh one-shot container (no API needed) or invoke internal/HTTPS endpoints on a 5-field cron schedule with live run logs.',
       manifest_toml = $manifest$[plugin]
slug = "cron-runner"
name = "Cron Scheduler"
version = "2.0.0"
author = "homebody"
description = "Zero-container native cron scheduler. Run any service's start command in a fresh one-shot container (no API needed) or invoke internal/HTTPS endpoints on a 5-field cron schedule with live run logs."
category = "runtime"
icon = "clock"
repository = "https://github.com/bytebury/homebody"

[[hooks]]
event = "on_provision"
runtime = "wasm"
target = "builtin://homebody/cron-runner"
timeout_secs = 5

[[hooks]]
event = "on_teardown"
runtime = "wasm"
target = "builtin://homebody/cron-runner"
timeout_secs = 5
$manifest$,
       updated_at = NOW()
 WHERE slug = 'cron-runner'
   AND manifest_toml LIKE '%crazymax/yacron%';

-- Migrate any already-installed `cron-runner` services that referenced `crazymax/yacron`.
UPDATE services
   SET image = '',
       runtime_id = 'builtin:cron',
       status = 'running',
       updated_at = NOW()
 WHERE image LIKE '%crazymax/yacron%';
