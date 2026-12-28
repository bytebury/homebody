-- Paired remote build machines (outbound-polling workers, zero open ports)
-- and queued build jobs dispatched by Homebody Builds.
CREATE TABLE IF NOT EXISTS homebody_build_workers (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    cpu_cores INTEGER NOT NULL DEFAULT 0,
    ram_mib BIGINT NOT NULL DEFAULT 0,
    docker_version TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS homebody_build_jobs (
    id SERIAL PRIMARY KEY,
    worker_id INTEGER REFERENCES homebody_build_workers(id) ON DELETE SET NULL,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    git_repo TEXT NOT NULL,
    git_branch TEXT NOT NULL DEFAULT 'main',
    target_platform TEXT NOT NULL DEFAULT 'linux/amd64',
    image_tag TEXT NOT NULL,
    github_token_encrypted TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    logs TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_homebody_build_jobs_status
    ON homebody_build_jobs (status, id);
