-- Support multiple concurrent builds per paired Build Machine and
-- fair round-robin scheduling across multiple Build Machines.
CREATE SEQUENCE IF NOT EXISTS homebody_build_dispatch_seq;

ALTER TABLE homebody_build_workers
    ADD COLUMN IF NOT EXISTS max_concurrent_builds INTEGER NOT NULL DEFAULT 2
        CHECK (max_concurrent_builds >= 1 AND max_concurrent_builds <= 16),
    ADD COLUMN IF NOT EXISTS last_dispatched_seq BIGINT NOT NULL DEFAULT 0;

ALTER TABLE homebody_build_jobs
    ADD COLUMN IF NOT EXISTS preferred_worker_id INTEGER
        REFERENCES homebody_build_workers(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_homebody_build_jobs_worker_active
    ON homebody_build_jobs (worker_id, status, updated_at)
    WHERE status IN ('building', 'uploading', 'loading');

CREATE INDEX IF NOT EXISTS idx_homebody_build_jobs_preferred_queued
    ON homebody_build_jobs (preferred_worker_id, created_at)
    WHERE status = 'queued';
