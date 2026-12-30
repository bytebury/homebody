-- Per-user personal Build Machines (BYO Builders) and direct registry push support.
-- `owner_user_id IS NULL` = platform/host-wide shared builder (admin /node).
-- `owner_user_id = <uid>` = personal builder strictly isolated to that user's projects.
ALTER TABLE homebody_build_workers
    ADD COLUMN IF NOT EXISTS owner_user_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_homebody_build_workers_owner
    ON homebody_build_workers (owner_user_id);

ALTER TABLE homebody_build_jobs
    ADD COLUMN IF NOT EXISTS owner_user_id INTEGER NULL REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS push_to_registry BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS registry_server TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS registry_username TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS registry_password_encrypted TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_homebody_build_jobs_owner_status
    ON homebody_build_jobs (owner_user_id, status, id);
