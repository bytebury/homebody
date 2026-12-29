-- Backups must outlast the databases, services, environments, and projects they came from.
-- Switch foreign keys from ON DELETE CASCADE to ON DELETE SET NULL and record
-- project & environment names so snapshots stay downloadable after teardown.

ALTER TABLE service_backups
    ADD COLUMN IF NOT EXISTS project_name TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS environment_name TEXT NOT NULL DEFAULT '';

UPDATE service_backups b
   SET project_name = COALESCE(p.name, b.project_name)
  FROM projects p
 WHERE b.project_id = p.id
   AND b.project_name = '';

UPDATE service_backups b
   SET environment_name = COALESCE(e.name, b.environment_name)
  FROM environments e
 WHERE b.environment_id = e.id
   AND b.environment_name = '';

ALTER TABLE service_backups
    ALTER COLUMN project_id DROP NOT NULL,
    ALTER COLUMN environment_id DROP NOT NULL,
    ALTER COLUMN service_id DROP NOT NULL;

ALTER TABLE service_backups
    DROP CONSTRAINT IF EXISTS service_backups_project_id_fkey,
    DROP CONSTRAINT IF EXISTS service_backups_environment_id_fkey,
    DROP CONSTRAINT IF EXISTS service_backups_service_id_fkey;

ALTER TABLE service_backups
    ADD CONSTRAINT service_backups_project_id_fkey
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL,
    ADD CONSTRAINT service_backups_environment_id_fkey
        FOREIGN KEY (environment_id) REFERENCES environments(id) ON DELETE SET NULL,
    ADD CONSTRAINT service_backups_service_id_fkey
        FOREIGN KEY (service_id) REFERENCES services(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_service_backups_project_created
    ON service_backups (project_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_service_backups_archived_created
    ON service_backups (created_at DESC)
    WHERE service_id IS NULL;
