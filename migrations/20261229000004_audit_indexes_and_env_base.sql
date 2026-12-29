-- Audit performance indexes & track source base environment for cloned/PR environments.

ALTER TABLE environments
    ADD COLUMN IF NOT EXISTS base_environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_project_templates_lower_name
    ON project_templates (LOWER(name));

CREATE INDEX IF NOT EXISTS idx_project_templates_pending
    ON project_templates (created_at DESC, id DESC)
    WHERE approval_status = 'pending';

CREATE INDEX IF NOT EXISTS idx_status_page_daily_rollups_day
    ON status_page_daily_rollups (day);

CREATE INDEX IF NOT EXISTS idx_status_page_monitors_target_service
    ON status_page_monitors (target_service_id)
    WHERE target_service_id IS NOT NULL;

-- Drop redundant non-unique index duplicating the UNIQUE constraint on public_slug.
DROP INDEX IF EXISTS idx_status_pages_public_slug;
