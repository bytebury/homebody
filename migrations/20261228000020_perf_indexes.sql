-- Composite and partial indexes for Homebody's hottest dashboard, polling,
-- and background-monitor queries. Keeps PostgreSQL fast with tiny RAM on
-- small self-hosted hosts (Raspberry Pi, 1-vCPU VPS).

CREATE INDEX IF NOT EXISTS idx_services_project_active
    ON services (project_id, scheduled_delete_at);

CREATE INDEX IF NOT EXISTS idx_services_env_active
    ON services (environment_id, scheduled_delete_at);

CREATE INDEX IF NOT EXISTS idx_deployments_service_recent
    ON deployments (service_id, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_service_backups_service_status_recent
    ON service_backups (service_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_service_domains_service
    ON service_domains (service_id);

CREATE INDEX IF NOT EXISTS idx_service_domains_hostname_lower
    ON service_domains (LOWER(hostname));

CREATE INDEX IF NOT EXISTS idx_notification_events_user_unread
    ON notification_events (user_id, read_at)
    WHERE read_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_projects_team_id
    ON projects (team_id)
    WHERE team_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_team_members_pending_email_hash
    ON team_members (email_hash)
    WHERE user_id IS NULL AND email_hash <> '';

CREATE INDEX IF NOT EXISTS idx_homebody_build_jobs_status_id
    ON homebody_build_jobs (status, id);
