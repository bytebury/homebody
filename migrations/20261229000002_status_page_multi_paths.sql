-- Allow multiple monitored health paths per attached service on a Status Page
-- (e.g. `/`, `/api/health`, `/readyz`), uniquely keyed by (status_service_id, target_service_id, probe_path).

DROP INDEX IF EXISTS idx_status_page_monitors_target_unique;

CREATE UNIQUE INDEX IF NOT EXISTS idx_status_page_monitors_target_path_unique
    ON status_page_monitors (status_service_id, target_service_id, probe_path)
    WHERE target_service_id IS NOT NULL;
