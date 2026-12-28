-- Soft-delete grace period for services: deleting a service moves it to
-- "Scheduled for Deletion" while keeping its container running for 7 days,
-- after which the background watchdog permanently tears it down (unless
-- restored or deleted immediately by the user).
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS scheduled_delete_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_services_scheduled_delete_at
    ON services (scheduled_delete_at)
    WHERE scheduled_delete_at IS NOT NULL;
