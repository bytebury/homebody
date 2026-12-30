-- Allow Git and Docker image services to run in "build-only" (one-shot / Cron job)
-- mode: deploying builds or pulls the image without launching a long-running
-- container or waiting on an HTTP port readiness check.
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS build_only BOOLEAN NOT NULL DEFAULT FALSE;
