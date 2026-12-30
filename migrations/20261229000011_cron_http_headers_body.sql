-- Support encrypted request headers and request body on Cron Scheduler HTTP jobs.

ALTER TABLE cron_jobs
    ADD COLUMN IF NOT EXISTS http_headers_encrypted TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS http_body TEXT NOT NULL DEFAULT '';
