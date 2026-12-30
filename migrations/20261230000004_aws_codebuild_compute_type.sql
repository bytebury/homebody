-- Configurable AWS CodeBuild runner size (computeTypeOverride) at node level
-- and optional per-service override. Empty string means use AWS project default
-- (on homebody_builds_config) or inherit node default (on services).

ALTER TABLE homebody_builds_config
    ADD COLUMN IF NOT EXISTS aws_compute_type TEXT NOT NULL DEFAULT '';

ALTER TABLE services
    ADD COLUMN IF NOT EXISTS build_compute_type TEXT NOT NULL DEFAULT '';
