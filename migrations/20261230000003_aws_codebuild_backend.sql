-- Serverless AWS CodeBuild backend for Homebody Builds.
-- Secrets are encrypted at rest with AES-256-GCM (encryption::encrypt).

ALTER TABLE homebody_builds_config
    ADD COLUMN IF NOT EXISTS aws_region TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_codebuild_project TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_access_key_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_secret_access_key_encrypted TEXT NOT NULL DEFAULT '';
