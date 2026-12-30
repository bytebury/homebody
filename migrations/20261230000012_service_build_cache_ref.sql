-- Persist the last built container image tag per service so subsequent
-- ephemeral cloud builds (AWS CodeBuild / BuildKit) can pass `--cache-from`
-- with `BUILDKIT_INLINE_CACHE=1` even against immutable AWS ECR repositories.
ALTER TABLE services
    ADD COLUMN IF NOT EXISTS last_built_image TEXT NOT NULL DEFAULT '';
