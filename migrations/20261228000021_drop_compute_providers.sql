ALTER TABLE projects DROP COLUMN IF EXISTS default_provider_id;
ALTER TABLE services DROP COLUMN IF EXISTS provider_id;
ALTER TABLE deployments DROP COLUMN IF EXISTS provider_kind;
DROP TABLE IF EXISTS compute_providers;
