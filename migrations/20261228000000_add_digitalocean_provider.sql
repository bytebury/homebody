ALTER TABLE compute_providers
    DROP CONSTRAINT IF EXISTS compute_providers_kind_check,
    ADD CONSTRAINT compute_providers_kind_check
        CHECK (kind IN ('self_hosted', 'digitalocean', 'aws', 'gcp'));

ALTER TABLE deployments
    DROP CONSTRAINT IF EXISTS deployments_provider_kind_check,
    ADD CONSTRAINT deployments_provider_kind_check
        CHECK (provider_kind IN ('self_hosted', 'digitalocean', 'aws', 'gcp'));
