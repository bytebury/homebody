-- Direct AWS automation & EC2 Auto Scaling Group settings on cloud_provider_config.
-- Secret access key is encrypted at rest with AES-256-GCM (encryption::encrypt).

ALTER TABLE cloud_provider_config
    ADD COLUMN IF NOT EXISTS aws_region TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_access_key_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_secret_access_key_encrypted TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS aws_asg_name TEXT NOT NULL DEFAULT 'homebody-fleet-asg',
    ADD COLUMN IF NOT EXISTS aws_instance_type TEXT NOT NULL DEFAULT 't3.large',
    ADD COLUMN IF NOT EXISTS aws_min_nodes INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS aws_max_nodes INTEGER NOT NULL DEFAULT 10,
    ADD COLUMN IF NOT EXISTS aws_auto_scale_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS public_server_url TEXT NOT NULL DEFAULT '';
