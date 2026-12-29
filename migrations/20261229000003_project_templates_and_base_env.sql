-- Project Templates (official + community approval pipeline) and configurable
-- base environment for GitHub PR preview environments.

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS pr_base_environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS project_templates (
    id SERIAL PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'fullstack',
    logo TEXT NOT NULL DEFAULT 'rocket',
    version TEXT NOT NULL DEFAULT '1.0.0',
    author TEXT NOT NULL DEFAULT 'homebody',
    source_kind TEXT NOT NULL DEFAULT 'official' CHECK (source_kind IN ('official', 'community')),
    approval_status TEXT NOT NULL DEFAULT 'approved' CHECK (approval_status IN ('approved', 'pending', 'rejected')),
    rejection_reason TEXT NOT NULL DEFAULT '',
    submitted_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    approved_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    approved_at TIMESTAMPTZ,
    manifest_toml TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    use_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_project_templates_approval_category
    ON project_templates (approval_status, enabled, category);
