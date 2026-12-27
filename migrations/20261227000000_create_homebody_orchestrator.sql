CREATE TABLE compute_providers (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('self_hosted', 'aws', 'gcp')),
    region TEXT NOT NULL DEFAULT 'local',
    endpoint TEXT NOT NULL DEFAULT '',
    credentials_encrypted TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('connected', 'degraded', 'unconfigured', 'idle')),
    status_message TEXT NOT NULL DEFAULT '',
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    last_checked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, slug)
);

CREATE INDEX idx_compute_providers_user_id ON compute_providers(user_id);

CREATE TRIGGER update_compute_providers_updated_at
    BEFORE UPDATE ON compute_providers
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE plugins (
    id SERIAL PRIMARY KEY,
    owner_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    author TEXT NOT NULL,
    description TEXT NOT NULL,
    category TEXT NOT NULL CHECK (category IN ('database', 'cache', 'networking', 'storage', 'runtime', 'observability', 'provider', 'community')),
    source_kind TEXT NOT NULL DEFAULT 'builtin' CHECK (source_kind IN ('builtin', 'manifest', 'git', 'oci')),
    source_url TEXT NOT NULL DEFAULT '',
    icon TEXT NOT NULL DEFAULT 'cube',
    manifest_toml TEXT NOT NULL,
    is_official BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    install_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_plugins_category ON plugins(category);
CREATE INDEX idx_plugins_enabled ON plugins(enabled);

CREATE TRIGGER update_plugins_updated_at
    BEFORE UPDATE ON plugins
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE projects (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    default_provider_id INTEGER REFERENCES compute_providers(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, slug)
);

CREATE INDEX idx_projects_user_id ON projects(user_id);

CREATE TRIGGER update_projects_updated_at
    BEFORE UPDATE ON projects
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE environments (
    id SERIAL PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    is_production BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (project_id, slug)
);

CREATE INDEX idx_environments_project_id ON environments(project_id);

CREATE TRIGGER update_environments_updated_at
    BEFORE UPDATE ON environments
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE services (
    id SERIAL PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    environment_id INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    provider_id INTEGER REFERENCES compute_providers(id) ON DELETE SET NULL,
    plugin_id INTEGER REFERENCES plugins(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'image' CHECK (source_kind IN ('image', 'git', 'plugin')),
    image TEXT NOT NULL DEFAULT '',
    git_repo TEXT NOT NULL DEFAULT '',
    git_branch TEXT NOT NULL DEFAULT 'main',
    start_command TEXT NOT NULL DEFAULT '',
    internal_port INTEGER NOT NULL DEFAULT 8080,
    public_domain TEXT NOT NULL DEFAULT '',
    replicas INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped', 'building', 'deploying', 'running', 'failed')),
    runtime_id TEXT NOT NULL DEFAULT '',
    env_vars_encrypted TEXT NOT NULL DEFAULT '',
    plugin_config_json TEXT NOT NULL DEFAULT '{}',
    canvas_x INTEGER NOT NULL DEFAULT 0,
    canvas_y INTEGER NOT NULL DEFAULT 0,
    last_deployed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (environment_id, slug)
);

CREATE INDEX idx_services_project_id ON services(project_id);
CREATE INDEX idx_services_environment_id ON services(environment_id);
CREATE INDEX idx_services_plugin_id ON services(plugin_id);

CREATE TRIGGER update_services_updated_at
    BEFORE UPDATE ON services
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE deployments (
    id SERIAL PRIMARY KEY,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    triggered_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    provider_kind TEXT NOT NULL DEFAULT 'self_hosted' CHECK (provider_kind IN ('self_hosted', 'aws', 'gcp')),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'building', 'deploying', 'succeeded', 'failed')),
    summary TEXT NOT NULL DEFAULT '',
    logs TEXT NOT NULL DEFAULT '',
    runtime_ref TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_deployments_service_id ON deployments(service_id, created_at DESC);
