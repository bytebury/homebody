CREATE TABLE teams (
    id SERIAL PRIMARY KEY,
    owner_user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    logo TEXT NOT NULL DEFAULT 'bolt',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_teams_owner_user_id ON teams (owner_user_id);

CREATE TABLE team_members (
    id SERIAL PRIMARY KEY,
    team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (team_id, email)
);

CREATE INDEX idx_team_members_user_id ON team_members (user_id);
CREATE INDEX idx_team_members_email ON team_members (email);

ALTER TABLE projects
    ADD COLUMN logo TEXT NOT NULL DEFAULT 'rocket',
    ADD COLUMN team_id INTEGER REFERENCES teams(id) ON DELETE SET NULL,
    ADD COLUMN auto_deploy BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN pr_environments BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN cdn_caching BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN webhook_secret TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_projects_team_id ON projects (team_id);
