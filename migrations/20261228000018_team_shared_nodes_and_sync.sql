ALTER TABLE connect_nodes
    ADD COLUMN IF NOT EXISTS team_id INTEGER REFERENCES teams(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_connect_nodes_team_id ON connect_nodes(team_id);

ALTER TABLE teams
    ADD COLUMN IF NOT EXISTS cloud_team_id INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS idx_teams_cloud_team_id
    ON teams(cloud_team_id)
    WHERE cloud_team_id IS NOT NULL;
