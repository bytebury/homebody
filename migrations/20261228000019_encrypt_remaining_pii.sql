-- Add keyed blind-index column for encrypted team_members.email lookups and
-- replace the plaintext UNIQUE(team_id, email) constraint with a partial unique
-- index on (team_id, email_hash). Existing rows are encrypted and backfilled
-- atomically on startup by `encryption_rotation::encrypt_and_rotate_all`.

ALTER TABLE team_members
    ADD COLUMN IF NOT EXISTS email_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE team_members
    DROP CONSTRAINT IF EXISTS team_members_team_id_email_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_team_members_team_email_hash
    ON team_members (team_id, email_hash)
    WHERE email_hash <> '';

CREATE INDEX IF NOT EXISTS idx_team_members_email_hash
    ON team_members (email_hash)
    WHERE email_hash <> '';
