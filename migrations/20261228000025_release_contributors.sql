-- Store structured GitHub contributor credits (login, avatar_url, profile_url, commits)
-- alongside each release so release cards and detail pages can showcase who built what.

ALTER TABLE blogs
    ADD COLUMN IF NOT EXISTS contributors_json TEXT NOT NULL DEFAULT '[]';
