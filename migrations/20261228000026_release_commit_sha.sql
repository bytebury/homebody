-- Track the head commit SHA each release was cut at so subsequent releases
-- automatically diff from the previous release even without Git tags.

ALTER TABLE blogs
    ADD COLUMN IF NOT EXISTS commit_sha TEXT NOT NULL DEFAULT '';
