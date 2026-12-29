-- Add admin approval bucket columns and pixel-art SVG logo storage to plugins.
-- Existing plugins default to 'approved'; new community/MCP submissions start as 'pending'.

ALTER TABLE plugins
    ADD COLUMN IF NOT EXISTS approval_status TEXT NOT NULL DEFAULT 'approved',
    ADD COLUMN IF NOT EXISTS review_notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS reviewed_by_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS pixel_logo_svg TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_plugins_approval_created
    ON plugins (approval_status, created_at DESC);
