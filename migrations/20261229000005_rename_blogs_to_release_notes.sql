-- Rename legacy `blogs` and `blog_images` tables to `release_notes` and
-- `release_note_images`, preserving all existing rows, sequences, and foreign keys.

ALTER TABLE blogs RENAME TO release_notes;
ALTER TABLE blog_images RENAME TO release_note_images;
ALTER TABLE release_note_images RENAME COLUMN blog_id TO release_note_id;

ALTER INDEX IF EXISTS idx_blogs_user_id RENAME TO idx_release_notes_user_id;
ALTER INDEX IF EXISTS idx_blogs_created_at RENAME TO idx_release_notes_created_at;
ALTER INDEX IF EXISTS idx_blogs_image_id RENAME TO idx_release_notes_image_id;
ALTER INDEX IF EXISTS idx_blog_images_blog_id RENAME TO idx_release_note_images_release_note_id;
ALTER INDEX IF EXISTS idx_blog_images_unclaimed RENAME TO idx_release_note_images_unclaimed;

ALTER TRIGGER update_blogs_modtime ON release_notes RENAME TO update_release_notes_modtime;
ALTER TRIGGER update_blog_images_modtime ON release_note_images RENAME TO update_release_note_images_modtime;
