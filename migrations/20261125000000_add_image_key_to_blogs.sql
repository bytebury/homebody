-- The storage key of an uploaded cover image (`blogs/<uuid>.<ext>`), so the
-- file can be deleted with the post. `image_url` stays for linked images.
ALTER TABLE blogs ADD COLUMN image_key TEXT;
