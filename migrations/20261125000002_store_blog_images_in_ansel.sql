-- Blog images now live in ansel, which names each one with a ULID, so the
-- columns hold ansel image ids rather than bucket keys. Keys from the old
-- bucket (`blogs/<uuid>.<ext>`) point at nothing ansel knows, so they go.
DELETE FROM blog_images WHERE image_key LIKE 'blogs/%';
UPDATE blogs SET image_key = NULL WHERE image_key LIKE 'blogs/%';

ALTER TABLE blogs RENAME COLUMN image_key TO image_id;
ALTER TABLE blog_images RENAME COLUMN image_key TO image_id;
