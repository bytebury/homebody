-- Every image the app has stored in ansel, whatever it is for, so admins can
-- see them all at /admin/uploads. `infra/images.rs` writes a row with each
-- upload and removes it once the image is deleted from ansel. This replaces
-- `blog_uploads`, which only knew the blog's images.
DROP VIEW blog_uploads;

CREATE TABLE uploads
(
    id          SERIAL PRIMARY KEY,
    image_id    TEXT        NOT NULL UNIQUE,
    format      TEXT        NOT NULL,
    width       INTEGER     NOT NULL,
    height      INTEGER     NOT NULL,
    bytes       BIGINT      NOT NULL,
    uploaded_by INTEGER REFERENCES users (id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_uploads_uploaded_by ON uploads (uploaded_by);
-- For the "used by" lookup below.
CREATE INDEX idx_blogs_image_id ON blogs (image_id);

CREATE TRIGGER update_uploads_modtime
    BEFORE UPDATE
    ON uploads
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();

-- An upload with who uploaded it and what uses it. Each feature that stores
-- images adds its own branch to `used`; an image nothing uses yet (a draft's
-- body image) has none.
CREATE VIEW upload_details AS
SELECT u.id,
       u.image_id,
       u.format,
       u.width,
       u.height,
       u.bytes,
       u.uploaded_by,
       uploader.full_name AS uploader_name,
       used.label         AS used_by,
       used.path          AS used_at,
       u.created_at
FROM uploads u
LEFT JOIN users uploader ON uploader.id = u.uploaded_by
LEFT JOIN LATERAL (
    SELECT 'Blog cover: ' || b.title AS label, '/blogs/' || b.id AS path
    FROM blogs b
    WHERE b.image_id = u.image_id
    UNION ALL
    SELECT 'Blog post image: ' || b.title, '/blogs/' || b.id
    FROM blog_images i
    JOIN blogs b ON b.id = i.blog_id
    WHERE i.image_id = u.image_id
    LIMIT 1
) used ON TRUE;
