-- Images uploaded into a post's body, so their files can be deleted with it.
-- `blog_id` is NULL from the upload until the post that uses it is saved;
-- the daily tick deletes uploads that stay unclaimed (an abandoned draft).
CREATE TABLE blog_images
(
    id         SERIAL PRIMARY KEY,
    blog_id    INTEGER REFERENCES blogs (id) ON DELETE CASCADE,
    image_key  TEXT        NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_blog_images_blog_id ON blog_images (blog_id);
CREATE INDEX idx_blog_images_unclaimed ON blog_images (created_at) WHERE blog_id IS NULL;

CREATE TRIGGER update_blog_images_modtime
    BEFORE UPDATE
    ON blog_images
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();
