-- Profile photo uploads: email accounts may upload their own photo in
-- Settings while this is on. Off until an admin switches it on.
INSERT INTO feature_toggles (key) VALUES ('profile_photo_uploads');

-- A user's uploaded photo is `users.image_url = '/avatars/<image id>'`, so
-- the uploads page's "used by" lookup gains that branch.
CREATE OR REPLACE VIEW upload_details AS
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
    UNION ALL
    SELECT 'Profile photo: ' || p.full_name, '/users/' || p.id
    FROM users p
    WHERE p.image_url = '/avatars/' || u.image_id
    LIMIT 1
) used ON TRUE;

-- For that lookup, and for finding who uses a photo when it is deleted.
CREATE INDEX idx_users_image_url ON users (image_url);
