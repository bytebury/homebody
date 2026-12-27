-- Every image uploaded for the blog, for the admin uploads page: covers live
-- on `blogs`, body images in `blog_images` (with no post while unclaimed).
-- Ansel ids are ULIDs, which sort by upload time, so the page orders by them.
CREATE VIEW blog_uploads AS
SELECT b.image_id, TRUE AS cover, b.id AS blog_id, b.title AS blog_title
FROM blogs b
WHERE b.image_id IS NOT NULL
UNION ALL
SELECT i.image_id, FALSE AS cover, i.blog_id, b.title AS blog_title
FROM blog_images i
LEFT JOIN blogs b ON b.id = i.blog_id;
