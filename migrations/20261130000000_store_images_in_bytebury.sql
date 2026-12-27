-- Uploaded images now live in Bytebury Uploader, which names each file with
-- an integer id. Ansel's ULIDs point at nothing Bytebury holds, so they go:
-- covers are cleared, body images are taken out of their posts, and uploaded
-- profile photos go back to a farm animal.
DELETE FROM blog_images WHERE image_id !~ '^[0-9]+$';
DELETE FROM uploads WHERE image_id !~ '^[0-9]+$';
UPDATE blogs SET image_id = NULL WHERE image_id !~ '^[0-9]+$';
UPDATE blogs
SET content = regexp_replace(
        content, '!\[[^\]\n]*\]\(/blogs/images/[0-9A-Za-z]*[A-Za-z][0-9A-Za-z]*[^)\n]*\)', '', 'g')
WHERE content ~ '/blogs/images/[0-9A-Za-z]*[A-Za-z]';
UPDATE users
SET image_url = '/assets/images/avatars/'
        || (ARRAY ['cow', 'pig', 'sheep', 'chicken'])[1 + floor(random() * 4)::int]
        || '-'
        || (ARRAY ['berry', 'mint', 'sky', 'sunny'])[1 + floor(random() * 4)::int]
        || '.svg'
WHERE image_url LIKE '/avatars/%'
  AND substring(image_url FROM 10) !~ '^[0-9]+$';
