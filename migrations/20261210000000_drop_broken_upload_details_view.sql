-- `upload_details` joined `users` on plaintext `image_url` and selected raw
-- `full_name`, which became encrypted in 20261209000000_encrypt_user_data.sql.
-- The view is unused by application code; drop it so nothing queries stale
-- ciphertext or forces sequential scans against `users`.
DROP VIEW IF EXISTS upload_details;
