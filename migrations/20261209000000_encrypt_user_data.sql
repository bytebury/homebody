-- Blind indexes for exact-match lookups and uniqueness on encrypted user
-- columns (email, last_known_ip, image_url, stripe_customer_id).
ALTER TABLE users
    ADD COLUMN email_hash              TEXT,
    ADD COLUMN last_known_ip_hash      TEXT,
    ADD COLUMN image_url_hash          TEXT,
    ADD COLUMN stripe_customer_id_hash TEXT;

-- Randomized AES-256-GCM ciphertexts cannot enforce uniqueness or serve exact
-- lookups; move the unique constraint and lookup indexes to the blind indexes.
ALTER TABLE users
    DROP CONSTRAINT IF EXISTS users_email_key;

DROP INDEX IF EXISTS idx_users_email;
DROP INDEX IF EXISTS idx_users_stripe_customer_id;
DROP INDEX IF EXISTS idx_users_image_url;

ALTER TABLE users
    ADD CONSTRAINT users_email_hash_key UNIQUE (email_hash);

CREATE INDEX idx_users_last_known_ip_hash ON users (last_known_ip_hash);
CREATE INDEX idx_users_stripe_customer_id_hash ON users (stripe_customer_id_hash);
CREATE INDEX idx_users_image_url_hash ON users (image_url_hash);

DROP VIEW user_details;

CREATE VIEW user_details AS
SELECT u.id,
       u.full_name,
       u.first_name,
       u.last_name,
       u.email,
       u.email_hash,
       u.image_url,
       u.image_url_hash,
       u.role,
       u.verified,
       u.auth_provider,
       u.locked,
       u.plan_expiry_date,
       u.last_known_ip,
       u.last_known_ip_hash,
       u.last_seen_at,
       u.country_id,
       u.region_id,
       u.city_id,
       u.stripe_customer_id,
       u.stripe_customer_id_hash,
       COALESCE(c.code, 'unknown') AS country_code,
       COALESCE(c.name, 'Unknown') AS country_name,
       r.name  AS region_name,
       ci.name AS city_name,
       u.created_at,
       u.updated_at,
       u.session_version
FROM users u
         LEFT JOIN countries c ON u.country_id = c.id
         LEFT JOIN regions r ON u.region_id = r.id
         LEFT JOIN cities ci ON u.city_id = ci.id;
