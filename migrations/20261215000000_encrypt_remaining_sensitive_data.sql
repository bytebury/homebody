-- Blind indexes for exact-match lookups and grouping on encrypted
-- `user_sign_ins.ip` and `one_time_passcodes.email` columns.

ALTER TABLE user_sign_ins
    ADD COLUMN ip_hash TEXT;

DROP INDEX IF EXISTS user_sign_ins_ip_idx;
CREATE INDEX user_sign_ins_ip_hash_idx ON user_sign_ins (ip_hash);

ALTER TABLE one_time_passcodes
    ADD COLUMN email_hash TEXT;

DROP INDEX IF EXISTS one_time_passcodes_email_created_at_idx;
CREATE INDEX one_time_passcodes_email_hash_created_at_idx ON one_time_passcodes (email_hash, created_at DESC);
