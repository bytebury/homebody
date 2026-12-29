-- Remove obsolete client-side Connect device-code polling table (replaced by instant_client_connect)
-- and unused local password column (replaced by passcodes / OAuth).
DROP TABLE IF EXISTS homebody_connect_pending;
ALTER TABLE users DROP COLUMN IF EXISTS password_hash;
