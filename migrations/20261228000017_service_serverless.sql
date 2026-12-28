ALTER TABLE services
    ADD COLUMN IF NOT EXISTS serverless BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS idle_timeout_minutes INTEGER NOT NULL DEFAULT 15;

DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    SELECT conname
      INTO constraint_name
      FROM pg_constraint
     WHERE conrelid = 'services'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%status%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE services DROP CONSTRAINT %I', constraint_name);
    END IF;
END $$;

ALTER TABLE services
    ADD CONSTRAINT services_status_check
    CHECK (status IN ('stopped', 'building', 'deploying', 'running', 'sleeping', 'failed'));
