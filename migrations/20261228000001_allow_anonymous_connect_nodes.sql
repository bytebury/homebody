-- Allow zero-account 1-click Homebody Connect nodes (no homebody.cloud sign-in required).
ALTER TABLE connect_nodes
    ALTER COLUMN user_id DROP NOT NULL;
