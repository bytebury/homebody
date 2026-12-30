-- Permanent Write-Once Read-Many (WORM) Audit Log plugin.
-- Events are kept forever (no retention pruning), cryptographically chained
-- with SHA-256 + server-keyed HMAC-SHA256 seals, and enforced immutable at
-- the PostgreSQL trigger level (UPDATE, DELETE, and TRUNCATE are refused).

CREATE TABLE IF NOT EXISTS worm_vaults (
    id SERIAL PRIMARY KEY,
    service_id INTEGER UNIQUE REFERENCES services(id) ON DELETE SET NULL,
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    environment_id INTEGER REFERENCES environments(id) ON DELETE SET NULL,
    project_name TEXT NOT NULL DEFAULT '',
    environment_name TEXT NOT NULL DEFAULT '',
    vault_slug TEXT NOT NULL UNIQUE,
    write_token_hash TEXT NOT NULL,
    write_token_prefix TEXT NOT NULL DEFAULT '',
    write_token_encrypted TEXT NOT NULL DEFAULT '',
    capture_platform_events BOOLEAN NOT NULL DEFAULT TRUE,
    capture_http_mutations BOOLEAN NOT NULL DEFAULT FALSE,
    http_path_prefixes TEXT NOT NULL DEFAULT '',
    last_sequence BIGINT NOT NULL DEFAULT 0,
    last_entry_hash TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_worm_vaults_env
    ON worm_vaults (environment_id);

CREATE INDEX IF NOT EXISTS idx_worm_vaults_project
    ON worm_vaults (project_id);

CREATE TABLE IF NOT EXISTS worm_events (
    id BIGSERIAL PRIMARY KEY,
    vault_id INTEGER NOT NULL REFERENCES worm_vaults(id) ON DELETE RESTRICT,
    sequence_no BIGINT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    actor TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL DEFAULT '',
    service_id INTEGER,
    service_name TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    payload_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    server_seal TEXT NOT NULL,
    UNIQUE (vault_id, sequence_no)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_worm_events_idempotency
    ON worm_events (vault_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_worm_events_vault_timeline
    ON worm_events (vault_id, occurred_at DESC, sequence_no DESC);

CREATE INDEX IF NOT EXISTS idx_worm_events_vault_source_type
    ON worm_events (vault_id, source, event_type);

CREATE INDEX IF NOT EXISTS idx_worm_events_vault_actor
    ON worm_events (vault_id, actor);

CREATE INDEX IF NOT EXISTS idx_worm_events_search_tsv
    ON worm_events USING GIN (
        to_tsvector(
            'simple',
            coalesce(event_type, '')
            || ' ' || coalesce(actor, '')
            || ' ' || coalesce(resource, '')
            || ' ' || coalesce(service_name, '')
            || ' ' || coalesce(payload_json, '')
        )
    );

CREATE OR REPLACE FUNCTION prevent_worm_event_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'worm_events are permanent Write-Once Read-Many (WORM) audit records and cannot be modified or deleted (operation: %)', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS worm_events_immutable_row ON worm_events;
CREATE TRIGGER worm_events_immutable_row
BEFORE UPDATE OR DELETE ON worm_events
FOR EACH ROW
EXECUTE FUNCTION prevent_worm_event_mutation();

DROP TRIGGER IF EXISTS worm_events_immutable_truncate ON worm_events;
CREATE TRIGGER worm_events_immutable_truncate
BEFORE TRUNCATE ON worm_events
FOR EACH STATEMENT
EXECUTE FUNCTION prevent_worm_event_mutation();
