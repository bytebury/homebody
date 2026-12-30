//! Permanent Write-Once Read-Many (WORM) Audit Log domain models & SQL queries.
//!
//! Each `worm-audit` plugin service owns one `worm_vaults` row and an append-only,
//! cryptographically hash-chained `worm_events` ledger kept forever (no retention
//! pruning, and PostgreSQL triggers block UPDATE, DELETE, and TRUNCATE).

use crate::domain::environment::Environment;
use crate::domain::project::Project;
use crate::domain::service::Service;
use crate::infra::db::SharedDatabase;
use crate::infra::encryption;
use crate::prelude::*;
use chrono::SecondsFormat;
use rand::RngExt;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::BTreeMap;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const WORM_TOKEN_PREFIX: &str = "hb_worm_w_";
pub const MAX_INGEST_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_EXPORT_ROWS: i64 = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WormVault {
    pub id: PrimaryKey,
    pub service_id: Option<PrimaryKey>,
    pub project_id: Option<PrimaryKey>,
    pub environment_id: Option<PrimaryKey>,
    pub project_name: String,
    pub environment_name: String,
    pub vault_slug: String,
    pub write_token_hash: String,
    pub write_token_prefix: String,
    pub write_token_encrypted: String,
    pub capture_platform_events: bool,
    pub capture_http_mutations: bool,
    pub http_path_prefixes: String,
    pub last_sequence: i64,
    pub last_entry_hash: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WormEvent {
    pub id: i64,
    pub vault_id: PrimaryKey,
    pub sequence_no: i64,
    pub occurred_at: DateTime<Utc>,
    pub source: String,
    pub event_type: String,
    pub severity: String,
    pub actor: String,
    pub resource: String,
    pub service_id: Option<PrimaryKey>,
    pub service_name: String,
    pub idempotency_key: Option<String>,
    pub payload_json: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub server_seal: String,
}

#[derive(Debug, Clone)]
pub struct AppendWormEvent {
    pub source: String,
    pub event_type: String,
    pub severity: String,
    pub actor: String,
    pub resource: String,
    pub service_id: Option<PrimaryKey>,
    pub service_name: String,
    pub idempotency_key: Option<String>,
    pub payload: Value,
}

#[derive(Debug, Clone, Default)]
pub struct WormSearchFilter {
    pub query: String,
    pub source: String,
    pub severity: String,
    pub actor: String,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WormChainVerification {
    pub vault_id: PrimaryKey,
    pub vault_slug: String,
    pub verified: bool,
    pub checked_count: i64,
    pub first_sequence: Option<i64>,
    pub last_sequence: Option<i64>,
    pub first_occurred_at: Option<DateTime<Utc>>,
    pub last_occurred_at: Option<DateTime<Utc>>,
    pub root_hash: String,
    pub failure_sequence: Option<i64>,
    pub failure_reason: Option<String>,
    pub verified_at: DateTime<Utc>,
}

/// Compact runtime descriptor cached by `app_proxy` for opt-in HTTP mutation capture.
#[derive(Debug, Clone)]
pub struct ActiveHttpWormConfig {
    pub vault_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub attached_service_ids: Vec<PrimaryKey>,
    pub path_prefixes: Vec<String>,
}

impl ActiveHttpWormConfig {
    pub fn matches_request(&self, service_id: PrimaryKey, path: &str) -> bool {
        if !self.attached_service_ids.is_empty() && !self.attached_service_ids.contains(&service_id)
        {
            return false;
        }
        matches_http_prefixes(&self.path_prefixes, path)
    }
}

impl WormVault {
    pub fn ingest_url(&self, base_origin: &str) -> String {
        format!(
            "{}/api/worm/{}/events",
            base_origin.trim_end_matches('/'),
            self.vault_slug
        )
    }

    pub fn decrypted_write_token(&self) -> Result<String> {
        if self.write_token_encrypted.trim().is_empty() {
            return Ok(String::new());
        }
        encryption::decrypt(&self.write_token_encrypted)
    }

    pub fn parsed_http_prefixes(&self) -> Vec<String> {
        parse_http_prefixes(&self.http_path_prefixes)
    }

    pub fn short_tip_hash(&self) -> &str {
        let h = if self.last_entry_hash.is_empty() {
            GENESIS_HASH
        } else {
            self.last_entry_hash.as_str()
        };
        &h[..h.len().min(12)]
    }

    pub async fn ensure_for_service(
        db: &PgPool,
        service: &Service,
        project: &Project,
        env: &Environment,
    ) -> Result<Self> {
        if let Some(existing) = Self::find_by_service_id(db, service.id).await? {
            return Ok(existing);
        }

        let slug = generate_vault_slug(project.slug.as_str(), env.slug.as_str());
        let raw_token = generate_write_token();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let token_prefix = token_display_prefix(&raw_token);
        let token_encrypted = encryption::encrypt(&raw_token)?;

        let row = sqlx::query_as!(
            WormVault,
            r#"
            INSERT INTO worm_vaults (
                service_id, project_id, environment_id,
                project_name, environment_name,
                vault_slug, write_token_hash, write_token_prefix, write_token_encrypted
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (service_id) DO UPDATE
               SET updated_at = worm_vaults.updated_at
            RETURNING id, service_id, project_id, environment_id,
                      project_name, environment_name, vault_slug,
                      write_token_hash, write_token_prefix, write_token_encrypted,
                      capture_platform_events, capture_http_mutations, http_path_prefixes,
                      last_sequence, last_entry_hash, created_at, updated_at
            "#,
            service.id,
            project.id,
            env.id,
            project.name,
            env.name,
            slug,
            token_hash,
            token_prefix,
            token_encrypted,
        )
        .fetch_one(db)
        .await?;

        if row.last_sequence == 0 {
            let _ = WormEvent::append(
                db,
                row.id,
                AppendWormEvent {
                    source: "vault".to_string(),
                    event_type: "vault.created".to_string(),
                    severity: "notice".to_string(),
                    actor: "homebody".to_string(),
                    resource: row.vault_slug.clone(),
                    service_id: Some(service.id),
                    service_name: service.name.clone(),
                    idempotency_key: Some(format!("vault-genesis-{}", row.id)),
                    payload: json!({
                        "project": project.name,
                        "environment": env.name,
                        "retention": "permanent",
                        "vault_slug": row.vault_slug,
                    }),
                },
            )
            .await;
            return Self::find_by_id(db, row.id).await;
        }

        Ok(row)
    }

    pub async fn find_by_id(db: &PgPool, id: PrimaryKey) -> Result<Self> {
        let row = sqlx::query_as!(
            WormVault,
            r#"
            SELECT id, service_id, project_id, environment_id,
                   project_name, environment_name, vault_slug,
                   write_token_hash, write_token_prefix, write_token_encrypted,
                   capture_platform_events, capture_http_mutations, http_path_prefixes,
                   last_sequence, last_entry_hash, created_at, updated_at
              FROM worm_vaults
             WHERE id = $1
            "#,
            id
        )
        .fetch_one(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_service_id(db: &PgPool, service_id: PrimaryKey) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            WormVault,
            r#"
            SELECT id, service_id, project_id, environment_id,
                   project_name, environment_name, vault_slug,
                   write_token_hash, write_token_prefix, write_token_encrypted,
                   capture_platform_events, capture_http_mutations, http_path_prefixes,
                   last_sequence, last_entry_hash, created_at, updated_at
              FROM worm_vaults
             WHERE service_id = $1
            "#,
            service_id
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    pub async fn find_by_slug(db: &PgPool, slug: &str) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            WormVault,
            r#"
            SELECT id, service_id, project_id, environment_id,
                   project_name, environment_name, vault_slug,
                   write_token_hash, write_token_prefix, write_token_encrypted,
                   capture_platform_events, capture_http_mutations, http_path_prefixes,
                   last_sequence, last_entry_hash, created_at, updated_at
              FROM worm_vaults
             WHERE vault_slug = $1
            "#,
            slug
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Finds the active (running, non-deleted) WORM audit vault for an environment.
    pub async fn find_active_for_environment(
        db: &PgPool,
        environment_id: PrimaryKey,
    ) -> Result<Option<Self>> {
        let row = sqlx::query_as!(
            WormVault,
            r#"
            SELECT v.id, v.service_id, v.project_id, v.environment_id,
                   v.project_name, v.environment_name, v.vault_slug,
                   v.write_token_hash, v.write_token_prefix, v.write_token_encrypted,
                   v.capture_platform_events, v.capture_http_mutations, v.http_path_prefixes,
                   v.last_sequence, v.last_entry_hash, v.created_at, v.updated_at
              FROM worm_vaults v
              JOIN services s ON s.id = v.service_id
             WHERE v.environment_id = $1
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
             ORDER BY v.id ASC
             LIMIT 1
            "#,
            environment_id
        )
        .fetch_optional(db)
        .await?;
        Ok(row)
    }

    /// Authenticates an external write-only ingest token against a running vault
    /// using constant-time SHA-256 hash comparison.
    pub async fn authenticate_write_token(
        db: &PgPool,
        slug: &str,
        raw_token: &str,
    ) -> Result<Option<Self>> {
        let trimmed = raw_token.trim();
        if trimmed.len() < 16 || trimmed.len() > 256 {
            return Ok(None);
        }
        let Some(vault) = sqlx::query_as!(
            WormVault,
            r#"
            SELECT v.id, v.service_id, v.project_id, v.environment_id,
                   v.project_name, v.environment_name, v.vault_slug,
                   v.write_token_hash, v.write_token_prefix, v.write_token_encrypted,
                   v.capture_platform_events, v.capture_http_mutations, v.http_path_prefixes,
                   v.last_sequence, v.last_entry_hash, v.created_at, v.updated_at
              FROM worm_vaults v
              JOIN services s ON s.id = v.service_id
             WHERE v.vault_slug = $1
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
            "#,
            slug
        )
        .fetch_optional(db)
        .await?
        else {
            return Ok(None);
        };

        let candidate_hash = sha256_hex(trimmed.as_bytes());
        if constant_time_eq(candidate_hash.as_bytes(), vault.write_token_hash.as_bytes()) {
            Ok(Some(vault))
        } else {
            Ok(None)
        }
    }

    /// Lists all active vaults with HTTP mutation capture enabled, for `app_proxy`.
    pub async fn list_active_http_capture_configs(
        db: &PgPool,
    ) -> Result<Vec<ActiveHttpWormConfig>> {
        let rows = sqlx::query!(
            r#"
            SELECT v.id, v.environment_id, v.http_path_prefixes, s.plugin_config_json
              FROM worm_vaults v
              JOIN services s ON s.id = v.service_id
             WHERE v.capture_http_mutations = TRUE
               AND v.environment_id IS NOT NULL
               AND s.status = 'running'
               AND s.scheduled_delete_at IS NULL
            "#
        )
        .fetch_all(db)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(env_id) = row.environment_id else {
                continue;
            };
            let attached_service_ids = parse_attached_ids_json(&row.plugin_config_json);
            let path_prefixes = parse_http_prefixes(&row.http_path_prefixes);
            out.push(ActiveHttpWormConfig {
                vault_id: row.id,
                environment_id: env_id,
                attached_service_ids,
                path_prefixes,
            });
        }
        Ok(out)
    }

    /// Rotates the write-only ingest token and records the rotation itself as an
    /// immutable audit event in the vault.
    pub async fn rotate_write_token(
        db: &PgPool,
        vault_id: PrimaryKey,
        actor: &str,
    ) -> Result<(Self, String)> {
        let raw_token = generate_write_token();
        let token_hash = sha256_hex(raw_token.as_bytes());
        let token_prefix = token_display_prefix(&raw_token);
        let token_encrypted = encryption::encrypt(&raw_token)?;

        let vault = sqlx::query_as!(
            WormVault,
            r#"
            UPDATE worm_vaults
               SET write_token_hash = $2,
                   write_token_prefix = $3,
                   write_token_encrypted = $4,
                   updated_at = NOW()
             WHERE id = $1
            RETURNING id, service_id, project_id, environment_id,
                      project_name, environment_name, vault_slug,
                      write_token_hash, write_token_prefix, write_token_encrypted,
                      capture_platform_events, capture_http_mutations, http_path_prefixes,
                      last_sequence, last_entry_hash, created_at, updated_at
            "#,
            vault_id,
            token_hash,
            token_prefix,
            token_encrypted,
        )
        .fetch_one(db)
        .await?;

        let _ = WormEvent::append(
            db,
            vault.id,
            AppendWormEvent {
                source: "vault".to_string(),
                event_type: "vault.token_rotated".to_string(),
                severity: "warning".to_string(),
                actor: actor.to_string(),
                resource: vault.vault_slug.clone(),
                service_id: vault.service_id,
                service_name: "Audit Log (WORM)".to_string(),
                idempotency_key: None,
                payload: json!({
                    "new_token_prefix": vault.write_token_prefix,
                }),
            },
        )
        .await;

        let fresh = Self::find_by_id(db, vault.id).await?;
        Ok((fresh, raw_token))
    }

    pub async fn update_capture_settings(
        db: &PgPool,
        vault_id: PrimaryKey,
        capture_platform_events: bool,
        capture_http_mutations: bool,
        http_path_prefixes: &str,
        actor: &str,
    ) -> Result<Self> {
        let normalized_prefixes = parse_http_prefixes(http_path_prefixes).join(", ");
        let vault = sqlx::query_as!(
            WormVault,
            r#"
            UPDATE worm_vaults
               SET capture_platform_events = $2,
                   capture_http_mutations = $3,
                   http_path_prefixes = $4,
                   updated_at = NOW()
             WHERE id = $1
            RETURNING id, service_id, project_id, environment_id,
                      project_name, environment_name, vault_slug,
                      write_token_hash, write_token_prefix, write_token_encrypted,
                      capture_platform_events, capture_http_mutations, http_path_prefixes,
                      last_sequence, last_entry_hash, created_at, updated_at
            "#,
            vault_id,
            capture_platform_events,
            capture_http_mutations,
            normalized_prefixes,
        )
        .fetch_one(db)
        .await?;

        let _ = WormEvent::append(
            db,
            vault.id,
            AppendWormEvent {
                source: "vault".to_string(),
                event_type: "vault.capture_policy_updated".to_string(),
                severity: "notice".to_string(),
                actor: actor.to_string(),
                resource: vault.vault_slug.clone(),
                service_id: vault.service_id,
                service_name: "Audit Log (WORM)".to_string(),
                idempotency_key: None,
                payload: json!({
                    "capture_platform_events": vault.capture_platform_events,
                    "capture_http_mutations": vault.capture_http_mutations,
                    "http_path_prefixes": vault.http_path_prefixes,
                }),
            },
        )
        .await;

        Self::find_by_id(db, vault.id).await
    }
}

impl WormEvent {
    pub fn short_hash(&self) -> &str {
        &self.entry_hash[..self.entry_hash.len().min(12)]
    }

    pub fn occurred_iso(&self) -> String {
        self.occurred_at
            .to_rfc3339_opts(SecondsFormat::Micros, true)
    }

    pub fn source_badge_class(&self) -> &'static str {
        match self.source.as_str() {
            "app" => "badge-info",
            "webhook" => "badge-indigo",
            "http" => "badge-accent",
            "vault" => "badge-warning",
            _ => "badge-neutral",
        }
    }

    pub fn severity_badge_class(&self) -> &'static str {
        match self.severity.as_str() {
            "critical" => "badge-danger",
            "warning" => "badge-warning",
            "notice" => "badge-info",
            _ => "badge-neutral",
        }
    }

    pub fn pretty_payload(&self) -> String {
        serde_json::from_str::<Value>(&self.payload_json)
            .and_then(|v| serde_json::to_string_pretty(&v))
            .unwrap_or_else(|_| self.payload_json.clone())
    }

    pub fn highlighted_pretty_payload(&self) -> String {
        crate::infra::markdown::highlight_code_block("json", &self.pretty_payload())
    }

    /// Atomically appends a permanent, hash-chained WORM event under a row lock
    /// on `worm_vaults` so concurrent writers always produce a gapless sequence.
    ///
    /// Returns `(event, was_duplicate)` when `idempotency_key` matches an
    /// already-recorded entry.
    pub async fn append(
        db: &PgPool,
        vault_id: PrimaryKey,
        req: AppendWormEvent,
    ) -> Result<(Self, bool)> {
        let source = normalize_source(&req.source);
        let severity = normalize_severity(&req.severity);
        let event_type = sanitize_short_field(&req.event_type, 128, "event");
        let actor = sanitize_short_field(&req.actor, 160, "");
        let resource = sanitize_short_field(&req.resource, 256, "");
        let service_name = sanitize_short_field(&req.service_name, 120, "");
        let idempotency_key = req
            .idempotency_key
            .as_deref()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .map(|k| sanitize_short_field(k, 160, ""));

        let payload_json = canonicalize_json(&req.payload);
        if payload_json.len() > MAX_INGEST_PAYLOAD_BYTES {
            return Err(AppError::BadRequest(format!(
                "Audit payload exceeds maximum size of {} bytes.",
                MAX_INGEST_PAYLOAD_BYTES
            )));
        }
        let payload_hash = sha256_hex(payload_json.as_bytes());

        let mut tx = db.begin().await?;

        let vault_row = sqlx::query!(
            r#"
            SELECT vault_slug, last_sequence, last_entry_hash
              FROM worm_vaults
             WHERE id = $1
               FOR UPDATE
            "#,
            vault_id
        )
        .fetch_one(&mut *tx)
        .await?;

        if let Some(ref idem) = idempotency_key {
            let existing = sqlx::query_as!(
                WormEvent,
                r#"
                SELECT id, vault_id, sequence_no, occurred_at, source, event_type, severity,
                       actor, resource, service_id, service_name, idempotency_key,
                       payload_json, payload_hash, prev_hash, entry_hash, server_seal
                  FROM worm_events
                 WHERE vault_id = $1
                   AND idempotency_key = $2
                "#,
                vault_id,
                idem,
            )
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(dup) = existing {
                tx.commit().await?;
                return Ok((dup, true));
            }
        }

        let sequence_no = vault_row.last_sequence + 1;
        let prev_hash = if vault_row.last_entry_hash.is_empty() {
            GENESIS_HASH.to_string()
        } else {
            vault_row.last_entry_hash
        };

        // Truncate to microsecond precision so the hashed timestamp matches
        // PostgreSQL TIMESTAMPTZ storage identically when verified later.
        let now_micros = Utc::now().timestamp_micros();
        let occurred_at = DateTime::from_timestamp_micros(now_micros).unwrap_or_else(Utc::now);

        let entry_hash = compute_entry_hash(&EntryHashInput {
            vault_slug: &vault_row.vault_slug,
            sequence_no,
            occurred_at,
            source,
            event_type: &event_type,
            severity,
            actor: &actor,
            resource: &resource,
            service_name: &service_name,
            payload_hash: &payload_hash,
            prev_hash: &prev_hash,
        });
        let server_seal = encryption::worm_seal(&entry_hash);

        let inserted = sqlx::query_as!(
            WormEvent,
            r#"
            INSERT INTO worm_events (
                vault_id, sequence_no, occurred_at, source, event_type, severity,
                actor, resource, service_id, service_name, idempotency_key,
                payload_json, payload_hash, prev_hash, entry_hash, server_seal
            )
            VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11,
                $12, $13, $14, $15, $16
            )
            RETURNING id, vault_id, sequence_no, occurred_at, source, event_type, severity,
                      actor, resource, service_id, service_name, idempotency_key,
                      payload_json, payload_hash, prev_hash, entry_hash, server_seal
            "#,
            vault_id,
            sequence_no,
            occurred_at,
            source,
            event_type,
            severity,
            actor,
            resource,
            req.service_id,
            service_name,
            idempotency_key,
            payload_json,
            payload_hash,
            prev_hash,
            entry_hash,
            server_seal,
        )
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            UPDATE worm_vaults
               SET last_sequence = $2,
                   last_entry_hash = $3,
                   updated_at = NOW()
             WHERE id = $1
            "#,
            vault_id,
            sequence_no,
            inserted.entry_hash,
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((inserted, false))
    }

    /// Fire-and-forget automatic platform audit logger. Never blocks request
    /// hot paths; records only when `environment_id` has an active running
    /// `worm-audit` plugin with `capture_platform_events = true`.
    pub fn record_platform_event_bg(
        db: SharedDatabase,
        environment_id: PrimaryKey,
        event: AppendWormEvent,
    ) {
        tokio::spawn(async move {
            let Ok(Some(vault)) =
                WormVault::find_active_for_environment(db.as_ref(), environment_id).await
            else {
                return;
            };
            if !vault.capture_platform_events {
                return;
            }
            if let Err(err) = Self::append(db.as_ref(), vault.id, event).await {
                tracing::warn!(
                    vault_id = vault.id,
                    error = %err,
                    "Failed to record automatic WORM platform audit event"
                );
            }
        });
    }

    /// Searches and filters WORM audit events for legal discovery and UI browsing.
    pub async fn search(
        db: &PgPool,
        vault_id: PrimaryKey,
        filter: &WormSearchFilter,
    ) -> Result<(Vec<Self>, i64)> {
        let query_trimmed = filter.query.trim();
        let has_query = !query_trimmed.is_empty();
        let ilike_pattern = format!("%{}%", escape_like(query_trimmed));
        let source_filter = filter.source.trim().to_ascii_lowercase();
        let severity_filter = filter.severity.trim().to_ascii_lowercase();
        let actor_trimmed = filter.actor.trim();
        let actor_pattern = format!("%{}%", escape_like(actor_trimmed));
        let limit = filter.limit.clamp(1, MAX_EXPORT_ROWS);
        let offset = filter.offset.max(0);

        let total: i64 = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) as "count!"
              FROM worm_events
             WHERE vault_id = $1
               AND ($2 = '' OR source = $2)
               AND ($3 = '' OR severity = $3)
               AND ($4 = '' OR actor ILIKE $5 ESCAPE '\')
               AND ($6::timestamptz IS NULL OR occurred_at >= $6)
               AND ($7::timestamptz IS NULL OR occurred_at <= $7)
               AND (
                    NOT $8
                    OR to_tsvector(
                        'simple',
                        coalesce(event_type, '')
                        || ' ' || coalesce(actor, '')
                        || ' ' || coalesce(resource, '')
                        || ' ' || coalesce(service_name, '')
                        || ' ' || coalesce(payload_json, '')
                    ) @@ websearch_to_tsquery('simple', $9)
                    OR event_type ILIKE $10 ESCAPE '\'
                    OR actor ILIKE $10 ESCAPE '\'
                    OR resource ILIKE $10 ESCAPE '\'
                    OR service_name ILIKE $10 ESCAPE '\'
                    OR entry_hash ILIKE $10 ESCAPE '\'
                    OR payload_json ILIKE $10 ESCAPE '\'
               )
            "#,
            vault_id,
            source_filter,
            severity_filter,
            actor_trimmed,
            actor_pattern,
            filter.from,
            filter.to,
            has_query,
            query_trimmed,
            ilike_pattern,
        )
        .fetch_one(db)
        .await?;

        let rows = sqlx::query_as!(
            WormEvent,
            r#"
            SELECT id, vault_id, sequence_no, occurred_at, source, event_type, severity,
                   actor, resource, service_id, service_name, idempotency_key,
                   payload_json, payload_hash, prev_hash, entry_hash, server_seal
              FROM worm_events
             WHERE vault_id = $1
               AND ($2 = '' OR source = $2)
               AND ($3 = '' OR severity = $3)
               AND ($4 = '' OR actor ILIKE $5 ESCAPE '\')
               AND ($6::timestamptz IS NULL OR occurred_at >= $6)
               AND ($7::timestamptz IS NULL OR occurred_at <= $7)
               AND (
                    NOT $8
                    OR to_tsvector(
                        'simple',
                        coalesce(event_type, '')
                        || ' ' || coalesce(actor, '')
                        || ' ' || coalesce(resource, '')
                        || ' ' || coalesce(service_name, '')
                        || ' ' || coalesce(payload_json, '')
                    ) @@ websearch_to_tsquery('simple', $9)
                    OR event_type ILIKE $10 ESCAPE '\'
                    OR actor ILIKE $10 ESCAPE '\'
                    OR resource ILIKE $10 ESCAPE '\'
                    OR service_name ILIKE $10 ESCAPE '\'
                    OR entry_hash ILIKE $10 ESCAPE '\'
                    OR payload_json ILIKE $10 ESCAPE '\'
               )
             ORDER BY sequence_no DESC
             LIMIT $11 OFFSET $12
            "#,
            vault_id,
            source_filter,
            severity_filter,
            actor_trimmed,
            actor_pattern,
            filter.from,
            filter.to,
            has_query,
            query_trimmed,
            ilike_pattern,
            limit,
            offset,
        )
        .fetch_all(db)
        .await?;

        Ok((rows, total))
    }

    /// Replays and verifies the entire SHA-256 hash chain and server-keyed
    /// HMAC-SHA256 seals for `vault` from sequence #1 to the latest entry.
    pub async fn verify_chain(db: &PgPool, vault: &WormVault) -> Result<WormChainVerification> {
        let mut expected_seq: i64 = 1;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut checked_count: i64 = 0;
        let mut first_sequence: Option<i64> = None;
        let mut last_sequence: Option<i64> = None;
        let mut first_occurred_at: Option<DateTime<Utc>> = None;
        let mut last_occurred_at: Option<DateTime<Utc>> = None;
        let mut root_hash = GENESIS_HASH.to_string();

        const PAGE_SIZE: i64 = 1000;
        let mut cursor_seq: i64 = 0;

        loop {
            let batch = sqlx::query_as!(
                WormEvent,
                r#"
                SELECT id, vault_id, sequence_no, occurred_at, source, event_type, severity,
                       actor, resource, service_id, service_name, idempotency_key,
                       payload_json, payload_hash, prev_hash, entry_hash, server_seal
                  FROM worm_events
                 WHERE vault_id = $1
                   AND sequence_no > $2
                 ORDER BY sequence_no ASC
                 LIMIT $3
                "#,
                vault.id,
                cursor_seq,
                PAGE_SIZE,
            )
            .fetch_all(db)
            .await?;

            if batch.is_empty() {
                break;
            }

            for ev in &batch {
                cursor_seq = ev.sequence_no;
                if first_sequence.is_none() {
                    first_sequence = Some(ev.sequence_no);
                    first_occurred_at = Some(ev.occurred_at);
                }

                if let Err(reason) =
                    verify_single_event(&vault.vault_slug, ev, expected_seq, &expected_prev)
                {
                    return Ok(WormChainVerification {
                        vault_id: vault.id,
                        vault_slug: vault.vault_slug.clone(),
                        verified: false,
                        checked_count,
                        first_sequence,
                        last_sequence,
                        first_occurred_at,
                        last_occurred_at,
                        root_hash,
                        failure_sequence: Some(ev.sequence_no),
                        failure_reason: Some(reason),
                        verified_at: Utc::now(),
                    });
                }

                expected_prev = ev.entry_hash.clone();
                root_hash = ev.entry_hash.clone();
                last_sequence = Some(ev.sequence_no);
                last_occurred_at = Some(ev.occurred_at);
                expected_seq += 1;
                checked_count += 1;
            }

            if (batch.len() as i64) < PAGE_SIZE {
                break;
            }
        }

        let tip_matches = checked_count == vault.last_sequence
            && (checked_count == 0 || root_hash == vault.last_entry_hash);

        Ok(WormChainVerification {
            vault_id: vault.id,
            vault_slug: vault.vault_slug.clone(),
            verified: tip_matches,
            checked_count,
            first_sequence,
            last_sequence,
            first_occurred_at,
            last_occurred_at,
            root_hash,
            failure_sequence: if tip_matches {
                None
            } else {
                Some(vault.last_sequence)
            },
            failure_reason: if tip_matches {
                None
            } else {
                Some(format!(
                    "Vault tip mismatch: expected sequence {} but verified {} entries.",
                    vault.last_sequence, checked_count
                ))
            },
            verified_at: Utc::now(),
        })
    }
}

pub fn verify_single_event(
    vault_slug: &str,
    ev: &WormEvent,
    expected_seq: i64,
    expected_prev: &str,
) -> std::result::Result<(), String> {
    if ev.sequence_no != expected_seq {
        return Err(format!(
            "Sequence gap: expected #{expected_seq}, found #{}.",
            ev.sequence_no
        ));
    }
    if ev.prev_hash != expected_prev {
        return Err(format!(
            "Broken hash link at #{}: prev_hash does not match previous entry.",
            ev.sequence_no
        ));
    }
    let recomputed_payload_hash = sha256_hex(ev.payload_json.as_bytes());
    if recomputed_payload_hash != ev.payload_hash {
        return Err(format!(
            "Payload digest mismatch at #{}: payload_json was altered.",
            ev.sequence_no
        ));
    }
    let recomputed_entry_hash = compute_entry_hash(&EntryHashInput {
        vault_slug,
        sequence_no: ev.sequence_no,
        occurred_at: ev.occurred_at,
        source: &ev.source,
        event_type: &ev.event_type,
        severity: &ev.severity,
        actor: &ev.actor,
        resource: &ev.resource,
        service_name: &ev.service_name,
        payload_hash: &ev.payload_hash,
        prev_hash: &ev.prev_hash,
    });
    if recomputed_entry_hash != ev.entry_hash {
        return Err(format!(
            "Entry hash mismatch at #{}: record metadata was altered.",
            ev.sequence_no
        ));
    }
    if !encryption::verify_worm_seal(&ev.entry_hash, &ev.server_seal) {
        return Err(format!(
            "Server HMAC seal invalid at #{}: record was forged or signed with a different key.",
            ev.sequence_no
        ));
    }
    Ok(())
}

/// Parses an inbound HTTP ingest body into an `AppendWormEvent`.
///
/// Supports both:
/// 1. Structured audit payloads (`{ "event": "...", "actor": "...", "resource": "...", "severity": "...", "metadata": { ... } }`)
/// 2. Drop-in raw webhook payloads (GitHub, Stripe, Clerk, custom webhooks), extracting
///    the event type from standard headers (`X-GitHub-Event`, `X-Webhook-Event`, etc.)
///    or top-level JSON fields (`event`, `event_type`, `type`, `action`).
pub fn parse_ingest_payload(
    raw_body: &[u8],
    header_event: Option<&str>,
    header_source: Option<&str>,
    header_idempotency: Option<&str>,
) -> Result<AppendWormEvent> {
    if raw_body.is_empty() {
        return Err(AppError::BadRequest(
            "Request body cannot be empty.".to_string(),
        ));
    }
    if raw_body.len() > MAX_INGEST_PAYLOAD_BYTES {
        return Err(AppError::BadRequest(format!(
            "Audit payload exceeds maximum size of {} bytes.",
            MAX_INGEST_PAYLOAD_BYTES
        )));
    }

    let parsed: Value = serde_json::from_slice(raw_body)
        .map_err(|_| AppError::BadRequest("Audit payload must be valid JSON.".to_string()))?;

    let Some(obj) = parsed.as_object() else {
        let event_type = header_event
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("webhook.received");
        return Ok(AppendWormEvent {
            source: header_source.unwrap_or("webhook").to_string(),
            event_type: event_type.to_string(),
            severity: "info".to_string(),
            actor: String::new(),
            resource: String::new(),
            service_id: None,
            service_name: String::new(),
            idempotency_key: header_idempotency.map(str::to_string),
            payload: json!({ "body": parsed }),
        });
    };

    let has_structured_fields = obj.contains_key("event")
        || obj.contains_key("event_type")
        || obj.contains_key("actor")
        || obj.contains_key("resource")
        || obj.contains_key("metadata");

    let event_type = obj
        .get("event")
        .or_else(|| obj.get("event_type"))
        .or_else(|| obj.get("type"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or(header_event.filter(|s| !s.trim().is_empty()))
        .unwrap_or("app.event")
        .to_string();

    let actor = obj
        .get("actor")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let resource = obj
        .get("resource")
        .or_else(|| obj.get("id"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let severity = obj
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or("info")
        .to_string();

    let service_name = obj
        .get("service")
        .or_else(|| obj.get("service_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let body_idempotency = obj
        .get("idempotency_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());

    let idempotency_key = header_idempotency
        .filter(|s| !s.trim().is_empty())
        .or(body_idempotency)
        .map(str::to_string);

    let source = if let Some(h) = header_source.filter(|s| !s.trim().is_empty()) {
        h.to_string()
    } else if let Some(s) = obj.get("source").and_then(|v| v.as_str()) {
        if s.eq_ignore_ascii_case("webhook") {
            "webhook".to_string()
        } else {
            "app".to_string()
        }
    } else if header_event.is_some() || !has_structured_fields {
        "webhook".to_string()
    } else {
        "app".to_string()
    };

    let payload = if let Some(meta) = obj.get("metadata") {
        meta.clone()
    } else if has_structured_fields {
        // Keep any extra keys beyond the envelope so callers never lose fields.
        let mut extra = Map::new();
        for (k, v) in obj {
            if !matches!(
                k.as_str(),
                "event"
                    | "event_type"
                    | "actor"
                    | "resource"
                    | "severity"
                    | "service"
                    | "service_name"
                    | "source"
                    | "idempotency_key"
            ) {
                extra.insert(k.clone(), v.clone());
            }
        }
        Value::Object(extra)
    } else {
        parsed
    };

    Ok(AppendWormEvent {
        source,
        event_type,
        severity,
        actor,
        resource,
        service_id: None,
        service_name,
        idempotency_key,
        payload,
    })
}

/// Renders legal-ready newline-delimited JSON (`.jsonl`) ordered ascending by
/// `sequence_no` so any offline script can replay the SHA-256 chain line by line.
pub fn render_jsonl(vault: &WormVault, events: &[WormEvent]) -> String {
    let mut ordered: Vec<&WormEvent> = events.iter().collect();
    ordered.sort_by_key(|e| e.sequence_no);

    let mut out = String::new();
    for ev in ordered {
        let payload_val: Value =
            serde_json::from_str(&ev.payload_json).unwrap_or_else(|_| json!({}));
        let line = json!({
            "schema": "homebody-worm-v1",
            "vault_slug": vault.vault_slug,
            "project": vault.project_name,
            "environment": vault.environment_name,
            "sequence_no": ev.sequence_no,
            "occurred_at": ev.occurred_iso(),
            "source": ev.source,
            "event_type": ev.event_type,
            "severity": ev.severity,
            "actor": ev.actor,
            "resource": ev.resource,
            "service_name": ev.service_name,
            "idempotency_key": ev.idempotency_key,
            "payload": payload_val,
            "payload_json": ev.payload_json,
            "payload_hash": ev.payload_hash,
            "prev_hash": ev.prev_hash,
            "entry_hash": ev.entry_hash,
        });
        if let Ok(s) = serde_json::to_string(&line) {
            out.push_str(&s);
            out.push('\n');
        }
    }
    out
}

/// Renders an RFC 4180 CSV legal export with spreadsheet formula-injection
/// protection and cryptographic hashes included on every row.
pub fn render_csv(vault: &WormVault, events: &[WormEvent]) -> String {
    let mut ordered: Vec<&WormEvent> = events.iter().collect();
    ordered.sort_by_key(|e| e.sequence_no);

    let mut out = String::from(
        "vault_slug,sequence_no,occurred_at_utc,source,event_type,severity,actor,resource,service_name,idempotency_key,payload_json,payload_hash,prev_hash,entry_hash\r\n",
    );
    for ev in ordered {
        let cols = [
            csv_cell(&vault.vault_slug),
            ev.sequence_no.to_string(),
            csv_cell(&ev.occurred_iso()),
            csv_cell(&ev.source),
            csv_cell(&ev.event_type),
            csv_cell(&ev.severity),
            csv_cell(&ev.actor),
            csv_cell(&ev.resource),
            csv_cell(&ev.service_name),
            csv_cell(ev.idempotency_key.as_deref().unwrap_or("")),
            csv_cell(&ev.payload_json),
            csv_cell(&ev.payload_hash),
            csv_cell(&ev.prev_hash),
            csv_cell(&ev.entry_hash),
        ];
        out.push_str(&cols.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Renders a self-contained legal evidence bundle JSON containing vault metadata,
/// filter criteria, the full chain verification certificate, offline SHA-256
/// verification instructions, and all exported entries in ascending order.
pub fn render_legal_bundle(
    vault: &WormVault,
    events: &[WormEvent],
    verification: &WormChainVerification,
    filter: &WormSearchFilter,
) -> Value {
    let mut ordered: Vec<&WormEvent> = events.iter().collect();
    ordered.sort_by_key(|e| e.sequence_no);

    let entries: Vec<Value> = ordered
        .into_iter()
        .map(|ev| {
            let payload_val: Value =
                serde_json::from_str(&ev.payload_json).unwrap_or_else(|_| json!({}));
            json!({
                "sequence_no": ev.sequence_no,
                "occurred_at": ev.occurred_iso(),
                "source": ev.source,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "actor": ev.actor,
                "resource": ev.resource,
                "service_name": ev.service_name,
                "idempotency_key": ev.idempotency_key,
                "payload": payload_val,
                "payload_json": ev.payload_json,
                "payload_hash": ev.payload_hash,
                "prev_hash": ev.prev_hash,
                "entry_hash": ev.entry_hash,
            })
        })
        .collect();

    json!({
        "schema": "homebody-worm-legal-bundle-v1",
        "exported_at": Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true),
        "vault": {
            "vault_slug": vault.vault_slug,
            "project_name": vault.project_name,
            "environment_name": vault.environment_name,
            "retention_policy": "permanent",
            "total_vault_entries": vault.last_sequence,
            "tip_entry_hash": vault.last_entry_hash,
            "created_at": vault.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
        },
        "filter": {
            "query": filter.query,
            "source": filter.source,
            "severity": filter.severity,
            "actor": filter.actor,
            "from": filter.from.map(|t| t.to_rfc3339_opts(SecondsFormat::Micros, true)),
            "to": filter.to.map(|t| t.to_rfc3339_opts(SecondsFormat::Micros, true)),
        },
        "verification_certificate": verification,
        "hash_algorithm": {
            "payload_hash": "SHA-256(payload_json)",
            "entry_hash": "SHA-256(\"homebody-worm-v1\\n\" + vault_slug + \"\\n\" + sequence_no + \"\\n\" + occurred_at_rfc3339_micros + \"\\n\" + source + \"\\n\" + event_type + \"\\n\" + severity + \"\\n\" + actor + \"\\n\" + resource + \"\\n\" + service_name + \"\\n\" + payload_hash + \"\\n\" + prev_hash)",
            "genesis_prev_hash": GENESIS_HASH,
        },
        "exported_count": entries.len(),
        "entries": entries,
    })
}

/// Deterministic canonical JSON serialization (recursively sorted object keys).
pub fn canonicalize_json(value: &Value) -> String {
    let normalized = sort_json_value(value);
    serde_json::to_string(&normalized).unwrap_or_else(|_| "{}".to_string())
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, sort_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

pub struct EntryHashInput<'a> {
    pub vault_slug: &'a str,
    pub sequence_no: i64,
    pub occurred_at: DateTime<Utc>,
    pub source: &'a str,
    pub event_type: &'a str,
    pub severity: &'a str,
    pub actor: &'a str,
    pub resource: &'a str,
    pub service_name: &'a str,
    pub payload_hash: &'a str,
    pub prev_hash: &'a str,
}

pub fn compute_entry_hash(input: &EntryHashInput<'_>) -> String {
    let ts = input
        .occurred_at
        .to_rfc3339_opts(SecondsFormat::Micros, true);
    let preimage = format!(
        "homebody-worm-v1\n{}\n{}\n{ts}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        input.vault_slug,
        input.sequence_no,
        input.source,
        input.event_type,
        input.severity,
        input.actor,
        input.resource,
        input.service_name,
        input.payload_hash,
        input.prev_hash,
    );
    sha256_hex(preimage.as_bytes())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

pub fn parse_http_prefixes(raw: &str) -> Vec<String> {
    raw.split([',', '\n', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('/') {
                s.to_string()
            } else {
                format!("/{s}")
            }
        })
        .collect()
}

pub fn matches_http_prefixes(prefixes: &[String], path: &str) -> bool {
    if prefixes.is_empty() {
        return true;
    }
    prefixes.iter().any(|prefix| {
        let clean = prefix.trim_end_matches('*');
        path.starts_with(clean)
    })
}

fn parse_attached_ids_json(raw: &str) -> Vec<PrimaryKey> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.get("attached_service_ids").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut ids: Vec<PrimaryKey> = arr
        .iter()
        .filter_map(|v| v.as_i64())
        .filter_map(|n| PrimaryKey::try_from(n).ok())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn normalize_source(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "platform" => "platform",
        "app" => "app",
        "http" => "http",
        "webhook" => "webhook",
        "vault" => "vault",
        _ => "app",
    }
}

fn normalize_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" | "error" | "fatal" => "critical",
        "warning" | "warn" => "warning",
        "notice" => "notice",
        _ => "info",
    }
}

fn sanitize_short_field(raw: &str, max_chars: usize, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn escape_like(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn csv_cell(raw: &str) -> String {
    // Prefix spreadsheet formula triggers to avoid CSV formula injection in Excel/Sheets.
    let safe = match raw.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{raw}"),
        _ => raw.to_string(),
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn generate_vault_slug(project_slug: &str, env_slug: &str) -> String {
    let mut suffix = [0u8; 4];
    rand::rng().fill(&mut suffix);
    let mut hex = String::with_capacity(8);
    for b in suffix {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(20)
            .collect::<String>()
            .trim_matches('-')
            .to_ascii_lowercase()
    };
    let p = clean(project_slug);
    let e = clean(env_slug);
    match (p.is_empty(), e.is_empty()) {
        (false, false) => format!("{p}-{e}-{hex}"),
        (false, true) => format!("{p}-{hex}"),
        _ => format!("audit-{hex}"),
    }
}

fn generate_write_token() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill(&mut bytes);
    let mut hex = String::with_capacity(WORM_TOKEN_PREFIX.len() + bytes.len() * 2);
    hex.push_str(WORM_TOKEN_PREFIX);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn token_display_prefix(token: &str) -> String {
    let end = token.len().min(WORM_TOKEN_PREFIX.len() + 6);
    format!("{}...", &token[..end])
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_is_key_order_independent() {
        let a = json!({ "z": 1, "a": { "d": 4, "b": 2 }, "arr": [{"y": 1, "x": 2}] });
        let b = json!({ "arr": [{"x": 2, "y": 1}], "a": { "b": 2, "d": 4 }, "z": 1 });
        assert_eq!(canonicalize_json(&a), canonicalize_json(&b));
    }

    #[test]
    fn verify_single_event_detects_tampering() {
        let ts = DateTime::from_timestamp_micros(1_760_000_000_123_456).unwrap();
        let payload_json = canonicalize_json(&json!({ "amount_cents": 4900 }));
        let payload_hash = sha256_hex(payload_json.as_bytes());
        let entry_hash = compute_entry_hash(&EntryHashInput {
            vault_slug: "acme-prod-1a2b3c4d",
            sequence_no: 1,
            occurred_at: ts,
            source: "app",
            event_type: "invoice.paid",
            severity: "info",
            actor: "user_42",
            resource: "inv_9941",
            service_name: "api",
            payload_hash: &payload_hash,
            prev_hash: GENESIS_HASH,
        });
        let server_seal = encryption::worm_seal(&entry_hash);

        let ev = WormEvent {
            id: 1,
            vault_id: 1,
            sequence_no: 1,
            occurred_at: ts,
            source: "app".into(),
            event_type: "invoice.paid".into(),
            severity: "info".into(),
            actor: "user_42".into(),
            resource: "inv_9941".into(),
            service_id: None,
            service_name: "api".into(),
            idempotency_key: None,
            payload_json,
            payload_hash,
            prev_hash: GENESIS_HASH.into(),
            entry_hash,
            server_seal,
        };

        assert!(verify_single_event("acme-prod-1a2b3c4d", &ev, 1, GENESIS_HASH).is_ok());

        let mut tampered_payload = ev.clone();
        tampered_payload.payload_json = r#"{"amount_cents":0}"#.into();
        assert!(
            verify_single_event("acme-prod-1a2b3c4d", &tampered_payload, 1, GENESIS_HASH).is_err()
        );

        let mut tampered_actor = ev.clone();
        tampered_actor.actor = "attacker".into();
        assert!(
            verify_single_event("acme-prod-1a2b3c4d", &tampered_actor, 1, GENESIS_HASH).is_err()
        );

        let mut forged_seal = ev.clone();
        forged_seal.server_seal = "deadbeef".repeat(8);
        assert!(verify_single_event("acme-prod-1a2b3c4d", &forged_seal, 1, GENESIS_HASH).is_err());
    }

    #[test]
    fn parse_ingest_supports_structured_and_raw_webhooks() {
        let structured = br#"{"event":"invoice.paid","actor":"user_7","resource":"inv_1","severity":"notice","metadata":{"total":500}}"#;
        let ev = parse_ingest_payload(structured, None, None, Some("idem-1")).unwrap();
        assert_eq!(ev.source, "app");
        assert_eq!(ev.event_type, "invoice.paid");
        assert_eq!(ev.actor, "user_7");
        assert_eq!(ev.resource, "inv_1");
        assert_eq!(ev.severity, "notice");
        assert_eq!(ev.idempotency_key.as_deref(), Some("idem-1"));
        assert_eq!(ev.payload, json!({"total": 500}));

        let raw_webhook = br#"{"id":"evt_123","type":"charge.succeeded","data":{"amount":2500}}"#;
        let wh = parse_ingest_payload(raw_webhook, Some("stripe.webhook"), None, None).unwrap();
        assert_eq!(wh.source, "webhook");
        assert_eq!(wh.event_type, "charge.succeeded");
        assert_eq!(wh.resource, "evt_123");
    }

    #[test]
    fn csv_neutralizes_formula_injection() {
        assert_eq!(csv_cell("=CMD()"), "'=CMD()");
        assert_eq!(csv_cell("hello,world"), "\"hello,world\"");
        assert_eq!(csv_cell("plain"), "plain");
    }

    #[test]
    fn http_prefix_matching_works() {
        let prefixes = parse_http_prefixes("/api/admin, billing/*");
        assert!(matches_http_prefixes(&prefixes, "/api/admin/users"));
        assert!(matches_http_prefixes(&prefixes, "/billing/invoices"));
        assert!(!matches_http_prefixes(&prefixes, "/healthz"));
        assert!(matches_http_prefixes(&[], "/anything"));
    }

    #[sqlx::test]
    async fn worm_vault_enforces_immutability_hash_chain_search_and_token_rotation(pool: PgPool) {
        let user = crate::test_support::insert_user(
            &pool,
            "worm-audit-test@example.com",
            crate::domain::user::Role::Admin,
            "127.0.0.1",
        )
        .await;
        let project = Project::create(
            &pool,
            &crate::domain::project::CreateProject {
                user_id: user.id,
                name: "Legal App".into(),
                slug: crate::domain::value_objects::slug::Slug::parse("legal-app").unwrap(),
                description: "test".into(),
                logo: "bolt".into(),
                team_id: None,
                auto_deploy: true,
                pr_environments: false,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
        let env_slug = crate::domain::value_objects::slug::Slug::parse("production").unwrap();
        let env = Environment::create(&pool, project.id, "Production", &env_slug, true)
            .await
            .unwrap();
        let svc = Service::create(
            &pool,
            &crate::domain::service::CreateService {
                project_id: project.id,
                environment_id: env.id,
                plugin_id: None,
                plugin_version: "1.0.0".into(),
                auto_upgrade: crate::domain::value_objects::orchestrator::AutoUpgradePolicy::Manual,
                name: "Audit Log (WORM)".into(),
                slug: crate::domain::value_objects::slug::Slug::parse("worm-audit").unwrap(),
                source_kind: crate::domain::value_objects::orchestrator::ServiceSourceKind::Plugin,
                image: String::new(),
                git_repo: String::new(),
                git_branch: "main".into(),
                start_command: String::new(),
                internal_port: 8080,
                public_domain: String::new(),
                env_vars: BTreeMap::new(),
                plugin_config_json: "{}".into(),
            },
        )
        .await
        .unwrap();
        Service::update_runtime_state(
            &pool,
            svc.id,
            crate::domain::value_objects::orchestrator::ServiceStatus::Running,
            "builtin:worm-audit",
            true,
        )
        .await
        .unwrap();

        let vault = WormVault::ensure_for_service(&pool, &svc, &project, &env)
            .await
            .unwrap();
        assert_eq!(vault.last_sequence, 1);

        let token = vault.decrypted_write_token().unwrap();
        assert!(token.starts_with(WORM_TOKEN_PREFIX));
        assert!(
            WormVault::authenticate_write_token(&pool, &vault.vault_slug, &token)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            WormVault::authenticate_write_token(
                &pool,
                &vault.vault_slug,
                "hb_worm_w_wrongtoken1234567890"
            )
            .await
            .unwrap()
            .is_none()
        );

        let (ev2, dup1) = WormEvent::append(
            &pool,
            vault.id,
            AppendWormEvent {
                source: "app".into(),
                event_type: "invoice.paid".into(),
                severity: "notice".into(),
                actor: "user_42".into(),
                resource: "inv_9941".into(),
                service_id: None,
                service_name: "billing-api".into(),
                idempotency_key: Some("inv-9941-paid".into()),
                payload: json!({ "amount_cents": 4900, "currency": "USD" }),
            },
        )
        .await
        .unwrap();
        assert!(!dup1);
        assert_eq!(ev2.sequence_no, 2);

        // Idempotent retry returns the exact same entry without advancing sequence_no.
        let (ev2_dup, dup2) = WormEvent::append(
            &pool,
            vault.id,
            AppendWormEvent {
                source: "app".into(),
                event_type: "invoice.paid".into(),
                severity: "notice".into(),
                actor: "user_42".into(),
                resource: "inv_9941".into(),
                service_id: None,
                service_name: "billing-api".into(),
                idempotency_key: Some("inv-9941-paid".into()),
                payload: json!({ "amount_cents": 4900, "currency": "USD" }),
            },
        )
        .await
        .unwrap();
        assert!(dup2);
        assert_eq!(ev2_dup.id, ev2.id);
        assert_eq!(ev2_dup.sequence_no, 2);

        // PostgreSQL immutability trigger must reject UPDATE, DELETE, and TRUNCATE.
        let upd_err = sqlx::query("UPDATE worm_events SET actor = 'tampered' WHERE id = $1")
            .bind(ev2.id)
            .execute(&pool)
            .await;
        assert!(upd_err.is_err(), "UPDATE on worm_events must fail");

        let del_err = sqlx::query("DELETE FROM worm_events WHERE id = $1")
            .bind(ev2.id)
            .execute(&pool)
            .await;
        assert!(del_err.is_err(), "DELETE on worm_events must fail");

        let trunc_err = sqlx::query("TRUNCATE worm_events").execute(&pool).await;
        assert!(trunc_err.is_err(), "TRUNCATE on worm_events must fail");

        // Rotating write token invalidates old token and logs a permanent rotation event.
        let (rotated_vault, new_token) = WormVault::rotate_write_token(&pool, vault.id, "user:1")
            .await
            .unwrap();
        assert_ne!(new_token, token);
        assert_eq!(rotated_vault.last_sequence, 3);
        assert!(
            WormVault::authenticate_write_token(&pool, &vault.vault_slug, &token)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            WormVault::authenticate_write_token(&pool, &vault.vault_slug, &new_token)
                .await
                .unwrap()
                .is_some()
        );

        // Search & legal exports work across the chain.
        let (hits, total) = WormEvent::search(
            &pool,
            vault.id,
            &WormSearchFilter {
                query: "inv_9941".into(),
                source: "app".into(),
                limit: 25,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(total, 1);
        assert_eq!(hits[0].event_type, "invoice.paid");

        // Full chain verification passes across all 3 entries.
        let verification = WormEvent::verify_chain(&pool, &rotated_vault)
            .await
            .unwrap();
        assert!(
            verification.verified,
            "chain failed: {:?}",
            verification.failure_reason
        );
        assert_eq!(verification.checked_count, 3);
        assert_eq!(verification.first_sequence, Some(1));
        assert_eq!(verification.last_sequence, Some(3));

        let jsonl = render_jsonl(&rotated_vault, &hits);
        assert!(jsonl.contains(&ev2.entry_hash));
        let csv = render_csv(&rotated_vault, &hits);
        assert!(csv.contains("invoice.paid"));
        let bundle = render_legal_bundle(
            &rotated_vault,
            &hits,
            &verification,
            &WormSearchFilter::default(),
        );
        assert_eq!(bundle["verification_certificate"]["verified"], json!(true));
    }
}
