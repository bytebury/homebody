//! Startup backfill & zero-downtime key rotation for every encrypted table
//! beyond the core auth tables (`users`, `user_sign_ins`, `one_time_passcodes`,
//! `user_notes`, `app_secrets`).
//!
//! Runs inside `AppState::new` immediately after `Encryption::init()` and
//! BEFORE any subsystem loads encrypted secrets (`Jwt::init`, `push::init`,
//! `source_picker::init_github_auth`, `app_proxy::init_from_db`).
//!
//! When `ENCRYPTION_KEY_PREVIOUS` is set alongside a new `ENCRYPTION_KEY`,
//! every row still encrypted under the previous key (or stored as legacy
//! plaintext) is decrypted, re-encrypted under the primary key, and any
//! keyed blind indexes (`team_members.email_hash`, `push_subscriptions.endpoint_hash`)
//! are refreshed atomically.

use crate::infra::encryption::{self, KeyRing};
use crate::prelude::*;
use sqlx::PgPool;

/// Backfills legacy plaintext rows and rotates ciphertexts encrypted under
/// `ENCRYPTION_KEY_PREVIOUS` across all 17 auxiliary encrypted tables.
/// Returns the number of rows updated.
pub async fn encrypt_and_rotate_all(db: &PgPool) -> Result<usize> {
    encrypt_and_rotate_all_with(db, encryption::key_ring()).await
}

fn rotate_non_empty(ring: &KeyRing, stored: &str) -> Result<Option<String>> {
    if stored.is_empty() {
        return Ok(None);
    }
    let (plain, current) = ring.decrypt_with_status(stored)?;
    if current {
        Ok(None)
    } else {
        Ok(Some(ring.encrypt(&plain)?))
    }
}

fn rotate_opt_non_empty(ring: &KeyRing, stored: Option<&str>) -> Result<Option<String>> {
    let Some(s) = stored else {
        return Ok(None);
    };
    rotate_non_empty(ring, s)
}

pub(crate) async fn encrypt_and_rotate_all_with(db: &PgPool, ring: &KeyRing) -> Result<usize> {
    let mut tx = db.begin().await?;
    // Serialize concurrent multi-replica startups during key rotation to prevent deadlocks.
    sqlx::query!("SELECT pg_advisory_xact_lock(7421903118541209)")
        .execute(&mut *tx)
        .await?;
    let mut updated = 0usize;
    let rotating = ring.has_previous_key();

    // 1. push_vapid_keys (private_key) — must complete before `infra::push::init`.
    {
        let rows = sqlx::query!(
            "SELECT id, private_key FROM push_vapid_keys WHERE $1 OR (private_key <> '' AND private_key NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.private_key)? {
                sqlx::query!(
                    "UPDATE push_vapid_keys SET private_key = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 2. push_subscriptions (endpoint, p256dh, auth, keyed endpoint_hash)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, endpoint, p256dh, auth, endpoint_hash
              FROM push_subscriptions
             WHERE $1
                OR endpoint NOT LIKE 'enc:v1:%'
                OR p256dh NOT LIKE 'enc:v1:%'
                OR auth NOT LIKE 'enc:v1:%'
                OR LENGTH(endpoint_hash) = 64
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let (ep_plain, ep_cur) = ring.decrypt_with_status(&row.endpoint)?;
            let (p256_plain, p256_cur) = ring.decrypt_with_status(&row.p256dh)?;
            let (auth_plain, auth_cur) = ring.decrypt_with_status(&row.auth)?;
            let expected_hash = ring.push_endpoint_hash(&ep_plain);
            if !ep_cur || !p256_cur || !auth_cur || row.endpoint_hash != expected_hash {
                let ep_enc = if ep_cur {
                    row.endpoint
                } else {
                    ring.encrypt(&ep_plain)?
                };
                let p256_enc = if p256_cur {
                    row.p256dh
                } else {
                    ring.encrypt(&p256_plain)?
                };
                let auth_enc = if auth_cur {
                    row.auth
                } else {
                    ring.encrypt(&auth_plain)?
                };
                sqlx::query!(
                    "UPDATE push_subscriptions SET endpoint = $1, p256dh = $2, auth = $3, endpoint_hash = $4 WHERE id = $5",
                    ep_enc,
                    p256_enc,
                    auth_enc,
                    expected_hash,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 3. team_members (email, keyed email_hash)
    {
        let rows = sqlx::query!(
            "SELECT id, email, email_hash FROM team_members WHERE $1 OR email NOT LIKE 'enc:v1:%' OR email_hash = ''",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let (plain, cur) = ring.decrypt_with_status(&row.email)?;
            let normalized = plain.trim().to_ascii_lowercase();
            let expected_hash = ring.email_hash(&normalized);
            if !cur || row.email_hash != expected_hash {
                let enc = if cur {
                    row.email
                } else {
                    ring.encrypt(&normalized)?
                };
                sqlx::query!(
                    "UPDATE team_members SET email = $1, email_hash = $2 WHERE id = $3",
                    enc,
                    expected_hash,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 4. services (env_vars_encrypted)
    {
        let rows = sqlx::query!(
            "SELECT id, env_vars_encrypted FROM services WHERE $1 OR (env_vars_encrypted <> '' AND env_vars_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.env_vars_encrypted)? {
                sqlx::query!(
                    "UPDATE services SET env_vars_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 6. projects (webhook_secret)
    {
        let rows = sqlx::query!(
            "SELECT id, webhook_secret FROM projects WHERE $1 OR (webhook_secret <> '' AND webhook_secret NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.webhook_secret)? {
                sqlx::query!(
                    "UPDATE projects SET webhook_secret = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 7. user_notification_channels (url_encrypted, secret_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, url_encrypted, secret_encrypted
              FROM user_notification_channels
             WHERE $1
                OR (url_encrypted <> '' AND url_encrypted NOT LIKE 'enc:v1:%')
                OR (secret_encrypted <> '' AND secret_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let new_url = rotate_non_empty(ring, &row.url_encrypted)?;
            let new_secret = rotate_non_empty(ring, &row.secret_encrypted)?;
            if new_url.is_some() || new_secret.is_some() {
                sqlx::query!(
                    "UPDATE user_notification_channels SET url_encrypted = $1, secret_encrypted = $2 WHERE id = $3",
                    new_url.unwrap_or(row.url_encrypted),
                    new_secret.unwrap_or(row.secret_encrypted),
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 8. notification_events (title, body)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, title, body
              FROM notification_events
             WHERE $1
                OR (title <> '' AND title NOT LIKE 'enc:v1:%')
                OR (body <> '' AND body NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let new_title = rotate_non_empty(ring, &row.title)?;
            let new_body = rotate_non_empty(ring, &row.body)?;
            if new_title.is_some() || new_body.is_some() {
                sqlx::query!(
                    "UPDATE notification_events SET title = $1, body = $2 WHERE id = $3",
                    new_title.unwrap_or(row.title),
                    new_body.unwrap_or(row.body),
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 9. cloudflare_config (api_token_encrypted) — before `app_proxy::init_from_db`.
    {
        let rows = sqlx::query!(
            "SELECT id, api_token_encrypted FROM cloudflare_config WHERE $1 OR (api_token_encrypted <> '' AND api_token_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.api_token_encrypted)? {
                sqlx::query!(
                    "UPDATE cloudflare_config SET api_token_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 10. homebody_connect_client (node_token_encrypted, tunnel_token_encrypted, linked_account_email)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, node_token_encrypted, tunnel_token_encrypted, linked_account_email
              FROM homebody_connect_client
             WHERE $1
                OR (node_token_encrypted <> '' AND node_token_encrypted NOT LIKE 'enc:v1:%')
                OR (tunnel_token_encrypted <> '' AND tunnel_token_encrypted NOT LIKE 'enc:v1:%')
                OR (linked_account_email <> '' AND linked_account_email NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let new_node = rotate_non_empty(ring, &row.node_token_encrypted)?;
            let new_tunnel = rotate_non_empty(ring, &row.tunnel_token_encrypted)?;
            let new_email = rotate_non_empty(ring, &row.linked_account_email)?;
            if new_node.is_some() || new_tunnel.is_some() || new_email.is_some() {
                sqlx::query!(
                    "UPDATE homebody_connect_client SET node_token_encrypted = $1, tunnel_token_encrypted = $2, linked_account_email = $3 WHERE id = $4",
                    new_node.unwrap_or(row.node_token_encrypted),
                    new_tunnel.unwrap_or(row.tunnel_token_encrypted),
                    new_email.unwrap_or(row.linked_account_email),
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 11. connect_device_challenges (issued_node_token_encrypted)
    {
        let rows = sqlx::query!(
            "SELECT id, issued_node_token_encrypted FROM connect_device_challenges WHERE $1 OR (issued_node_token_encrypted <> '' AND issued_node_token_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.issued_node_token_encrypted)? {
                sqlx::query!(
                    "UPDATE connect_device_challenges SET issued_node_token_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 13. github_auth (token_encrypted) — before `source_picker::init_github_auth`.
    {
        let rows = sqlx::query!(
            "SELECT id, token_encrypted FROM github_auth WHERE $1 OR (token_encrypted <> '' AND token_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.token_encrypted)? {
                sqlx::query!(
                    "UPDATE github_auth SET token_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 13b. user_github_connections (per-user GitHub OAuth / PAT tokens).
    {
        let rows = sqlx::query!(
            "SELECT user_id, token_encrypted FROM user_github_connections WHERE $1 OR (token_encrypted <> '' AND token_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.token_encrypted)? {
                sqlx::query!(
                    "UPDATE user_github_connections SET token_encrypted = $1 WHERE user_id = $2",
                    enc,
                    row.user_id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 14. homebody_builds_config (registry_token_encrypted, aws_secret_access_key_encrypted)
    {
        let rows = sqlx::query!(
            "SELECT id, registry_token_encrypted, aws_secret_access_key_encrypted FROM homebody_builds_config WHERE $1 OR (registry_token_encrypted <> '' AND registry_token_encrypted NOT LIKE 'enc:v1:%') OR (aws_secret_access_key_encrypted <> '' AND aws_secret_access_key_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let reg = rotate_non_empty(ring, &row.registry_token_encrypted)?;
            let aws = rotate_non_empty(ring, &row.aws_secret_access_key_encrypted)?;
            if reg.is_some() || aws.is_some() {
                sqlx::query!(
                    "UPDATE homebody_builds_config SET registry_token_encrypted = $1, aws_secret_access_key_encrypted = $2 WHERE id = $3",
                    reg.unwrap_or(row.registry_token_encrypted),
                    aws.unwrap_or(row.aws_secret_access_key_encrypted),
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 15. homebody_build_jobs (github_token_encrypted, registry_password_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, github_token_encrypted, registry_password_encrypted
              FROM homebody_build_jobs
             WHERE $1
                OR (github_token_encrypted <> '' AND github_token_encrypted NOT LIKE 'enc:v1:%')
                OR (registry_password_encrypted <> '' AND registry_password_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let new_gh = rotate_non_empty(ring, &row.github_token_encrypted)?;
            let new_reg = rotate_non_empty(ring, &row.registry_password_encrypted)?;
            if new_gh.is_some() || new_reg.is_some() {
                sqlx::query!(
                    "UPDATE homebody_build_jobs SET github_token_encrypted = $1, registry_password_encrypted = $2 WHERE id = $3",
                    new_gh.unwrap_or(row.github_token_encrypted),
                    new_reg.unwrap_or(row.registry_password_encrypted),
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 16. homebody_backups_config (config_encrypted)
    {
        let rows = sqlx::query!(
            "SELECT id, config_encrypted FROM homebody_backups_config WHERE $1 OR (config_encrypted <> '' AND config_encrypted NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.config_encrypted)? {
                sqlx::query!(
                    "UPDATE homebody_backups_config SET config_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 17. feature_toggles (value)
    {
        let rows = sqlx::query!(
            "SELECT id, value FROM feature_toggles WHERE $1 OR (value IS NOT NULL AND value <> '' AND value NOT LIKE 'enc:v1:%')",
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_opt_non_empty(ring, row.value.as_deref())? {
                sqlx::query!(
                    "UPDATE feature_toggles SET value = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 18. fleet_deploy_jobs (spec_json_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, spec_json_encrypted
              FROM fleet_deploy_jobs
             WHERE spec_json_encrypted <> ''
               AND ($1 OR spec_json_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.spec_json_encrypted)? {
                sqlx::query!(
                    "UPDATE fleet_deploy_jobs SET spec_json_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 19. fleet_enrollment_config (token_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, token_encrypted
              FROM fleet_enrollment_config
             WHERE token_encrypted <> ''
               AND ($1 OR token_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.token_encrypted)? {
                sqlx::query!(
                    "UPDATE fleet_enrollment_config SET token_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 20. cloud_provider_config (aws_secret_access_key_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, aws_secret_access_key_encrypted
              FROM cloud_provider_config
             WHERE aws_secret_access_key_encrypted <> ''
               AND ($1 OR aws_secret_access_key_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.aws_secret_access_key_encrypted)? {
                sqlx::query!(
                    "UPDATE cloud_provider_config SET aws_secret_access_key_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 19. fleet_nodes (tunnel_token_encrypted, tunnel_api_token_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, tunnel_token_encrypted, tunnel_api_token_encrypted
              FROM fleet_nodes
             WHERE (tunnel_token_encrypted <> '' AND ($1 OR tunnel_token_encrypted NOT LIKE 'enc:v1:%'))
                OR (tunnel_api_token_encrypted <> '' AND ($1 OR tunnel_api_token_encrypted NOT LIKE 'enc:v1:%'))
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            let t_enc = rotate_non_empty(ring, &row.tunnel_token_encrypted)?;
            let api_enc = rotate_non_empty(ring, &row.tunnel_api_token_encrypted)?;
            if t_enc.is_some() || api_enc.is_some() {
                let next_t = t_enc.unwrap_or(row.tunnel_token_encrypted);
                let next_api = api_enc.unwrap_or(row.tunnel_api_token_encrypted);
                sqlx::query!(
                    "UPDATE fleet_nodes SET tunnel_token_encrypted = $1, tunnel_api_token_encrypted = $2 WHERE id = $3",
                    next_t,
                    next_api,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 20. cron_jobs (http_headers_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, http_headers_encrypted
              FROM cron_jobs
             WHERE http_headers_encrypted <> ''
               AND ($1 OR http_headers_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.http_headers_encrypted)? {
                sqlx::query!(
                    "UPDATE cron_jobs SET http_headers_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    // 21. worm_vaults (write_token_encrypted)
    {
        let rows = sqlx::query!(
            r#"
            SELECT id, write_token_encrypted
              FROM worm_vaults
             WHERE write_token_encrypted <> ''
               AND ($1 OR write_token_encrypted NOT LIKE 'enc:v1:%')
            "#,
            rotating
        )
        .fetch_all(&mut *tx)
        .await?;
        for row in rows {
            if let Some(enc) = rotate_non_empty(ring, &row.write_token_encrypted)? {
                sqlx::query!(
                    "UPDATE worm_vaults SET write_token_encrypted = $1 WHERE id = $2",
                    enc,
                    row.id
                )
                .execute(&mut *tx)
                .await?;
                updated += 1;
            }
        }
    }

    tx.commit().await?;

    if rotating {
        let encrypted_backup_count: i64 = sqlx::query_scalar!(
            "SELECT COUNT(*) FROM service_backups WHERE encrypted = TRUE AND status = 'succeeded'"
        )
        .fetch_one(db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
        if encrypted_backup_count > 0 {
            tracing::warn!(
                encrypted_backup_count,
                "ENCRYPTION_KEY_PREVIOUS rotated all database tables, but existing .hbbk backup archives remain encrypted under their original key; keep ENCRYPTION_KEY_PREVIOUS set until older backups expire or are replaced"
            );
        }
    }
    if updated > 0 {
        tracing::info!(
            updated,
            "Encrypted/rotated auxiliary sensitive rows at startup"
        );
    }
    if ring.has_previous_key() {
        let worm_count: i64 = sqlx::query_scalar!("SELECT COUNT(*) FROM worm_events")
            .fetch_one(db)
            .await
            .unwrap_or(Some(0))
            .unwrap_or(0);
        if worm_count > 0 {
            tracing::warn!(
                worm_events = worm_count,
                "ENCRYPTION_KEY_PREVIOUS is set and historical WORM audit events exist: keep ENCRYPTION_KEY_PREVIOUS configured if you need to verify historical WORM server seals."
            );
        }
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::Role;
    use crate::test_support::insert_user;

    #[sqlx::test]
    async fn backfills_plaintext_and_rotates_all_auxiliary_tables(pool: PgPool) {
        let user = insert_user(&pool, "rotate@example.com", Role::Professional, "127.0.0.1").await;

        let key_v1 = b"first-encryption-master-key-32-bytes!!";
        let key_v2 = b"second-encryption-master-key-32-bytes!";
        let ring_v1 = KeyRing::from_masters(key_v1, None);
        let ring_rotate = KeyRing::from_masters(key_v2, Some(key_v1));
        let ring_v2_only = KeyRing::from_masters(key_v2, None);

        // Seed legacy plaintext rows across several tables.
        let team_id: i32 = sqlx::query_scalar!(
            "INSERT INTO teams (owner_user_id, name, slug, logo) VALUES ($1, 'Ops', 'ops-rot', 'bolt') RETURNING id",
            user.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "INSERT INTO team_members (team_id, user_id, email, email_hash, role) VALUES ($1, $2, 'member@example.com', '', 'member')",
            team_id,
            user.id
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "INSERT INTO push_subscriptions (user_id, endpoint_hash, endpoint, p256dh, auth, device_label) VALUES ($1, 'legacy-sha', 'https://push.example/sub/1', 'p256-raw', 'auth-raw', 'Phone')",
            user.id
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "INSERT INTO notification_events (user_id, event_key, severity, title, body, url) VALUES ($1, 'auth.sign_in', 'info', 'New sign-in', 'From 1.2.3.4 (Austin, US)', '/settings')",
            user.id
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "INSERT INTO user_notification_channels (user_id, kind, name, url_encrypted, secret_encrypted) VALUES ($1, 'discord', '#ops', 'https://discord.com/api/webhooks/1/abc', '')",
            user.id
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query!(
            "UPDATE feature_toggles SET enabled = TRUE, value = 'reviewer@example.com' WHERE key = 'reviewer_sign_in'"
        )
        .execute(&pool)
        .await
        .unwrap();

        // Phase 1: Backfill legacy plaintext under key_v1.
        let backfilled = encrypt_and_rotate_all_with(&pool, &ring_v1).await.unwrap();
        assert!(
            backfilled >= 5,
            "expected at least 5 rows backfilled, got {backfilled}"
        );

        // Second pass with same key is a complete no-op.
        assert_eq!(
            encrypt_and_rotate_all_with(&pool, &ring_v1).await.unwrap(),
            0
        );

        // Verify stored ciphertext + empty optional field preserved.
        let ch = sqlx::query!(
            "SELECT url_encrypted, secret_encrypted FROM user_notification_channels WHERE user_id = $1",
            user.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(encryption::is_encrypted(&ch.url_encrypted));
        assert!(
            ch.secret_encrypted.is_empty(),
            "empty optional secret must stay empty"
        );

        // Phase 2: Rotate from key_v1 -> key_v2.
        let rotated = encrypt_and_rotate_all_with(&pool, &ring_rotate)
            .await
            .unwrap();
        assert!(
            rotated >= 5,
            "expected at least 5 rows rotated, got {rotated}"
        );

        // Phase 3: Drop key_v1 completely; key_v2 alone must decrypt every row and match blind indexes.
        let tm = sqlx::query!(
            "SELECT email, email_hash FROM team_members WHERE team_id = $1",
            team_id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(encryption::is_encrypted(&tm.email));
        assert_eq!(
            ring_v2_only.decrypt(&tm.email).unwrap(),
            "member@example.com"
        );
        assert_eq!(tm.email_hash, ring_v2_only.email_hash("member@example.com"));

        let ps = sqlx::query!(
            "SELECT endpoint, p256dh, auth, endpoint_hash FROM push_subscriptions WHERE user_id = $1",
            user.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(encryption::is_encrypted(&ps.endpoint));
        assert!(encryption::is_encrypted(&ps.p256dh));
        assert!(encryption::is_encrypted(&ps.auth));
        assert_eq!(
            ring_v2_only.decrypt(&ps.endpoint).unwrap(),
            "https://push.example/sub/1"
        );
        assert_eq!(ring_v2_only.decrypt(&ps.p256dh).unwrap(), "p256-raw");
        assert_eq!(ring_v2_only.decrypt(&ps.auth).unwrap(), "auth-raw");
        assert_eq!(
            ps.endpoint_hash,
            ring_v2_only.push_endpoint_hash("https://push.example/sub/1")
        );

        let ev = sqlx::query!(
            "SELECT title, body FROM notification_events WHERE user_id = $1",
            user.id
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(encryption::is_encrypted(&ev.title));
        assert!(encryption::is_encrypted(&ev.body));
        assert_eq!(ring_v2_only.decrypt(&ev.title).unwrap(), "New sign-in");
        assert_eq!(
            ring_v2_only.decrypt(&ev.body).unwrap(),
            "From 1.2.3.4 (Austin, US)"
        );

        let ft_val: Option<String> =
            sqlx::query_scalar!("SELECT value FROM feature_toggles WHERE key = 'reviewer_sign_in'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let ft_val = ft_val.expect("feature toggle value present");
        assert!(encryption::is_encrypted(&ft_val));
        assert_eq!(
            ring_v2_only.decrypt(&ft_val).unwrap(),
            "reviewer@example.com"
        );
    }
}
