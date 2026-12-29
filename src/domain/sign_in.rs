use crate::domain::user::User;
use crate::infra::encryption;
use crate::infra::pagination::Paginated;
use crate::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

/// How long sign-in history is kept. Each user's most recent sign-in is kept
/// past this no matter how old it is.
pub const SIGN_IN_RETENTION_DAYS: i32 = 30;

/// One row in `user_sign_ins`: a successful sign-in and where it came from.
pub struct SignIn;

/// A user's sign-ins grouped by IP and the location it resolved to — what the
/// admin user page lists.
#[derive(Debug, Clone, FromRow)]
pub struct SignInLocation {
    pub ip: String,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub region_name: Option<String>,
    pub city_name: Option<String>,
    pub sign_in_count: i64,
    pub last_signed_in_at: DateTime<Utc>,
}

impl SignInLocation {
    /// "City, Region, Country", skipping whatever is unknown.
    pub fn place(&self) -> String {
        [&self.city_name, &self.region_name, &self.country_name]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Another account that has used one of this user's IPs — a hint that they
/// may be the same person.
pub struct SharedIpAccount {
    pub user: User,
    pub shared_ips: Vec<String>,
}

impl SignIn {
    pub async fn record<'e, E>(
        exec: E,
        user_id: PrimaryKey,
        ip: &str,
        country_id: Option<PrimaryKey>,
        region_id: Option<PrimaryKey>,
        city_id: Option<PrimaryKey>,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted_ip = encryption::encrypt(ip)?;
        let ip_hash = encryption::ip_hash(ip);
        sqlx::query!(
            r#"
            INSERT INTO user_sign_ins (user_id, ip, ip_hash, country_id, region_id, city_id)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
            user_id,
            encrypted_ip,
            ip_hash,
            country_id,
            region_id,
            city_id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Encrypts any legacy plaintext rows in `user_sign_ins` and, when
    /// `ENCRYPTION_KEY_PREVIOUS` is set, re-encrypts rows under the current
    /// `ENCRYPTION_KEY` and refreshes `ip_hash`. Idempotent across restarts.
    pub async fn encrypt_unencrypted_rows(db: &sqlx::PgPool) -> Result<usize> {
        Self::encrypt_unencrypted_rows_with(db, encryption::key_ring()).await
    }

    async fn encrypt_unencrypted_rows_with(
        db: &sqlx::PgPool,
        ring: &encryption::KeyRing,
    ) -> Result<usize> {
        let rotating = ring.has_previous_key();
        let mut tx = db.begin().await?;
        let rows = sqlx::query!(
            r#"
            SELECT id, ip, ip_hash
              FROM user_sign_ins
             WHERE $1
                OR ip_hash IS NULL
                OR ip NOT LIKE 'enc:v1:%'
             ORDER BY id
               FOR UPDATE
            "#,
            rotating,
        )
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            return Ok(0);
        }

        let mut updated = 0;
        for row in rows {
            let (ip_plain, ip_current) = ring.decrypt_with_status(&row.ip)?;
            let ip_hash = ring.ip_hash(&ip_plain);

            if ip_current && row.ip_hash.as_deref() == Some(ip_hash.as_str()) {
                continue;
            }

            let ip = if ip_current {
                row.ip
            } else {
                ring.encrypt(&ip_plain)?
            };

            sqlx::query!(
                "UPDATE user_sign_ins SET ip = $1, ip_hash = $2 WHERE id = $3",
                ip,
                ip_hash,
                row.id,
            )
            .execute(&mut *tx)
            .await?;
            updated += 1;
        }

        tx.commit().await?;
        if updated > 0 {
            info!(updated, "encrypted/rotated rows in user_sign_ins table");
        }
        Ok(updated)
    }

    /// Sign-ins inside the retention window, plus the latest one even if it's
    /// older, grouped by IP + location, most recent first, one page at a time.
    pub async fn locations_for_user(
        db: &sqlx::PgPool,
        user_id: PrimaryKey,
        page: i64,
        page_size: i64,
    ) -> Result<Paginated<SignInLocation>> {
        let total = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) AS "count!" FROM (
                SELECT 1
                FROM user_sign_ins s
                WHERE s.user_id = $1
                  AND (s.created_at >= NOW() - make_interval(days => $2)
                       OR s.id = (SELECT MAX(id) FROM user_sign_ins WHERE user_id = $1))
                GROUP BY s.ip_hash, s.country_id, s.region_id, s.city_id
            ) grouped
            "#,
            user_id,
            SIGN_IN_RETENTION_DAYS
        )
        .fetch_one(db)
        .await?;

        // Past the end (e.g. a stale link) lands on the last page instead.
        let last_page = ((total + page_size - 1) / page_size).max(1);
        let page = page.clamp(1, last_page);

        let mut rows = sqlx::query_as!(
            SignInLocation,
            r#"
            SELECT MIN(s.ip) AS "ip!",
                   c.code AS "country_code?",
                   c.name AS "country_name?",
                   r.name AS "region_name?",
                   ci.name AS "city_name?",
                   COUNT(*) AS "sign_in_count!",
                   MAX(s.created_at) AS "last_signed_in_at!"
            FROM user_sign_ins s
            LEFT JOIN countries c ON c.id = s.country_id
            LEFT JOIN regions r ON r.id = s.region_id
            LEFT JOIN cities ci ON ci.id = s.city_id
            WHERE s.user_id = $1
              AND (s.created_at >= NOW() - make_interval(days => $2)
                   OR s.id = (SELECT MAX(id) FROM user_sign_ins WHERE user_id = $1))
            GROUP BY s.ip_hash, s.country_id, s.region_id, s.city_id, c.code, c.name, r.name, ci.name
            ORDER BY MAX(s.created_at) DESC, s.ip_hash
            LIMIT $3 OFFSET $4
            "#,
            user_id,
            SIGN_IN_RETENTION_DAYS,
            page_size,
            (page - 1) * page_size
        )
        .fetch_all(db)
        .await?;
        for row in &mut rows {
            row.ip = encryption::decrypt(&row.ip)?;
        }
        Ok(Paginated::new(rows, total, page, page_size))
    }

    /// Other accounts that signed in from (or were last seen on) any IP this
    /// user has. Newest accounts first, capped at `limit`; the second value is
    /// the uncapped total.
    pub async fn accounts_sharing_ips(
        db: &sqlx::PgPool,
        user_id: PrimaryKey,
        limit: i64,
    ) -> Result<(Vec<SharedIpAccount>, i64)> {
        let (sign_in_hashes, last_known_hash) = tokio::try_join!(
            sqlx::query_scalar!(
                r#"
                SELECT DISTINCT ip_hash AS "ip_hash!"
                  FROM user_sign_ins
                 WHERE user_id = $1
                   AND ip_hash IS NOT NULL
                "#,
                user_id,
            )
            .fetch_all(db),
            sqlx::query_scalar!(
                "SELECT last_known_ip_hash FROM users WHERE id = $1",
                user_id,
            )
            .fetch_optional(db),
        )?;

        let empty_hash = encryption::ip_hash("");
        let unknown_hash = encryption::ip_hash("unknown");
        let mut my_hashes: BTreeSet<String> = sign_in_hashes.into_iter().collect();
        if let Some(Some(hash)) = last_known_hash {
            my_hashes.insert(hash);
        }
        my_hashes.remove(&empty_hash);
        my_hashes.remove(&unknown_hash);

        if my_hashes.is_empty() {
            return Ok((vec![], 0));
        }

        let ip_hashes: Vec<String> = my_hashes.into_iter().collect();

        let (sign_in_matches, user_matches) = tokio::try_join!(
            sqlx::query!(
                r#"
                SELECT user_id, MIN(ip) AS "ip!"
                  FROM user_sign_ins
                 WHERE user_id <> $1
                   AND ip_hash = ANY($2)
                 GROUP BY user_id, ip_hash
                "#,
                user_id,
                &ip_hashes,
            )
            .fetch_all(db),
            sqlx::query!(
                r#"
                SELECT id, last_known_ip
                  FROM users
                 WHERE id <> $1
                   AND last_known_ip_hash = ANY($2)
                "#,
                user_id,
                &ip_hashes,
            )
            .fetch_all(db),
        )?;

        let mut shared_by_user: BTreeMap<PrimaryKey, BTreeSet<String>> = BTreeMap::new();
        for row in sign_in_matches {
            let ip = encryption::decrypt(&row.ip)?;
            if !ip.is_empty() && ip != "unknown" {
                shared_by_user.entry(row.user_id).or_default().insert(ip);
            }
        }
        for row in user_matches {
            let ip = encryption::decrypt(&row.last_known_ip)?;
            if !ip.is_empty() && ip != "unknown" {
                shared_by_user.entry(row.id).or_default().insert(ip);
            }
        }

        let total = shared_by_user.len() as i64;
        if total == 0 {
            return Ok((vec![], 0));
        }

        let top_ids: Vec<PrimaryKey> = shared_by_user
            .keys()
            .rev()
            .take(limit.max(0) as usize)
            .copied()
            .collect();
        let users: Vec<User> = sqlx::query_as("SELECT * FROM user_details WHERE id = ANY($1)")
            .bind(&top_ids)
            .fetch_all(db)
            .await?;

        let mut accounts: Vec<SharedIpAccount> = top_ids
            .into_iter()
            .filter_map(|id| {
                let user = users.iter().find(|u| u.id == id)?.clone();
                let shared_ips = shared_by_user.remove(&id)?.into_iter().collect();
                Some(SharedIpAccount { user, shared_ips })
            })
            .collect();
        accounts.sort_by_key(|a| std::cmp::Reverse(a.user.created_at));
        Ok((accounts, total))
    }

    /// Drops sign-ins older than the retention window, keeping each user's
    /// most recent one regardless of age. Returns how many rows were removed.
    pub async fn prune<'e, E>(exec: E) -> Result<u64>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let result = sqlx::query!(
            r#"
            DELETE FROM user_sign_ins s
            WHERE s.created_at < NOW() - make_interval(days => $1)
              AND s.id <> (SELECT MAX(latest.id) FROM user_sign_ins latest
                           WHERE latest.user_id = s.user_id)
            "#,
            SIGN_IN_RETENTION_DAYS
        )
        .execute(exec)
        .await?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(city: Option<&str>, region: Option<&str>, country: Option<&str>) -> SignInLocation {
        SignInLocation {
            ip: "127.0.0.1".to_string(),
            country_code: None,
            country_name: country.map(str::to_string),
            region_name: region.map(str::to_string),
            city_name: city.map(str::to_string),
            sign_in_count: 1,
            last_signed_in_at: Utc::now(),
        }
    }

    #[test]
    fn place_skips_unknown_parts() {
        assert_eq!(
            location(Some("Denver"), Some("Colorado"), Some("United States")).place(),
            "Denver, Colorado, United States"
        );
        assert_eq!(location(None, None, Some("Canada")).place(), "Canada");
        assert_eq!(location(None, None, None).place(), "");
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::domain::user::{AuthProvider, CreateUser, Role};
    use sqlx::PgPool;

    async fn create_test_user(db: &PgPool, email: &str, ip: &str) -> User {
        User::create(
            db,
            &CreateUser {
                full_name: "Test User".into(),
                first_name: "Test".into(),
                last_name: Some("User".into()),
                email: email.into(),
                image_url: "/assets/images/avatars/pixel-hoodie.svg".into(),
                last_known_ip: ip.into(),
                country_id: None,
                region_id: None,
                city_id: None,
                role: Role::Free,
                auth_provider: AuthProvider::Email,
                verified: true,
                locked: false,
            },
        )
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn sign_in_ips_are_encrypted_grouped_and_matched_by_blind_index(db: PgPool) {
        let alice = create_test_user(&db, "alice@example.com", "198.51.100.1").await;
        let bob = create_test_user(&db, "bob@example.com", "198.51.100.2").await;

        SignIn::record(&db, alice.id, "203.0.113.42", None, None, None)
            .await
            .unwrap();
        SignIn::record(&db, alice.id, "203.0.113.42", None, None, None)
            .await
            .unwrap();
        SignIn::record(&db, bob.id, "203.0.113.42", None, None, None)
            .await
            .unwrap();

        let stored: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT ip, ip_hash FROM user_sign_ins WHERE user_id = $1")
                .bind(alice.id)
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(stored.len(), 2);
        assert_ne!(stored[0].0, stored[1].0, "nonces must differ per write");
        assert!(encryption::is_encrypted(&stored[0].0));
        assert!(encryption::is_encrypted(&stored[1].0));
        assert_eq!(stored[0].1, stored[1].1);

        let locations = SignIn::locations_for_user(&db, alice.id, 1, 10)
            .await
            .unwrap();
        assert_eq!(locations.total, 1);
        assert_eq!(locations.data[0].ip, "203.0.113.42");
        assert_eq!(locations.data[0].sign_in_count, 2);

        let (shared, total) = SignIn::accounts_sharing_ips(&db, alice.id, 10)
            .await
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(shared[0].user.id, bob.id);
        assert_eq!(shared[0].shared_ips, vec!["203.0.113.42"]);
    }

    #[sqlx::test]
    async fn backfills_and_rotates_sign_in_ips_idempotently(db: PgPool) {
        let user = create_test_user(&db, "legacy@example.com", "198.51.100.9").await;
        sqlx::query("INSERT INTO user_sign_ins (user_id, ip) VALUES ($1, $2)")
            .bind(user.id)
            .bind("203.0.113.77")
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(SignIn::encrypt_unencrypted_rows(&db).await.unwrap(), 1);
        assert_eq!(SignIn::encrypt_unencrypted_rows(&db).await.unwrap(), 0);

        let old_key = b"old-sign-in-encryption-key-32-bytes-long!!";
        let new_key = b"new-sign-in-encryption-key-32-bytes-long!!";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let rotate_ring = encryption::KeyRing::from_masters(new_key, Some(old_key));
        let new_only = encryption::KeyRing::from_masters(new_key, None);

        sqlx::query("UPDATE user_sign_ins SET ip = $1, ip_hash = $2 WHERE user_id = $3")
            .bind(old_ring.encrypt("203.0.113.77").unwrap())
            .bind(old_ring.ip_hash("203.0.113.77"))
            .bind(user.id)
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(
            SignIn::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            SignIn::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            0
        );

        let (ip, ip_hash): (String, Option<String>) =
            sqlx::query_as("SELECT ip, ip_hash FROM user_sign_ins WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(new_only.decrypt(&ip).unwrap(), "203.0.113.77");
        assert_eq!(
            ip_hash.as_deref(),
            Some(new_only.ip_hash("203.0.113.77").as_str())
        );
    }
}
