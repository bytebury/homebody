use crate::domain::value_objects::email::Email;
use crate::domain::value_objects::one_time_code::OneTimeCode;
use crate::infra::encryption;
use crate::prelude::*;

/// How long an emailed code stays valid.
pub const TTL_MINUTES: i64 = 10;
/// Wrong guesses allowed against a single code before it is burned.
pub const MAX_ATTEMPTS: i32 = 5;
/// Minimum gap between two codes sent to the same address.
pub const RESEND_COOLDOWN_SECONDS: i64 = 60;
/// Codes sent to one address per rolling hour. Together with `MAX_ATTEMPTS`
/// this caps an attacker at 25 guesses an hour against a million codes.
pub const MAX_ISSUED_PER_HOUR: i64 = 5;

/// An emailed sign-in code. Only the newest code for an address is ever
/// accepted, so requesting a new one silently retires the previous one.
#[derive(Debug, Clone, FromRow)]
pub struct OneTimePasscode {
    pub id: PrimaryKey,
    pub email: String,
    pub code_hash: Vec<u8>,
}

impl OneTimePasscode {
    pub async fn create<'e, E>(exec: E, email: &Email, code: &OneTimeCode) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let expires_at = Utc::now() + Duration::minutes(TTL_MINUTES);
        let encrypted_email = encryption::encrypt(email.as_str())?;
        let email_hash = encryption::email_hash(email.as_str());
        let mut passcode = sqlx::query_as!(
            OneTimePasscode,
            r#"
            INSERT INTO one_time_passcodes (email, email_hash, code_hash, expires_at)
            VALUES ($1, $2, $3, $4)
            RETURNING id, email, code_hash
            "#,
            encrypted_email,
            email_hash,
            code.digest(email),
            expires_at,
        )
        .fetch_one(exec)
        .await?;
        passcode.email = email.as_str().to_string();
        Ok(passcode)
    }

    /// Encrypts any legacy plaintext rows in `one_time_passcodes` and, when
    /// `ENCRYPTION_KEY_PREVIOUS` is set, re-encrypts rows under the current
    /// `ENCRYPTION_KEY` and refreshes `email_hash`. Idempotent across restarts.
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
            SELECT id, email, email_hash
              FROM one_time_passcodes
             WHERE $1
                OR email_hash IS NULL
                OR email NOT LIKE 'enc:v1:%'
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
            let (email_plain, email_current) = ring.decrypt_with_status(&row.email)?;
            let email_hash = ring.email_hash(&email_plain);

            if email_current && row.email_hash.as_deref() == Some(email_hash.as_str()) {
                continue;
            }

            let email = if email_current {
                row.email
            } else {
                ring.encrypt(&email_plain)?
            };

            sqlx::query!(
                "UPDATE one_time_passcodes SET email = $1, email_hash = $2 WHERE id = $3",
                email,
                email_hash,
                row.id,
            )
            .execute(&mut *tx)
            .await?;
            updated += 1;
        }

        tx.commit().await?;
        if updated > 0 {
            info!(
                updated,
                "encrypted/rotated rows in one_time_passcodes table"
            );
        }
        Ok(updated)
    }

    /// Whether another code may be sent to `email` right now, given the
    /// resend cooldown and the hourly cap.
    pub async fn can_issue<'e, E>(exec: E, email: &Email) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let email_hash = encryption::email_hash(email.as_str());
        let row = sqlx::query!(
            r#"
            SELECT COUNT(*) AS "issued!",
                   COALESCE(BOOL_OR(created_at > NOW() - make_interval(secs => $2)), FALSE) AS "cooling_down!"
              FROM one_time_passcodes
             WHERE email_hash = $1
               AND created_at > NOW() - INTERVAL '1 hour'
            "#,
            email_hash,
            RESEND_COOLDOWN_SECONDS as f64,
        )
        .fetch_one(exec)
        .await?;
        Ok(!row.cooling_down && row.issued < MAX_ISSUED_PER_HOUR)
    }

    /// Spends one attempt on the newest live code for `email` and returns it
    /// for comparison. Counting the attempt *before* comparing means parallel
    /// guesses can never exceed `MAX_ATTEMPTS`. `None` when there is no code,
    /// it has expired, or its attempts are used up.
    pub async fn claim_attempt<'e, E>(exec: E, email: &Email) -> Result<Option<Self>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let email_hash = encryption::email_hash(email.as_str());
        let mut passcode = sqlx::query_as!(
            OneTimePasscode,
            r#"
            UPDATE one_time_passcodes
               SET attempts = attempts + 1
             WHERE id = (SELECT id
                           FROM one_time_passcodes
                          WHERE email_hash = $1
                          ORDER BY created_at DESC, id DESC
                          LIMIT 1)
               AND expires_at > NOW()
               AND attempts < $2
            RETURNING id, email, code_hash
            "#,
            email_hash,
            MAX_ATTEMPTS,
        )
        .fetch_optional(exec)
        .await?;
        if let Some(p) = passcode.as_mut() {
            p.email = encryption::decrypt(&p.email)?;
        }
        Ok(passcode)
    }

    /// Burns this code — and every other code for the address, so someone who
    /// has proven they own it starts the hourly cap afresh. Returns `false` if
    /// a parallel request already consumed it.
    pub async fn consume<'e, E>(&self, exec: E) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let email_hash = encryption::email_hash(&self.email);
        let deleted = sqlx::query_scalar!(
            "DELETE FROM one_time_passcodes WHERE email_hash = $1 RETURNING id",
            email_hash,
        )
        .fetch_all(exec)
        .await?;
        Ok(deleted.contains(&self.id))
    }

    pub async fn delete<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM one_time_passcodes WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Rows only matter for the hourly cap, so anything older than a day is
    /// dead weight.
    pub async fn prune<'e, E>(exec: E) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM one_time_passcodes WHERE created_at < NOW() - INTERVAL '1 day'")
            .execute(exec)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn passcode_emails_are_encrypted_at_rest_and_rotated(db: PgPool) {
        let email = Email::parse("otp@example.com").unwrap();
        let code = OneTimeCode::generate();

        let created = OneTimePasscode::create(&db, &email, &code).await.unwrap();
        assert_eq!(created.email, "otp@example.com");

        let (raw_email, raw_hash): (String, Option<String>) =
            sqlx::query_as("SELECT email, email_hash FROM one_time_passcodes WHERE id = $1")
                .bind(created.id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(encryption::is_encrypted(&raw_email));
        assert!(!raw_email.contains("otp@example.com"));
        assert_eq!(
            raw_hash.as_deref(),
            Some(encryption::email_hash("otp@example.com").as_str())
        );

        assert!(!OneTimePasscode::can_issue(&db, &email).await.unwrap());
        let claimed = OneTimePasscode::claim_attempt(&db, &email)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claimed.email, "otp@example.com");
        assert!(claimed.consume(&db).await.unwrap());
        assert!(OneTimePasscode::can_issue(&db, &email).await.unwrap());

        sqlx::query(
            "INSERT INTO one_time_passcodes (email, code_hash, expires_at) VALUES ($1, $2, NOW() + INTERVAL '10 minutes')",
        )
        .bind("legacy@example.com")
        .bind(vec![1u8, 2, 3])
        .execute(&db)
        .await
        .unwrap();

        assert_eq!(
            OneTimePasscode::encrypt_unencrypted_rows(&db)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            OneTimePasscode::encrypt_unencrypted_rows(&db)
                .await
                .unwrap(),
            0
        );

        let old_key = b"old-otp-encryption-key-at-least-32-bytes!!";
        let new_key = b"new-otp-encryption-key-at-least-32-bytes!!";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let rotate_ring = encryption::KeyRing::from_masters(new_key, Some(old_key));
        let new_only = encryption::KeyRing::from_masters(new_key, None);

        sqlx::query("UPDATE one_time_passcodes SET email = $1, email_hash = $2")
            .bind(old_ring.encrypt("legacy@example.com").unwrap())
            .bind(old_ring.email_hash("legacy@example.com"))
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(
            OneTimePasscode::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            OneTimePasscode::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            0
        );

        let (rotated_email, rotated_hash): (String, Option<String>) =
            sqlx::query_as("SELECT email, email_hash FROM one_time_passcodes LIMIT 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(
            new_only.decrypt(&rotated_email).unwrap(),
            "legacy@example.com"
        );
        assert_eq!(
            rotated_hash.as_deref(),
            Some(new_only.email_hash("legacy@example.com").as_str())
        );
    }
}
