use crate::domain::Access;
use crate::domain::value_objects::admin_emails::AdminEmails;
use crate::domain::value_objects::email::Email;
use crate::infra::encryption;
use crate::infra::pagination::Paginate;
use crate::prelude::*;
use chrono::NaiveDate;
use shima::CustomerId;

/// `query_as!` for one raw `UserRow` from `user_details`, given the `WHERE`
/// clause and its arguments. The column list lives here once; sqlx joins the
/// literals with `+` and still checks the query at compile time. Call
/// `.decrypt()?` on the result to obtain a decrypted `User`.
macro_rules! select_user {
    ($where:literal $(, $arg:expr)* $(,)?) => {
        sqlx::query_as!(
            UserRow,
            r#"SELECT
                id as "id!",
                country_id,
                region_id,
                city_id,
                full_name as "full_name!",
                first_name as "first_name!",
                last_name,
                email as "email!",
                image_url as "image_url!",
                role as "role!: Role",
                verified as "verified!",
                auth_provider as "auth_provider!: AuthProvider",
                locked as "locked!",
                plan_expiry_date,
                last_known_ip as "last_known_ip!",
                stripe_customer_id,
                country_code as "country_code!",
                country_name as "country_name!",
                region_name,
                city_name,
                last_seen_at as "last_seen_at!",
                created_at as "created_at!",
                updated_at as "updated_at!",
                session_version as "session_version!"
            FROM user_details "# + $where
            $(, $arg)*
        )
    };
}

/// Raw row as stored in `user_details`, before decrypting PII columns.
#[derive(FromRow)]
struct UserRow {
    id: PrimaryKey,
    country_id: Option<PrimaryKey>,
    region_id: Option<PrimaryKey>,
    city_id: Option<PrimaryKey>,
    full_name: String,
    first_name: String,
    last_name: Option<String>,
    email: String,
    image_url: String,
    role: Role,
    verified: bool,
    auth_provider: AuthProvider,
    locked: bool,
    plan_expiry_date: Option<NaiveDate>,
    last_known_ip: String,
    stripe_customer_id: Option<String>,
    country_code: String,
    country_name: String,
    region_name: Option<String>,
    city_name: Option<String>,
    last_seen_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    session_version: i32,
}

impl UserRow {
    fn decrypt(self) -> Result<User> {
        let stripe_customer_id = match encryption::decrypt_opt(self.stripe_customer_id.as_deref())?
        {
            Some(raw) if !raw.is_empty() => Some(raw.parse::<CustomerId>().map_err(|e| {
                AppError::Internal(format!("Invalid decrypted stripe_customer_id: {e}"))
            })?),
            _ => None,
        };

        Ok(User {
            id: self.id,
            country_id: self.country_id,
            region_id: self.region_id,
            city_id: self.city_id,
            full_name: encryption::decrypt(&self.full_name)?,
            first_name: encryption::decrypt(&self.first_name)?,
            last_name: encryption::decrypt_opt(self.last_name.as_deref())?,
            email: encryption::decrypt(&self.email)?,
            image_url: encryption::decrypt(&self.image_url)?,
            role: self.role,
            verified: self.verified,
            auth_provider: self.auth_provider,
            locked: self.locked,
            plan_expiry_date: self.plan_expiry_date,
            last_known_ip: encryption::decrypt(&self.last_known_ip)?,
            stripe_customer_id,
            country_code: self.country_code,
            country_name: self.country_name,
            region_name: self.region_name,
            city_name: self.city_name,
            last_seen_at: self.last_seen_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            session_version: self.session_version,
        })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct User {
    pub id: PrimaryKey,
    pub country_id: Option<PrimaryKey>,
    pub region_id: Option<PrimaryKey>,
    pub city_id: Option<PrimaryKey>,
    pub full_name: String,
    pub first_name: String,
    pub last_name: Option<String>,
    pub email: String,
    pub image_url: String,
    pub role: Role,
    /// Whether the owner has proven they own `email`. Google sign-ups are
    /// verified by Google; email sign-ups stay unverified — and can't hold a
    /// session — until they enter the code we email them.
    pub verified: bool,
    pub auth_provider: AuthProvider,
    pub locked: bool,
    /// Last day an admin-granted Professional plan stays active (inclusive).
    /// `None` means the plan does not expire — either because it is billed
    /// through Stripe or because the admin granted it indefinitely.
    pub plan_expiry_date: Option<NaiveDate>,
    pub last_known_ip: String,
    pub stripe_customer_id: Option<CustomerId>,
    pub country_code: String,
    pub country_name: String,
    pub region_name: Option<String>,
    pub city_name: Option<String>,
    pub last_seen_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Sessions minted at an older version are signed out; see
    /// `end_all_sessions`.
    pub session_version: i32,
}

impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for User {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> std::result::Result<Self, sqlx::Error> {
        let raw = UserRow::from_row(row)?;
        raw.decrypt()
            .map_err(|e| sqlx::Error::Decode(Box::new(std::io::Error::other(e.to_string()))))
    }
}

/// `users.email_hash` is `UNIQUE`, so pointing an account at an address
/// another account already uses trips constraint `users_email_hash_key`. The
/// generic 23505 mapping only says "This record already exists.", which gives
/// an admin nothing to act on.
fn map_email_conflict(e: sqlx::Error) -> AppError {
    let constraint = e.as_database_error().and_then(|de| de.constraint());
    if constraint.is_some_and(|c| matches!(c, "users_email_hash_key" | "users_email_key")) {
        AppError::Conflict("Another account already uses that email address.".to_string())
    } else {
        AppError::from(e)
    }
}

impl User {
    /// Encrypts any legacy plaintext rows in `users`, and when
    /// `ENCRYPTION_KEY_PREVIOUS` is set, re-encrypts rows from the previous key
    /// under the current `ENCRYPTION_KEY` and refreshes all blind indexes.
    /// Idempotent — skips rows already encrypted under the current key.
    pub async fn encrypt_unencrypted_rows(db: &sqlx::PgPool) -> Result<usize> {
        Self::encrypt_unencrypted_rows_with(db, encryption::key_ring()).await
    }

    async fn encrypt_unencrypted_rows_with(
        db: &sqlx::PgPool,
        ring: &encryption::KeyRing,
    ) -> Result<usize> {
        #[derive(FromRow)]
        struct EncryptableRow {
            id: PrimaryKey,
            full_name: String,
            first_name: String,
            last_name: Option<String>,
            email: String,
            email_hash: Option<String>,
            image_url: String,
            image_url_hash: Option<String>,
            last_known_ip: String,
            last_known_ip_hash: Option<String>,
            stripe_customer_id: Option<String>,
            stripe_customer_id_hash: Option<String>,
        }

        let rotating = ring.has_previous_key();
        // Run the entire backfill/rotation in one transaction with row locks so
        // a bad `ENCRYPTION_KEY_PREVIOUS` rolls back atomically (never leaving
        // a partially migrated table) and concurrent writers during a rolling
        // deploy cannot be overwritten with stale snapshots.
        let mut tx = db.begin().await?;
        let rows: Vec<EncryptableRow> = sqlx::query_as(
            r#"
            SELECT id, full_name, first_name, last_name, email, email_hash,
                   image_url, image_url_hash, last_known_ip, last_known_ip_hash,
                   stripe_customer_id, stripe_customer_id_hash
              FROM users
             WHERE $1
                OR email_hash IS NULL
                OR last_known_ip_hash IS NULL
                OR image_url_hash IS NULL
                OR email NOT LIKE 'enc:v1:%'
                OR full_name NOT LIKE 'enc:v1:%'
                OR first_name NOT LIKE 'enc:v1:%'
                OR image_url NOT LIKE 'enc:v1:%'
                OR last_known_ip NOT LIKE 'enc:v1:%'
                OR (last_name IS NOT NULL AND last_name NOT LIKE 'enc:v1:%')
                OR (stripe_customer_id IS NOT NULL
                    AND (stripe_customer_id NOT LIKE 'enc:v1:%' OR stripe_customer_id_hash IS NULL))
             ORDER BY id
               FOR UPDATE
            "#,
        )
        .bind(rotating)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            return Ok(0);
        }

        let mut updated = 0;
        for row in rows {
            let (full_name_plain, full_name_current) = ring.decrypt_with_status(&row.full_name)?;
            let (first_name_plain, first_name_current) =
                ring.decrypt_with_status(&row.first_name)?;
            let (last_name_plain, last_name_current) =
                ring.decrypt_opt_with_status(row.last_name.as_deref())?;
            let (email_plain, email_current) = ring.decrypt_with_status(&row.email)?;
            let (image_url_plain, image_url_current) = ring.decrypt_with_status(&row.image_url)?;
            let (last_known_ip_plain, last_known_ip_current) =
                ring.decrypt_with_status(&row.last_known_ip)?;
            let (stripe_plain, stripe_current) =
                ring.decrypt_opt_with_status(row.stripe_customer_id.as_deref())?;

            let email_hash = ring.email_hash(&email_plain);
            let image_url_hash = ring.image_url_hash(&image_url_plain);
            let last_known_ip_hash = ring.ip_hash(&last_known_ip_plain);
            let stripe_customer_id_hash = stripe_plain
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| ring.stripe_customer_id_hash(s));

            let already_current = full_name_current
                && first_name_current
                && last_name_current
                && email_current
                && image_url_current
                && last_known_ip_current
                && stripe_current
                && row.email_hash.as_deref() == Some(email_hash.as_str())
                && row.image_url_hash.as_deref() == Some(image_url_hash.as_str())
                && row.last_known_ip_hash.as_deref() == Some(last_known_ip_hash.as_str())
                && row.stripe_customer_id_hash == stripe_customer_id_hash;

            if already_current {
                continue;
            }

            let full_name = if full_name_current {
                row.full_name
            } else {
                ring.encrypt(&full_name_plain)?
            };
            let first_name = if first_name_current {
                row.first_name
            } else {
                ring.encrypt(&first_name_plain)?
            };
            let last_name = match (last_name_current, row.last_name, last_name_plain) {
                (true, raw, _) => raw,
                (false, _, Some(plain)) => Some(ring.encrypt(&plain)?),
                (false, _, None) => None,
            };
            let email = if email_current {
                row.email
            } else {
                ring.encrypt(&email_plain)?
            };
            let image_url = if image_url_current {
                row.image_url
            } else {
                ring.encrypt(&image_url_plain)?
            };
            let last_known_ip = if last_known_ip_current {
                row.last_known_ip
            } else {
                ring.encrypt(&last_known_ip_plain)?
            };
            let stripe_customer_id = match (stripe_current, row.stripe_customer_id, stripe_plain) {
                (true, raw, _) => raw,
                (false, _, Some(plain)) => Some(ring.encrypt(&plain)?),
                (false, _, None) => None,
            };

            sqlx::query(
                r#"
                UPDATE users
                   SET full_name = $1,
                       first_name = $2,
                       last_name = $3,
                       email = $4,
                       email_hash = $5,
                       image_url = $6,
                       image_url_hash = $7,
                       last_known_ip = $8,
                       last_known_ip_hash = $9,
                       stripe_customer_id = $10,
                       stripe_customer_id_hash = $11
                 WHERE id = $12
                "#,
            )
            .bind(&full_name)
            .bind(&first_name)
            .bind(&last_name)
            .bind(&email)
            .bind(&email_hash)
            .bind(&image_url)
            .bind(&image_url_hash)
            .bind(&last_known_ip)
            .bind(&last_known_ip_hash)
            .bind(&stripe_customer_id)
            .bind(&stripe_customer_id_hash)
            .bind(row.id)
            .execute(&mut *tx)
            .await?;
            updated += 1;
        }

        tx.commit().await?;
        if updated > 0 {
            info!(updated, "encrypted/rotated rows in users table");
        }
        Ok(updated)
    }

    pub async fn create<'e, E>(exec: E, request: &CreateUser) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres> + Clone,
    {
        let full_name = encryption::encrypt(&request.full_name)?;
        let first_name = encryption::encrypt(&request.first_name)?;
        let last_name = encryption::encrypt_opt(request.last_name.as_deref())?;
        let email = encryption::encrypt(&request.email)?;
        let email_hash = encryption::email_hash(&request.email);
        let image_url = encryption::encrypt(&request.image_url)?;
        let image_url_hash = encryption::image_url_hash(&request.image_url);
        let last_known_ip = encryption::encrypt(&request.last_known_ip)?;
        let last_known_ip_hash = encryption::ip_hash(&request.last_known_ip);

        let user_id: PrimaryKey = sqlx::query_scalar(
            r#"
            INSERT INTO users (
                full_name, first_name, last_name, email, email_hash,
                image_url, image_url_hash, role, verified, locked,
                last_known_ip, last_known_ip_hash, country_id, region_id,
                auth_provider, city_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
            RETURNING id
            "#,
        )
        .bind(&full_name)
        .bind(&first_name)
        .bind(&last_name)
        .bind(&email)
        .bind(&email_hash)
        .bind(&image_url)
        .bind(&image_url_hash)
        .bind(request.role.to_string())
        .bind(request.verified)
        .bind(request.locked)
        .bind(&last_known_ip)
        .bind(&last_known_ip_hash)
        .bind(request.country_id)
        .bind(request.region_id)
        .bind(request.auth_provider.to_string())
        .bind(request.city_id)
        .fetch_one(exec.clone())
        .await
        .map_err(map_email_conflict)?;

        User::find_by_id(exec, user_id).await
    }

    pub async fn find_by_email<'e, E>(exec: E, email: &str) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let email_hash = encryption::email_hash(email);
        select_user!("WHERE email_hash = $1", email_hash)
            .fetch_one(exec)
            .await?
            .decrypt()
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        select_user!("WHERE id = $1", id)
            .fetch_one(exec)
            .await?
            .decrypt()
    }

    /// Per-request audit + lookup in a single statement. This runs on every
    /// authenticated request (see `extract::session_user`), so the CTE
    /// folds the lookup, the audit UPDATE, and the read into one round trip.
    /// Only the columns the audit actually changes (`last_known_ip`,
    /// `last_seen_at`) are written, which avoids racily writing back stale
    /// copies of `role`/`locked`/etc. The row is only rewritten when the IP
    /// changed or a minute has passed, so polling pages don't rewrite it (and
    /// bump `updated_at`) on every request. Like any data-modifying CTE, the
    /// read sees the row as it was before this statement's update.
    ///
    /// The same CTE also records a (user_id, UTC day) row in
    /// `user_daily_activity` — at most one per user per day, thanks to the
    /// composite primary key and `ON CONFLICT DO NOTHING`. This feeds the Site
    /// Analytics DAU chart and the admin user page's activity strip.
    pub async fn audit_and_find_by_email<'e, E>(
        exec: E,
        email: &str,
        ip: &str,
        expected_uid: Option<PrimaryKey>,
        expected_ver: i32,
    ) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let email_hash = encryption::email_hash(email);
        let ip_hash = encryption::ip_hash(ip);

        // Fast read-only path: when this (email, ip, session_version, UTC day)
        // was already audited within the last 60s, skip the 2-table write CTE
        // and execute a pure SELECT. Disabled under `#[cfg(test)]` so isolated
        // SQLx test databases never share in-memory audit state.
        #[cfg(not(test))]
        {
            use std::collections::HashMap;
            use std::sync::{LazyLock, Mutex};
            use std::time::{Duration, Instant};

            type AuditCache = HashMap<String, (String, i32, chrono::NaiveDate, Instant)>;
            static RECENT_AUDITS: LazyLock<Mutex<AuditCache>> =
                LazyLock::new(|| Mutex::new(HashMap::new()));

            let today = Utc::now().date_naive();
            let recently_audited = {
                let guard = RECENT_AUDITS.lock().unwrap_or_else(|e| e.into_inner());
                guard.get(&email_hash).is_some_and(|(h, v, d, at)| {
                    *h == ip_hash
                        && *v == expected_ver
                        && *d == today
                        && at.elapsed() < Duration::from_secs(60)
                })
            };

            if recently_audited {
                let user: User = sqlx::query_as("SELECT * FROM user_details WHERE email_hash = $1")
                    .bind(&email_hash)
                    .fetch_one(exec)
                    .await?;
                return Ok(user);
            }

            let encrypted_ip = encryption::encrypt(ip)?;
            let user: User = sqlx::query_as(
                r#"
                WITH _audited AS (
                    UPDATE users
                       SET last_known_ip = $2, last_known_ip_hash = $3, last_seen_at = NOW()
                     WHERE email_hash = $1
                       AND ($4::BIGINT IS NULL OR id = $4)
                       AND session_version = $5
                       AND (last_known_ip_hash IS DISTINCT FROM $3
                            OR last_seen_at < NOW() - INTERVAL '1 minute')
                ),
                _activity AS (
                    INSERT INTO user_daily_activity (user_id, day)
                    SELECT id, (NOW() AT TIME ZONE 'UTC')::DATE
                      FROM users
                     WHERE email_hash = $1
                       AND ($4::BIGINT IS NULL OR id = $4)
                       AND session_version = $5
                       AND verified = true
                       AND locked = false
                    ON CONFLICT DO NOTHING
                )
                SELECT * FROM user_details WHERE email_hash = $1
                "#,
            )
            .bind(&email_hash)
            .bind(&encrypted_ip)
            .bind(&ip_hash)
            .bind(expected_uid)
            .bind(expected_ver)
            .fetch_one(exec)
            .await?;

            if !user.locked && user.verified && user.session_version == expected_ver {
                let mut guard = RECENT_AUDITS.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= 2048 {
                    guard.clear();
                }
                guard.insert(email_hash, (ip_hash, expected_ver, today, Instant::now()));
            }
            Ok(user)
        }

        #[cfg(test)]
        {
            let encrypted_ip = encryption::encrypt(ip)?;
            let user = sqlx::query_as(
                r#"
                WITH _audited AS (
                    UPDATE users
                       SET last_known_ip = $2, last_known_ip_hash = $3, last_seen_at = NOW()
                     WHERE email_hash = $1
                       AND ($4::BIGINT IS NULL OR id = $4)
                       AND session_version = $5
                       AND (last_known_ip_hash IS DISTINCT FROM $3
                            OR last_seen_at < NOW() - INTERVAL '1 minute')
                ),
                _activity AS (
                    INSERT INTO user_daily_activity (user_id, day)
                    SELECT id, (NOW() AT TIME ZONE 'UTC')::DATE
                      FROM users
                     WHERE email_hash = $1
                       AND ($4::BIGINT IS NULL OR id = $4)
                       AND session_version = $5
                       AND verified = true
                       AND locked = false
                    ON CONFLICT DO NOTHING
                )
                SELECT * FROM user_details WHERE email_hash = $1
                "#,
            )
            .bind(&email_hash)
            .bind(&encrypted_ip)
            .bind(&ip_hash)
            .bind(expected_uid)
            .bind(expected_ver)
            .fetch_one(exec)
            .await?;
            Ok(user)
        }
    }

    /// Admin edit from the manage-users modal. Only the fields that form edits
    /// are written: location and audit columns belong to the sign-in and
    /// per-request audit paths, and round-tripping them through the browser
    /// would write back a stale copy.
    pub async fn update<'e, E>(exec: E, id: PrimaryKey, request: &UserUpdate) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres> + Clone,
    {
        Self::update_row(exec.clone(), id, request).await?;
        User::find_by_id(exec, id).await
    }

    pub async fn update_row<'e, E>(exec: E, id: PrimaryKey, request: &UserUpdate) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        // An expiry date only means something for an admin-granted paid plan.
        // Free and Admin accounts have nothing to expire, so a stale date left
        // over from a previous role is dropped rather than kept around for
        // the scheduler to act on later.
        let plan_expiry_date = match request.role {
            Role::Professional => request.plan_expiry_date,
            Role::Free | Role::Admin => None,
        };
        let encrypted_email = encryption::encrypt(request.email.as_str())?;
        let email_hash = encryption::email_hash(request.email.as_str());

        sqlx::query!(
            r#"
            UPDATE users
               SET role = $1,
                   locked = $2,
                   plan_expiry_date = $3,
                   email = $4,
                   email_hash = $5,
                   -- A new lock or a new address ends the account's sessions.
                   -- Like the CASE below, this reads the pre-UPDATE values.
                   session_version = session_version + CASE
                       WHEN ($2 AND NOT locked) OR email_hash IS DISTINCT FROM $5 THEN 1
                       ELSE 0
                   END,
                   -- Moving the deadline re-arms the reminder ladder; the
                   -- CASE reads the pre-UPDATE value, so an unchanged date
                   -- keeps whatever reminders have already gone out.
                   plan_expiry_reminder_days = CASE
                       WHEN plan_expiry_date IS DISTINCT FROM $3 THEN NULL
                       ELSE plan_expiry_reminder_days
                   END
             WHERE id = $6
            "#,
            request.role.to_string(),
            request.locked,
            plan_expiry_date,
            encrypted_email,
            email_hash,
            id,
        )
        .execute(exec)
        .await
        .map_err(map_email_conflict)?;

        Ok(())
    }

    /// Refreshes what a sign-in learns about an existing account: where it
    /// came from, when, and whether the automatic lock signals fired.
    pub async fn update_sign_in_fields<'e, E>(
        exec: E,
        id: PrimaryKey,
        request: &CreateUser,
        locked: bool,
    ) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres> + Clone,
    {
        let encrypted_ip = encryption::encrypt(&request.last_known_ip)?;
        let ip_hash = encryption::ip_hash(&request.last_known_ip);

        sqlx::query!(
            r#"
            UPDATE users
               SET last_known_ip = $1,
                   last_known_ip_hash = $2,
                   last_seen_at = NOW(),
                   country_id = $3,
                   region_id = $4,
                   city_id = $5,
                   locked = $6,
                   session_version = session_version + CASE WHEN $6 AND NOT locked THEN 1 ELSE 0 END
             WHERE id = $7
            "#,
            encrypted_ip,
            ip_hash,
            request.country_id,
            request.region_id,
            request.city_id,
            locked,
            id,
        )
        .execute(exec.clone())
        .await?;

        User::find_by_id(exec, id).await
    }

    /// Drop an admin-granted expiry date without touching the role. Called
    /// whenever Stripe takes over the plan (checkout completed) or ends it
    /// (subscription deleted / payment failed) so the scheduler never
    /// downgrades an account that billing is now responsible for.
    pub async fn clear_plan_expiry<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE users SET plan_expiry_date = NULL, plan_expiry_reminder_days = NULL WHERE id = $1",
            id,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Whether a locked account was last seen on `ip` — one of the automatic
    /// lock signals at sign-in.
    pub async fn any_locked_with_ip<'e, E>(exec: E, ip: &str) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let ip_hash = encryption::ip_hash(ip);
        let exists = sqlx::query_scalar!(
            r#"SELECT EXISTS(SELECT 1 FROM users WHERE locked = true AND last_known_ip_hash = $1) AS "exists!""#,
            ip_hash,
        )
        .fetch_one(exec)
        .await?;
        Ok(exists)
    }

    pub async fn destroy<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Stores `customer_id` only if the user doesn't already have one,
    /// returning whether this call won the write.
    pub async fn set_stripe_customer_id<'e, E>(
        exec: E,
        id: PrimaryKey,
        customer_id: &CustomerId,
    ) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted = encryption::encrypt(customer_id.as_str())?;
        let hash = encryption::stripe_customer_id_hash(customer_id.as_str());
        let result = sqlx::query(
            "UPDATE users SET stripe_customer_id = $1, stripe_customer_id_hash = $2 WHERE id = $3 AND stripe_customer_id IS NULL",
        )
        .bind(&encrypted)
        .bind(&hash)
        .bind(id)
        .execute(exec)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn find_by_stripe_customer_id<'e, E>(
        exec: E,
        customer_id: &CustomerId,
    ) -> Result<User>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let hash = encryption::stripe_customer_id_hash(customer_id.as_str());
        select_user!("WHERE stripe_customer_id_hash = $1", hash)
            .fetch_one(exec)
            .await?
            .decrypt()
    }

    pub async fn set_role<'e, E>(exec: E, id: PrimaryKey, role: &Role) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query("UPDATE users SET role = $1 WHERE id = $2")
            .bind(role.to_string())
            .bind(id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Updates `role` only if the account is not currently an admin, returning
    /// whether the row was modified. Used by billing webhooks so a concurrent
    /// promotion to Admin cannot be overwritten.
    pub async fn set_role_if_not_admin<'e, E>(exec: E, id: PrimaryKey, role: &Role) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let result = sqlx::query("UPDATE users SET role = $1 WHERE id = $2 AND role <> 'admin'")
            .bind(role.to_string())
            .bind(id)
            .execute(exec)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Signs the account out on every device by retiring the version its
    /// session tokens carry.
    pub async fn end_all_sessions<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE users SET session_version = session_version + 1 WHERE id = $1",
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Makes the account an admin when its address is in `ADMIN_EMAILS`. Only
    /// call it once the caller has proven they own the address.
    pub async fn grant_listed_admin<'e, E>(mut self, exec: E, admins: &AdminEmails) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if !self.is_admin() && admins.contains(&self.email) {
            Self::set_role(exec, self.id, &Role::Admin).await?;
            self.role = Role::Admin;
        }
        Ok(self)
    }

    /// Marks the account as owning its address — called once someone has
    /// typed in a code we emailed to it.
    pub async fn mark_verified<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("UPDATE users SET verified = TRUE WHERE id = $1", id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Replaces the name on an email sign-up nobody has verified yet. Anyone
    /// can start a sign-up for any address, so until the owner proves it is
    /// theirs, the most recent sign-up form wins — otherwise a stranger could
    /// pick the name the real owner ends up with. Verified accounts are never
    /// touched.
    pub async fn update_unverified_name<'e, E>(
        exec: E,
        id: PrimaryKey,
        first_name: &str,
        last_name: &str,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let full_name = format!("{first_name} {last_name}");
        let encrypted_first = encryption::encrypt(first_name)?;
        let encrypted_last = encryption::encrypt(last_name)?;
        let encrypted_full = encryption::encrypt(&full_name)?;

        sqlx::query!(
            r#"
            UPDATE users
               SET first_name = $1,
                   last_name = $2,
                   full_name = $3
             WHERE id = $4
               AND verified = FALSE
            "#,
            encrypted_first,
            encrypted_last,
            encrypted_full,
            id,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// The account owner renaming themselves from the settings page.
    pub async fn update_name<'e, E>(exec: E, id: PrimaryKey, request: &NameUpdate) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let full_name = format!("{} {}", request.first_name, request.last_name);
        let encrypted_first = encryption::encrypt(&request.first_name)?;
        let encrypted_last = encryption::encrypt(&request.last_name)?;
        let encrypted_full = encryption::encrypt(&full_name)?;

        sqlx::query!(
            r#"
            UPDATE users
               SET first_name = $1,
                   last_name = $2,
                   full_name = $3
             WHERE id = $4
            "#,
            encrypted_first,
            encrypted_last,
            encrypted_full,
            id,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Turns an email sign-up into an OAuth (`google` or `github`) account once
    /// the provider has proven who owns the address: it is verified and takes
    /// the provider's name and photo.
    pub async fn convert_to_oauth<'e, E>(
        exec: E,
        id: PrimaryKey,
        request: &CreateUser,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let provider = request.auth_provider.to_string();
        let full_name = (!request.full_name.is_empty())
            .then(|| encryption::encrypt(&request.full_name))
            .transpose()?;
        let first_name = (!request.first_name.is_empty())
            .then(|| encryption::encrypt(&request.first_name))
            .transpose()?;
        let last_name = encryption::encrypt_opt(request.last_name.as_deref())?;
        let image_url = (!request.image_url.is_empty())
            .then(|| encryption::encrypt(&request.image_url))
            .transpose()?;
        let image_url_hash =
            (!request.image_url.is_empty()).then(|| encryption::image_url_hash(&request.image_url));

        sqlx::query!(
            r#"
            UPDATE users
               SET auth_provider = $1,
                   verified = TRUE,
                   full_name = COALESCE($2, full_name),
                   first_name = COALESCE($3, first_name),
                   last_name = COALESCE($4, last_name),
                   image_url = COALESCE($5, image_url),
                   image_url_hash = COALESCE($6, image_url_hash)
             WHERE id = $7
            "#,
            provider,
            full_name,
            first_name,
            last_name,
            image_url,
            image_url_hash,
            id,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Sets the profile photo: an uploaded one (`avatar::uploaded_url`) or a
    /// farm animal, atomically returning the previous decrypted `image_url` so
    /// concurrent replacements each delete the exact photo they displaced.
    pub async fn set_image_url<'e, E>(exec: E, id: PrimaryKey, image_url: &str) -> Result<String>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted = encryption::encrypt(image_url)?;
        let hash = encryption::image_url_hash(image_url);
        let previous: String = sqlx::query_scalar(
            r#"
            UPDATE users u
               SET image_url = $1, image_url_hash = $2
              FROM (SELECT id, image_url FROM users WHERE id = $3 FOR UPDATE) old
             WHERE u.id = old.id
            RETURNING old.image_url
            "#,
        )
        .bind(&encrypted)
        .bind(&hash)
        .bind(id)
        .fetch_one(exec)
        .await?;
        encryption::decrypt(&previous)
    }

    /// The accounts showing `image_url` as their photo, for when an uploaded
    /// photo is deleted.
    pub async fn ids_with_image_url<'e, E>(exec: E, image_url: &str) -> Result<Vec<PrimaryKey>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let hash = encryption::image_url_hash(image_url);
        let ids = sqlx::query_scalar!("SELECT id FROM users WHERE image_url_hash = $1", hash)
            .fetch_all(exec)
            .await?;
        Ok(ids)
    }

    /// The image id of a photo the user uploaded, if their photo is one.
    pub fn uploaded_photo_id(&self) -> Option<&str> {
        crate::domain::avatar::uploaded_id(&self.image_url)
    }

    /// Takes the photo Google reports on a sign-in, so a changed profile
    /// picture follows the user. An empty URL never clears the stored one.
    pub async fn refresh_image_url<'e, E>(exec: E, id: PrimaryKey, image_url: &str) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        if image_url.is_empty() {
            return Ok(());
        }
        let encrypted = encryption::encrypt(image_url)?;
        let hash = encryption::image_url_hash(image_url);
        sqlx::query(
            "UPDATE users SET image_url = $1, image_url_hash = $2 WHERE id = $3 AND image_url_hash IS DISTINCT FROM $2",
        )
        .bind(&encrypted)
        .bind(&hash)
        .bind(id)
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Email sign-ups that have never used Google sign in with an emailed
    /// code. Their first verified Google sign-in turns them into a Google
    /// account.
    pub fn signs_in_with_email(&self) -> bool {
        matches!(self.auth_provider, AuthProvider::Email)
    }

    pub fn is_admin(&self) -> bool {
        matches!(self.role, Role::Admin)
    }

    pub fn is_free(&self) -> bool {
        matches!(self.role, Role::Free)
    }

    pub fn is_pro(&self) -> bool {
        matches!(self.role, Role::Professional)
    }

    /// Teams are a Professional-tier feature (and unlocked for Admins).
    pub fn can_create_teams(&self) -> bool {
        self.is_pro() || self.is_admin()
    }

    pub fn plan_label(&self) -> &'static str {
        match self.role {
            Role::Admin => "Admin",
            Role::Professional => "Pro",
            Role::Free => "Free",
        }
    }

    pub fn ensure_can_read<T>(&self, entity: &T) -> Result<()>
    where
        Self: Access<T>,
    {
        if self.can_read(entity) {
            Ok(())
        } else {
            Err(AppError::Forbidden("Forbidden".to_string()))
        }
    }

    pub fn ensure_can_write<T>(&self, entity: &T) -> Result<()>
    where
        Self: Access<T>,
    {
        if self.can_write(entity) {
            Ok(())
        } else {
            Err(AppError::Forbidden("Forbidden".to_string()))
        }
    }
}

impl Access<User> for User {
    fn can_read(&self, entity: &User) -> bool {
        self.is_admin() || self.id == entity.id
    }
    fn can_write(&self, _: &User) -> bool {
        self.is_admin()
    }
}

impl Paginate for User {
    fn table_name() -> &'static str {
        "user_details"
    }
}

#[derive(Clone, Debug)]
pub struct CreateUser {
    pub country_id: Option<PrimaryKey>,
    pub region_id: Option<PrimaryKey>,
    pub city_id: Option<PrimaryKey>,
    pub email: String,
    pub first_name: String,
    pub last_name: Option<String>,
    pub full_name: String,
    pub image_url: String,
    pub role: Role,
    pub verified: bool,
    pub auth_provider: AuthProvider,
    pub locked: bool,
    pub last_known_ip: String,
}

impl CreateUser {
    /// A sign-in request for an account that already exists, for sign-ins
    /// that don't hand back a fresh profile (an emailed code). Every profile
    /// field echoes what is stored, so running it through
    /// `RegisterUserUseCase` only refreshes the location and lock signals.
    pub fn from_existing(user: &User, last_known_ip: impl Into<String>) -> Self {
        Self {
            country_id: user.country_id,
            region_id: user.region_id,
            city_id: user.city_id,
            email: user.email.clone(),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            full_name: user.full_name.clone(),
            image_url: user.image_url.clone(),
            role: user.role.clone(),
            verified: user.verified,
            auth_provider: user.auth_provider.clone(),
            locked: user.locked,
            last_known_ip: last_known_ip.into(),
        }
    }
}

/// How an account was created, and so how it signs in.
#[derive(Debug, Default, Deserialize, Serialize, sqlx::Type, Clone, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[sqlx(rename_all = "snake_case", type_name = "TEXT")]
pub enum AuthProvider {
    /// Created through Google OAuth. May also sign in with an emailed code.
    #[default]
    Google,
    /// Created through GitHub OAuth. May also sign in with an emailed code.
    Github,
    /// Created through the sign-up form and never signed in with OAuth. Signs
    /// in with an emailed code; a verified OAuth sign-in converts it to that
    /// OAuth provider.
    Email,
}

impl AuthProvider {
    pub fn is_oauth(&self) -> bool {
        matches!(self, AuthProvider::Google | AuthProvider::Github)
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            AuthProvider::Google => "Google",
            AuthProvider::Github => "GitHub",
            AuthProvider::Email => "Email",
        }
    }
}

impl Display for AuthProvider {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            AuthProvider::Google => write!(f, "google"),
            AuthProvider::Github => write!(f, "github"),
            AuthProvider::Email => write!(f, "email"),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize, sqlx::Type, Clone, PartialOrd, PartialEq)]
#[serde(rename_all = "snake_case")]
#[sqlx(rename_all = "snake_case", type_name = "TEXT")]
pub enum Role {
    #[default]
    Free,
    Professional,
    Admin,
}

impl From<String> for Role {
    fn from(value: String) -> Self {
        match value.as_str() {
            "admin" => Role::Admin,
            "professional" => Role::Professional,
            _ => Role::Free,
        }
    }
}

impl Display for Role {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Role::Admin => write!(f, "admin"),
            Role::Professional => write!(f, "professional"),
            Role::Free => write!(f, "free"),
        }
    }
}

/// The longest first or last name the sign-up form accepts.
pub const MAX_NAME_LEN: usize = 100;

/// What someone fills in to create an account without Google, as submitted.
/// Parse it into a `SignUp` before use.
#[derive(Debug, Clone, Deserialize)]
pub struct SignUpForm {
    pub first_name: String,
    pub last_name: String,
    pub email: String,
}

/// A `SignUpForm` whose names are trimmed and present and whose address is
/// well-formed.
#[derive(Debug, Clone)]
pub struct SignUp {
    pub first_name: String,
    pub last_name: String,
    pub email: Email,
}

impl TryFrom<SignUpForm> for SignUp {
    type Error = AppError;

    fn try_from(form: SignUpForm) -> Result<Self> {
        Ok(SignUp {
            first_name: required_name(&form.first_name, "First name")?,
            last_name: required_name(&form.last_name, "Last name")?,
            email: Email::parse(&form.email)?,
        })
    }
}

/// The settings-page name form, as submitted. Parse it into a `NameUpdate`
/// before use.
#[derive(Debug, Clone, Deserialize)]
pub struct NameForm {
    pub first_name: String,
    pub last_name: String,
}

/// A `NameForm` whose names are trimmed, present, and within `MAX_NAME_LEN`.
#[derive(Debug, Clone)]
pub struct NameUpdate {
    pub first_name: String,
    pub last_name: String,
}

impl TryFrom<NameForm> for NameUpdate {
    type Error = AppError;

    fn try_from(form: NameForm) -> Result<Self> {
        Ok(NameUpdate {
            first_name: required_name(&form.first_name, "First name")?,
            last_name: required_name(&form.last_name, "Last name")?,
        })
    }
}

fn required_name(raw: &str, field: &str) -> Result<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest(format!("{field} is required.")));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err(AppError::BadRequest(format!(
            "{field} must be {MAX_NAME_LEN} characters or fewer."
        )));
    }
    Ok(name.to_string())
}

/// The admin manage-users modal, as submitted. Parse it into a `UserUpdate`
/// before use.
#[derive(Deserialize)]
pub struct UserForm {
    /// The address the account signs in with. Admins can rewrite this to point
    /// an existing account at a different login — see `edit_user` in
    /// `src/infra/api/users.rs`.
    pub email: String,
    pub role: Role,
    pub locked: Option<String>,
    /// Blank means "no expiry" — the browser submits an empty string for an
    /// untouched `<input type="date">`.
    #[serde(default, deserialize_with = "deserialize_optional_naive_date")]
    pub plan_expiry_date: Option<NaiveDate>,
}

/// A `UserForm` whose email is well-formed and lowercased.
pub struct UserUpdate {
    pub email: Email,
    pub role: Role,
    pub locked: bool,
    pub plan_expiry_date: Option<NaiveDate>,
}

impl TryFrom<UserForm> for UserUpdate {
    type Error = AppError;

    fn try_from(form: UserForm) -> Result<Self> {
        Ok(UserUpdate {
            email: Email::parse(&form.email)?,
            role: form.role,
            locked: form.locked.is_some(),
            plan_expiry_date: form.plan_expiry_date,
        })
    }
}

fn deserialize_optional_naive_date<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<NaiveDate>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: Option<String> = Option::deserialize(deserializer)?;
    match s.as_deref() {
        None | Some("") => Ok(None),
        Some(val) => NaiveDate::parse_from_str(val, "%Y-%m-%d")
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(first: &str, last: &str, email: &str) -> SignUpForm {
        SignUpForm {
            first_name: first.to_string(),
            last_name: last.to_string(),
            email: email.to_string(),
        }
    }

    #[test]
    fn sign_up_trims_names_and_folds_the_email() {
        let sign_up =
            SignUp::try_from(form("  Ada ", " Lovelace  ", "  Ada@Example.COM ")).unwrap();
        assert_eq!(sign_up.first_name, "Ada");
        assert_eq!(sign_up.last_name, "Lovelace");
        assert_eq!(sign_up.email.as_str(), "ada@example.com");
    }

    #[test]
    fn sign_up_requires_every_field() {
        let message = |form: SignUpForm| SignUp::try_from(form).unwrap_err().to_string();
        assert_eq!(
            message(form(" ", "Lovelace", "ada@example.com")),
            "First name is required."
        );
        assert_eq!(
            message(form("Ada", "", "ada@example.com")),
            "Last name is required."
        );
        assert_eq!(
            message(form("Ada", "Lovelace", "not-an-email")),
            "Enter a valid email address."
        );
        assert_eq!(
            message(form(
                &"a".repeat(MAX_NAME_LEN + 1),
                "Lovelace",
                "ada@example.com"
            )),
            "First name must be 100 characters or fewer."
        );
    }

    #[test]
    fn name_update_trims_and_requires_both_names() {
        let parse = |first: &str, last: &str| {
            NameUpdate::try_from(NameForm {
                first_name: first.to_string(),
                last_name: last.to_string(),
            })
        };
        let update = parse(" Ada ", " Lovelace ").unwrap();
        assert_eq!(update.first_name, "Ada");
        assert_eq!(update.last_name, "Lovelace");
        assert_eq!(
            parse("Ada", "  ").unwrap_err().to_string(),
            "Last name is required."
        );
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::infra::auth::jwt::UserClaims;
    use crate::infra::pagination::{Paginate, PagingInfo};
    use crate::test_support::insert_user;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn every_signed_in_request_counts_the_user_as_active_today(db: PgPool) {
        let user = insert_user(&db, "active@example.com", Role::Free, "10.0.0.1").await;
        // A sign-in sets last_seen_at, so the audit right after it skips its
        // write. The day must be recorded anyway.
        User::audit_and_find_by_email(
            &db,
            &user.email,
            "10.0.0.1",
            Some(user.id),
            user.session_version,
        )
        .await
        .unwrap();
        let days: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_daily_activity WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(days, 1);
    }

    #[sqlx::test]
    async fn signing_out_everywhere_retires_every_token(db: PgPool) {
        let user = insert_user(&db, "sessions@example.com", Role::Free, "10.0.0.2").await;
        let claims = UserClaims::from(&user);
        assert!(claims.is_current_for(&user));

        User::end_all_sessions(&db, user.id).await.unwrap();
        let user = User::find_by_id(&db, user.id).await.unwrap();
        assert!(!claims.is_current_for(&user));
        assert!(
            UserClaims::from(&user).is_current_for(&user),
            "a new sign-in works"
        );
    }

    #[sqlx::test]
    async fn an_admin_lock_or_email_change_ends_sessions_but_a_role_change_does_not(db: PgPool) {
        let user = insert_user(&db, "edited@example.com", Role::Free, "10.0.0.3").await;
        let edit = |email: &str, role: Role, locked: bool| UserUpdate {
            email: Email::parse(email).unwrap(),
            role,
            locked,
            plan_expiry_date: None,
        };

        let user = User::update(
            &db,
            user.id,
            &edit("edited@example.com", Role::Professional, false),
        )
        .await
        .unwrap();
        assert_eq!(user.session_version, 0, "a role change keeps sessions");
        let user = User::update(
            &db,
            user.id,
            &edit("edited@example.com", Role::Professional, true),
        )
        .await
        .unwrap();
        assert_eq!(user.session_version, 1, "a lock ends them");
        let user = User::update(
            &db,
            user.id,
            &edit("moved@example.com", Role::Professional, true),
        )
        .await
        .unwrap();
        assert_eq!(user.session_version, 2, "so does a new address");
    }

    #[sqlx::test]
    async fn paginates_with_a_filter_and_counts_every_match(db: PgPool) {
        for n in 0..3 {
            insert_user(
                &db,
                &format!("pro{n}@example.com"),
                Role::Professional,
                "10.0.0.4",
            )
            .await;
        }
        insert_user(&db, "free@example.com", Role::Free, "10.0.0.4").await;
        let db = std::sync::Arc::new(db);
        let paging = PagingInfo {
            page: Some(1),
            page_size: Some(2),
        };

        let page = User::paginate_where(
            &db,
            "WHERE role = $1 ORDER BY id",
            vec!["professional"],
            &paging,
        )
        .await
        .unwrap();
        assert_eq!(page.total, 3);
        assert_eq!(
            page.data
                .iter()
                .map(|u| u.email.as_str())
                .collect::<Vec<_>>(),
            ["pro0@example.com", "pro1@example.com"]
        );
        assert!(page.has_next_page);
    }

    #[sqlx::test]
    async fn user_pii_is_encrypted_at_rest_in_postgres(db: PgPool) {
        let user = insert_user(&db, "secret@example.com", Role::Free, "203.0.113.42").await;
        let customer_id: CustomerId = "cus_TestEncrypt123".parse().unwrap();
        User::set_stripe_customer_id(&db, user.id, &customer_id)
            .await
            .unwrap();

        #[derive(FromRow)]
        struct RawUserColumns {
            full_name: String,
            first_name: String,
            last_name: Option<String>,
            email: String,
            email_hash: Option<String>,
            image_url: String,
            last_known_ip: String,
            last_known_ip_hash: Option<String>,
            stripe_customer_id: Option<String>,
            stripe_customer_id_hash: Option<String>,
        }

        let raw: RawUserColumns = sqlx::query_as(
            "SELECT full_name, first_name, last_name, email, email_hash, \
                    image_url, last_known_ip, last_known_ip_hash, \
                    stripe_customer_id, stripe_customer_id_hash \
               FROM users WHERE id = $1",
        )
        .bind(user.id)
        .fetch_one(&db)
        .await
        .unwrap();

        assert!(encryption::is_encrypted(&raw.full_name));
        assert!(encryption::is_encrypted(&raw.first_name));
        assert!(encryption::is_encrypted(raw.last_name.as_deref().unwrap()));
        assert!(encryption::is_encrypted(&raw.email));
        assert!(encryption::is_encrypted(&raw.image_url));
        assert!(encryption::is_encrypted(&raw.last_known_ip));
        assert!(encryption::is_encrypted(
            raw.stripe_customer_id.as_deref().unwrap()
        ));
        assert!(!raw.email.contains("secret@example.com"));
        assert!(!raw.full_name.contains("Test User"));
        assert!(!raw.last_known_ip.contains("203.0.113.42"));
        assert!(!raw.stripe_customer_id.as_deref().unwrap().contains("cus_"));
        assert!(raw.email_hash.is_some());
        assert!(raw.last_known_ip_hash.is_some());
        assert!(raw.stripe_customer_id_hash.is_some());

        let by_email = User::find_by_email(&db, "SECRET@EXAMPLE.COM")
            .await
            .unwrap();
        assert_eq!(by_email.id, user.id);
        assert_eq!(by_email.email, "secret@example.com");
        assert_eq!(by_email.full_name, "Test User");
        assert_eq!(by_email.last_known_ip, "203.0.113.42");
        assert_eq!(
            by_email.stripe_customer_id.as_ref().map(|c| c.as_str()),
            Some("cus_TestEncrypt123")
        );

        let by_stripe = User::find_by_stripe_customer_id(&db, &customer_id)
            .await
            .unwrap();
        assert_eq!(by_stripe.id, user.id);
    }

    #[sqlx::test]
    async fn backfills_legacy_plaintext_rows_on_startup(db: PgPool) {
        let id: PrimaryKey = sqlx::query_scalar(
            r#"
            INSERT INTO users (full_name, first_name, last_name, email, image_url, last_known_ip, stripe_customer_id)
            VALUES ('Ada Lovelace', 'Ada', 'Lovelace', 'ada@example.com', '/assets/avatar.png', '198.51.100.7', 'cus_Legacy123')
            RETURNING id
            "#,
        )
        .fetch_one(&db)
        .await
        .unwrap();

        let count = User::encrypt_unencrypted_rows(&db).await.unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            User::encrypt_unencrypted_rows(&db).await.unwrap(),
            0,
            "second run is a no-op"
        );

        let user = User::find_by_email(&db, "ada@example.com").await.unwrap();
        assert_eq!(user.id, id);
        assert_eq!(user.full_name, "Ada Lovelace");
        assert_eq!(user.first_name, "Ada");
        assert_eq!(user.last_name.as_deref(), Some("Lovelace"));
        assert_eq!(user.image_url, "/assets/avatar.png");
        assert_eq!(user.last_known_ip, "198.51.100.7");
        assert_eq!(
            user.stripe_customer_id.as_ref().map(|c| c.as_str()),
            Some("cus_Legacy123")
        );
    }

    #[sqlx::test]
    async fn rotates_encryption_key_and_blind_indexes_idempotently(db: PgPool) {
        let old_key = b"old-master-key-that-is-at-least-32-bytes-long";
        let new_key = b"new-master-key-that-is-at-least-32-bytes-long";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let rotate_ring = encryption::KeyRing::from_masters(new_key, Some(old_key));
        let new_only = encryption::KeyRing::from_masters(new_key, None);

        let id: PrimaryKey = sqlx::query_scalar(
            r#"
            INSERT INTO users (
                full_name, first_name, last_name, email, email_hash,
                image_url, image_url_hash, last_known_ip, last_known_ip_hash,
                stripe_customer_id, stripe_customer_id_hash
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING id
            "#,
        )
        .bind(old_ring.encrypt("Grace Hopper").unwrap())
        .bind(old_ring.encrypt("Grace").unwrap())
        .bind(old_ring.encrypt("Hopper").unwrap())
        .bind(old_ring.encrypt("grace@example.com").unwrap())
        .bind(old_ring.email_hash("grace@example.com"))
        .bind(old_ring.encrypt("/assets/grace.png").unwrap())
        .bind(old_ring.image_url_hash("/assets/grace.png"))
        .bind(old_ring.encrypt("203.0.113.5").unwrap())
        .bind(old_ring.ip_hash("203.0.113.5"))
        .bind(old_ring.encrypt("cus_Grace123").unwrap())
        .bind(old_ring.stripe_customer_id_hash("cus_Grace123"))
        .fetch_one(&db)
        .await
        .unwrap();

        assert_eq!(
            User::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            User::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            0,
            "second pass under the rotated key is a no-op"
        );

        let (email, email_hash, ip, ip_hash): (String, Option<String>, String, Option<String>) =
            sqlx::query_as(
                "SELECT email, email_hash, last_known_ip, last_known_ip_hash FROM users WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(new_only.decrypt(&email).unwrap(), "grace@example.com");
        assert_eq!(
            email_hash.as_deref(),
            Some(new_only.email_hash("grace@example.com").as_str())
        );
        assert_eq!(new_only.decrypt(&ip).unwrap(), "203.0.113.5");
        assert_eq!(
            ip_hash.as_deref(),
            Some(new_only.ip_hash("203.0.113.5").as_str())
        );
    }

    #[sqlx::test]
    async fn bad_previous_key_rolls_back_without_partial_writes(db: PgPool) {
        let old_key = b"old-master-key-that-is-at-least-32-bytes-long";
        let new_key = b"new-master-key-that-is-at-least-32-bytes-long";
        let wrong_prev = b"wrong-previous-key-at-least-32-bytes-long!!!!";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let bad_rotate = encryption::KeyRing::from_masters(new_key, Some(wrong_prev));

        let plain_id: PrimaryKey = sqlx::query_scalar(
            r#"
            INSERT INTO users (full_name, first_name, email, image_url, role, verified, locked, last_known_ip)
            VALUES ('Plain User', 'Plain', 'plain@example.com', '/assets/plain.png', 'free', true, false, '198.51.100.1')
            RETURNING id
            "#,
        )
        .fetch_one(&db)
        .await
        .unwrap();

        let _old_id: PrimaryKey = sqlx::query_scalar(
            r#"
            INSERT INTO users (full_name, first_name, email, email_hash, image_url, image_url_hash,
                               role, verified, locked, last_known_ip, last_known_ip_hash)
            VALUES ($1, $2, $3, $4, $5, $6, 'free', true, false, $7, $8)
            RETURNING id
            "#,
        )
        .bind(old_ring.encrypt("Old User").unwrap())
        .bind(old_ring.encrypt("Old").unwrap())
        .bind(old_ring.encrypt("old@example.com").unwrap())
        .bind(old_ring.email_hash("old@example.com"))
        .bind(old_ring.encrypt("/assets/old.png").unwrap())
        .bind(old_ring.image_url_hash("/assets/old.png"))
        .bind(old_ring.encrypt("198.51.100.2").unwrap())
        .bind(old_ring.ip_hash("198.51.100.2"))
        .fetch_one(&db)
        .await
        .unwrap();

        assert!(
            User::encrypt_unencrypted_rows_with(&db, &bad_rotate)
                .await
                .is_err()
        );

        let stored_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
            .bind(plain_id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(
            stored_email, "plain@example.com",
            "earlier row must roll back when a later row fails decryption"
        );
    }
}
