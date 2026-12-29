use crate::infra::encryption;
use crate::prelude::*;

pub const MAX_USER_NOTE_LEN: usize = 2_000;

/// A private note an admin leaves on an account. Only reachable through
/// `Admin`-guarded routes — the user never sees these.
#[derive(Debug, Clone, FromRow)]
pub struct UserNote {
    pub id: PrimaryKey,
    /// `None` once the authoring admin's account has been deleted.
    pub author_name: Option<String>,
    pub author_image_url: Option<String>,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct UserNoteForm {
    pub body: String,
}

impl Validate for UserNoteForm {
    fn validate(&self) -> Result<()> {
        let body = self.body.trim();
        if body.is_empty() {
            return Err(AppError::BadRequest("Note is required.".to_string()));
        }
        if body.chars().count() > MAX_USER_NOTE_LEN {
            return Err(AppError::BadRequest(format!(
                "Note must be {MAX_USER_NOTE_LEN} characters or fewer."
            )));
        }
        Ok(())
    }
}

impl UserNote {
    pub async fn find_by_user_id<'e, E>(exec: E, user_id: PrimaryKey) -> Result<Vec<UserNote>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let mut notes = sqlx::query_as!(
            UserNote,
            r#"
            SELECT n.id,
                   a.full_name AS "author_name?",
                   a.image_url AS "author_image_url?",
                   n.body,
                   n.created_at
            FROM user_notes n
            LEFT JOIN users a ON a.id = n.author_id
            WHERE n.user_id = $1
            ORDER BY n.created_at DESC, n.id DESC
            "#,
            user_id
        )
        .fetch_all(exec)
        .await?;
        for note in &mut notes {
            note.author_name = encryption::decrypt_opt(note.author_name.as_deref())?;
            note.author_image_url = encryption::decrypt_opt(note.author_image_url.as_deref())?
                .map(crate::domain::avatar::normalize_legacy_url);
            note.body = encryption::decrypt(&note.body)?;
        }
        Ok(notes)
    }

    pub async fn create<'e, E>(
        exec: E,
        user_id: PrimaryKey,
        author_id: PrimaryKey,
        form: &UserNoteForm,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted_body = encryption::encrypt(form.body.trim())?;
        sqlx::query!(
            "INSERT INTO user_notes (user_id, author_id, body) VALUES ($1, $2, $3)",
            user_id,
            author_id,
            encrypted_body
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Encrypts any legacy plaintext rows in `user_notes` and, when
    /// `ENCRYPTION_KEY_PREVIOUS` is set, re-encrypts them under
    /// `ENCRYPTION_KEY`. Idempotent across restarts.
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
            SELECT id, body
              FROM user_notes
             WHERE $1
                OR body NOT LIKE 'enc:v1:%'
             ORDER BY id
               FOR UPDATE
            "#,
            rotating,
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut updated = 0;
        for row in rows {
            let (plain, current) = ring.decrypt_with_status(&row.body)?;
            if current {
                continue;
            }
            let encrypted = ring.encrypt(&plain)?;
            sqlx::query!(
                "UPDATE user_notes SET body = $1 WHERE id = $2",
                encrypted,
                row.id,
            )
            .execute(&mut *tx)
            .await?;
            updated += 1;
        }

        tx.commit().await?;
        if updated > 0 {
            info!(updated, "encrypted/rotated rows in user_notes table");
        }
        Ok(updated)
    }

    /// Scoped to `user_id` so a note id from the URL can only remove a note
    /// that actually belongs to the account whose page it was posted from.
    pub async fn destroy<'e, E>(exec: E, user_id: PrimaryKey, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let result = sqlx::query!(
            "DELETE FROM user_notes WHERE id = $1 AND user_id = $2",
            id,
            user_id
        )
        .execute(exec)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound("That note no longer exists.".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(body: &str) -> UserNoteForm {
        UserNoteForm {
            body: body.to_string(),
        }
    }

    #[test]
    fn requires_a_non_blank_body_within_the_limit() {
        assert!(form("Refunded on 9/3").validate().is_ok());
        assert!(form("   ").validate().is_err());
        assert!(form(&"a".repeat(MAX_USER_NOTE_LEN + 1)).validate().is_err());
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::domain::user::{AuthProvider, CreateUser, Role, User};
    use sqlx::PgPool;

    #[sqlx::test]
    async fn user_notes_are_encrypted_at_rest_and_rotated(db: PgPool) {
        let user = User::create(
            &db,
            &CreateUser {
                full_name: "Note Target".into(),
                first_name: "Note".into(),
                last_name: Some("Target".into()),
                email: "note-target@example.com".into(),
                image_url: "/assets/images/avatars/pixel-hoodie.svg".into(),
                last_known_ip: "127.0.0.1".into(),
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
        .unwrap();

        UserNote::create(
            &db,
            user.id,
            user.id,
            &UserNoteForm {
                body: "Refunded $29 on 9/3".into(),
            },
        )
        .await
        .unwrap();

        let raw_body: String = sqlx::query_scalar("SELECT body FROM user_notes WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert!(encryption::is_encrypted(&raw_body));
        assert!(!raw_body.contains("Refunded"));

        let notes = UserNote::find_by_user_id(&db, user.id).await.unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].body, "Refunded $29 on 9/3");

        sqlx::query("UPDATE user_notes SET body = $1 WHERE user_id = $2")
            .bind("Legacy plaintext note")
            .bind(user.id)
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(UserNote::encrypt_unencrypted_rows(&db).await.unwrap(), 1);
        assert_eq!(UserNote::encrypt_unencrypted_rows(&db).await.unwrap(), 0);

        let old_key = b"old-note-encryption-key-at-least-32-bytes!";
        let new_key = b"new-note-encryption-key-at-least-32-bytes!";
        let old_ring = encryption::KeyRing::from_masters(old_key, None);
        let rotate_ring = encryption::KeyRing::from_masters(new_key, Some(old_key));
        let new_only = encryption::KeyRing::from_masters(new_key, None);

        sqlx::query("UPDATE user_notes SET body = $1 WHERE user_id = $2")
            .bind(old_ring.encrypt("Rotated note").unwrap())
            .bind(user.id)
            .execute(&db)
            .await
            .unwrap();

        assert_eq!(
            UserNote::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            UserNote::encrypt_unencrypted_rows_with(&db, &rotate_ring)
                .await
                .unwrap(),
            0
        );

        let rotated: String = sqlx::query_scalar("SELECT body FROM user_notes WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(new_only.decrypt(&rotated).unwrap(), "Rotated note");
    }
}
