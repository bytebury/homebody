//! Images uploaded into a post's body. Each row records an image in Bytebury
//! and the post that uses it (none yet while the post is being written), so
//! the image can be deleted when nothing uses it any more. Access goes through
//! the owning `ReleaseNote`.

use crate::prelude::*;

pub struct ReleaseNoteImage;

impl ReleaseNoteImage {
    /// Records an upload no post uses yet.
    pub async fn create_unclaimed<'e, E>(exec: E, image_id: &str) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "INSERT INTO release_note_images (image_id) VALUES ($1)",
            image_id
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Gives `release_note_id` the images its content references that are unclaimed
    /// or already its own. Another post's image is never taken over.
    pub async fn claim<'e, E>(
        exec: E,
        release_note_id: PrimaryKey,
        image_ids: &[String],
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "UPDATE release_note_images SET release_note_id = $1
             WHERE image_id = ANY($2) AND (release_note_id IS NULL OR release_note_id = $1)",
            release_note_id,
            image_ids,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    /// Forgets `release_note_id`'s images that its content no longer references and
    /// returns their ids, for deleting the images.
    pub async fn release_unused<'e, E>(
        exec: E,
        release_note_id: PrimaryKey,
        image_ids: &[String],
    ) -> Result<Vec<String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let ids = sqlx::query_scalar!(
            "DELETE FROM release_note_images WHERE release_note_id = $1 AND NOT (image_id = ANY($2))
             RETURNING image_id",
            release_note_id,
            image_ids,
        )
        .fetch_all(exec)
        .await?;
        Ok(ids)
    }

    pub async fn ids_for_release_note<'e, E>(
        exec: E,
        release_note_id: PrimaryKey,
    ) -> Result<Vec<String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let ids = sqlx::query_scalar!(
            "SELECT image_id FROM release_note_images WHERE release_note_id = $1 ORDER BY id",
            release_note_id
        )
        .fetch_all(exec)
        .await?;
        Ok(ids)
    }

    /// Forgets uploads no post claimed before `cutoff` and returns their ids.
    pub async fn release_unclaimed<'e, E>(exec: E, cutoff: DateTime<Utc>) -> Result<Vec<String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let ids = sqlx::query_scalar!(
            "DELETE FROM release_note_images WHERE release_note_id IS NULL AND created_at < $1
             RETURNING image_id",
            cutoff
        )
        .fetch_all(exec)
        .await?;
        Ok(ids)
    }
}
