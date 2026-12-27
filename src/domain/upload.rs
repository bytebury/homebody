//! Records each image the app has stored in Bytebury Uploader (`uploads`
//! table), so `infra::images::Images` knows its stored format and dimensions
//! without issuing unnecessary resize requests.

use crate::prelude::*;

pub struct Upload;

impl Upload {
    pub async fn create<'e, E>(
        exec: E,
        image_id: &str,
        format: &str,
        width: u32,
        height: u32,
        bytes: usize,
        uploaded_by: PrimaryKey,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!(
            "INSERT INTO uploads (image_id, format, width, height, bytes, uploaded_by)
             VALUES ($1, $2, $3, $4, $5, $6)",
            image_id,
            format,
            width as i32,
            height as i32,
            bytes as i64,
            uploaded_by,
        )
        .execute(exec)
        .await?;
        Ok(())
    }

    pub async fn destroy<'e, E>(exec: E, image_id: &str) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query!("DELETE FROM uploads WHERE image_id = $1", image_id)
            .execute(exec)
            .await?;
        Ok(())
    }
}

/// What serving an upload needs to know about its stored file.
#[derive(FromRow)]
pub struct StoredImage {
    pub format: String,
    pub width: i32,
    pub height: i32,
}

impl StoredImage {
    pub async fn find<'e, E>(exec: E, image_id: &str) -> Result<Self>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let image = sqlx::query_as::<_, StoredImage>(
            "SELECT format, width, height FROM uploads WHERE image_id = $1",
        )
        .bind(image_id)
        .fetch_one(exec)
        .await?;
        Ok(image)
    }
}
