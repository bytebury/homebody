use crate::domain::release_note_image::ReleaseNoteImage;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;

/// How long an upload may wait for its post to be saved.
const UNCLAIMED_FOR: i64 = 24;

pub struct PruneReleaseNoteImagesUseCase {
    db: SharedDatabase,
    images: Images,
}

impl PruneReleaseNoteImagesUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// Deletes body images uploaded over a day ago into a post that was never
    /// saved. Returns how many.
    pub async fn execute(&self) -> Result<usize> {
        let cutoff = Utc::now() - Duration::hours(UNCLAIMED_FOR);
        let ids = ReleaseNoteImage::release_unclaimed(self.db.as_ref(), cutoff).await?;
        for id in &ids {
            self.images.delete_or_log(id).await;
        }
        Ok(ids.len())
    }
}

#[cfg(test)]
mod db_tests {
    use crate::domain::release_note;
    use crate::domain::user::Role;
    use crate::test_support::{FakeBytebury, insert_user};
    use crate::use_cases::release_note::ReleaseNoteUseCases;
    use sqlx::PgPool;
    use std::sync::Arc;

    #[sqlx::test]
    async fn uploads_no_post_claimed_within_a_day_are_deleted(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let blogs = ReleaseNoteUseCases::new(Arc::new(db.clone()), bytebury.images(&db));
        let admin = insert_user(&db, "admin@example.com", Role::Admin, "10.0.0.1").await;
        let bytes = b"image for uploads_no_post_claimed".to_vec();
        let stale = blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        let stale = release_note::referenced_image_ids(&stale).remove(0);
        blogs
            .upload_image
            .execute(bytes.clone(), &admin)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE release_note_images SET created_at = NOW() - INTERVAL '25 hours' WHERE image_id = $1",
        )
        .bind(&stale)
        .execute(&db)
        .await
        .unwrap();

        assert_eq!(blogs.prune_images.execute().await.unwrap(), 1);
        assert_eq!(bytebury.deleted(&bytes), vec![stale]);
        assert_eq!(blogs.prune_images.execute().await.unwrap(), 0);
    }
}
