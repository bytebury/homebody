use crate::domain::release_note::ReleaseNote;
use crate::domain::release_note_image::ReleaseNoteImage;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::infra::webhooks;
use crate::prelude::*;

pub struct DeleteReleaseNoteUseCase {
    db: SharedDatabase,
    images: Images,
}

impl DeleteReleaseNoteUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// Deletes the post, then its uploaded cover and body images. The row
    /// goes first inside a transaction locking the post `FOR UPDATE` so a
    /// concurrent edit can't leak a newly uploaded image and duplicate deletes
    /// never emit duplicate webhooks.
    pub async fn execute(&self, blog: &ReleaseNote) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let locked_cover: Option<Option<String>> =
            sqlx::query_scalar("SELECT image_id FROM release_notes WHERE id = $1 FOR UPDATE")
                .bind(blog.id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(current_cover) = locked_cover else {
            return Ok(());
        };
        let mut ids = ReleaseNoteImage::ids_for_release_note(&mut *tx, blog.id).await?;
        ids.extend(current_cover);
        ReleaseNote::destroy(&mut *tx, blog.id).await?;
        tx.commit().await?;
        crate::infra::api::releases::invalidate_releases_feed_cache();

        webhooks::release_note_deleted(blog);
        for id in &ids {
            self.images.delete_or_log(id).await;
        }
        Ok(())
    }
}
