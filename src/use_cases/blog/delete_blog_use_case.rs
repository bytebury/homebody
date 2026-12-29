use crate::domain::blog::Blog;
use crate::domain::blog_image::BlogImage;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::infra::webhooks;
use crate::prelude::*;

pub struct DeleteBlogUseCase {
    db: SharedDatabase,
    images: Images,
}

impl DeleteBlogUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// Deletes the post, then its uploaded cover and body images. The row
    /// goes first inside a transaction locking the post `FOR UPDATE` so a
    /// concurrent edit can't leak a newly uploaded image and duplicate deletes
    /// never emit duplicate webhooks.
    pub async fn execute(&self, blog: &Blog) -> Result<()> {
        let mut tx = self.db.begin().await?;
        let locked_cover: Option<Option<String>> =
            sqlx::query_scalar("SELECT image_id FROM release_notes WHERE id = $1 FOR UPDATE")
                .bind(blog.id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(current_cover) = locked_cover else {
            return Ok(());
        };
        let mut ids = BlogImage::ids_for_blog(&mut *tx, blog.id).await?;
        ids.extend(current_cover);
        Blog::destroy(&mut *tx, blog.id).await?;
        tx.commit().await?;
        crate::infra::api::releases::invalidate_releases_feed_cache();

        webhooks::blog_deleted(blog);
        for id in &ids {
            self.images.delete_or_log(id).await;
        }
        Ok(())
    }
}
