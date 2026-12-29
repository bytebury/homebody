use crate::domain::release_note;
use crate::domain::release_note_image::ReleaseNoteImage;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;

pub struct UploadReleaseNoteImageUseCase {
    db: SharedDatabase,
    images: Images,
}

impl UploadReleaseNoteImageUseCase {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self { db, images }
    }

    /// Stores an image for a post's body and returns the path it is served
    /// from. It belongs to no post until one that links to it is saved.
    pub async fn execute(&self, bytes: Vec<u8>, uploader: &User) -> Result<String> {
        let id = self.images.upload(bytes, uploader.id).await?;
        if let Err(error) = ReleaseNoteImage::create_unclaimed(self.db.as_ref(), &id).await {
            self.images.delete_or_log(&id).await;
            return Err(error);
        }
        Ok(release_note::image_path(&id))
    }

    /// Stores a video for a post's body and returns the path it is served
    /// from. Claimed and pruned alongside body images.
    pub async fn execute_video(&self, bytes: Vec<u8>, uploader: &User) -> Result<String> {
        let id = self.images.upload_video(bytes, uploader.id).await?;
        if let Err(error) = ReleaseNoteImage::create_unclaimed(self.db.as_ref(), &id).await {
            self.images.delete_or_log(&id).await;
            return Err(error);
        }
        Ok(release_note::video_path(&id))
    }
}
