use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::use_cases::release_note::delete_release_note_use_case::DeleteReleaseNoteUseCase;
use crate::use_cases::release_note::prune_release_note_images_use_case::PruneReleaseNoteImagesUseCase;
use crate::use_cases::release_note::save_release_note_use_case::SaveReleaseNoteUseCase;
use crate::use_cases::release_note::upload_release_note_image_use_case::UploadReleaseNoteImageUseCase;

pub mod delete_release_note_use_case;
pub mod prune_release_note_images_use_case;
pub mod save_release_note_use_case;
pub mod upload_release_note_image_use_case;

pub struct ReleaseNoteUseCases {
    pub save: SaveReleaseNoteUseCase,
    pub delete: DeleteReleaseNoteUseCase,
    pub upload_image: UploadReleaseNoteImageUseCase,
    pub prune_images: PruneReleaseNoteImagesUseCase,
}

impl ReleaseNoteUseCases {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self {
            save: SaveReleaseNoteUseCase::new(db.clone(), images.clone()),
            delete: DeleteReleaseNoteUseCase::new(db.clone(), images.clone()),
            upload_image: UploadReleaseNoteImageUseCase::new(db.clone(), images.clone()),
            prune_images: PruneReleaseNoteImagesUseCase::new(db, images),
        }
    }
}
