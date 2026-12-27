use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::use_cases::blog::delete_blog_use_case::DeleteBlogUseCase;
use crate::use_cases::blog::prune_blog_images_use_case::PruneBlogImagesUseCase;
use crate::use_cases::blog::save_blog_use_case::SaveBlogUseCase;
use crate::use_cases::blog::upload_blog_image_use_case::UploadBlogImageUseCase;

pub mod delete_blog_use_case;
pub mod prune_blog_images_use_case;
pub mod save_blog_use_case;
pub mod upload_blog_image_use_case;

pub struct BlogUseCases {
    pub save: SaveBlogUseCase,
    pub delete: DeleteBlogUseCase,
    pub upload_image: UploadBlogImageUseCase,
    pub prune_images: PruneBlogImagesUseCase,
}

impl BlogUseCases {
    pub fn new(db: SharedDatabase, images: Images) -> Self {
        Self {
            save: SaveBlogUseCase::new(db.clone(), images.clone()),
            delete: DeleteBlogUseCase::new(db.clone(), images.clone()),
            upload_image: UploadBlogImageUseCase::new(db.clone(), images.clone()),
            prune_images: PruneBlogImagesUseCase::new(db, images),
        }
    }
}
