//! Uploaded images live in Bytebury: Uploader stores the file, privately,
//! and Images reads, resizes and converts it — powered by the `bibby` SDK.
//!
//! An upload is checked by Bytebury from its bytes (no SVG, no HTML, nothing
//! that isn't an image), re-encoded without its metadata (such as GPS
//! location), and shrunk to `MAX_WIDTH` before it is stored. Photos are kept
//! as JPEG and images with transparency as WebP (Bytebury's WebP is
//! lossless, which suits drawings, not photos).
//!
//! Every image goes in and out through here, so this is also what keeps the
//! `uploads` table (`/admin/uploads`) in step with Bytebury, for every
//! feature. That table is also where an image's format and size are read
//! from, so a size the stored file already is never costs a resize.

use crate::domain::upload::{StoredImage, Upload};
use crate::infra::bytebury::{self, Bibby};
use crate::infra::db::SharedDatabase;
use crate::prelude::*;
use bibby::images::{Fit, ImageFormat, ImageSource, Operation, PrepareRequest, TransformRequest};
use bibby::uploader::UploadOptions;

/// The largest image accepted, in bytes.
pub const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;

pub const TOO_LARGE: &str = "That image is too large. The limit is 5 MB.";

/// The largest profile photo accepted, in bytes.
pub const MAX_AVATAR_BYTES: usize = 1024 * 1024;

pub const AVATAR_TOO_LARGE: &str = "That image is too large. The limit is 1 MB.";

pub const NOT_AN_IMAGE: &str = "Upload a PNG, JPEG, GIF or WebP image.";

/// The largest video accepted, in bytes.
pub const MAX_VIDEO_BYTES: usize = 50 * 1024 * 1024;

pub const VIDEO_TOO_LARGE: &str = "That video is too large. The limit is 50 MB.";

pub const NOT_A_VIDEO: &str = "Upload an MP4, WebM, or MOV video.";

/// An image's bytes never change under its id, so browsers keep it a year.
pub const CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// The widest an image is stored and served. Wider than the page at any
/// zoom a reader uses, and far smaller than a phone photo.
const MAX_WIDTH: u32 = 1600;

/// The widths and heights `/blogs/images/{id}?w=…&h=…` may ask for. Every
/// resize is a paid Bytebury request made with the app's key, so a fixed
/// list keeps anyone from asking for every size from 1 to 1600.
pub const SIZES: [u32; 14] = [
    16, 24, 32, 48, 64, 96, 128, 256, 400, 512, 600, 800, 1200, 1600,
];

/// The file for an image shown `width` wide on a sharp (2x) screen: the
/// smallest of `SIZES` at least twice as wide, or `None` past 800px, where
/// the widest file already covers the column.
pub fn double_size(width: u32) -> Option<u32> {
    SIZES.into_iter().find(|&size| size >= width * 2)
}

/// Whether `id` could name an uploaded image: Uploader's file ids are
/// positive integers. Anything else is never sent on to Bytebury.
pub fn is_image_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 18 && id.bytes().all(|b| b.is_ascii_digit()) && id != "0"
}

/// The size asked for in the query string: a width, a height, both (the
/// image is cropped to fill exactly that box), or neither (`MAX_WIDTH`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ImageSize {
    pub w: Option<u32>,
    pub h: Option<u32>,
}

impl ImageSize {
    fn checked(self) -> Result<Self> {
        let allowed = |side: Option<u32>| side.is_none_or(|px| SIZES.contains(&px));
        if allowed(self.w) && allowed(self.h) {
            return Ok(self);
        }
        let sizes: Vec<String> = SIZES.iter().map(u32::to_string).collect();
        Err(AppError::BadRequest(format!(
            "Images come in these sizes: {}.",
            sizes.join(", ")
        )))
    }

    /// The resize that turns a stored `width` × `height` image into this
    /// size, or `None` when the stored file already is it. A lone side keeps
    /// the aspect ratio and never enlarges the image.
    fn resize(self, width: u32, height: u32) -> Option<Operation> {
        let (w, h, fit) = match (self.w, self.h) {
            (Some(w), Some(h)) => (Some(w), Some(h), Fit::Cover),
            (Some(w), None) if w < width => (Some(w), None, Fit::Contain),
            (None, Some(h)) if h < height => (None, Some(h), Fit::Contain),
            _ => return None,
        };
        Some(Operation::Resize {
            width: w,
            height: h,
            fit: Some(fit),
        })
    }
}

/// An image as the browser gets it.
pub struct ServedImage {
    pub bytes: Vec<u8>,
    pub content_type: String,
}

/// Bytebury Images + Uploader backed by the `bibby` SDK, plus the database
/// pool for tracking `uploads` rows.
#[derive(Clone)]
pub struct Images {
    db: SharedDatabase,
    bytebury: Bibby,
}

impl Images {
    pub fn new(db: SharedDatabase, bytebury: Bibby) -> Self {
        Self { db, bytebury }
    }

    /// Checks an image, stores it as described at the top of this file,
    /// records it in `uploads`, and returns its id. If it can't be recorded
    /// it is deleted again, so Bytebury never holds an image the uploads page
    /// can't show.
    pub async fn upload(&self, bytes: Vec<u8>, uploaded_by: PrimaryKey) -> Result<String> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(AppError::BadRequest(TOO_LARGE.into()));
        }
        let source = ImageSource::from_bytes(&bytes);
        let info = self
            .bytebury
            .images()
            .info(source.clone())
            .await
            .map_err(refused_upload)?;
        let format = if info.has_alpha {
            ImageFormat::Webp
        } else {
            ImageFormat::Jpeg
        };
        let shrink = ImageSize {
            w: Some(MAX_WIDTH),
            h: None,
        }
        .resize(info.width, info.height);

        let mut request = TransformRequest::new(source).format(format);
        if let Some(op) = shrink {
            request = request.operations(vec![op]);
        }
        let image = self
            .bytebury
            .images()
            .transform(&request)
            .await
            .map_err(refused_upload)?;
        let encoded_bytes = image.decode_bytes()?;

        let size = encoded_bytes.len();
        let format_name = format_str(format);
        let name = format!("image.{format_name}");
        let options = UploadOptions::new(&name)
            .content_type("application/octet-stream")
            .public(false);
        let id = self
            .bytebury
            .uploader()
            .upload(encoded_bytes, &options)
            .await?
            .file
            .id
            .to_string();

        let recorded = Upload::create(
            self.db.as_ref(),
            &id,
            format_name,
            image.width,
            image.height,
            size,
            uploaded_by,
        )
        .await;
        if let Err(error) = recorded {
            self.delete_or_log(&id).await;
            return Err(error);
        }
        Ok(id)
    }

    /// Accepts an avatar photo up to `MAX_IMAGE_BYTES` (5 MB), uses Bytebury
    /// Images' built-in `prepare` endpoint to downscale (max 512px) and compress
    /// it under `MAX_AVATAR_BYTES` (1 MB), stores it privately in Bytebury
    /// Uploader, records it in `uploads`, and returns its file id.
    pub async fn upload_avatar(&self, bytes: Vec<u8>, uploaded_by: PrimaryKey) -> Result<String> {
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err(AppError::BadRequest(TOO_LARGE.into()));
        }
        let source = ImageSource::from_bytes(&bytes);
        let info = self
            .bytebury
            .images()
            .info(source.clone())
            .await
            .map_err(refused_upload)?;
        let format = if info.has_alpha {
            ImageFormat::Webp
        } else {
            ImageFormat::Jpeg
        };

        let mut request = PrepareRequest::new(source);
        request.max_side = Some(512);
        request.format = Some(format);
        request.max_bytes = Some(MAX_AVATAR_BYTES);

        let image = self
            .bytebury
            .images()
            .prepare(&request)
            .await
            .map_err(refused_upload)?;
        let encoded_bytes = image.decode_bytes()?;

        let size = encoded_bytes.len();
        let format_name = format_str(format);
        let name = format!("avatar.{format_name}");
        let options = UploadOptions::new(&name)
            .content_type("application/octet-stream")
            .public(false);
        let id = self
            .bytebury
            .uploader()
            .upload(encoded_bytes, &options)
            .await?
            .file
            .id
            .to_string();

        let recorded = Upload::create(
            self.db.as_ref(),
            &id,
            format_name,
            image.width,
            image.height,
            size,
            uploaded_by,
        )
        .await;
        if let Err(error) = recorded {
            self.delete_or_log(&id).await;
            return Err(error);
        }
        Ok(id)
    }

    /// Validates a video from its magic bytes (MP4, WebM, or MOV), stores it
    /// privately in Bytebury Uploader, records it in `uploads`, and returns its
    /// file id.
    pub async fn upload_video(&self, bytes: Vec<u8>, uploaded_by: PrimaryKey) -> Result<String> {
        if bytes.len() > MAX_VIDEO_BYTES {
            return Err(AppError::BadRequest(VIDEO_TOO_LARGE.into()));
        }
        let (ext, mime) =
            detect_video_format(&bytes).ok_or_else(|| AppError::BadRequest(NOT_A_VIDEO.into()))?;

        let size = bytes.len();
        let name = format!("video.{ext}");
        let options = UploadOptions::new(&name).content_type(mime).public(false);
        let id = self
            .bytebury
            .uploader()
            .upload(bytes, &options)
            .await?
            .file
            .id
            .to_string();

        let recorded = Upload::create(self.db.as_ref(), &id, ext, 0, 0, size, uploaded_by).await;
        if let Err(error) = recorded {
            self.delete_or_log(&id).await;
            return Err(error);
        }
        Ok(id)
    }

    /// Returns a short-lived signed Bytebury Uploader URL for a recorded video
    /// upload, so `<video>` tags stream and seek directly with HTTP Range support.
    pub async fn video_link(&self, id: &str) -> Result<String> {
        let file = parse_id(id)?;
        let upload = StoredImage::find(self.db.as_ref(), id)
            .await
            .map_err(|_| no_such_image())?;
        if !matches!(upload.format.as_str(), "mp4" | "webm" | "mov") {
            return Err(no_such_image());
        }
        let linked = self
            .bytebury
            .uploader()
            .get(file, None)
            .await
            .map_err(missing)?;
        Ok(linked.url)
    }

    /// Deletes an image and its `uploads` row. The row stays while Bytebury
    /// still holds the image, and goes when it says it's already gone.
    pub async fn delete(&self, id: &str) -> Result<()> {
        let file = parse_id(id)?;
        match self.bytebury.uploader().delete(file).await {
            Ok(_) => {}
            Err(error) if error.is_not_found() => {}
            Err(error) => return Err(error.into()),
        }
        Upload::destroy(self.db.as_ref(), id).await
    }

    /// `delete`, logging a failure instead of returning it: for cleanup
    /// after the database change that matters has already happened, where
    /// an orphaned image is better than an error page.
    pub async fn delete_or_log(&self, id: &str) {
        if let Err(error) = self.delete(id).await {
            error!(%error, id, "could not delete an image");
        }
    }

    /// The image as served to readers: `size`, or the stored file (at most
    /// `MAX_WIDTH` wide). Only an image in `uploads` is ever asked for.
    pub async fn download(&self, id: &str, size: ImageSize) -> Result<ServedImage> {
        let size = size.checked()?;
        let file = parse_id(id)?;
        let upload = StoredImage::find(self.db.as_ref(), id)
            .await
            .map_err(|_| no_such_image())?;
        if matches!(upload.format.as_str(), "mp4" | "webm" | "mov") {
            return Err(no_such_image());
        }
        let format = parse_format(&upload.format).ok_or_else(|| {
            AppError::Internal(format!("unknown stored format {}", upload.format))
        })?;
        let linked = self
            .bytebury
            .uploader()
            .get(file, None)
            .await
            .map_err(missing)?;

        match size.resize(upload.width as u32, upload.height as u32) {
            None => Ok(ServedImage {
                bytes: bytebury::download_signed_url(&linked.url).await?,
                content_type: format!("image/{}", format_str(format)),
            }),
            Some(resize) => {
                let request = TransformRequest::new(ImageSource::from_url(linked.url))
                    .operations(vec![resize])
                    .format(format);
                let image = self.bytebury.images().transform(&request).await?;
                Ok(ServedImage {
                    bytes: image.decode_bytes()?,
                    content_type: image.mime_type,
                })
            }
        }
    }
}

fn detect_video_format(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    // WebM / Matroska EBML header
    if bytes.len() >= 4 && bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some(("webm", "video/webm"));
    }
    // ISO Base Media File Format (MP4 / QuickTime MOV): size (4 bytes) + "ftyp" + brand (4 bytes)
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        if &bytes[8..12] == b"qt  " {
            return Some(("mov", "video/quicktime"));
        }
        return Some(("mp4", "video/mp4"));
    }
    None
}

fn format_str(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Png => "png",
        ImageFormat::Jpeg => "jpeg",
        ImageFormat::Webp => "webp",
        ImageFormat::Gif => "gif",
        ImageFormat::Bmp => "bmp",
        ImageFormat::Tiff => "tiff",
        ImageFormat::Svg => "svg",
    }
}

fn parse_format(name: &str) -> Option<ImageFormat> {
    match name {
        "png" => Some(ImageFormat::Png),
        "jpeg" | "jpg" => Some(ImageFormat::Jpeg),
        "webp" => Some(ImageFormat::Webp),
        "gif" => Some(ImageFormat::Gif),
        "bmp" => Some(ImageFormat::Bmp),
        "tiff" => Some(ImageFormat::Tiff),
        _ => None,
    }
}

fn parse_id(id: &str) -> Result<i64> {
    is_image_id(id)
        .then(|| id.parse().ok())
        .flatten()
        .ok_or_else(no_such_image)
}

fn no_such_image() -> AppError {
    AppError::NotFound("No such image.".into())
}

fn missing(error: bibby::Error) -> AppError {
    if error.is_not_found() {
        no_such_image()
    } else {
        error.into()
    }
}

/// Bytebury reads every upload itself, so its refusals are the user's to
/// fix; anything else is ours.
fn refused_upload(error: bibby::Error) -> AppError {
    if error.is_payload_too_large() {
        AppError::BadRequest(TOO_LARGE.into())
    } else if error.is_bad_request() {
        AppError::BadRequest(NOT_AN_IMAGE.into())
    } else {
        error.into()
    }
}

#[cfg(test)]
impl Images {
    /// Talking to `test_support::FakeBytebury` at `base_url`.
    pub fn for_tests(db: SharedDatabase, base_url: String) -> Self {
        let bytebury = Bibby::builder()
            .api_token("bb_test")
            .base_url(base_url)
            .build()
            .expect("test Bibby client");
        Self { db, bytebury }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::user::Role;
    use crate::test_support::{FakeBytebury, insert_user};
    use sqlx::PgPool;

    fn size(w: Option<u32>, h: Option<u32>) -> ImageSize {
        ImageSize { w, h }
    }

    #[test]
    fn detects_mp4_mov_and_webm_and_rejects_other_bytes() {
        assert_eq!(
            detect_video_format(b"\x00\x00\x00\x20ftypisom\x00\x00"),
            Some(("mp4", "video/mp4"))
        );
        assert_eq!(
            detect_video_format(b"\x00\x00\x00\x14ftypqt  \x00\x00"),
            Some(("mov", "video/quicktime"))
        );
        assert_eq!(
            detect_video_format(&[0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42]),
            Some(("webm", "video/webm"))
        );
        assert_eq!(detect_video_format(b"<html>not a video</html>"), None);
        assert_eq!(detect_video_format(b""), None);
    }

    #[test]
    fn image_ids_are_uploader_file_ids() {
        assert!(is_image_id("1"));
        assert!(is_image_id("4821"));
        for id in ["", "0", "-1", "12a", "../1", "01JD8Z6Q4M3V9K2T7XW5R8N0PB"] {
            assert!(!is_image_id(id), "{id}");
        }
    }

    #[test]
    fn only_a_size_the_stored_file_isnt_costs_a_resize() {
        let resize = |w, h| size(w, h).resize(1600, 800);
        let op = |width, height, fit| {
            Some(Operation::Resize {
                width,
                height,
                fit: Some(fit),
            })
        };
        assert_eq!(resize(None, None), None);
        assert_eq!(resize(Some(1600), None), None);
        assert_eq!(resize(None, Some(800)), None);
        assert_eq!(resize(Some(24), None), op(Some(24), None, Fit::Contain));
        assert_eq!(resize(None, Some(48)), op(None, Some(48), Fit::Contain));
        assert_eq!(
            resize(Some(24), Some(24)),
            op(Some(24), Some(24), Fit::Cover)
        );
    }

    async fn uploads(db: &PgPool) -> Vec<(String, String, i32, i32)> {
        sqlx::query_as("SELECT image_id, format, width, height FROM uploads ORDER BY id")
            .fetch_all(db)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn every_upload_is_shrunk_and_recorded_until_it_is_deleted(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let images = bytebury.images(&db);
        let user = insert_user(&db, "a@example.com", Role::Admin, "10.0.0.1").await;
        let bytes = b"image for every_upload_is_recorded".to_vec();

        // The fake's images are 2000 × 1000 with no transparency.
        let id = images.upload(bytes.clone(), user.id).await.unwrap();
        assert_eq!(
            uploads(&db).await,
            vec![(id.clone(), "jpeg".to_string(), 1600, 800)]
        );

        images.delete_or_log(&id).await;
        assert!(uploads(&db).await.is_empty());
        assert_eq!(bytebury.deleted(&bytes), vec![id]);
    }

    #[sqlx::test]
    async fn what_isnt_an_image_is_refused_before_it_is_stored(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let user = insert_user(&db, "a@example.com", Role::Admin, "10.0.0.1").await;
        let bytes = b"not an image, but HTML".to_vec();
        let refused = bytebury.images(&db).upload(bytes.clone(), user.id).await;
        assert!(matches!(refused, Err(AppError::BadRequest(m)) if m == NOT_AN_IMAGE));
        assert!(bytebury.requests_for(&bytes).is_empty());
        assert!(uploads(&db).await.is_empty());
    }

    #[sqlx::test]
    async fn an_upload_that_cant_be_recorded_is_deleted_again(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let bytes = b"image for cant_be_recorded".to_vec();
        // No such user, so the `uploads` row breaks its foreign key.
        assert!(
            bytebury
                .images(&db)
                .upload(bytes.clone(), 9999)
                .await
                .is_err()
        );
        let requests = bytebury.requests_for(&bytes);
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1], ("DELETE".to_string(), requests[0].1.clone()));
        assert!(uploads(&db).await.is_empty());
    }

    #[sqlx::test]
    async fn images_are_served_at_the_size_asked_for(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let images = bytebury.images(&db);
        let user = insert_user(&db, "a@example.com", Role::Admin, "10.0.0.1").await;
        let bytes = b"image for images_are_served_at_the_size".to_vec();
        let id = images.upload(bytes.clone(), user.id).await.unwrap();

        let image = images.download(&id, size(None, None)).await.unwrap();
        assert_eq!(
            (image.bytes, image.content_type.as_str()),
            (bytes.clone(), "image/jpeg")
        );
        for (w, h) in [
            (Some(24), None),
            (None, Some(48)),
            (Some(24), Some(24)),
            // Not wider than the stored file: served as it is.
            (Some(1600), None),
        ] {
            images.download(&id, size(w, h)).await.unwrap();
        }

        let gets: Vec<String> = bytebury
            .requests_for(&bytes)
            .into_iter()
            .filter(|(method, _)| method == "GET")
            .map(|(_, target)| target)
            .collect();
        assert_eq!(
            gets,
            vec![
                id.clone(),
                format!("{id}?w=24"),
                format!("{id}?h=48"),
                format!("{id}?w=24&h=24&fit=cover"),
                id.clone(),
            ]
        );
    }

    #[sqlx::test]
    async fn sizes_off_the_list_never_reach_bytebury(db: PgPool) {
        let bytebury = FakeBytebury::get();
        let images = bytebury.images(&db);
        let user = insert_user(&db, "a@example.com", Role::Admin, "10.0.0.1").await;
        let bytes = b"image for sizes_off_the_list".to_vec();
        let id = images.upload(bytes.clone(), user.id).await.unwrap();
        for (w, h) in [(Some(25), None), (None, Some(0)), (Some(24), Some(4999))] {
            assert!(matches!(
                images.download(&id, size(w, h)).await,
                Err(AppError::BadRequest(_))
            ));
        }
        assert_eq!(bytebury.requests_for(&bytes).len(), 1);
    }

    #[sqlx::test]
    async fn only_recorded_uploads_are_asked_for(db: PgPool) {
        let images = FakeBytebury::get().images(&db);
        for name in [
            "not-an-image.svg",
            "../secret",
            "01jd8z6q4m3v9k2t7xw5r8n0pb",
            // An id, but not one of this app's uploads.
            "424242",
        ] {
            assert!(matches!(
                images.download(name, ImageSize::default()).await,
                Err(AppError::NotFound(_))
            ));
        }
    }
}
