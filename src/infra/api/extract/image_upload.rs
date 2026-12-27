use crate::infra::images;
use crate::prelude::*;
use axum::extract::multipart::MultipartError;
use axum::extract::{FromRequest, Multipart, Request};
use axum::http::StatusCode;

/// The `image` file of a `multipart/form-data` body (an upload form or the
/// blog editor's "Insert image"). Ansel checks what the bytes are; the route
/// caps their size with `DefaultBodyLimit`.
pub struct ImageUpload(pub Vec<u8>);

impl<S: Send + Sync> FromRequest<S> for ImageUpload {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(|_| unreadable())?;
        while let Some(field) = multipart.next_field().await.map_err(field_error)? {
            if field.name() == Some("image") {
                let bytes = field.bytes().await.map_err(field_error)?;
                if !bytes.is_empty() {
                    return Ok(Self(bytes.to_vec()));
                }
            }
        }
        Err(AppError::BadRequest("Choose an image to upload.".into()))
    }
}

/// Profile photo upload (`image` multipart field), capped at `MAX_IMAGE_BYTES`
/// by the route and compressed under 1 MB by Bytebury Images `prepare`.
pub struct AvatarUpload(pub Vec<u8>);

impl<S: Send + Sync> FromRequest<S> for AvatarUpload {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(|_| unreadable())?;
        while let Some(field) = multipart.next_field().await.map_err(field_error)? {
            if field.name() == Some("image") {
                let bytes = field.bytes().await.map_err(field_error)?;
                if !bytes.is_empty() {
                    return Ok(Self(bytes.to_vec()));
                }
            }
        }
        Err(AppError::BadRequest("Choose an image to upload.".into()))
    }
}

/// The `video` file of a `multipart/form-data` body (the blog editor's
/// "Insert video"). `Images::upload_video` validates its magic bytes; the route
/// caps its size with `DefaultBodyLimit`.
pub struct VideoUpload(pub Vec<u8>);

impl<S: Send + Sync> FromRequest<S> for VideoUpload {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(|_| unreadable())?;
        while let Some(field) = multipart.next_field().await.map_err(video_field_error)? {
            if field.name() == Some("video") {
                let bytes = field.bytes().await.map_err(video_field_error)?;
                if !bytes.is_empty() {
                    return Ok(Self(bytes.to_vec()));
                }
            }
        }
        Err(AppError::BadRequest("Choose a video to upload.".into()))
    }
}

pub fn unreadable() -> AppError {
    AppError::BadRequest(
        "We couldn't read that form. Please check your input and try again.".into(),
    )
}

/// A body over the route's limit reads as the image being too large.
pub fn field_error(error: MultipartError) -> AppError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::BadRequest(images::TOO_LARGE.into())
    } else {
        unreadable()
    }
}

fn avatar_field_error(error: MultipartError) -> AppError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::BadRequest(images::AVATAR_TOO_LARGE.into())
    } else {
        unreadable()
    }
}

fn video_field_error(error: MultipartError) -> AppError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::BadRequest(images::VIDEO_TOO_LARGE.into())
    } else {
        unreadable()
    }
}
