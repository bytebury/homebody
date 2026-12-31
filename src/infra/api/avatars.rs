use crate::infra::images::ImageSize;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::routing::get;

/// Uploaded profile photos (`avatar::uploaded_url`). Public like any avatar:
/// they show next to the user's name.
pub fn routes() -> Router<SharedState> {
    Router::new().route("/avatars/{id}", get(avatar))
}

/// Shown at 64px at most, so a 128px square stays sharp on a 2x screen.
const SIZE: ImageSize = ImageSize {
    w: Some(128),
    h: Some(128),
};

async fn avatar(
    State(state): State<SharedState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse> {
    let is_release_media: bool = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM release_note_images WHERE image_id = $1
        ) AS "exists!"
        "#,
        id
    )
    .fetch_one(state.db.as_ref())
    .await
    .unwrap_or(false);
    if is_release_media {
        return Err(AppError::NotFound("Avatar not found.".to_string()));
    }
    let image = state.images.download(&id, SIZE).await?;
    Ok(super::image_response(image))
}
