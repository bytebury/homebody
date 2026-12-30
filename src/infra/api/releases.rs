use crate::domain::release_note::{ReleaseNote, ReleaseNoteForm, ReleaseNoteSubmission};
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::image_upload::{ImageUpload, VideoUpload, field_error, unreadable};
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::github_releases;
use crate::infra::images::{ImageSize, MAX_IMAGE_BYTES, MAX_VIDEO_BYTES};
use crate::infra::origin;
use crate::infra::pagination::{Paginate, Paginated, PagingInfo};
use crate::infra::releases_sync::{self, ReleasesFeedBody, SyncedReleaseEntry};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::HeaderMap;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE};
use axum::response::{IntoResponse, Redirect};
use axum::routing::{delete, get, patch, post, put};
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

static RELEASES_FEED_CACHE: LazyLock<RwLock<Option<(Instant, String, Bytes)>>> =
    LazyLock::new(|| RwLock::new(None));
const RELEASES_FEED_TTL: Duration = Duration::from_secs(60);
const RELEASES_PAGE_SIZE: i64 = 10;

pub fn invalidate_releases_feed_cache() {
    *RELEASES_FEED_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/releases/feed", get(releases_feed))
        .route("/releases", get(releases))
        .route("/releases", put(create_release).layer(upload_limit()))
        .route("/releases/new", get(new_release_modal))
        .route("/releases/draft-github", post(draft_from_github))
        .route(
            "/releases/images",
            post(upload_release_image).layer(upload_limit()),
        )
        .route("/releases/images/{id}", get(release_image))
        .route(
            "/releases/videos",
            post(upload_release_video).layer(video_upload_limit()),
        )
        .route("/releases/videos/{id}", get(release_video))
        .route("/releases/{id}", get(view_release_redirect))
        .route("/releases/{id}/{slug}", get(view_release))
        .route("/releases/{id}", delete(destroy_release))
        .route("/releases/{id}", patch(edit_release).layer(upload_limit()))
        .route("/releases/{id}/edit", get(edit_release_modal))
}

fn upload_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1024 * 1024)
}

fn video_upload_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_VIDEO_BYTES + 1024 * 1024)
}

#[derive(Template, WebTemplate)]
#[template(path = "releases/releases.html")]
struct ReleasesTemplate {
    shared: SharedContext,
    releases: Paginated<ReleaseNote>,
    pagination_base: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "releases/release.html")]
struct ReleaseTemplate {
    shared: SharedContext,
    release: ReleaseNote,
    default_repo: String,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "releases/_new_release.html")]
struct NewReleaseModal {
    uploads_enabled: bool,
    default_repo: String,
    last_release_label: Option<String>,
    next_version_hint: Option<String>,
}

#[derive(Template, WebTemplate)]
#[template(path = "releases/_edit_release.html")]
struct EditReleaseModal {
    release: ReleaseNote,
    uploads_enabled: bool,
    default_repo: String,
}

impl<S: Send + Sync> FromRequest<S> for ReleaseNoteSubmission {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(|_| unreadable())?;
        let (mut title, mut content, mut image_url, mut contributors_json, mut commit_sha) = (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        );
        let (mut remove_image, mut image) = (false, None);
        while let Some(field) = multipart.next_field().await.map_err(|_| unreadable())? {
            let name = field.name().unwrap_or_default().to_string();
            let bytes = field.bytes().await.map_err(field_error)?;
            let text = || String::from_utf8_lossy(&bytes).into_owned();
            match name.as_str() {
                "title" => title = text(),
                "content" => content = text(),
                "image_url" => image_url = text(),
                "contributors_json" => contributors_json = text(),
                "commit_sha" => commit_sha = text(),
                "remove_image" => remove_image = true,
                "image" if !bytes.is_empty() => image = Some(bytes.to_vec()),
                _ => {}
            }
        }
        let form = ReleaseNoteForm {
            title,
            content: content.into(),
            image_url,
            remove_image,
            contributors_json,
            commit_sha,
        };
        form.validate()?;
        Ok(Self { form, image })
    }
}

/// Public read-only releases feed served by `homebody.cloud` so self-hosted
/// Homebody instances mirror official release notes automatically without
/// requiring an account or API key.
async fn releases_feed(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let base_origin = origin::resolve(Some(&headers));
    if let Some((at, ref cached_origin, ref body)) = *RELEASES_FEED_CACHE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        && at.elapsed() < RELEASES_FEED_TTL
        && cached_origin == &base_origin
    {
        return Ok((
            [
                (CONTENT_TYPE, "application/json; charset=utf-8"),
                (CACHE_CONTROL, "public, max-age=60"),
            ],
            body.clone(),
        ));
    }

    let rows = ReleaseNote::list_recent(state.db.as_ref(), 100).await?;
    let releases: Vec<SyncedReleaseEntry> = rows
        .iter()
        .map(|b| SyncedReleaseEntry::from_release_note(b, &base_origin))
        .collect();
    let payload = Bytes::from(
        serde_json::to_vec(&ReleasesFeedBody { releases })
            .map_err(|e| AppError::Internal(format!("Failed to serialize releases feed: {e}")))?,
    );
    *RELEASES_FEED_CACHE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), base_origin, payload.clone()));

    Ok((
        [
            (CONTENT_TYPE, "application/json; charset=utf-8"),
            (CACHE_CONTROL, "public, max-age=60"),
        ],
        payload,
    ))
}

fn releases_paging(params: &PagingInfo) -> (PagingInfo, String) {
    let paging = PagingInfo {
        page: params.page.or(Some(1)),
        page_size: params.page_size.or(Some(RELEASES_PAGE_SIZE)),
    };
    let (_, clamped_size) = paging.clamped();
    let pagination_base = if params.page_size.is_some() && clamped_size != RELEASES_PAGE_SIZE {
        format!("/releases?page_size={clamped_size}&")
    } else {
        "/releases?".to_string()
    };
    (paging, pagination_base)
}

async fn releases(
    State(state): State<SharedState>,
    MaybeCurrentUser(user): MaybeCurrentUser,
    Query(params): Query<PagingInfo>,
) -> Result<ReleasesTemplate> {
    let (paging, pagination_base) = releases_paging(&params);
    let (releases, shared) = tokio::join!(
        async {
            if !crate::infra::connect::is_relay_enabled() {
                let synced = releases_sync::synced_releases().await;
                if !synced.is_empty() {
                    return Ok(releases_sync::paginate_slice(&synced, &paging));
                }
            }
            ReleaseNote::paginate_where(
                &state.db,
                "ORDER BY created_at DESC, id DESC",
                vec![],
                &paging,
            )
            .await
        },
        SharedContext::new(&state),
    );
    let releases = releases?;
    let canonical_path = if releases.page > 1 {
        format!("/releases?page={}", releases.page)
    } else {
        "/releases".to_string()
    };

    Ok(ReleasesTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path(canonical_path)
            .with_meta(
                PageMeta::new()
                    .title("Releases")
                    .description("Changelog, release notes, and platform updates for Homebody."),
            ),
        releases,
        pagination_base,
    })
}

async fn find_release_for_view(state: &SharedState, id: PrimaryKey) -> Result<ReleaseNote> {
    if !crate::infra::connect::is_relay_enabled()
        && let Some(synced) = releases_sync::find_synced_release(id).await
    {
        return Ok(synced);
    }
    ReleaseNote::find_by_id(state.db.as_ref(), id).await
}

async fn view_release_redirect(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let release = find_release_for_view(&state, id).await?;
    Ok(Redirect::permanent(&format!(
        "/releases/{}/{}",
        release.id,
        release.slug()
    )))
}

async fn view_release(
    State(state): State<SharedState>,
    Path((id, slug)): Path<(PrimaryKey, String)>,
    MaybeCurrentUser(user): MaybeCurrentUser,
) -> Result<axum::response::Response> {
    let (release, shared) = tokio::join!(
        find_release_for_view(&state, id),
        SharedContext::new(&state),
    );
    let release = release?;
    let canonical_slug = release.slug();
    if slug != canonical_slug {
        return Ok(
            Redirect::permanent(&format!("/releases/{}/{}", release.id, canonical_slug))
                .into_response(),
        );
    }
    let canonical_path = format!("/releases/{}/{}", release.id, canonical_slug);
    let is_admin = crate::infra::connect::is_relay_enabled()
        && user.as_ref().map(|u| u.is_admin()).unwrap_or(false);
    Ok(ReleaseTemplate {
        shared: shared
            .with_user(user)
            .with_canonical_path(canonical_path)
            .with_meta(PageMeta::article(&release)),
        release,
        default_repo: github_releases::default_releases_repo(),
        is_admin,
    }
    .into_response())
}

async fn upload_release_image(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    ImageUpload(bytes): ImageUpload,
) -> Result<String> {
    state
        .release_note_use_cases
        .upload_image
        .execute(bytes, &admin)
        .await
}

async fn release_image(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(size): Query<ImageSize>,
) -> Result<impl IntoResponse> {
    let image = state.images.download(&id, size).await?;
    Ok(super::image_response(image))
}

async fn upload_release_video(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    VideoUpload(bytes): VideoUpload,
) -> Result<String> {
    state
        .release_note_use_cases
        .upload_image
        .execute_video(bytes, &admin)
        .await
}

async fn release_video(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let url = state.images.video_link(&id).await?;
    Ok(crate::redirect!(&url, &headers))
}

async fn new_release_modal(State(state): State<SharedState>, Admin(_): Admin) -> NewReleaseModal {
    let prev = ReleaseNote::latest_release(state.db.as_ref())
        .await
        .ok()
        .flatten()
        .map(|b| github_releases::PreviousReleaseRef::from_release_note(&b));
    let last_release_label = prev.as_ref().and_then(|p| p.display_label());
    let next_version_hint = prev.as_ref().and_then(|p| p.next_version_hint());
    NewReleaseModal {
        uploads_enabled: true,
        default_repo: github_releases::default_releases_repo(),
        last_release_label,
        next_version_hint,
    }
}

#[derive(Deserialize)]
struct DraftGithubRequest {
    #[serde(default)]
    repo: String,
    #[serde(default)]
    from_ref: String,
    #[serde(default)]
    to_ref: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn draft_from_github(
    State(state): State<SharedState>,
    Admin(_): Admin,
    Json(req): Json<DraftGithubRequest>,
) -> Result<impl IntoResponse> {
    let prev = ReleaseNote::latest_release(state.db.as_ref())
        .await
        .ok()
        .flatten()
        .map(|b| github_releases::PreviousReleaseRef::from_release_note(&b));
    let drafted = github_releases::draft_release_from_github(
        (!req.repo.trim().is_empty()).then_some(req.repo.trim()),
        (!req.from_ref.trim().is_empty()).then_some(req.from_ref.trim()),
        (!req.to_ref.trim().is_empty()).then_some(req.to_ref.trim()),
        (!req.version.trim().is_empty()).then_some(req.version.trim()),
        prev.as_ref(),
        req.limit.unwrap_or(30),
    )
    .await?;
    Ok(Json(drafted))
}

async fn create_release(
    State(state): State<SharedState>,
    Admin(user): Admin,
    headers: HeaderMap,
    submission: ReleaseNoteSubmission,
) -> Result<impl IntoResponse> {
    let release = state
        .release_note_use_cases
        .save
        .execute(&user, None, submission)
        .await?;
    Ok(crate::redirect!(
        format!("/releases/{}/{}", release.id, release.slug()).as_str(),
        &headers
    ))
}

async fn edit_release_modal(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
) -> Result<impl IntoResponse> {
    let release = ReleaseNote::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&release)?;
    Ok(EditReleaseModal {
        release,
        uploads_enabled: true,
        default_repo: github_releases::default_releases_repo(),
    }
    .into_response())
}

async fn edit_release(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    submission: ReleaseNoteSubmission,
) -> Result<impl IntoResponse> {
    let release = ReleaseNote::find_by_id(state.db.as_ref(), id).await?;
    user.ensure_can_write(&release)?;
    let release = state
        .release_note_use_cases
        .save
        .execute(&user, Some(&release), submission)
        .await?;
    Ok(crate::redirect!(
        format!("/releases/{}/{}", release.id, release.slug()).as_str(),
        &headers
    ))
}

async fn destroy_release(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let release = ReleaseNote::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&release)?;
    state
        .release_note_use_cases
        .delete
        .execute(&release)
        .await?;
    Ok(crate::redirect!("/releases", &headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_paging_defaults_to_ten_per_page() {
        let (paging, base) = releases_paging(&PagingInfo {
            page: None,
            page_size: None,
        });
        assert_eq!(paging.clamped(), (1, 10));
        assert_eq!(base, "/releases?");
    }

    #[test]
    fn releases_paging_preserves_custom_page_size() {
        let (paging, base) = releases_paging(&PagingInfo {
            page: Some(2),
            page_size: Some(5),
        });
        assert_eq!(paging.clamped(), (2, 5));
        assert_eq!(base, "/releases?page_size=5&");
    }
}
