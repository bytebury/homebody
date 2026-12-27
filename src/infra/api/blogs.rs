use crate::domain::blog::{Blog, BlogForm, BlogSubmission};
use crate::infra::api::SharedContext;
use crate::infra::api::extract::admin::Admin;
use crate::infra::api::extract::image_upload::{ImageUpload, VideoUpload, field_error, unreadable};
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::images::{ImageSize, MAX_IMAGE_BYTES, MAX_VIDEO_BYTES};
use crate::infra::pagination::{Paginate, Paginated, PagingInfo};
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{delete, get, patch, post, put};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/blogs", get(blogs))
        .route("/blogs", put(create_blog).layer(upload_limit()))
        .route("/blogs/new", get(new_blog_modal))
        .route(
            "/blogs/images",
            post(upload_blog_image).layer(upload_limit()),
        )
        .route("/blogs/images/{id}", get(blog_image))
        .route(
            "/blogs/videos",
            post(upload_blog_video).layer(video_upload_limit()),
        )
        .route("/blogs/videos/{id}", get(blog_video))
        .route("/blogs/{id}", get(view_blog_redirect))
        .route("/blogs/{id}/{slug}", get(view_blog))
        .route("/blogs/{id}", delete(destroy_blog))
        .route("/blogs/{id}", patch(edit_blog).layer(upload_limit()))
        .route("/blogs/{id}/edit", get(edit_blog_modal))
}

/// Room for the largest image plus the post's text.
fn upload_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_IMAGE_BYTES + 1024 * 1024)
}

/// Room for the largest video upload.
fn video_upload_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_VIDEO_BYTES + 1024 * 1024)
}

#[derive(Template, WebTemplate)]
#[template(path = "blogs/blogs.html")]
struct BlogsTemplate {
    shared: SharedContext,
    blogs: Paginated<Blog>,
}

#[derive(Template, WebTemplate)]
#[template(path = "blogs/blog.html")]
struct BlogTemplate {
    shared: SharedContext,
    blog: Blog,
    is_admin: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "blogs/_new_blog.html")]
struct NewBlogModal {
    uploads_enabled: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "blogs/_edit_blog.html")]
struct EditBlogModal {
    blog: Blog,
    uploads_enabled: bool,
}

/// The blog form, sent as `multipart/form-data` so it can carry the cover
/// image. An empty file input means no new image.
impl<S: Send + Sync> FromRequest<S> for BlogSubmission {
    type Rejection = AppError;

    async fn from_request(req: Request, state: &S) -> Result<Self> {
        let mut multipart = Multipart::from_request(req, state)
            .await
            .map_err(|_| unreadable())?;
        let (mut title, mut content, mut image_url) = (String::new(), String::new(), String::new());
        let (mut remove_image, mut image) = (false, None);
        while let Some(field) = multipart.next_field().await.map_err(|_| unreadable())? {
            let name = field.name().unwrap_or_default().to_string();
            let bytes = field.bytes().await.map_err(field_error)?;
            let text = || String::from_utf8_lossy(&bytes).into_owned();
            match name.as_str() {
                "title" => title = text(),
                "content" => content = text(),
                "image_url" => image_url = text(),
                "remove_image" => remove_image = true,
                "image" if !bytes.is_empty() => image = Some(bytes.to_vec()),
                _ => {}
            }
        }
        let form = BlogForm {
            title,
            content: content.into(),
            image_url,
            remove_image,
        };
        form.validate()?;
        Ok(Self { form, image })
    }
}

async fn blogs(
    State(state): State<SharedState>,
    MaybeCurrentUser(user): MaybeCurrentUser,
    Query(params): Query<PagingInfo>,
) -> Result<BlogsTemplate> {
    Ok(BlogsTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/blogs")
            .with_meta(
                PageMeta::new()
                    .title("Blog")
                    .description("News, notes, and writing from the team."),
            ),
        blogs: Blog::paginate_where(
            &state.db,
            "ORDER BY created_at DESC, id DESC",
            vec![],
            &params,
        )
        .await?,
    })
}

/// `/blogs/{id}` is the bare-id form. 301 to the slugged URL so crawlers see
/// a single canonical link per post and shared URLs carry the title.
async fn view_blog_redirect(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
) -> Result<impl IntoResponse> {
    let blog = Blog::find_by_id(state.db.as_ref(), id).await?;
    Ok(Redirect::permanent(&format!(
        "/blogs/{}/{}",
        blog.id,
        blog.slug()
    )))
}

async fn view_blog(
    State(state): State<SharedState>,
    Path((id, slug)): Path<(PrimaryKey, String)>,
    MaybeCurrentUser(user): MaybeCurrentUser,
) -> Result<axum::response::Response> {
    let blog = Blog::find_by_id(state.db.as_ref(), id).await?;
    let canonical_slug = blog.slug();
    if slug != canonical_slug {
        return Ok(
            Redirect::permanent(&format!("/blogs/{}/{}", blog.id, canonical_slug)).into_response(),
        );
    }
    let canonical_path = format!("/blogs/{}/{}", blog.id, canonical_slug);
    let is_admin = user.as_ref().map(|u| u.is_admin()).unwrap_or(false);
    Ok(BlogTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path(canonical_path)
            .with_meta(PageMeta::article(&blog)),
        blog,
        is_admin,
    }
    .into_response())
}

/// Uploads an image for a post's body (the editor's "Insert image") and
/// answers with the path to link it from. Admin-only: only admins write
/// posts (`Access<Blog>`), and the image has no post yet to check against.
async fn upload_blog_image(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    ImageUpload(bytes): ImageUpload,
) -> Result<String> {
    state
        .blog_use_cases
        .upload_image
        .execute(bytes, &admin)
        .await
}

/// Serves an uploaded image from Bytebury, which stays private behind the app,
/// resized by `?w=` / `?h=` (see `images::SIZES`). An id's image never
/// changes, so browsers keep each size for a year and ask again only after
/// that.
async fn blog_image(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    Query(size): Query<ImageSize>,
) -> Result<impl IntoResponse> {
    let image = state.images.download(&id, size).await?;
    Ok(super::image_response(image))
}

/// Uploads a video for a post's body (the editor's "Insert video") and
/// answers with the path to embed it from.
async fn upload_blog_video(
    State(state): State<SharedState>,
    Admin(admin): Admin,
    VideoUpload(bytes): VideoUpload,
) -> Result<String> {
    state
        .blog_use_cases
        .upload_image
        .execute_video(bytes, &admin)
        .await
}

/// Redirects to a short-lived signed Bytebury Uploader URL so `<video>` tags
/// stream and seek directly with HTTP Range support while the file stays private.
async fn blog_video(
    State(state): State<SharedState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let url = state.images.video_link(&id).await?;
    Ok(crate::redirect!(&url, &headers))
}

async fn new_blog_modal(Admin(_): Admin) -> NewBlogModal {
    NewBlogModal {
        uploads_enabled: true,
    }
}

async fn create_blog(
    State(state): State<SharedState>,
    Admin(user): Admin,
    headers: HeaderMap,
    submission: BlogSubmission,
) -> Result<impl IntoResponse> {
    let blog = state
        .blog_use_cases
        .save
        .execute(&user, None, submission)
        .await?;
    Ok(crate::redirect!(
        format!("/blogs/{}/{}", blog.id, blog.slug()).as_str(),
        &headers
    ))
}

async fn edit_blog_modal(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(_): Admin,
) -> Result<impl IntoResponse> {
    let blog = Blog::find_by_id(state.db.as_ref(), id).await?;
    Ok(EditBlogModal {
        blog,
        uploads_enabled: true,
    }
    .into_response())
}

async fn edit_blog(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
    submission: BlogSubmission,
) -> Result<impl IntoResponse> {
    let blog = Blog::find_by_id(state.db.as_ref(), id).await?;
    user.ensure_can_write(&blog)?;
    let blog = state
        .blog_use_cases
        .save
        .execute(&user, Some(&blog), submission)
        .await?;
    Ok(crate::redirect!(
        format!("/blogs/{}/{}", blog.id, blog.slug()).as_str(),
        &headers
    ))
}

async fn destroy_blog(
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    Admin(admin): Admin,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let blog = Blog::find_by_id(state.db.as_ref(), id).await?;
    admin.ensure_can_write(&blog)?;
    state.blog_use_cases.delete.execute(&blog).await?;
    Ok(crate::redirect!("/blogs", &headers))
}
