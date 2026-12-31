use crate::SharedState;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::docs::{self, DocPage};
use crate::infra::markdown;
use crate::infra::origin;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use askama::Template;
use askama_web::WebTemplate;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/docs", get(docs_index))
        .route("/docs/{slug}", get(docs_page))
        .route("/llms.txt", get(llms_txt))
        .route("/llms-full.txt", get(llms_full_txt))
}

#[derive(Template, WebTemplate)]
#[template(path = "docs/show.html")]
struct DocsShowTemplate {
    shared: SharedContext,
    page: &'static DocPage,
    all_pages: &'static [DocPage],
    rendered_html: String,
    prev_page: Option<&'static DocPage>,
    next_page: Option<&'static DocPage>,
}

fn wants_markdown(headers: &HeaderMap) -> bool {
    let Some(accept) = headers.get(ACCEPT).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let lower = accept.to_ascii_lowercase();
    (lower.contains("text/markdown") || lower.contains("text/plain"))
        && !lower.contains("text/html")
}

async fn docs_index(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    render_doc_response(state, user, docs::default_page(), &headers, false).await
}

async fn docs_page(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
    Path(raw_slug): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let explicit_md = raw_slug.ends_with(".md");
    let page = docs::find_page(&raw_slug)
        .ok_or_else(|| AppError::NotFound("Documentation page not found.".to_string()))?;
    Ok(render_doc_response(state, user, page, &headers, explicit_md).await)
}

async fn render_doc_response(
    state: SharedState,
    user: Option<crate::domain::user::User>,
    page: &'static DocPage,
    headers: &HeaderMap,
    explicit_md: bool,
) -> axum::response::Response {
    if explicit_md || wants_markdown(headers) {
        return (
            StatusCode::OK,
            [
                (CONTENT_TYPE, "text/markdown; charset=utf-8"),
                (CACHE_CONTROL, "public, max-age=3600"),
                (VARY, "Accept"),
            ],
            page.markdown,
        )
            .into_response();
    }

    static DOC_HTML_CACHE: std::sync::LazyLock<std::collections::HashMap<&'static str, String>> =
        std::sync::LazyLock::new(|| {
            docs::all_pages()
                .iter()
                .map(|p| (p.slug, markdown::render(p.markdown)))
                .collect()
        });
    let rendered_html = DOC_HTML_CACHE
        .get(page.slug)
        .cloned()
        .unwrap_or_else(|| markdown::render(page.markdown));
    let (prev_page, next_page) = docs::neighbors(page.slug);
    let canonical = format!("/docs/{}", page.slug);
    let meta = PageMeta::new()
        .title(format!("{} | Docs", page.title))
        .description(page.description);

    DocsShowTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path(&canonical)
            .with_meta(meta),
        page,
        all_pages: docs::all_pages(),
        rendered_html,
        prev_page,
        next_page,
    }
    .into_response()
}

async fn llms_txt(headers: HeaderMap) -> impl IntoResponse {
    let site_url = origin::resolve(Some(&headers));
    let body = docs::render_llms_txt(&site_url);
    let cache_control = if origin::configured().is_some() {
        "public, max-age=3600"
    } else {
        "private, max-age=3600"
    };
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, cache_control),
            (VARY, "Host, X-Forwarded-Host"),
        ],
        body,
    )
}

async fn llms_full_txt(headers: HeaderMap) -> impl IntoResponse {
    let site_url = origin::resolve(Some(&headers));
    let body = docs::render_llms_full_txt(&site_url);
    let cache_control = if origin::configured().is_some() {
        "public, max-age=3600"
    } else {
        "private, max-age=3600"
    };
    (
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8"),
            (CACHE_CONTROL, cache_control),
            (VARY, "Host, X-Forwarded-Host"),
        ],
        body,
    )
}
