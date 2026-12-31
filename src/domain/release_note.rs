use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::markdown::Markdown;
use crate::infra::db::SharedDatabase;
use crate::infra::markdown;
use crate::infra::pagination::{Paginate, Paginated, PagingInfo};
use crate::prelude::*;

/// Where an uploaded image (by its id) is served from.
pub fn image_path(id: &str) -> String {
    format!("/releases/images/{id}")
}

/// Where an uploaded video (by its id) is served from.
pub fn video_path(id: &str) -> String {
    format!("/releases/videos/{id}")
}

/// The widths an uploaded image is offered at in a `srcset` (each one of
/// `images::SIZES`), so a browser downloads the smallest that is still
/// sharp on its screen.
const SRCSET_WIDTHS: [u32; 4] = [512, 800, 1200, 1600];

/// A `srcset` for an uploaded image: `/releases/images/{id}?w=512 512w, …`.
/// Only for an image whose width CSS sets (the browser sizes the image from
/// `sizes`, not from its pixels). The widest is the bare path, which serves
/// the same 1600px file, so a body image and a cover share one cached copy.
pub fn image_srcset(id: &str) -> String {
    let path = image_path(id);
    SRCSET_WIDTHS
        .map(|w| match w {
            1600 => format!("{path} {w}w"),
            w => format!("{path}?w={w} {w}w"),
        })
        .join(", ")
}

/// An uploaded image a post links to: `/releases/images/{id}`, or with a
/// width picked in the editor's "Size" dropdown (one of `images::SIZES`) as
/// `?w=`. Returns the image id and that width.
pub fn uploaded_image(url: &str) -> Option<(&str, Option<u32>)> {
    let rest = url.strip_prefix("/releases/images/")?;
    let (id, width) = match rest.split_once("?w=") {
        Some((id, width)) => {
            let width = width.parse().ok()?;
            if !crate::infra::images::SIZES.contains(&width) {
                return None;
            }
            (id, Some(width))
        }
        None => (rest, None),
    };
    crate::infra::images::is_image_id(id).then_some((id, width))
}

/// An uploaded video a post links to: `/releases/videos/{id}` or an absolute
/// synced hub URL `{relay_url}/releases/videos/{id}`. Returns the video URL to
/// embed in `<video src="...">`.
pub fn uploaded_video_url(url: &str) -> Option<&str> {
    if let Some(id) = url.strip_prefix("/releases/videos/") {
        return crate::infra::images::is_image_id(id).then_some(url);
    }
    if let Some((origin_part, id)) = url.rsplit_once("/releases/videos/")
        && (origin_part.starts_with("https://") || origin_part.starts_with("http://"))
        && !origin_part.contains(char::is_whitespace)
        && crate::infra::images::is_image_id(id)
    {
        return Some(url);
    }
    None
}

/// The uploaded images and videos `content` links to, each once, in order.
/// Anything after `/releases/images/` or `/releases/videos/` that isn't a file id is
/// skipped.
pub fn referenced_image_ids(content: &str) -> Vec<String> {
    let mut found: Vec<(usize, String)> = Vec::new();
    for prefix in ["/releases/images/", "/releases/videos/"] {
        for (start, marker) in content.match_indices(prefix) {
            let rest = &content[start + marker.len()..];
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(rest.len());
            let id = &rest[..end];
            if crate::infra::images::is_image_id(id) {
                found.push((start, id.to_string()));
            }
        }
    }
    found.sort_by_key(|(start, _)| *start);
    let mut ids: Vec<String> = Vec::new();
    for (_, id) in found {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    ids
}

fn default_commit_count() -> u32 {
    1
}

/// A GitHub contributor credited on a release note.
#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct ReleaseContributor {
    pub login: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub avatar_url: String,
    #[serde(default)]
    pub profile_url: String,
    #[serde(default = "default_commit_count")]
    pub commits: u32,
}

impl ReleaseContributor {
    pub fn display_commits(&self) -> String {
        if self.commits == 1 {
            "1 commit".to_string()
        } else {
            format!("{} commits", self.commits)
        }
    }
}

/// Lightweight release summary omitting full Markdown body for compact MCP lists.
#[derive(Debug, Clone)]
pub struct ReleaseNoteSummary {
    pub id: PrimaryKey,
    pub title: String,
    pub image_url: String,
    pub contributors_json: String,
    pub commit_sha: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Minimal projection for `/sitemap.xml` so sitemap generation never fetches
/// full Markdown bodies from Postgres.
#[derive(Debug, Clone)]
pub struct SitemapRelease {
    pub id: PrimaryKey,
    pub title: String,
    pub updated_at: DateTime<Utc>,
}

impl SitemapRelease {
    pub fn slug(&self) -> String {
        slugify_title(&self.title)
    }
}

pub fn slugify_title(title: &str) -> String {
    let mut out = String::with_capacity(title.len());
    let mut last_dash = true;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            out.extend(ch.to_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "post".to_string()
    } else {
        trimmed
            .chars()
            .take(80)
            .collect::<String>()
            .trim_end_matches('-')
            .to_string()
    }
}

impl ReleaseNoteSummary {
    pub fn contributors(&self) -> Vec<ReleaseContributor> {
        serde_json::from_str(&self.contributors_json).unwrap_or_default()
    }

    pub fn slug(&self) -> String {
        slugify_title(&self.title)
    }
}

fn is_valid_github_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !login.starts_with('-')
        && !login.ends_with('-')
}

fn is_safe_avatar_url(url: &str) -> bool {
    url.starts_with("https://avatars.githubusercontent.com/")
        || url.starts_with("https://github.com/")
}

/// Validates, deduplicates, and normalizes contributor credits before storage
/// or rendering so only safe GitHub profile/avatar URLs are stored.
pub fn sanitize_contributors(raw: &[ReleaseContributor]) -> Vec<ReleaseContributor> {
    let mut by_login: std::collections::BTreeMap<String, ReleaseContributor> =
        std::collections::BTreeMap::new();
    for item in raw {
        let login = item.login.trim().trim_start_matches('@');
        if !is_valid_github_login(login) {
            continue;
        }
        let key = login.to_ascii_lowercase();
        let avatar_url = if is_safe_avatar_url(item.avatar_url.trim()) {
            item.avatar_url.trim().to_string()
        } else {
            format!("https://github.com/{login}.png?size=64")
        };
        let profile_url = format!("https://github.com/{login}");
        let commits = item.commits.max(1);
        let name = item.name.trim().chars().take(80).collect::<String>();

        by_login
            .entry(key)
            .and_modify(|existing| {
                existing.commits = existing.commits.saturating_add(commits);
                if existing.name.is_empty() && !name.is_empty() {
                    existing.name = name.clone();
                }
            })
            .or_insert(ReleaseContributor {
                login: login.to_string(),
                name,
                avatar_url,
                profile_url,
                commits,
            });
    }
    let mut out: Vec<ReleaseContributor> = by_login.into_values().collect();
    out.sort_by(|a, b| {
        b.commits.cmp(&a.commits).then_with(|| {
            a.login
                .to_ascii_lowercase()
                .cmp(&b.login.to_ascii_lowercase())
        })
    });
    out.truncate(50);
    out
}

const MAX_CONTRIBUTORS_JSON_BYTES: usize = 64 * 1024;

pub fn sanitize_contributors_json(raw_json: &str) -> String {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CONTRIBUTORS_JSON_BYTES {
        return "[]".to_string();
    }
    let parsed: Vec<ReleaseContributor> = serde_json::from_str(trimmed).unwrap_or_default();
    let cleaned = sanitize_contributors(&parsed);
    serde_json::to_string(&cleaned).unwrap_or_else(|_| "[]".to_string())
}

/// Validates and normalizes a Git commit SHA (7..=40 lowercase hex chars).
pub fn sanitize_commit_sha(raw: &str) -> String {
    let trimmed = raw.trim();
    if (7..=40).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        trimmed.to_ascii_lowercase()
    } else {
        String::new()
    }
}

#[derive(Debug, Default, Deserialize, Serialize, Clone, FromRow)]
pub struct ReleaseNote {
    pub id: PrimaryKey,
    pub user_id: PrimaryKey,
    pub title: String,
    pub content: Markdown,
    pub image_url: String,
    /// The id of an uploaded cover; it wins over `image_url`.
    pub image_id: Option<String>,
    /// JSON array of [`ReleaseContributor`] credits (GitHub logins + avatars).
    #[serde(default)]
    pub contributors_json: String,
    /// Head Git commit SHA this release was cut at (used to auto-diff the next release).
    #[serde(default)]
    pub commit_sha: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ReleaseNote {
    /// Parsed GitHub contributor credits for this release.
    pub fn contributors(&self) -> Vec<ReleaseContributor> {
        let parsed: Vec<ReleaseContributor> =
            serde_json::from_str(&self.contributors_json).unwrap_or_default();
        sanitize_contributors(&parsed)
    }

    /// 7-character short commit SHA if this release recorded one.
    pub fn short_commit_sha(&self) -> Option<&str> {
        let sha = self.commit_sha.trim();
        if sha.len() >= 7 {
            Some(&sha[..7])
        } else {
            None
        }
    }
    /// Where the cover image is served from: the app's own route for an
    /// uploaded image, else the linked URL.
    pub fn cover_url(&self) -> Option<String> {
        match &self.image_id {
            Some(id) => Some(image_path(id)),
            None if !self.image_url.is_empty() => Some(self.image_url.clone()),
            None => None,
        }
    }

    /// The cover's `srcset` (see `image_srcset`), for an uploaded cover; a
    /// linked one has only its one URL.
    pub fn cover_srcset(&self) -> Option<String> {
        self.image_id.as_deref().map(image_srcset)
    }

    /// First ~180 chars of the rendered prose (markdown syntax stripped),
    /// broken on a word boundary, with an ellipsis if we truncated. Used as
    /// the card excerpt on the public blog index — readers see "hello", not
    /// "**hello**".
    pub fn excerpt(&self) -> String {
        const LIMIT: usize = 180;
        let plain = markdown::to_plain_text(self.content.raw());
        let trimmed = plain.trim();
        if trimmed.chars().count() <= LIMIT {
            return trimmed.to_string();
        }
        let cut: String = trimmed.chars().take(LIMIT).collect();
        let cut = cut
            .rsplit_once(char::is_whitespace)
            .map(|(a, _)| a)
            .unwrap_or(&cut);
        format!("{}…", cut.trim_end_matches([',', '.', ';', ':']))
    }

    /// "Apr 26, 2026"
    pub fn display_date(&self) -> String {
        self.created_at.format("%b %-d, %Y").to_string()
    }

    /// Rough reading time in minutes, assuming 200 wpm and a 1-minute floor.
    pub fn reading_time(&self) -> i64 {
        let words = self.content.raw().split_whitespace().count() as i64;
        std::cmp::max(1, (words + 199) / 200)
    }

    /// URL-safe slug derived from the title — e.g. "Three Jobs Every…"
    /// becomes "three-jobs-every". Used for `/releases/{id}/{slug}` SEO URLs.
    /// Always returns at least `"post"` so the route never collapses to
    /// `/releases/{id}/`.
    pub fn slug(&self) -> String {
        slugify_title(&self.title)
    }

    /// Returns the most recently published release, used to auto-populate the
    /// diff baseline and suggest the next release version without requiring
    /// manual tags or a GitHub lookup first.
    pub async fn latest_release<'e, E>(exec: E) -> Result<Option<ReleaseNote>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let blog = sqlx::query_as!(
            ReleaseNote,
            r#"
            SELECT
                id,
                user_id,
                title,
                content as "content: Markdown",
                image_url,
                image_id,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            FROM release_notes
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            "#
        )
        .fetch_optional(exec)
        .await?;
        Ok(blog)
    }

    pub async fn create<'e, E>(
        exec: E,
        user_id: PrimaryKey,
        request: &ReleaseNoteForm,
        cover: &Cover,
    ) -> Result<ReleaseNote>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let contributors_json = sanitize_contributors_json(&request.contributors_json);
        let commit_sha = sanitize_commit_sha(&request.commit_sha);
        let blog = sqlx::query_as!(
            ReleaseNote,
            r#"
            INSERT INTO release_notes (user_id, title, content, image_url, image_id, contributors_json, commit_sha)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING
                id,
                user_id,
                title,
                content as "content: Markdown",
                image_url,
                image_id,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            "#,
            user_id,
            request.title,
            request.content.raw(),
            cover.url,
            cover.id,
            contributors_json,
            commit_sha,
        )
        .fetch_one(exec)
        .await?;
        Ok(blog)
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<ReleaseNote>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let blog = sqlx::query_as!(
            ReleaseNote,
            r#"
            SELECT
                id,
                user_id,
                title,
                content as "content: Markdown",
                image_url,
                image_id,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            FROM release_notes WHERE id = $1
            "#,
            id,
        )
        .fetch_one(exec)
        .await?;
        Ok(blog)
    }

    pub async fn find_all_for_sitemap<'e, E>(exec: E) -> Result<Vec<SitemapRelease>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let rows = sqlx::query_as!(
            SitemapRelease,
            r#"
            SELECT id, title, updated_at
            FROM release_notes
            ORDER BY updated_at DESC, id DESC
            "#
        )
        .fetch_all(exec)
        .await?;
        Ok(rows)
    }

    pub async fn list_recent<'e, E>(exec: E, limit: i64) -> Result<Vec<ReleaseNote>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let blogs = sqlx::query_as!(
            ReleaseNote,
            r#"
            SELECT
                id,
                user_id,
                title,
                content as "content: Markdown",
                image_url,
                image_id,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            FROM release_notes
            ORDER BY created_at DESC, id DESC
            LIMIT $1
            "#,
            limit.clamp(1, 100)
        )
        .fetch_all(exec)
        .await?;
        Ok(blogs)
    }

    pub async fn paginate_summaries(
        db: &SharedDatabase,
        paging: &PagingInfo,
    ) -> Result<Paginated<ReleaseNoteSummary>> {
        let (page, page_size) = paging.clamped();
        let count_fut = sqlx::query_scalar!(r#"SELECT COUNT(*) AS "count!" FROM release_notes"#)
            .fetch_one(db.as_ref());
        let rows_fut = sqlx::query_as!(
            ReleaseNoteSummary,
            r#"
            SELECT
                id,
                title,
                image_url,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            FROM release_notes
            ORDER BY created_at DESC, id DESC
            LIMIT $1 OFFSET $2
            "#,
            page_size,
            (page - 1) * page_size,
        )
        .fetch_all(db.as_ref());

        let (total, rows) = tokio::try_join!(count_fut, rows_fut)?;
        if rows.is_empty() && total > 0 && page > 1 {
            let last_page = ((total + page_size - 1) / page_size).max(1);
            let rows = sqlx::query_as!(
                ReleaseNoteSummary,
                r#"
                SELECT
                    id,
                    title,
                    image_url,
                    contributors_json,
                    commit_sha,
                    created_at,
                    updated_at
                FROM release_notes
                ORDER BY created_at DESC, id DESC
                LIMIT $1 OFFSET $2
                "#,
                page_size,
                (last_page - 1) * page_size,
            )
            .fetch_all(db.as_ref())
            .await?;
            return Ok(Paginated::new(rows, total, last_page, page_size));
        }

        Ok(Paginated::new(rows, total, page, page_size))
    }

    pub async fn update<'e, E>(
        exec: E,
        release_note_id: PrimaryKey,
        request: &ReleaseNoteForm,
        cover: &Cover,
    ) -> Result<ReleaseNote>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let contributors_json = sanitize_contributors_json(&request.contributors_json);
        let commit_sha = sanitize_commit_sha(&request.commit_sha);
        let blog = sqlx::query_as(
            r#"
            UPDATE release_notes
            SET title = $1, content = $2, image_url = $3, image_id = $4, contributors_json = $5, commit_sha = $6
            WHERE id = $7
            RETURNING
                id,
                user_id,
                title,
                content,
                image_url,
                image_id,
                contributors_json,
                commit_sha,
                created_at,
                updated_at
            "#,
        )
        .bind(&request.title)
        .bind(request.content.raw())
        .bind(&cover.url)
        .bind(&cover.id)
        .bind(&contributors_json)
        .bind(&commit_sha)
        .bind(release_note_id)
        .fetch_one(exec)
        .await?;
        Ok(blog)
    }

    pub async fn destroy<'e, E>(exec: E, id: PrimaryKey) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        sqlx::query("DELETE FROM release_notes WHERE id = $1")
            .bind(id)
            .execute(exec)
            .await?;
        Ok(())
    }

    /// Every uploaded file of every post by `user_id` (covers and body
    /// images), for deleting them when the user, and so by cascade the posts,
    /// is deleted.
    pub async fn image_ids_by_user<'e, E>(exec: E, user_id: PrimaryKey) -> Result<Vec<String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let ids = sqlx::query_scalar!(
            r#"
            SELECT image_id AS "image_id!" FROM release_notes WHERE user_id = $1 AND image_id IS NOT NULL
            UNION ALL
            SELECT i.image_id FROM release_note_images i JOIN release_notes r ON r.id = i.release_note_id WHERE r.user_id = $1
            "#,
            user_id,
        )
        .fetch_all(exec)
        .await?;
        Ok(ids)
    }
}

impl Paginate for ReleaseNote {
    fn table_name() -> &'static str {
        "release_notes"
    }
}

#[derive(Deserialize)]
pub struct ReleaseNoteForm {
    pub title: String,
    pub content: Markdown,
    #[serde(default)]
    pub image_url: String,
    /// "Remove image" was ticked.
    #[serde(default)]
    pub remove_image: bool,
    /// JSON array of GitHub contributors credited on this release.
    #[serde(default)]
    pub contributors_json: String,
    /// Head Git commit SHA this release covers.
    #[serde(default)]
    pub commit_sha: String,
}

/// A submitted post: its fields plus the cover image, if one was chosen.
pub struct ReleaseNoteSubmission {
    pub form: ReleaseNoteForm,
    pub image: Option<Vec<u8>>,
}

/// The cover a save leaves the post with.
#[derive(Debug, PartialEq, Eq)]
pub struct Cover {
    pub url: String,
    pub id: Option<String>,
}

impl Cover {
    /// One cover at a time, and the most deliberate choice wins: a new upload,
    /// then "Remove image", then a typed URL. Otherwise an uploaded cover is
    /// kept; its URL field is empty in the form, so leaving that empty must
    /// not drop it.
    pub fn resolve(
        existing_id: Option<&str>,
        uploaded_id: Option<String>,
        form: &ReleaseNoteForm,
    ) -> Self {
        let url = form.image_url.trim();
        let (url, id) = if uploaded_id.is_some() {
            ("", uploaded_id)
        } else if form.remove_image {
            ("", None)
        } else if !url.is_empty() {
            (url, None)
        } else {
            ("", existing_id.map(str::to_string))
        };
        Self {
            url: url.to_string(),
            id,
        }
    }
}

impl Validate for ReleaseNoteForm {
    fn validate(&self) -> Result<()> {
        if self.title.trim().is_empty() {
            return Err(AppError::BadRequest("Title is required.".into()));
        }
        if self.content.is_blank() {
            return Err(AppError::BadRequest("Content is required.".into()));
        }
        let img = self.image_url.trim();
        if !img.is_empty() {
            let safe_relative = img.starts_with("/releases/images/") || img.starts_with("/assets/");
            let safe_https = img.starts_with("https://");
            if img.len() > 2048
                || img.chars().any(|c| c.is_whitespace() || c.is_control())
                || (!safe_relative && !safe_https)
            {
                return Err(AppError::BadRequest(
                    "Cover image URL must be an https:// URL or an uploaded release image.".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Site content: anyone may read it, only admins may change it.
impl Access<ReleaseNote> for User {
    fn can_write(&self, _: &ReleaseNote) -> bool {
        self.is_admin()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(image_url: &str, remove_image: bool) -> ReleaseNoteForm {
        ReleaseNoteForm {
            title: "T".into(),
            content: Markdown("c".into()),
            image_url: image_url.into(),
            remove_image,
            contributors_json: String::new(),
            commit_sha: String::new(),
        }
    }

    fn cover(url: &str, id: Option<&str>) -> Cover {
        Cover {
            url: url.into(),
            id: id.map(str::to_string),
        }
    }

    const A: &str = "4821";
    const B: &str = "4822";

    #[test]
    fn a_new_upload_replaces_any_cover() {
        let upload = Some(B.to_string());
        assert_eq!(
            Cover::resolve(Some(A), upload.clone(), &form("https://x/y.png", true)),
            cover("", Some(B))
        );
    }

    #[test]
    fn removing_clears_both_kinds_of_cover() {
        assert_eq!(
            Cover::resolve(Some(A), None, &form("https://x/y.png", true)),
            cover("", None)
        );
    }

    #[test]
    fn a_typed_url_replaces_an_uploaded_cover() {
        assert_eq!(
            Cover::resolve(Some(A), None, &form(" https://x/y.png ", false)),
            cover("https://x/y.png", None)
        );
    }

    #[test]
    fn an_empty_url_keeps_an_uploaded_cover() {
        assert_eq!(
            Cover::resolve(Some(A), None, &form("", false)),
            cover("", Some(A))
        );
        assert_eq!(
            Cover::resolve(None, None, &form("", false)),
            cover("", None)
        );
    }

    #[test]
    fn uploaded_covers_are_served_by_the_app() {
        let blog = ReleaseNote {
            image_id: Some(A.to_string()),
            image_url: "https://ignored".into(),
            ..ReleaseNote::default()
        };
        assert_eq!(blog.cover_url(), Some(format!("/releases/images/{A}")));

        let linked = ReleaseNote {
            image_url: "https://x/y.png".into(),
            ..ReleaseNote::default()
        };
        assert_eq!(linked.cover_url().as_deref(), Some("https://x/y.png"));
        assert_eq!(ReleaseNote::default().cover_url(), None);
    }

    #[test]
    fn only_uploaded_covers_offer_smaller_files() {
        let uploaded = ReleaseNote {
            image_id: Some(A.to_string()),
            ..ReleaseNote::default()
        };
        assert_eq!(
            uploaded.cover_srcset().unwrap(),
            format!(
                "/releases/images/{A}?w=512 512w, /releases/images/{A}?w=800 800w, \
                 /releases/images/{A}?w=1200 1200w, /releases/images/{A} 1600w"
            )
        );
        let linked = ReleaseNote {
            image_url: "https://x/y.png".into(),
            ..ReleaseNote::default()
        };
        assert_eq!(linked.cover_srcset(), None);
    }

    #[test]
    fn srcset_widths_are_sizes_the_app_serves() {
        use crate::infra::images::SIZES;
        for width in SRCSET_WIDTHS {
            assert!(SIZES.contains(&width), "{width}");
        }
    }

    #[test]
    fn reads_an_uploaded_image_and_its_chosen_size() {
        assert_eq!(uploaded_image(&image_path(A)), Some((A, None)));
        for width in [16, 400, 1600] {
            assert_eq!(
                uploaded_image(&format!("/releases/images/{A}?w={width}")),
                Some((A, Some(width)))
            );
        }
        for url in [
            format!("/releases/images/{A}?w=401"),
            format!("/releases/images/{A}?w=2400"),
            format!("/releases/images/{A}?w=400&h=10"),
            format!("/releases/images/{A}?h=400"),
            "/releases/images/not-an-id".to_string(),
            format!("https://example.com/releases/images/{A}"),
        ] {
            assert_eq!(uploaded_image(&url), None, "{url}");
        }
        // A sized link still claims its image.
        assert_eq!(
            referenced_image_ids(&format!("![a](/releases/images/{A}?w=400)")),
            vec![A]
        );
    }

    #[test]
    fn finds_the_uploaded_images_a_post_links_to() {
        let content = format!(
            "![One]({a_path})\n\nSee {b_path}.\n\n![Again]({a_path} \"title\")\n\n\
             ![Elsewhere](https://example.com/x.png) and /releases/images/../../secret.png \
             and /releases/images/blogs/0b9f8c3e-6f1e-4b8a-9a63-2b1f0c1d2e3f.png \
             and /releases/images/{A}X",
            a_path = image_path(A),
            b_path = image_path(B),
        );
        assert_eq!(referenced_image_ids(&content), vec![A, B]);
        assert!(referenced_image_ids("no images").is_empty());
    }

    #[sqlx::test]
    async fn paginates_releases_ten_at_a_time_and_clamps_out_of_range_pages(db: sqlx::PgPool) {
        let user = crate::test_support::insert_user(
            &db,
            "rel@example.com",
            crate::domain::user::Role::Admin,
            "127.0.0.1",
        )
        .await;

        for i in 1..=12 {
            let f = ReleaseNoteForm {
                title: format!("v0.1.{i}"),
                content: Markdown(format!("Release notes for {i}")),
                image_url: String::new(),
                remove_image: false,
                contributors_json: String::new(),
                commit_sha: String::new(),
            };
            ReleaseNote::create(&db, user.id, &f, &cover("", None))
                .await
                .unwrap();
        }

        let db = std::sync::Arc::new(db);
        let page1 = ReleaseNote::paginate_where(
            &db,
            "ORDER BY created_at DESC, id DESC",
            vec![],
            &PagingInfo {
                page: Some(1),
                page_size: Some(10),
            },
        )
        .await
        .unwrap();
        assert_eq!(page1.total, 12);
        assert_eq!(page1.total_pages(), 2);
        assert_eq!(page1.data.len(), 10);
        assert!(page1.has_next_page);
        assert!(!page1.has_previous_page);

        let page_oob = ReleaseNote::paginate_where(
            &db,
            "ORDER BY created_at DESC, id DESC",
            vec![],
            &PagingInfo {
                page: Some(99),
                page_size: Some(10),
            },
        )
        .await
        .unwrap();
        assert_eq!(page_oob.page, 2);
        assert_eq!(page_oob.data.len(), 2);
        assert!(!page_oob.has_next_page);
        assert!(page_oob.has_previous_page);

        let summary_page2 = ReleaseNote::paginate_summaries(
            &db,
            &PagingInfo {
                page: Some(2),
                page_size: Some(10),
            },
        )
        .await
        .unwrap();
        assert_eq!(summary_page2.total, 12);
        assert_eq!(summary_page2.page, 2);
        assert_eq!(summary_page2.data.len(), 2);
    }
}
