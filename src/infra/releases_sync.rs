//! Syncs published Homebody release notes from the main site (`homebody.cloud`)
//! onto self-hosted Homebody nodes (`!connect::is_relay_enabled()`).
//!
//! - Uses the public read-only `GET /api/releases/feed` endpoint on the hub
//!   (mirroring `/api/plugins/registry`) — no API key or account required.
//! - Caches synced releases in memory with a 5-minute TTL so `/releases` renders
//!   in <1ms while warm and degrades gracefully to the last cached copy (or local
//!   DB rows) if the node is offline.
//! - Rewrites relative `/releases/images/...` and `/releases/videos/...` paths to
//!   absolute hub URLs so uploaded banners and inline media render cleanly.

use crate::domain::release_note::{ReleaseNote, sanitize_commit_sha, sanitize_contributors_json};
use crate::domain::value_objects::markdown::Markdown;
use crate::infra::connect;
use crate::infra::pagination::{Paginated, PagingInfo};
use crate::prelude::*;
use std::sync::{LazyLock, RwLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(5 * 60);
const FAILURE_BACKOFF: Duration = Duration::from_secs(60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_SYNCED_RELEASES: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncedReleaseEntry {
    pub id: PrimaryKey,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub cover_url: String,
    #[serde(default)]
    pub contributors_json: String,
    #[serde(default)]
    pub commit_sha: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleasesFeedBody {
    pub releases: Vec<SyncedReleaseEntry>,
}

impl SyncedReleaseEntry {
    /// Builds a feed entry from a local `ReleaseNote` row, qualifying any relative
    /// `/releases/images/...` or `/releases/videos/...` media paths against
    /// `base_origin` so remote self-hosted nodes can display them directly.
    pub fn from_release_note(blog: &ReleaseNote, base_origin: &str) -> Self {
        let base = base_origin.trim_end_matches('/');
        let cover_url = blog
            .cover_url()
            .map(|u| absolutize_media_url(&u, base))
            .unwrap_or_default();
        let content = rewrite_relative_media_urls(blog.content.raw(), base);
        Self {
            id: blog.id,
            title: blog.title.clone(),
            content,
            cover_url,
            contributors_json: sanitize_contributors_json(&blog.contributors_json),
            commit_sha: sanitize_commit_sha(&blog.commit_sha),
            created_at: blog.created_at,
            updated_at: blog.updated_at,
        }
    }

    /// Converts a feed entry into a sanitized `ReleaseNote` view suitable for rendering
    /// with the standard release templates and MCP tools.
    pub fn into_release_note(self, fallback_base_origin: &str) -> ReleaseNote {
        let base = fallback_base_origin.trim_end_matches('/');
        let image_url = absolutize_media_url(&self.cover_url, base);
        let content = rewrite_relative_media_urls(&self.content, base);
        ReleaseNote {
            id: self.id,
            user_id: 0,
            title: self.title,
            content: Markdown::from(content),
            image_url,
            image_id: None,
            contributors_json: sanitize_contributors_json(&self.contributors_json),
            commit_sha: sanitize_commit_sha(&self.commit_sha),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

struct CachedFeed {
    fetched_at: Instant,
    releases: std::sync::Arc<Vec<ReleaseNote>>,
}

static RELEASE_FEED_CACHE: LazyLock<RwLock<Option<CachedFeed>>> =
    LazyLock::new(|| RwLock::new(None));
static LAST_FETCH_FAILURE: LazyLock<RwLock<Option<Instant>>> = LazyLock::new(|| RwLock::new(None));
static FETCH_SINGLEFLIGHT: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

fn absolutize_media_url(url: &str, base_origin: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if (trimmed.starts_with("/releases/images/") || trimmed.starts_with("/releases/videos/"))
        && !base_origin.is_empty()
    {
        format!("{base_origin}{trimmed}")
    } else if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        String::new()
    }
}

/// Rewrites relative `/releases/images/...` and `/releases/videos/...` paths in
/// Markdown links/images (`](/releases/images/...)`) so synced release notes
/// render media hosted on `homebody.cloud`.
pub fn rewrite_relative_media_urls(raw: &str, base_origin: &str) -> String {
    if base_origin.is_empty() {
        return raw.to_string();
    }
    let base = base_origin.trim_end_matches('/');
    raw.replace("](/releases/images/", &format!("]({base}/releases/images/"))
        .replace("](/releases/videos/", &format!("]({base}/releases/videos/"))
}

fn cached_releases_or_empty() -> std::sync::Arc<Vec<ReleaseNote>> {
    if let Ok(guard) = RELEASE_FEED_CACHE.read()
        && let Some(cached) = guard.as_ref()
    {
        return std::sync::Arc::clone(&cached.releases);
    }
    std::sync::Arc::new(Vec::new())
}

fn in_failure_backoff() -> bool {
    LAST_FETCH_FAILURE
        .read()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|t| t.elapsed() < FAILURE_BACKOFF)
}

/// Fetches releases from the configured hub (`HOMEBODY_CONNECT_URL`, defaulting
/// to `https://homebody.cloud`), using the in-memory 5-minute cache when fresh.
/// Coalesces concurrent refreshes via a singleflight lock and backs off for 60s
/// after a failed fetch so offline nodes do not stall every request.
pub async fn synced_releases() -> std::sync::Arc<Vec<ReleaseNote>> {
    if let Ok(guard) = RELEASE_FEED_CACHE.read()
        && let Some(cached) = guard.as_ref()
        && cached.fetched_at.elapsed() < CACHE_TTL
    {
        return std::sync::Arc::clone(&cached.releases);
    }
    if in_failure_backoff() {
        return cached_releases_or_empty();
    }

    let _guard = FETCH_SINGLEFLIGHT.lock().await;
    if let Ok(guard) = RELEASE_FEED_CACHE.read()
        && let Some(cached) = guard.as_ref()
        && cached.fetched_at.elapsed() < CACHE_TTL
    {
        return std::sync::Arc::clone(&cached.releases);
    }
    if in_failure_backoff() {
        return cached_releases_or_empty();
    }

    match fetch_from_hub().await {
        Ok(releases) => {
            if let Ok(mut fail_guard) = LAST_FETCH_FAILURE.write() {
                *fail_guard = None;
            }
            let shared = std::sync::Arc::new(releases);
            if let Ok(mut guard) = RELEASE_FEED_CACHE.write() {
                *guard = Some(CachedFeed {
                    fetched_at: Instant::now(),
                    releases: std::sync::Arc::clone(&shared),
                });
            }
            shared
        }
        Err(err) => {
            warn!(%err, "failed to sync releases from main site");
            if let Ok(mut fail_guard) = LAST_FETCH_FAILURE.write() {
                *fail_guard = Some(Instant::now());
            }
            cached_releases_or_empty()
        }
    }
}

/// Looks up a single release by ID from the synced feed.
pub async fn find_synced_release(id: PrimaryKey) -> Option<ReleaseNote> {
    synced_releases().await.iter().find(|b| b.id == id).cloned()
}

/// Warms the release feed cache in the background (called on startup and
/// hourly scheduler ticks on self-hosted nodes).
pub async fn warm_cache() {
    let _ = synced_releases().await;
}

/// Paginates an in-memory slice of synced releases using the same `PagingInfo`
/// clamping and `Paginated<T>` shape as `ReleaseNote::paginate_where`.
pub fn paginate_slice(items: &[ReleaseNote], paging: &PagingInfo) -> Paginated<ReleaseNote> {
    let (page, page_size) = paging.clamped();
    let total = items.len() as i64;
    let last_page = ((total + page_size - 1) / page_size).max(1);
    let page = page.clamp(1, last_page);
    let offset = ((page - 1) * page_size) as usize;
    let end = (offset + page_size as usize).min(items.len());
    let slice = if offset < items.len() {
        items[offset..end].to_vec()
    } else {
        Vec::new()
    };
    Paginated::new(slice, total, page, page_size)
}

async fn fetch_from_hub() -> Result<Vec<ReleaseNote>> {
    let base = connect::relay_url();
    if !cfg!(debug_assertions) && !base.starts_with("https://") {
        return Err(AppError::Internal(
            "Releases sync requires an https:// relay URL.".into(),
        ));
    }
    let url = format!("{}/api/releases/feed", base.trim_end_matches('/'));
    let resp = crate::infra::plugins::hooks::trusted_http_client()
        .get(&url)
        .timeout(FETCH_TIMEOUT)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Could not reach {url}: {e}")))?;

    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "Releases feed returned HTTP {}",
            resp.status()
        )));
    }

    let raw = crate::infra::plugins::hooks::read_response_capped(resp, 4 * 1024 * 1024)
        .await
        .map_err(|e| AppError::Internal(format!("Releases feed read failed: {e}")))?;
    let body: ReleasesFeedBody = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Internal(format!("Invalid releases feed payload: {e}")))?;

    let mut releases: Vec<ReleaseNote> = body
        .releases
        .into_iter()
        .take(MAX_SYNCED_RELEASES)
        .map(|entry| entry.into_release_note(&base))
        .collect();
    releases.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(releases)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_relative_release_media_paths_to_hub_origin() {
        let md =
            "Intro ![banner](/releases/images/abc123?w=800) and ![demo](/releases/videos/vid9)";
        let out = rewrite_relative_media_urls(md, "https://homebody.cloud/");
        assert_eq!(
            out,
            "Intro ![banner](https://homebody.cloud/releases/images/abc123?w=800) and ![demo](https://homebody.cloud/releases/videos/vid9)"
        );
    }

    #[test]
    fn absolutizes_only_safe_or_relative_release_media_urls() {
        assert_eq!(
            absolutize_media_url("/releases/images/img1", "https://homebody.cloud"),
            "https://homebody.cloud/releases/images/img1"
        );
        assert_eq!(
            absolutize_media_url("https://cdn.example.com/a.png", "https://homebody.cloud"),
            "https://cdn.example.com/a.png"
        );
        assert_eq!(
            absolutize_media_url("javascript:alert(1)", "https://homebody.cloud"),
            ""
        );
    }

    #[test]
    fn paginates_synced_releases_cleanly() {
        let blogs: Vec<ReleaseNote> = (1..=5)
            .map(|id| ReleaseNote {
                id,
                title: format!("v0.1.{id}"),
                ..ReleaseNote::default()
            })
            .collect();
        let page1 = paginate_slice(
            &blogs,
            &PagingInfo {
                page: Some(1),
                page_size: Some(2),
            },
        );
        assert_eq!(page1.total, 5);
        assert_eq!(page1.data.len(), 2);
        assert!(page1.has_next_page);
        assert!(!page1.has_previous_page);

        let page3 = paginate_slice(
            &blogs,
            &PagingInfo {
                page: Some(3),
                page_size: Some(2),
            },
        );
        assert_eq!(page3.data.len(), 1);
        assert!(!page3.has_next_page);
        assert!(page3.has_previous_page);

        let clamped = paginate_slice(
            &blogs,
            &PagingInfo {
                page: Some(99),
                page_size: Some(2),
            },
        );
        assert_eq!(clamped.page, 3);
        assert_eq!(clamped.data.len(), 1);
        assert!(!clamped.has_next_page);
        assert!(clamped.has_previous_page);
    }

    #[test]
    fn paginates_synced_releases_ten_at_a_time() {
        let releases: Vec<ReleaseNote> = (1..=25)
            .map(|id| ReleaseNote {
                id,
                title: format!("v0.1.{id}"),
                ..ReleaseNote::default()
            })
            .collect();
        let page1 = paginate_slice(
            &releases,
            &PagingInfo {
                page: Some(1),
                page_size: Some(10),
            },
        );
        assert_eq!(page1.total, 25);
        assert_eq!(page1.total_pages(), 3);
        assert_eq!(page1.data.len(), 10);
        assert_eq!(page1.start, 1);
        assert_eq!(page1.end, 10);
        assert!(page1.has_next_page);
        assert!(!page1.has_previous_page);

        let page3 = paginate_slice(
            &releases,
            &PagingInfo {
                page: Some(3),
                page_size: Some(10),
            },
        );
        assert_eq!(page3.data.len(), 5);
        assert_eq!(page3.start, 21);
        assert_eq!(page3.end, 25);
        assert!(!page3.has_next_page);
        assert!(page3.has_previous_page);
    }
}
