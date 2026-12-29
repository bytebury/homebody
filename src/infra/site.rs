//! What every page shows that admins change at runtime: the active
//! announcement banner and feature toggles. Cached briefly in memory (and
//! invalidated immediately on admin writes) so page renders don't consume 2
//! database pool connections on every request.

use crate::domain::announcement::Announcement;
use crate::domain::feature_toggle::{FeatureToggle, FeatureToggles};
use crate::domain::release_note::ReleaseNote;
use crate::infra::connect;
use crate::infra::db::DbPool;
use crate::infra::self_update;
use crate::prelude::*;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct SiteSnapshot {
    pub banner: Option<Announcement>,
    pub toggles: FeatureToggles,
    pub latest_release_tag: Option<String>,
}

#[derive(Default)]
pub struct SiteSnapshotCache {
    cached: RwLock<Option<(Instant, Arc<SiteSnapshot>)>>,
    /// Serializes cache refreshes so an expiry or admin invalidation under
    /// concurrent traffic triggers a single database round trip instead of a
    /// thundering herd.
    refresh_lock: tokio::sync::Mutex<()>,
}

impl SiteSnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get_or_load(&self, db: &DbPool) -> Arc<SiteSnapshot> {
        if let Some(snapshot) = self.read_fresh() {
            return snapshot;
        }
        let _refresh = self.refresh_lock.lock().await;
        if let Some(snapshot) = self.read_fresh() {
            return snapshot;
        }
        let snapshot = Arc::new(SiteSnapshot::load(db).await);
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now(), Arc::clone(&snapshot)));
        snapshot
    }

    fn read_fresh(&self) -> Option<Arc<SiteSnapshot>> {
        let guard = self.cached.read().unwrap_or_else(|e| e.into_inner());
        guard
            .as_ref()
            .filter(|(loaded_at, _)| loaded_at.elapsed() < CACHE_TTL)
            .map(|(_, snapshot)| Arc::clone(snapshot))
    }

    pub fn invalidate(&self) {
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

impl SiteSnapshot {
    /// Both queries run at once, so a cache miss waits for one round trip. If
    /// the database fails, the page still renders with defaults.
    pub async fn load(db: &DbPool) -> Self {
        let (banner, toggles, latest_release) = tokio::join!(
            Announcement::find_latest_active(db),
            FeatureToggle::all(db),
            async {
                if connect::is_relay_enabled() {
                    ReleaseNote::latest_release(db).await.ok().flatten()
                } else {
                    None
                }
            },
        );
        let latest_release_tag = latest_release
            .as_ref()
            .and_then(|b| self_update::extract_release_version_tag(&b.title));
        Self {
            banner: banner
                .inspect_err(|error| warn!(%error, "could not load the banner"))
                .unwrap_or_default(),
            toggles: FeatureToggles::new(
                toggles
                    .inspect_err(|error| warn!(%error, "could not load feature toggles"))
                    .unwrap_or_default(),
            ),
            latest_release_tag,
        }
    }
}
