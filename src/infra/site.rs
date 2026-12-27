//! What every page shows that admins change at runtime: the active
//! announcement banner, feature toggles, and app settings. Cached briefly in
//! memory (and invalidated immediately on admin writes) so page renders don't
//! consume 3 database pool connections on every request.

use crate::domain::announcement::Announcement;
use crate::domain::app_settings::AppSettings;
use crate::domain::feature_toggle::{FeatureToggle, FeatureToggles};
use crate::infra::db::DbPool;
use crate::prelude::*;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct SiteSnapshot {
    pub banner: Option<Announcement>,
    pub toggles: FeatureToggles,
    pub settings: AppSettings,
}

#[derive(Default)]
pub struct SiteSnapshotCache {
    cached: RwLock<Option<(Instant, Arc<SiteSnapshot>)>>,
}

impl SiteSnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get_or_load(&self, db: &DbPool) -> Arc<SiteSnapshot> {
        {
            let guard = self.cached.read().unwrap_or_else(|e| e.into_inner());
            if let Some((loaded_at, snapshot)) = guard.as_ref()
                && loaded_at.elapsed() < CACHE_TTL
            {
                return Arc::clone(snapshot);
            }
        }
        let snapshot = Arc::new(SiteSnapshot::load(db).await);
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some((Instant::now(), Arc::clone(&snapshot)));
        snapshot
    }

    pub fn invalidate(&self) {
        let mut guard = self.cached.write().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }
}

impl SiteSnapshot {
    /// All queries run at once, so a cache miss waits for one round trip. If
    /// the database fails, the page still renders with defaults.
    pub async fn load(db: &DbPool) -> Self {
        let (banner, toggles, settings) = tokio::join!(
            Announcement::find_latest_active(db),
            FeatureToggle::all(db),
            AppSettings::load(db),
        );
        Self {
            banner: banner
                .inspect_err(|error| warn!(%error, "could not load the banner"))
                .unwrap_or_default(),
            toggles: FeatureToggles::new(
                toggles
                    .inspect_err(|error| warn!(%error, "could not load feature toggles"))
                    .unwrap_or_default(),
            ),
            settings: settings
                .inspect_err(|error| warn!(%error, "could not load app settings"))
                .unwrap_or_default(),
        }
    }
}
