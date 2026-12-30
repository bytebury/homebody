//! The daily jobs. The app runs them itself: once at startup, then every
//! hour. Each job works from the date and from what it has already done, so
//! running more often than daily changes nothing, and running at startup
//! catches up a service that has been asleep (serverless containers start fresh
//! on the next request).

use crate::SharedState;
use crate::infra::db::DbPool;
use crate::prelude::*;
use std::time::Duration;

const TICK_EVERY: Duration = Duration::from_secs(60 * 60);
const STARTUP_DELAY: Duration = Duration::from_secs(20);

/// Runs `run_tick` after a brief startup delay (so boot HTTP traffic isn't
/// contended) and then every `TICK_EVERY` on a background task.
pub fn start(state: SharedState) {
    tokio::spawn(async move {
        tokio::time::sleep(STARTUP_DELAY).await;
        let mut interval = tokio::time::interval(TICK_EVERY);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            run_tick(&state).await;
        }
    });
}

pub async fn run_tick(state: &SharedState) {
    info!("scheduler tick start");

    let Some(lease) = acquire_tick_lock(state.db.as_ref()).await else {
        return;
    };

    let (plan_res, signin_res, img_res, purge_res) = tokio::join!(
        state.user_use_cases.process_plan_expirations.execute(),
        state.user_use_cases.prune_sign_ins.execute(),
        state.release_note_use_cases.prune_images.execute(),
        state.orchestrator.purge_expired_scheduled_deletions(),
    );

    if let Err(error) = plan_res {
        error!(%error, "plan expiration job failed");
    }
    if let Err(error) = signin_res {
        error!(%error, "sign-in pruning job failed");
    }
    match img_res {
        Ok(0) => {}
        Ok(count) => info!(count, "deleted orphaned release note images"),
        Err(error) => error!(%error, "release note image pruning job failed"),
    }
    match purge_res {
        Ok(0) => {}
        Ok(count) => info!(
            count,
            "permanently tore down expired scheduled-deletion services"
        ),
        Err(error) => error!(%error, "scheduled service deletion purge job failed"),
    }

    let caps = crate::infra::capabilities::current();
    if caps.projects_enabled() {
        let (_, _, stale_fleet_res) = tokio::join!(
            crate::domain::status_page::DailyRollup::prune_older_than(state.db.as_ref(), 90),
            crate::domain::usage::UsageBucket::prune_older_than_days(state.db.as_ref(), 400),
            crate::domain::fleet::FleetDeployJob::fail_stale_running(state.db.as_ref(), None, 900),
        );
        if let Ok(count) = stale_fleet_res
            && count > 0
        {
            warn!(count, "recovered stale fleet deploy jobs");
        }
    }

    if !crate::infra::connect::is_relay_enabled() {
        let (backup_res, plugin_sync_res, template_sync_res, ()) = tokio::join!(
            crate::infra::backups::run_due_scheduled_backups(state.db.as_ref()),
            state.orchestrator.sync_plugin_registry_and_auto_upgrade(),
            state.orchestrator.sync_template_registry(),
            crate::infra::releases_sync::warm_cache(),
        );

        match backup_res {
            Ok(0) => {}
            Ok(count) => info!(count, "completed scheduled service backups"),
            Err(error) => error!(%error, "scheduled service backups job failed"),
        }
        match plugin_sync_res {
            Ok(report) => {
                if report.plugins_updated > 0 || report.services_auto_upgraded > 0 {
                    info!(
                        plugins_checked = report.plugins_checked,
                        plugins_updated = report.plugins_updated,
                        services_auto_upgraded = report.services_auto_upgraded,
                        cve_alerts_sent = report.cve_alerts_sent,
                        "synced official plugins from registry"
                    );
                }
            }
            Err(error) => {
                warn!(%error, "plugin registry sync skipped");
            }
        }
        if let Err(error) = template_sync_res {
            warn!(%error, "template registry sync skipped");
        }
    }

    release_tick_lock(state.db.as_ref(), lease).await;
    info!("scheduler tick done");
}

/// Claim the daily tick via a Postgres-backed lease. Only the caller that
/// wins the upsert proceeds; the rest log and skip. The 30-minute
/// `held_until` is a crash safety net — a caller that dies mid-tick won't
/// wedge the system for long — and is long enough for a tick that waits on
/// slow mail sends. The `held_until` it wrote is returned as the holder's
/// token for `release_tick_lock`.
async fn acquire_tick_lock(db: &DbPool) -> Option<DateTime<Utc>> {
    let result = sqlx::query_scalar!(
        r#"
        INSERT INTO scheduler_locks (key, held_until)
        VALUES ('daily', NOW() + INTERVAL '30 minutes')
        ON CONFLICT (key) DO UPDATE
          SET held_until = EXCLUDED.held_until
          WHERE scheduler_locks.held_until < NOW()
        RETURNING held_until
        "#,
    )
    .fetch_optional(db)
    .await;

    match result {
        Ok(Some(lease)) => Some(lease),
        Ok(None) => {
            info!("another tick already running; skipping");
            None
        }
        Err(error) => {
            error!(%error, "failed to acquire scheduler lock; skipping tick");
            None
        }
    }
}

/// Expire the lease on the happy path so the next tick (on any replica) can run
/// immediately instead of waiting for the safety window to lapse. Only the
/// lease this tick took is released: if it ran past `held_until` and another
/// replica has since taken the lease, that one is left alone.
async fn release_tick_lock(db: &DbPool, lease: DateTime<Utc>) {
    if let Err(error) = sqlx::query!(
        "UPDATE scheduler_locks SET held_until = NOW() - INTERVAL '1 second' WHERE key = 'daily' AND held_until = $1",
        lease,
    )
    .execute(db)
    .await
    {
        error!(%error, "failed to release scheduler lock — will expire on its own");
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn only_one_caller_holds_the_daily_lease(db: PgPool) {
        let lease = acquire_tick_lock(&db)
            .await
            .expect("first caller gets the lease");
        assert!(
            acquire_tick_lock(&db).await.is_none(),
            "a second replica skips"
        );
        release_tick_lock(&db, lease).await;
        assert!(
            acquire_tick_lock(&db).await.is_some(),
            "released, so the next tick runs"
        );
    }

    #[sqlx::test]
    async fn a_tick_that_outlived_its_lease_leaves_the_new_holder_alone(db: PgPool) {
        let stale = acquire_tick_lock(&db).await.unwrap();
        // The lease lapses and another replica takes it.
        sqlx::query("UPDATE scheduler_locks SET held_until = NOW() - INTERVAL '1 second'")
            .execute(&db)
            .await
            .unwrap();
        acquire_tick_lock(&db).await.expect("new holder");
        release_tick_lock(&db, stale).await;
        assert!(
            acquire_tick_lock(&db).await.is_none(),
            "the new holder still has it"
        );
    }
}
