use crate::domain::user::User;
use crate::infra::build_worker::{self, CreatedWorkerPairing};
use crate::infra::capabilities;
use crate::infra::cloudflare;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct PairBuildWorkerUseCase {
    db: SharedDatabase,
}

impl PairBuildWorkerUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    async fn resolve_public_server_url(&self, fallback_origin: &str) -> String {
        let db = self.db.as_ref();
        if let Ok(Some(cfg)) = capabilities::load_db_config(db).await
            && !cfg.public_server_url.trim().is_empty()
        {
            return cfg
                .public_server_url
                .trim()
                .trim_end_matches('/')
                .to_string();
        }
        if let Ok(Some(hc)) = connect::load_client(db).await
            && !hc.dashboard_url.trim().is_empty()
        {
            return hc.dashboard_url.trim().trim_end_matches('/').to_string();
        }
        if let Ok(Some(cf)) = cloudflare::load_config(db).await
            && !cf.dashboard_url.trim().is_empty()
        {
            return cf.dashboard_url.trim().trim_end_matches('/').to_string();
        }
        fallback_origin.trim().trim_end_matches('/').to_string()
    }

    pub async fn pair_platform_worker(
        &self,
        admin: &User,
        name: &str,
        max_concurrent_builds: Option<i32>,
        fallback_origin: &str,
    ) -> Result<CreatedWorkerPairing> {
        crate::infra::api::ensure_local_host_admin(admin)?;
        let server_url = self.resolve_public_server_url(fallback_origin).await;
        build_worker::create_worker_pairing_for_owner(
            self.db.as_ref(),
            name,
            max_concurrent_builds,
            &server_url,
            None,
        )
        .await
    }

    pub async fn pair_personal_worker(
        &self,
        user: &User,
        name: &str,
        max_concurrent_builds: Option<i32>,
        fallback_origin: &str,
    ) -> Result<CreatedWorkerPairing> {
        crate::infra::api::ensure_projects_access(user)?;
        let server_url = self.resolve_public_server_url(fallback_origin).await;
        build_worker::create_worker_pairing_for_owner(
            self.db.as_ref(),
            name,
            max_concurrent_builds,
            &server_url,
            Some(user.id),
        )
        .await
    }
}
