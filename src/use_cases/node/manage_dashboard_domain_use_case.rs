use crate::domain::service::Service;
use crate::domain::user::User;
use crate::infra::cloudflare;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::infra::node;
use crate::prelude::*;

pub struct ManageDashboardDomainUseCase {
    db: SharedDatabase,
}

impl ManageDashboardDomainUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn publish(&self, user: &User, zone_id: &str, subdomain: &str) -> Result<String> {
        if connect::is_relay_enabled() {
            return Err(AppError::Forbidden(
                "Dashboard domain management is only available on self-hosted Homebody servers."
                    .into(),
            ));
        }
        if !user.is_admin() {
            return Err(AppError::Forbidden(
                "Admin privileges are required to publish the Homebody dashboard domain.".into(),
            ));
        }
        let db = self.db.as_ref();
        let cf = cloudflare::load_config(db).await?.ok_or_else(|| {
            AppError::BadRequest("Connect your Cloudflare API token first on the Node page.".into())
        })?;
        let zone_name = cf
            .zone_for_id(zone_id.trim())
            .map(|z| z.name.clone())
            .unwrap_or_default();
        let hostname = cloudflare::build_hostname(subdomain, &zone_name)?;
        if let Some(owner_svc_id) = Service::find_domain_owner(db, &hostname).await? {
            return Err(AppError::BadRequest(format!(
                "`{hostname}` is already published by service #{owner_svc_id}. Remove it from that service or pick another subdomain."
            )));
        }
        let local_target = format!("http://127.0.0.1:{}", node::configured_port());
        let https_url =
            cloudflare::publish_hostname(&cf, zone_id.trim(), &hostname, &local_target).await?;
        cloudflare::save_dashboard_url(db, &https_url).await?;
        Ok(https_url)
    }

    pub async fn remove(&self, user: &User) -> Result<()> {
        if connect::is_relay_enabled() {
            return Err(AppError::Forbidden(
                "Dashboard domain management is only available on self-hosted Homebody servers."
                    .into(),
            ));
        }
        if !user.is_admin() {
            return Err(AppError::Forbidden(
                "Admin privileges are required to remove the Homebody dashboard domain.".into(),
            ));
        }
        let db = self.db.as_ref();
        if let Some(cf) = cloudflare::load_config(db).await?
            && let Some(hostname) = cloudflare::hostname_from_url(&cf.dashboard_url)
        {
            let _ = cloudflare::remove_hostname(&cf, &hostname).await;
        }
        cloudflare::save_dashboard_url(db, "").await
    }
}
