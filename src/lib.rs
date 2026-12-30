use crate::domain::deployment::Deployment;
use crate::domain::one_time_passcode::OneTimePasscode;
use crate::domain::service::Service;
use crate::domain::sign_in::SignIn;
use crate::domain::user::User;
use crate::domain::user_note::UserNote;
use crate::domain::value_objects::admin_emails::AdminEmails;
use crate::infra::assets::AssetManifest;
use crate::infra::auth::jwt::Jwt;
use crate::infra::bytebury;
use crate::infra::db::SharedDatabase;
use crate::infra::encryption::Encryption;
use crate::infra::images::Images;
use crate::infra::payments::Stripe;
use crate::infra::plugins;
use crate::infra::seo::{self, SeoConfig, WebAppConfig};
use crate::infra::site::SiteSnapshotCache;
use crate::prelude::*;
use crate::use_cases::cloud::CloudUseCases;
use crate::use_cases::node::NodeUseCases;
use crate::use_cases::notifications::NotificationUseCases;
use crate::use_cases::orchestrator::OrchestratorUseCases;
use crate::use_cases::payments::PaymentsUseCases;
use crate::use_cases::plugin::PluginUseCases;
use crate::use_cases::release_note::ReleaseNoteUseCases;
use crate::use_cases::team::TeamUseCases;
use crate::use_cases::template::TemplateUseCases;
use crate::use_cases::user::UserUseCases;
use std::sync::Arc;

mod domain;
mod error;
pub mod infra;
mod prelude;
#[cfg(test)]
mod test_support;
mod use_cases;

pub use error::AppError;

pub struct AppState {
    pub db: SharedDatabase,
    pub app_name: String,
    pub seo: SeoConfig,
    pub web_app: WebAppConfig,
    pub assets: AssetManifest,
    pub site_cache: SiteSnapshotCache,
    pub user_use_cases: UserUseCases,
    pub release_note_use_cases: ReleaseNoteUseCases,
    pub orchestrator: OrchestratorUseCases,
    pub team_use_cases: TeamUseCases,
    pub template_use_cases: TemplateUseCases,
    pub plugin_use_cases: PluginUseCases,
    pub cloud_use_cases: CloudUseCases,
    pub node_use_cases: NodeUseCases,
    pub notification_use_cases: NotificationUseCases,
    pub images: Images,
    /// `None` when `STRIPE_SECRET_KEY` isn't set: billing is then switched off
    /// and its routes answer 404.
    pub payments_use_cases: Option<PaymentsUseCases>,
}

impl AppState {
    pub async fn new(db: SharedDatabase) -> Self {
        Encryption::init();
        User::encrypt_unencrypted_rows(db.as_ref())
            .await
            .expect("Failed to encrypt existing user rows");
        SignIn::encrypt_unencrypted_rows(db.as_ref())
            .await
            .expect("Failed to encrypt existing user_sign_ins rows");
        OneTimePasscode::encrypt_unencrypted_rows(db.as_ref())
            .await
            .expect("Failed to encrypt existing one_time_passcodes rows");
        UserNote::encrypt_unencrypted_rows(db.as_ref())
            .await
            .expect("Failed to encrypt existing user_notes rows");
        Jwt::encrypt_unencrypted_rows(db.as_ref())
            .await
            .expect("Failed to encrypt existing app_secrets rows");
        infra::encryption_rotation::encrypt_and_rotate_all(db.as_ref())
            .await
            .expect("Failed to encrypt/rotate auxiliary sensitive rows");
        Jwt::init(db.as_ref()).await;
        infra::push::init(db.as_ref()).await;
        plugins::seed_builtin_plugins(db.as_ref())
            .await
            .expect("Failed to seed built-in Homebody plugins");
        crate::domain::project_template::ProjectTemplate::seed_builtin_templates(db.as_ref())
            .await
            .expect("Failed to seed built-in Homebody project templates");
        let _ = Deployment::fail_interrupted_on_startup(db.as_ref()).await;
        let _ = Service::recover_interrupted_deploys(db.as_ref()).await;
        infra::source_picker::init_github_auth(db.as_ref()).await;
        infra::app_proxy::init_from_db(db.as_ref()).await;
        let bytebury = bytebury::init();
        let app_name = seo::app_name_from_env();
        let seo = SeoConfig::from_env(&app_name);
        let web_app = WebAppConfig::from_env(&app_name);
        let images = Images::new(db.clone(), bytebury);
        Self {
            release_note_use_cases: ReleaseNoteUseCases::new(db.clone(), images.clone()),
            orchestrator: OrchestratorUseCases::new(db.clone()),
            team_use_cases: TeamUseCases::new(db.clone()),
            template_use_cases: TemplateUseCases::new(db.clone()),
            plugin_use_cases: PluginUseCases::new(db.clone()),
            cloud_use_cases: CloudUseCases::new(db.clone()),
            node_use_cases: NodeUseCases::new(db.clone()),
            notification_use_cases: NotificationUseCases::new(db.clone()),
            user_use_cases: UserUseCases::new(
                db.clone(),
                Arc::new(AdminEmails::from_env()),
                images.clone(),
            ),
            images,
            app_name,
            seo,
            web_app,
            payments_use_cases: Stripe::from_env()
                .map(|stripe| PaymentsUseCases::new(&stripe, db.clone())),
            assets: AssetManifest::load("public"),
            site_cache: SiteSnapshotCache::new(),
            db,
        }
    }
}

impl AppState {
    #[cfg(test)]
    pub async fn new_for_test(db: SharedDatabase) -> Self {
        Jwt::init(db.as_ref()).await;
        let app_name = seo::app_name_from_env();
        let seo = SeoConfig::from_env(&app_name);
        let web_app = WebAppConfig::from_env(&app_name);
        let images = Images::new(db.clone(), bytebury::init());
        Self {
            release_note_use_cases: ReleaseNoteUseCases::new(db.clone(), images.clone()),
            orchestrator: OrchestratorUseCases::new(db.clone()),
            team_use_cases: TeamUseCases::new(db.clone()),
            template_use_cases: TemplateUseCases::new(db.clone()),
            plugin_use_cases: PluginUseCases::new(db.clone()),
            cloud_use_cases: CloudUseCases::new(db.clone()),
            node_use_cases: NodeUseCases::new(db.clone()),
            notification_use_cases: NotificationUseCases::new(db.clone()),
            user_use_cases: UserUseCases::new(
                db.clone(),
                Arc::new(AdminEmails::from_env()),
                images.clone(),
            ),
            images,
            app_name,
            seo,
            web_app,
            payments_use_cases: None,
            assets: AssetManifest::load("public"),
            site_cache: SiteSnapshotCache::new(),
            db,
        }
    }

    pub fn payments(&self) -> Result<&PaymentsUseCases> {
        self.payments_use_cases
            .as_ref()
            .ok_or_else(|| AppError::NotFound("Payments aren't set up here.".to_string()))
    }
}

pub type SharedState = Arc<AppState>;
