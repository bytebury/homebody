use crate::domain::avatar;
use crate::domain::sign_in::SignIn;
use crate::domain::team::Team;
use crate::domain::user::{AuthProvider, CreateUser, Role, User};
use crate::domain::value_objects::email::Email;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::prelude::*;

pub struct CloudSsoUseCase {
    db: SharedDatabase,
}

impl CloudSsoUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    /// Completes 1-click federated SSO from `homebody.cloud` on a self-hosted
    /// node. Rejects locked local accounts rather than silently unlocking them.
    pub async fn complete(&self, token: &str, ip: String) -> Result<User> {
        if connect::is_relay_enabled() {
            return Err(AppError::NotFound("Not found.".into()));
        }

        let db = self.db.as_ref();
        let payload = connect::verify_client_sso_token(db, token).await?;
        let email = Email::parse(&payload.email)?;
        let auth_provider = if payload.auth_provider.eq_ignore_ascii_case("google") {
            AuthProvider::Google
        } else if payload.auth_provider.eq_ignore_ascii_case("github") {
            AuthProvider::Github
        } else {
            AuthProvider::Email
        };
        let is_oauth = auth_provider.is_oauth();
        let synced_image_url = if payload.image_url.trim().is_empty() {
            avatar::random()
        } else {
            payload.image_url.clone()
        };

        let client_cfg = connect::load_client(db).await.ok().flatten();
        let is_owner = payload.is_node_owner
            || client_cfg.as_ref().is_some_and(|cfg| {
                !cfg.linked_account_email.trim().is_empty()
                    && cfg
                        .linked_account_email
                        .eq_ignore_ascii_case(email.as_str())
            });
        let initial_role = if is_owner { Role::Admin } else { Role::Free };

        let profile_snapshot = CreateUser {
            country_id: None,
            region_id: None,
            city_id: None,
            email: email.to_string(),
            first_name: payload.first_name.clone(),
            last_name: payload.last_name.clone(),
            full_name: payload.full_name.clone(),
            image_url: synced_image_url,
            role: initial_role,
            verified: true,
            auth_provider,
            locked: false,
            last_known_ip: ip.clone(),
        };

        let mut user = match User::find_by_email(db, email.as_str()).await {
            Ok(existing) => {
                if existing.locked {
                    return Err(AppError::Forbidden(
                        "This account is locked on this Homebody server.".into(),
                    ));
                }
                if is_oauth {
                    User::convert_to_oauth(db, existing.id, &profile_snapshot).await?;
                    User::find_by_id(db, existing.id).await?
                } else {
                    if !existing.verified {
                        User::mark_verified(db, existing.id).await?;
                    }
                    existing
                }
            }
            Err(AppError::NotFound(_)) => User::create(db, &profile_snapshot).await?,
            Err(err) => return Err(err),
        };

        if is_owner && !user.is_admin() {
            User::set_role(db, user.id, &Role::Admin).await?;
            user.role = Role::Admin;
        }
        if !payload.teams.is_empty()
            && let Err(err) = Team::sync_from_cloud(db, &user, &payload.teams).await
        {
            warn!(user_id = user.id, %err, "failed to sync homebody.cloud teams during SSO");
        }
        let _ = Team::bind_pending_invites(db, &user).await;
        let sign_in = CreateUser::from_existing(&user, ip);
        let user = User::update_sign_in_fields(db, user.id, &sign_in, false).await?;
        SignIn::record(db, user.id, &user.last_known_ip, None, None, None).await?;
        info!(
            user_id = user.id,
            is_owner, "signed in via homebody.cloud SSO"
        );
        Ok(user)
    }
}
