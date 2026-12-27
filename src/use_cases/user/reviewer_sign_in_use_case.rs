use crate::domain::avatar;
use crate::domain::feature_toggle::{Feature, FeatureToggle};
use crate::domain::user::{AuthProvider, CreateUser, Role, User};
use crate::domain::value_objects::admin_emails::AdminEmails;
use crate::domain::value_objects::email::Email;
use crate::domain::value_objects::reviewer_emails::ReviewerEmails;
use crate::infra::db::SharedDatabase;
use crate::infra::images::Images;
use crate::prelude::*;
use crate::use_cases::user::register_user_use_case::RegisterUserUseCase;
use std::sync::Arc;

/// Signs in an address listed on the "Reviewer sign-in" feature toggle
/// without an emailed code, making the account the first time. See
/// `ReviewerEmails` for why this exists and what it costs.
pub struct ReviewerSignInUseCase {
    db: SharedDatabase,
    admins: Arc<AdminEmails>,
    register: RegisterUserUseCase,
}

impl ReviewerSignInUseCase {
    pub fn new(db: SharedDatabase, admins: Arc<AdminEmails>, images: Images) -> Self {
        Self {
            register: RegisterUserUseCase::new(db.clone(), admins.clone(), images),
            admins,
            db,
        }
    }

    /// Refuses a list an admin is about to save if it names an address from
    /// `ADMIN_EMAILS`: that would be an admin account with no sign-in check
    /// at all.
    pub fn refuse_admin_addresses(&self, list: &str) -> Result<()> {
        let reviewers = ReviewerEmails::parse(list)?;
        match reviewers.iter().find(|e| self.admins.contains(e.as_str())) {
            Some(admin) => Err(AppError::BadRequest(format!(
                "{} is an admin address (ADMIN_EMAILS); an admin must sign in with a code.",
                admin.as_str()
            ))),
            None => Ok(()),
        }
    }

    /// The account to start a session for, or `None` when the toggle is off,
    /// `email` isn't on its list, or the account may not be signed in this
    /// way. `None` means "carry on with the ordinary emailed code", so
    /// nothing about the response tells a stranger which addresses are
    /// listed.
    pub async fn execute(&self, email: &Email, ip: &str) -> Result<Option<User>> {
        let Some(list) = FeatureToggle::value(self.db.as_ref(), Feature::ReviewerSignIn).await?
        else {
            return Ok(None);
        };
        // The list was checked when it was saved; one that no longer parses
        // lets nobody in.
        let reviewers = ReviewerEmails::parse(&list).unwrap_or_default();
        if !reviewers.contains(email) || self.admins.contains(email.as_str()) {
            return Ok(None);
        }

        let existing = match User::find_by_email(self.db.as_ref(), email.as_str()).await {
            Ok(user) => Some(user),
            Err(AppError::NotFound(_)) => None,
            Err(error) => return Err(error),
        };
        // An admin can be made from the user page as well as `ADMIN_EMAILS`,
        // and no admin account is ever opened by its address alone.
        if existing.as_ref().is_some_and(|u| u.is_admin() || u.locked) {
            return Ok(None);
        }
        let mut request = match &existing {
            Some(user) => {
                if !user.verified {
                    User::mark_verified(self.db.as_ref(), user.id).await?;
                }
                CreateUser::from_existing(user, ip.to_string())
            }
            None => CreateUser {
                country_id: None,
                region_id: None,
                city_id: None,
                email: email.to_string(),
                first_name: "App".to_string(),
                last_name: Some("Reviewer".to_string()),
                full_name: "App Reviewer".to_string(),
                image_url: avatar::random(),
                role: Role::Free,
                verified: true,
                auth_provider: AuthProvider::Email,
                locked: false,
                last_known_ip: ip.to_string(),
            },
        };
        request.verified = true;

        // The same path every other sign-in takes: it refreshes the location
        // and lock signals and records the sign-in.
        let user = self.register.sign_in(existing, &mut request).await?;
        if user.is_admin() || user.locked || !user.verified {
            return Ok(None);
        }
        warn!(
            user_id = user.id,
            "reviewer signed in without a code (Reviewer sign-in toggle)"
        );
        Ok(Some(user))
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use crate::test_support::insert_user;
    use sqlx::PgPool;

    fn email(address: &str) -> Email {
        Email::parse(address).unwrap()
    }

    fn use_case(db: &PgPool) -> ReviewerSignInUseCase {
        let admins = AdminEmails::parse("boss@example.com").unwrap();
        ReviewerSignInUseCase::new(
            Arc::new(db.clone()),
            Arc::new(admins),
            crate::test_support::FakeBytebury::get().images(db),
        )
    }

    /// Saves the toggle the way the admin page does.
    async fn set_toggle(db: &PgPool, enabled: bool, list: &str) {
        sqlx::query("UPDATE feature_toggles SET enabled = $1, value = $2 WHERE key = $3")
            .bind(enabled)
            .bind(list)
            .bind(Feature::ReviewerSignIn.key())
            .execute(db)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn a_listed_address_gets_a_verified_free_account(db: PgPool) {
        set_toggle(&db, true, "review@example.com").await;
        let user = use_case(&db)
            .execute(&email("Review@Example.com"), "10.0.9.1")
            .await
            .unwrap()
            .expect("signed in");
        assert_eq!(user.email, "review@example.com");
        assert!(user.verified);
        assert!(user.is_free());
    }

    #[sqlx::test]
    async fn an_existing_account_keeps_its_plan(db: PgPool) {
        set_toggle(&db, true, "review@example.com").await;
        insert_user(&db, "review@example.com", Role::Professional, "10.0.9.2").await;
        let user = use_case(&db)
            .execute(&email("review@example.com"), "10.0.9.2")
            .await
            .unwrap()
            .expect("signed in");
        assert!(user.is_pro());
    }

    #[sqlx::test]
    async fn nobody_is_let_in_while_the_toggle_is_off(db: PgPool) {
        let reviewer = email("review@example.com");
        let signed_in = |outcome: Result<Option<User>>| outcome.unwrap().is_some();

        // Ships off, with no list.
        assert!(!signed_in(
            use_case(&db).execute(&reviewer, "10.0.9.3").await
        ));
        set_toggle(&db, false, "review@example.com").await;
        assert!(!signed_in(
            use_case(&db).execute(&reviewer, "10.0.9.3").await
        ));
        set_toggle(&db, true, "review@example.com").await;
        assert!(signed_in(
            use_case(&db).execute(&reviewer, "10.0.9.3").await
        ));
        set_toggle(&db, false, "review@example.com").await;
        assert!(!signed_in(
            use_case(&db).execute(&reviewer, "10.0.9.3").await
        ));
    }

    #[sqlx::test]
    async fn an_unlisted_address_is_left_to_the_emailed_code(db: PgPool) {
        set_toggle(&db, true, "review@example.com").await;
        insert_user(&db, "someone@example.com", Role::Free, "10.0.9.4").await;
        let outcome = use_case(&db)
            .execute(&email("someone@example.com"), "10.0.9.4")
            .await
            .unwrap();
        assert!(outcome.is_none());
    }

    #[sqlx::test]
    async fn an_admin_is_never_let_in_this_way(db: PgPool) {
        // An address from ADMIN_EMAILS can't be saved on the list…
        assert!(
            use_case(&db)
                .refuse_admin_addresses("review@example.com, Boss@example.com")
                .is_err()
        );
        assert!(
            use_case(&db)
                .refuse_admin_addresses("review@example.com")
                .is_ok()
        );
        // …and is turned away even if it were stored some other way.
        set_toggle(&db, true, "boss@example.com, review@example.com").await;
        let listed_admin = use_case(&db)
            .execute(&email("boss@example.com"), "10.0.9.5")
            .await
            .unwrap();
        assert!(listed_admin.is_none());

        // So is a reviewer account that was later made an admin.
        insert_user(&db, "review@example.com", Role::Admin, "10.0.9.6").await;
        let made_admin = use_case(&db)
            .execute(&email("review@example.com"), "10.0.9.6")
            .await
            .unwrap();
        assert!(made_admin.is_none());
    }
}
