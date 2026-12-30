use crate::domain::Access;
use crate::domain::user::User;
use crate::domain::value_objects::reviewer_emails::ReviewerEmails;
use crate::infra::encryption;
use crate::prelude::*;

/// A feature an admin can switch on at `/admin/feature-toggles`. Each one has
/// a row in `feature_toggles` (added by a migration) holding whether it is on
/// and its value, if it takes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    /// Lets the addresses listed in `value` sign in with no emailed code.
    ReviewerSignIn,
}

impl Feature {
    pub const ALL: [Feature; 1] = [Feature::ReviewerSignIn];

    /// The row's `key` column.
    pub fn key(self) -> &'static str {
        match self {
            Feature::ReviewerSignIn => "reviewer_sign_in",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|feature| feature.key() == key)
    }

    pub fn name(self) -> &'static str {
        match self {
            Feature::ReviewerSignIn => "Reviewer sign-in (no code)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Feature::ReviewerSignIn => {
                "Lets the listed addresses sign in with no emailed code, for an outside reviewer (Google's OAuth verification, an app store) who can't read the inbox. Anyone who knows a listed address can use that account: use one nobody could guess, and switch this off when the review is over."
            }
        }
    }

    /// The label for the value field, or `None` if the feature takes no value.
    pub fn value_label(self) -> Option<&'static str> {
        match self {
            Feature::ReviewerSignIn => Some("Reviewer email addresses (comma-separated)"),
        }
    }

    /// The value to store, parsed from the form. An empty value is allowed,
    /// even while the toggle is on, so it can be filled in later: until then
    /// the feature does nothing.
    pub fn parse_value(self, raw: &str) -> Result<Option<String>> {
        let raw = raw.trim();
        Ok(match self {
            _ if raw.is_empty() => None,
            // Stored tidied: trimmed, lower-cased, duplicates dropped.
            Feature::ReviewerSignIn => Some(ReviewerEmails::parse(raw)?.to_string()),
        })
    }
}

#[derive(Debug, Clone, FromRow)]
pub struct FeatureToggle {
    pub id: PrimaryKey,
    pub key: String,
    pub enabled: bool,
    pub value: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl FeatureToggle {
    pub fn feature(&self) -> Option<Feature> {
        Feature::from_key(&self.key)
    }

    /// Every row the code knows a feature for, in `Feature::ALL` order. Rows
    /// for features since removed from the code are skipped.
    pub async fn all<'e, E>(exec: E) -> Result<Vec<FeatureToggle>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let mut toggles = sqlx::query_as!(
            FeatureToggle,
            "SELECT id, key, enabled, value, updated_at FROM feature_toggles"
        )
        .fetch_all(exec)
        .await?;
        for toggle in &mut toggles {
            toggle.value = encryption::decrypt_opt(toggle.value.as_deref())?;
        }
        toggles.retain(|toggle| toggle.feature().is_some());
        toggles.sort_by_key(|toggle| {
            Feature::ALL
                .iter()
                .position(|f| Some(*f) == toggle.feature())
        });
        Ok(toggles)
    }

    /// The feature's value, and only while the feature is on: switching a
    /// feature off must stop its value doing anything.
    pub async fn value<'e, E>(exec: E, feature: Feature) -> Result<Option<String>>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let value = sqlx::query_scalar!(
            "SELECT value FROM feature_toggles WHERE key = $1 AND enabled",
            feature.key()
        )
        .fetch_optional(exec)
        .await?;
        encryption::decrypt_opt(value.flatten().as_deref())
    }

    /// Whether the feature is on, read from the database, for a write that
    /// must not go through once it has been switched off.
    pub async fn is_on<'e, E>(exec: E, feature: Feature) -> Result<bool>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let on = sqlx::query_scalar!(
            "SELECT enabled FROM feature_toggles WHERE key = $1",
            feature.key()
        )
        .fetch_optional(exec)
        .await?;
        Ok(on.unwrap_or(false))
    }

    pub async fn find_by_id<'e, E>(exec: E, id: PrimaryKey) -> Result<FeatureToggle>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let mut toggle = sqlx::query_as!(
            FeatureToggle,
            "SELECT id, key, enabled, value, updated_at FROM feature_toggles WHERE id = $1",
            id
        )
        .fetch_one(exec)
        .await?;
        toggle.value = encryption::decrypt_opt(toggle.value.as_deref())?;
        Ok(toggle)
    }

    pub async fn update<'e, E>(
        exec: E,
        id: PrimaryKey,
        enabled: bool,
        value: Option<&str>,
    ) -> Result<()>
    where
        E: Executor<'e, Database = sqlx::Postgres>,
    {
        let encrypted_value = match value {
            Some(v) if !v.is_empty() => Some(encryption::encrypt(v)?),
            other => other.map(str::to_string),
        };
        sqlx::query!(
            "UPDATE feature_toggles SET enabled = $1, value = $2 WHERE id = $3",
            enabled,
            encrypted_value.as_deref(),
            id
        )
        .execute(exec)
        .await?;
        Ok(())
    }
}

/// Site settings: anyone may read them, only admins may change them.
impl Access<FeatureToggle> for User {
    fn can_write(&self, _: &FeatureToggle) -> bool {
        self.is_admin()
    }
}

/// The toggles as a page sees them (loaded by `infra::site`).
#[derive(Debug, Clone, Default)]
pub struct FeatureToggles(Vec<FeatureToggle>);

impl FeatureToggles {
    pub fn new(toggles: Vec<FeatureToggle>) -> Self {
        Self(toggles)
    }

    pub fn is_on(&self, feature: Feature) -> bool {
        self.0
            .iter()
            .any(|toggle| toggle.enabled && toggle.feature() == Some(feature))
    }

    /// The feature's value when it is on.
    pub fn value(&self, feature: Feature) -> Option<&str> {
        self.0
            .iter()
            .find(|toggle| toggle.enabled && toggle.feature() == Some(feature))
            .and_then(|toggle| toggle.value.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn toggle(enabled: bool, value: Option<&str>) -> FeatureToggle {
        FeatureToggle {
            id: 1,
            key: Feature::ReviewerSignIn.key().to_string(),
            enabled,
            value: value.map(str::to_string),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn an_empty_value_is_saved_as_none() {
        for feature in Feature::ALL {
            assert_eq!(feature.parse_value("  ").unwrap(), None);
        }
        let toggles = FeatureToggles::new(vec![toggle(true, None)]);
        assert!(toggles.is_on(Feature::ReviewerSignIn));
        assert_eq!(toggles.value(Feature::ReviewerSignIn), None);
    }

    #[test]
    fn a_value_only_counts_while_the_toggle_is_on() {
        let on = FeatureToggles::new(vec![toggle(true, Some("reviewer@example.com"))]);
        let off = FeatureToggles::new(vec![toggle(false, Some("reviewer@example.com"))]);
        assert_eq!(
            on.value(Feature::ReviewerSignIn),
            Some("reviewer@example.com")
        );
        assert_eq!(off.value(Feature::ReviewerSignIn), None);
        assert_eq!(
            FeatureToggles::default().value(Feature::ReviewerSignIn),
            None
        );
    }

    #[test]
    fn every_feature_round_trips_through_its_key() {
        for feature in Feature::ALL {
            assert_eq!(Feature::from_key(feature.key()), Some(feature));
        }
        assert_eq!(Feature::from_key("removed_feature"), None);
        assert_eq!(Feature::from_key("google_analytics"), None);
        assert_eq!(Feature::from_key("profile_photo_uploads"), None);
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn reviewer_sign_in_ships_off_and_updates_value(db: PgPool) {
        let toggles = FeatureToggle::all(&db).await.unwrap();
        let reviewer = toggles
            .iter()
            .find(|t| t.feature() == Some(Feature::ReviewerSignIn))
            .unwrap();
        assert!(
            !reviewer.enabled && reviewer.value.is_none(),
            "off by default"
        );

        FeatureToggle::update(&db, reviewer.id, true, Some("reviewer@example.com"))
            .await
            .unwrap();
        let toggles = FeatureToggles::new(FeatureToggle::all(&db).await.unwrap());
        assert_eq!(
            toggles.value(Feature::ReviewerSignIn),
            Some("reviewer@example.com")
        );
    }
}
