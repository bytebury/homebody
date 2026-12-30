use crate::domain::release_note::ReleaseNote;
use crate::domain::user::User;
use crate::infra::db::SharedDatabase;
use crate::infra::github_releases::{self, DraftedRelease, PreviousReleaseRef};
use crate::prelude::*;

pub struct DraftReleaseInput<'a> {
    pub repo: &'a str,
    pub from_ref: &'a str,
    pub to_ref: &'a str,
    pub version: &'a str,
    pub limit: Option<usize>,
}

pub struct DraftReleaseFromGithubUseCase {
    db: SharedDatabase,
}

impl DraftReleaseFromGithubUseCase {
    pub fn new(db: SharedDatabase) -> Self {
        Self { db }
    }

    pub async fn execute(
        &self,
        admin: &User,
        input: DraftReleaseInput<'_>,
    ) -> Result<DraftedRelease> {
        crate::infra::api::ensure_cloud_hub_admin(admin)?;
        let prev = ReleaseNote::latest_release(self.db.as_ref())
            .await
            .ok()
            .flatten()
            .map(|b| PreviousReleaseRef::from_release_note(&b));
        let limit = input.limit.unwrap_or(30).clamp(1, 100);
        github_releases::draft_release_from_github(
            (!input.repo.trim().is_empty()).then_some(input.repo.trim()),
            (!input.from_ref.trim().is_empty()).then_some(input.from_ref.trim()),
            (!input.to_ref.trim().is_empty()).then_some(input.to_ref.trim()),
            (!input.version.trim().is_empty()).then_some(input.version.trim()),
            prev.as_ref(),
            limit,
        )
        .await
    }
}
