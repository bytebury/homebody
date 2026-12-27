use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::ProviderKind;
use crate::infra::api::SharedContext;
use crate::infra::api::extract::current_user::CurrentUser;
use crate::infra::api::extract::maybe_current_user::MaybeCurrentUser;
use crate::infra::api::extract::validated_form::ValidatedForm;
use crate::infra::seo::PageMeta;
use crate::prelude::*;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/providers", get(list_providers).post(create_provider))
        .route("/providers/new", get(new_provider_modal))
        .route("/providers/{id}/check", post(check_provider))
        .route("/providers/{id}", delete(delete_provider))
}

#[derive(Template, WebTemplate)]
#[template(path = "providers/index.html")]
struct ProvidersIndexTemplate {
    shared: SharedContext,
    providers: Vec<ComputeProvider>,
}

async fn list_providers(
    MaybeCurrentUser(user): MaybeCurrentUser,
    State(state): State<SharedState>,
) -> Result<impl IntoResponse> {
    let (providers, meta) = match &user {
        Some(user) => (
            state.orchestrator.ensure_default_provider(user).await?,
            PageMeta::new()
                .title("Compute Providers")
                .robots("noindex,nofollow"),
        ),
        None => (
            Vec::new(),
            PageMeta::new().title("Compute Providers").description(
                "Run completely in-house on Docker Engine, or attach AWS and GCP targets behind Homebody's unified driver trait.",
            ),
        ),
    };

    Ok(ProvidersIndexTemplate {
        shared: SharedContext::new(&state)
            .await
            .with_user(user)
            .with_canonical_path("/providers")
            .with_meta(meta),
        providers,
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "providers/_new_provider.html")]
struct NewProviderModal;

async fn new_provider_modal(CurrentUser(_user): CurrentUser) -> impl IntoResponse {
    NewProviderModal
}

#[derive(Deserialize)]
struct CreateProviderForm {
    name: String,
    kind: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    credentials_json: String,
}

impl Validate for CreateProviderForm {
    fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(AppError::BadRequest("Provider name is required.".into()));
        }
        ProviderKind::parse(&self.kind)?;
        Ok(())
    }
}

async fn create_provider(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    headers: HeaderMap,
    ValidatedForm(form): ValidatedForm<CreateProviderForm>,
) -> Result<impl IntoResponse> {
    let kind = ProviderKind::parse(&form.kind)?;
    state
        .orchestrator
        .create_provider(
            &user,
            &form.name,
            kind,
            &form.region,
            &form.endpoint,
            &form.credentials_json,
        )
        .await?;
    Ok(redirect!("/providers", &headers))
}

async fn check_provider(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.orchestrator.check_provider_health(&user, id).await?;
    Ok(refresh!(&headers))
}

async fn delete_provider(
    CurrentUser(user): CurrentUser,
    State(state): State<SharedState>,
    Path(id): Path<PrimaryKey>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    state.orchestrator.delete_provider(&user, id).await?;
    Ok(redirect!("/providers", &headers))
}
