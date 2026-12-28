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
            ComputeProvider::list_for_user(state.db.as_ref(), user.id).await?,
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
    #[serde(default)]
    name: String,
    kind: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    credentials_json: String,
    #[serde(default)]
    aws_access_key_id: String,
    #[serde(default)]
    aws_secret_access_key: String,
    #[serde(default)]
    aws_cluster: String,
    #[serde(default)]
    do_api_token: String,
    #[serde(default)]
    do_project: String,
}

impl Validate for CreateProviderForm {
    fn validate(&self) -> Result<()> {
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
    let name = if form.name.trim().is_empty() {
        match kind {
            ProviderKind::SelfHosted => "In-House Docker".to_string(),
            ProviderKind::DigitalOcean => "DigitalOcean".to_string(),
            ProviderKind::Aws => "AWS".to_string(),
            ProviderKind::Gcp => "Google Cloud".to_string(),
        }
    } else {
        form.name.trim().to_string()
    };
    let region = if form.region.trim().is_empty() {
        match kind {
            ProviderKind::SelfHosted => "local".to_string(),
            ProviderKind::DigitalOcean => "nyc3".to_string(),
            ProviderKind::Aws => "us-east-1".to_string(),
            ProviderKind::Gcp => "us-central1".to_string(),
        }
    } else {
        form.region.trim().to_string()
    };
    let credentials_json = if kind == ProviderKind::DigitalOcean
        && form.credentials_json.trim().is_empty()
        && (!form.do_api_token.trim().is_empty() || !form.do_project.trim().is_empty())
    {
        let mut obj = serde_json::Map::new();
        if !form.do_api_token.trim().is_empty() {
            obj.insert(
                "api_token".to_string(),
                serde_json::Value::String(form.do_api_token.trim().to_string()),
            );
        }
        if !form.do_project.trim().is_empty() {
            obj.insert(
                "project".to_string(),
                serde_json::Value::String(form.do_project.trim().to_string()),
            );
        }
        serde_json::Value::Object(obj).to_string()
    } else if kind == ProviderKind::Aws
        && form.credentials_json.trim().is_empty()
        && (!form.aws_access_key_id.trim().is_empty()
            || !form.aws_secret_access_key.trim().is_empty())
    {
        let mut obj = serde_json::Map::new();
        if !form.aws_access_key_id.trim().is_empty() {
            obj.insert(
                "access_key_id".to_string(),
                serde_json::Value::String(form.aws_access_key_id.trim().to_string()),
            );
        }
        if !form.aws_secret_access_key.trim().is_empty() {
            obj.insert(
                "secret_access_key".to_string(),
                serde_json::Value::String(form.aws_secret_access_key.trim().to_string()),
            );
        }
        if !form.aws_cluster.trim().is_empty() {
            obj.insert(
                "cluster".to_string(),
                serde_json::Value::String(form.aws_cluster.trim().to_string()),
            );
        }
        serde_json::Value::Object(obj).to_string()
    } else {
        form.credentials_json.clone()
    };

    state
        .orchestrator
        .create_provider(
            &user,
            &name,
            kind,
            &region,
            &form.endpoint,
            &credentials_json,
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
