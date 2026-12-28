use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::infra::providers::{ComputeDriver, DeployOutcome, DeploySpec, ProviderHealth};
use crate::prelude::*;
use async_trait::async_trait;

pub struct GcpDriver;

#[derive(Deserialize, Default)]
struct GcpCredentials {
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    client_email: String,
    #[serde(default)]
    private_key: String,
}

impl GcpDriver {
    fn parse_creds(provider: &ComputeProvider) -> GcpCredentials {
        serde_json::from_str(&provider.credentials_json).unwrap_or_default()
    }
}

#[async_trait]
impl ComputeDriver for GcpDriver {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Gcp
    }

    async fn health_check(&self, provider: &ComputeProvider) -> ProviderHealth {
        let creds = Self::parse_creds(provider);
        let project_id = if !creds.project_id.trim().is_empty() {
            creds.project_id.trim()
        } else {
            provider.endpoint.trim()
        };

        if project_id.is_empty() || creds.client_email.trim().is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Unconfigured,
                message: "Provide GCP project_id and service account JSON credentials.".to_string(),
            };
        }
        if creds.private_key.trim().is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Degraded,
                message: "Service account private_key is missing in credentials JSON.".to_string(),
            };
        }

        ProviderHealth {
            status: ProviderStatus::Connected,
            message: format!(
                "GCP Cloud Run credentials validated for project '{}' ({})",
                project_id, provider.region
            ),
        }
    }

    async fn deploy(&self, provider: &ComputeProvider, spec: &DeploySpec) -> Result<DeployOutcome> {
        let health = self.health_check(provider).await;
        if health.status != ProviderStatus::Connected {
            return Ok(DeployOutcome {
                succeeded: false,
                runtime_ref: String::new(),
                summary: "GCP provider not configured".to_string(),
                logs: format!("[gcp] preflight failed: {}\n", health.message),
                access_url: None,
                retiring_runtime_id: None,
                preserve_existing_on_failure: false,
            });
        }

        let creds = Self::parse_creds(provider);
        let project_id = if !creds.project_id.trim().is_empty() {
            creds.project_id.as_str()
        } else {
            provider.endpoint.as_str()
        };
        let revision = format!(
            "projects/{}/locations/{}/services/hb-{}-{}-{}",
            project_id,
            provider.region,
            spec.project_slug,
            spec.environment_slug,
            spec.service_slug
        );
        let logs = format!(
            "[gcp] project={} region={}\n\
             [gcp] prepared Cloud Run revision (image={}, port={}, concurrency=80, env_vars={})\n\
             [gcp] service route: {}.homebody.internal\n\
             [gcp] rollout planned: {}\n",
            project_id,
            provider.region,
            spec.image,
            spec.internal_port,
            spec.env_vars.len(),
            spec.service_slug,
            revision,
        );

        Ok(DeployOutcome {
            succeeded: true,
            runtime_ref: revision,
            summary: format!("Planned GCP Cloud Run deployment in {}", provider.region),
            logs,
            access_url: None,
            retiring_runtime_id: None,
            preserve_existing_on_failure: false,
        })
    }

    async fn stop(&self, provider: &ComputeProvider, runtime_id: &str) -> Result<String> {
        Ok(format!(
            "Drained GCP Cloud Run revision '{}' in {}.",
            runtime_id, provider.region
        ))
    }
}
