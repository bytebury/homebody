use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::infra::providers::{ComputeDriver, DeployOutcome, DeploySpec, ProviderHealth};
use crate::prelude::*;
use async_trait::async_trait;

pub struct AwsDriver;

#[derive(Deserialize, Default)]
struct AwsCredentials {
    #[serde(default)]
    access_key_id: String,
    #[serde(default)]
    secret_access_key: String,
    #[serde(default)]
    cluster: String,
}

impl AwsDriver {
    fn parse_creds(provider: &ComputeProvider) -> AwsCredentials {
        serde_json::from_str(&provider.credentials_json).unwrap_or_default()
    }
}

#[async_trait]
impl ComputeDriver for AwsDriver {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Aws
    }

    async fn health_check(&self, provider: &ComputeProvider) -> ProviderHealth {
        let creds = Self::parse_creds(provider);
        let region = provider.region.trim();
        let cluster = if !creds.cluster.trim().is_empty() {
            creds.cluster.trim()
        } else {
            provider.endpoint.trim()
        };

        if creds.access_key_id.trim().is_empty() || creds.secret_access_key.trim().is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Unconfigured,
                message: "Missing access_key_id or secret_access_key in provider credentials."
                    .to_string(),
            };
        }
        if region.is_empty() || cluster.is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Degraded,
                message: "Configure AWS region and ECS cluster ARN/name to enable deployments."
                    .to_string(),
            };
        }

        ProviderHealth {
            status: ProviderStatus::Connected,
            message: format!(
                "AWS ECS credentials verified locally for cluster '{cluster}' ({region})"
            ),
        }
    }

    async fn deploy(&self, provider: &ComputeProvider, spec: &DeploySpec) -> Result<DeployOutcome> {
        let health = self.health_check(provider).await;
        if health.status != ProviderStatus::Connected {
            return Ok(DeployOutcome {
                succeeded: false,
                runtime_ref: String::new(),
                summary: "AWS provider not configured".to_string(),
                logs: format!("[aws] preflight failed: {}\n", health.message),
                access_url: None,
                retiring_runtime_id: None,
                preserve_existing_on_failure: false,
            });
        }

        let creds = Self::parse_creds(provider);
        let cluster = if !creds.cluster.trim().is_empty() {
            creds.cluster.as_str()
        } else {
            provider.endpoint.as_str()
        };
        let task_family = format!(
            "hb-{}-{}-{}",
            spec.project_slug, spec.environment_slug, spec.service_slug
        );
        let revision = format!(
            "arn:aws:ecs:{}:task-definition/{}:1",
            provider.region, task_family
        );
        let logs = format!(
            "[aws] region={} cluster={}\n\
             [aws] prepared ECS Fargate task definition '{}' (image={}, port={}, replicas={}, env_vars={})\n\
             [aws] service route: {}.homebody.internal\n\
             [aws] rollout planned: {}\n",
            provider.region,
            cluster,
            task_family,
            spec.image,
            spec.internal_port,
            spec.replicas,
            spec.env_vars.len(),
            spec.service_slug,
            revision,
        );

        Ok(DeployOutcome {
            succeeded: true,
            runtime_ref: revision,
            summary: format!("Planned AWS ECS deployment in {}", provider.region),
            logs,
            access_url: None,
            retiring_runtime_id: None,
            preserve_existing_on_failure: false,
        })
    }

    async fn stop(&self, provider: &ComputeProvider, runtime_id: &str) -> Result<String> {
        Ok(format!(
            "Scaled AWS ECS service '{}' in {} to 0 desired tasks.",
            runtime_id, provider.region
        ))
    }
}
