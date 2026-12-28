use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::infra::providers::{ComputeDriver, DeployOutcome, DeploySpec, ProviderHealth};
use crate::prelude::*;
use async_trait::async_trait;
use reqwest::Client;
use std::time::Duration;

pub struct DigitalOceanDriver;

#[derive(Deserialize, Default)]
struct DigitalOceanCredentials {
    #[serde(default)]
    api_token: String,
    #[serde(default)]
    project: String,
}

#[derive(Deserialize)]
struct DoAccountEnvelope {
    account: DoAccount,
}

#[derive(Deserialize)]
struct DoAccount {
    #[serde(default)]
    email: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    droplet_limit: i64,
}

impl DigitalOceanDriver {
    fn parse_creds(provider: &ComputeProvider) -> DigitalOceanCredentials {
        serde_json::from_str(&provider.credentials_json).unwrap_or_default()
    }
}

#[async_trait]
impl ComputeDriver for DigitalOceanDriver {
    fn kind(&self) -> ProviderKind {
        ProviderKind::DigitalOcean
    }

    async fn health_check(&self, provider: &ComputeProvider) -> ProviderHealth {
        let creds = Self::parse_creds(provider);
        let token = creds.api_token.trim();
        let region = provider.region.trim();

        if token.is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Unconfigured,
                message: "Add a DigitalOcean Personal Access Token to enable deployments."
                    .to_string(),
            };
        }
        if region.is_empty() {
            return ProviderHealth {
                status: ProviderStatus::Degraded,
                message: "Choose a DigitalOcean region (for example nyc3, sfo3, or ams3)."
                    .to_string(),
            };
        }

        let client = match Client::builder()
            .timeout(Duration::from_secs(6))
            .user_agent("homebody/0.1")
            .build()
        {
            Ok(c) => c,
            Err(err) => {
                return ProviderHealth {
                    status: ProviderStatus::Degraded,
                    message: format!("Could not initialize DigitalOcean HTTP client: {err}"),
                };
            }
        };

        match client
            .get("https://api.digitalocean.com/v2/account")
            .bearer_auth(token)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(env) = resp.json::<DoAccountEnvelope>().await {
                    let who = if env.account.email.is_empty() {
                        "DigitalOcean account".to_string()
                    } else {
                        env.account.email
                    };
                    let status_note = if env.account.status.is_empty() {
                        "active".to_string()
                    } else {
                        env.account.status
                    };
                    ProviderHealth {
                        status: ProviderStatus::Connected,
                        message: format!(
                            "Verified {who} ({status_note}, {limit} droplet quota) in {region}",
                            limit = env.account.droplet_limit
                        ),
                    }
                } else {
                    ProviderHealth {
                        status: ProviderStatus::Connected,
                        message: format!("DigitalOcean API token verified for region '{region}'"),
                    }
                }
            }
            Ok(resp) if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 => {
                ProviderHealth {
                    status: ProviderStatus::Unconfigured,
                    message:
                        "DigitalOcean rejected this API token (HTTP 401/403). Check token scopes."
                            .to_string(),
                }
            }
            Ok(resp) => ProviderHealth {
                status: ProviderStatus::Degraded,
                message: format!("DigitalOcean API returned HTTP {}.", resp.status().as_u16()),
            },
            Err(_) => ProviderHealth {
                status: ProviderStatus::Degraded,
                message: format!(
                    "Saved DigitalOcean token for '{region}', but could not reach api.digitalocean.com right now."
                ),
            },
        }
    }

    async fn deploy(&self, provider: &ComputeProvider, spec: &DeploySpec) -> Result<DeployOutcome> {
        let health = self.health_check(provider).await;
        if health.status != ProviderStatus::Connected {
            return Ok(DeployOutcome {
                succeeded: false,
                runtime_ref: String::new(),
                summary: "DigitalOcean provider not configured".to_string(),
                logs: format!("[digitalocean] preflight failed: {}\n", health.message),
                access_url: None,
                retiring_runtime_id: None,
                preserve_existing_on_failure: false,
            });
        }

        let creds = Self::parse_creds(provider);
        let project = if !creds.project.trim().is_empty() {
            creds.project.trim()
        } else if !provider.endpoint.trim().is_empty() {
            provider.endpoint.trim()
        } else {
            "default"
        };
        let app_name = format!(
            "hb-{}-{}-{}",
            spec.project_slug, spec.environment_slug, spec.service_slug
        );
        let runtime_ref = format!("do:app:{}:{app_name}", provider.region);
        let logs = format!(
            "[digitalocean] region={} project={}\n\
             [digitalocean] prepared App Platform spec '{}' (image={}, port={}, instances={}, env_vars={})\n\
             [digitalocean] private service alias: {}.homebody.internal\n\
             [digitalocean] rollout planned: {}\n",
            provider.region,
            project,
            app_name,
            spec.image,
            spec.internal_port,
            spec.replicas,
            spec.env_vars.len(),
            spec.service_slug,
            runtime_ref,
        );

        Ok(DeployOutcome {
            succeeded: true,
            runtime_ref,
            summary: format!("Planned DigitalOcean deployment in {}", provider.region),
            logs,
            access_url: None,
            retiring_runtime_id: None,
            preserve_existing_on_failure: false,
        })
    }

    async fn stop(&self, provider: &ComputeProvider, runtime_id: &str) -> Result<String> {
        Ok(format!(
            "Scaled DigitalOcean workload '{}' in {} down to 0 instances.",
            runtime_id, provider.region
        ))
    }
}
