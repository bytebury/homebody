pub mod aws;
pub mod digitalocean;
pub mod docker;
pub mod gcp;

use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::prelude::*;
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
pub struct ProviderHealth {
    pub status: ProviderStatus,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct DeploySpec {
    pub project_slug: String,
    pub environment_slug: String,
    pub service_slug: String,
    pub image: String,
    pub git_repo: String,
    pub git_branch: String,
    pub start_command: String,
    pub internal_port: i32,
    pub public_domain: String,
    pub expose_loopback: bool,
    pub reuse_cached_image: bool,
    pub cdn_caching: bool,
    pub replicas: i32,
    pub env_vars: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct DeployOutcome {
    pub succeeded: bool,
    pub runtime_ref: String,
    pub summary: String,
    pub logs: String,
    pub access_url: Option<String>,
    /// Previous healthy container/revision to gracefully drain and remove
    /// AFTER live traffic has atomically switched to the new deployment.
    pub retiring_runtime_id: Option<String>,
    /// True when a blue/green rollout failed its readiness check and rolled
    /// back automatically, leaving the previously running slot healthy & live.
    pub preserve_existing_on_failure: bool,
}

pub type LogSender = tokio::sync::mpsc::UnboundedSender<String>;

/// Pluggable compute backend. Self-hosted Docker Engine, AWS, GCP, and future
/// community provider plugins all implement this contract.
#[async_trait]
pub trait ComputeDriver: Send + Sync {
    fn kind(&self) -> ProviderKind;
    async fn health_check(&self, provider: &ComputeProvider) -> ProviderHealth;
    async fn deploy(&self, provider: &ComputeProvider, spec: &DeploySpec) -> Result<DeployOutcome>;
    async fn deploy_with_logs(
        &self,
        provider: &ComputeProvider,
        spec: &DeploySpec,
        log_tx: Option<LogSender>,
    ) -> Result<DeployOutcome> {
        let outcome = self.deploy(provider, spec).await?;
        if let Some(tx) = log_tx
            && !outcome.logs.is_empty()
        {
            let _ = tx.send(outcome.logs.clone());
        }
        Ok(outcome)
    }
    async fn stop(&self, provider: &ComputeProvider, runtime_id: &str) -> Result<String>;
    async fn container_logs(
        &self,
        _provider: &ComputeProvider,
        _runtime_id: &str,
    ) -> Option<String> {
        None
    }
    /// Adds a new private DNS alias on the environment network for an already-running
    /// container when a service is renamed, preserving uptime and data.
    async fn update_network_alias(
        &self,
        _provider: &ComputeProvider,
        _project_slug: &str,
        _environment_slug: &str,
        _runtime_id: &str,
        _old_slug: &str,
        _new_slug: &str,
    ) -> Result<()> {
        Ok(())
    }
    /// Removes all runtime artifacts for a deleted service (container by both
    /// `runtime_id` and deterministic container name, plus any locally built
    /// `hb-build/...` image tags).
    async fn cleanup_service_artifacts(
        &self,
        _provider: &ComputeProvider,
        _project_slug: &str,
        _environment_slug: &str,
        _service_slug: &str,
        _runtime_id: &str,
    ) -> Result<()> {
        Ok(())
    }
    /// Gracefully drains and removes a superseded blue/green container after
    /// live traffic has switched to the new slot.
    async fn retire_container(&self, _provider: &ComputeProvider, _runtime_id: &str) -> Result<()> {
        Ok(())
    }
    /// Removes an environment's isolated bridge network once all of its
    /// services have been torn down (e.g., on project deletion).
    async fn remove_network(
        &self,
        _provider: &ComputeProvider,
        _project_slug: &str,
        _environment_slug: &str,
    ) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct DriverRegistry {
    docker: Arc<dyn ComputeDriver>,
    digitalocean: Arc<dyn ComputeDriver>,
    aws: Arc<dyn ComputeDriver>,
    gcp: Arc<dyn ComputeDriver>,
}

impl Default for DriverRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DriverRegistry {
    pub fn new() -> Self {
        Self {
            docker: Arc::new(docker::DockerDriver),
            digitalocean: Arc::new(digitalocean::DigitalOceanDriver),
            aws: Arc::new(aws::AwsDriver),
            gcp: Arc::new(gcp::GcpDriver),
        }
    }

    pub fn driver_for(&self, kind: ProviderKind) -> Arc<dyn ComputeDriver> {
        match kind {
            ProviderKind::SelfHosted => self.docker.clone(),
            ProviderKind::DigitalOcean => self.digitalocean.clone(),
            ProviderKind::Aws => self.aws.clone(),
            ProviderKind::Gcp => self.gcp.clone(),
        }
    }
}
