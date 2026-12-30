use crate::domain::deployment::Deployment;
use crate::domain::environment::Environment;
use crate::domain::plugin::{Plugin, RegistryPluginEntry};
use crate::domain::project::{
    CreateProject, Project, UpdateProject, normalize_logo, normalize_logo_preserving_custom,
};
use crate::domain::service::{CreateService, Service};
use crate::domain::team::Team;
use crate::domain::user::User;
use crate::domain::value_objects::orchestrator::{
    AutoUpgradePolicy, DeploymentStatus, ServiceSourceKind, ServiceStatus,
};
use crate::domain::value_objects::plugin_manifest::HookEvent;
use crate::domain::value_objects::slug::Slug;
use crate::infra::connect;
use crate::infra::db::SharedDatabase;
use crate::infra::docker::{DeploySpec, DockerDriver};
use crate::infra::plugins::hooks::{HookDispatcher, HookPayload};
use crate::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};

struct CloneEnvOptions<'a> {
    pr_branch_override: Option<(&'a [String], &'a str)>,
    skip_ephemeral_plugins: bool,
    blank_secrets: bool,
}

pub struct TemplateProjectRequest<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub logo: &'a str,
    pub team_id: Option<PrimaryKey>,
    pub env_overrides: &'a BTreeMap<(String, String), String>,
}

pub struct UpdateLoadBalancerConfigInput<'a> {
    pub algorithm: crate::domain::load_balancer::LbAlgorithm,
    pub health_path: &'a str,
    pub health_interval_secs: i32,
    pub unhealthy_threshold: i32,
    pub sticky_sessions: bool,
}

pub struct AddLoadBalancerBackendInput<'a> {
    pub target_service_id: Option<PrimaryKey>,
    pub external_url: &'a str,
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub is_backup: bool,
}

pub struct UpdateLoadBalancerBackendInput<'a> {
    pub label: &'a str,
    pub region: &'a str,
    pub path_prefix: &'a str,
    pub weight: i32,
    pub enabled: bool,
    pub is_backup: bool,
}

pub struct CreateCronJobRequest<'a> {
    pub name: &'a str,
    pub schedule: &'a str,
    pub job_kind: &'a str,
    pub target_service_id: Option<PrimaryKey>,
    pub command_override: &'a str,
    pub http_method: &'a str,
    pub http_url: &'a str,
    pub http_headers: &'a str,
    pub http_body: &'a str,
    pub timeout_secs: i32,
}

pub fn validate_start_command(raw: &str) -> Result<&str> {
    let cleaned = raw.trim();
    if cleaned.len() > 1024 || cleaned.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(AppError::BadRequest(
            "Start command must be a single line under 1024 characters.".into(),
        ));
    }
    Ok(cleaned)
}

#[derive(Debug, Clone, Default)]
pub struct PluginSyncReport {
    pub plugins_checked: usize,
    pub plugins_updated: usize,
    pub services_auto_upgraded: usize,
    pub cve_alerts_sent: usize,
}

#[derive(Debug, Deserialize)]
struct RegistryFeedResponse {
    plugins: Vec<RegistryPluginEntry>,
}

pub struct OrchestratorUseCases {
    db: SharedDatabase,
    docker: DockerDriver,
    hooks: HookDispatcher,
}

impl OrchestratorUseCases {
    pub fn new(db: SharedDatabase) -> Self {
        Self {
            db,
            docker: DockerDriver,
            hooks: HookDispatcher::new(),
        }
    }
}

mod backups;
mod config;
mod cron_jobs;
mod deploy;
mod environments;
mod load_balancer;
mod plugins;
mod projects;
mod services;
mod status_pages;
mod templates;
mod worm_audit;

#[cfg(test)]
mod tests;

use projects::git_repo_matches;
use services::dedupe_service_name_and_slug;
