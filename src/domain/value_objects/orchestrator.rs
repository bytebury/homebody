use crate::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    SelfHosted,
    DigitalOcean,
    Aws,
    Gcp,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfHosted => "self_hosted",
            Self::DigitalOcean => "digitalocean",
            Self::Aws => "aws",
            Self::Gcp => "gcp",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SelfHosted => "Self-Hosted (Docker)",
            Self::DigitalOcean => "DigitalOcean (App / Droplets)",
            Self::Aws => "AWS (ECS / EC2)",
            Self::Gcp => "GCP (Cloud Run / GCE)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::SelfHosted => "IN-HOUSE",
            Self::DigitalOcean => "DO",
            Self::Aws => "AWS",
            Self::Gcp => "GCP",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "self_hosted" | "self-hosted" | "docker" | "local" => Ok(Self::SelfHosted),
            "digitalocean" | "digital_ocean" | "digital-ocean" | "do" => Ok(Self::DigitalOcean),
            "aws" => Ok(Self::Aws),
            "gcp" => Ok(Self::Gcp),
            _ => Err(AppError::BadRequest(
                "Provider kind must be self_hosted, digitalocean, aws, or gcp.".to_string(),
            )),
        }
    }
}

impl Display for ProviderKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ProviderStatus {
    Connected,
    Degraded,
    Unconfigured,
    Idle,
}

impl ProviderStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Unconfigured => "unconfigured",
            Self::Idle => "idle",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Connected => "badge-success",
            Self::Degraded => "badge-warning",
            Self::Unconfigured => "badge-danger",
            Self::Idle => "badge-neutral",
        }
    }
}

impl Display for ProviderStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PluginCategory {
    Database,
    Cache,
    Networking,
    Storage,
    Runtime,
    Observability,
    Provider,
    Community,
}

impl PluginCategory {
    pub const ALL: &'static [Self] = &[
        Self::Database,
        Self::Cache,
        Self::Networking,
        Self::Storage,
        Self::Runtime,
        Self::Observability,
        Self::Provider,
        Self::Community,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Cache => "cache",
            Self::Networking => "networking",
            Self::Storage => "storage",
            Self::Runtime => "runtime",
            Self::Observability => "observability",
            Self::Provider => "provider",
            Self::Community => "community",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Database => "Database",
            Self::Cache => "Cache",
            Self::Networking => "Networking",
            Self::Storage => "Storage",
            Self::Runtime => "Runtime",
            Self::Observability => "Observability",
            Self::Provider => "Provider",
            Self::Community => "Community",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "database" => Ok(Self::Database),
            "cache" => Ok(Self::Cache),
            "networking" => Ok(Self::Networking),
            "storage" => Ok(Self::Storage),
            "runtime" => Ok(Self::Runtime),
            "observability" => Ok(Self::Observability),
            "provider" => Ok(Self::Provider),
            "community" => Ok(Self::Community),
            _ => Err(AppError::BadRequest(format!(
                "Unknown plugin category '{raw}'."
            ))),
        }
    }
}

impl Display for PluginCategory {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum PluginSourceKind {
    Builtin,
    Manifest,
    Git,
    Oci,
}

impl PluginSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Manifest => "manifest",
            Self::Git => "git",
            Self::Oci => "oci",
        }
    }
}

impl Display for PluginSourceKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ServiceSourceKind {
    Image,
    Git,
    Plugin,
}

impl ServiceSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Git => "git",
            Self::Plugin => "plugin",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "image" => Ok(Self::Image),
            "git" => Ok(Self::Git),
            "plugin" => Ok(Self::Plugin),
            _ => Err(AppError::BadRequest(
                "Service source must be image, git, or plugin.".to_string(),
            )),
        }
    }
}

impl Display for ServiceSourceKind {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Stopped,
    Building,
    Deploying,
    Running,
    Sleeping,
    Failed,
}

impl ServiceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Building => "building",
            Self::Deploying => "deploying",
            Self::Running => "running",
            Self::Sleeping => "sleeping",
            Self::Failed => "failed",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Running => "badge-success",
            Self::Sleeping => "badge-info",
            Self::Building | Self::Deploying => "badge-warning",
            Self::Failed => "badge-danger",
            Self::Stopped => "badge-neutral",
        }
    }

    pub fn is_in_progress(self) -> bool {
        matches!(self, Self::Building | Self::Deploying)
    }
}

impl Display for ServiceStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum DeploymentStatus {
    Queued,
    Building,
    Deploying,
    Succeeded,
    Failed,
}

impl DeploymentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Building => "building",
            Self::Deploying => "deploying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
        }
    }

    pub fn badge_class(self) -> &'static str {
        match self {
            Self::Succeeded => "badge-success",
            Self::Queued | Self::Building | Self::Deploying => "badge-warning",
            Self::Failed => "badge-danger",
        }
    }
}

impl Display for DeploymentStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Controls how a plugin-backed service handles official plugin updates synced
/// from the Homebody registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum AutoUpgradePolicy {
    /// Automatically upgrade and redeploy when a plugin update is flagged as a
    /// security / CVE patch (default).
    Security,
    /// Automatically upgrade and redeploy on any official plugin release.
    All,
    /// Never auto-upgrade; show an update banner and wait for manual approval.
    Manual,
}

impl AutoUpgradePolicy {
    pub const ALL: &'static [Self] = &[Self::Security, Self::All, Self::Manual];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::All => "all",
            Self::Manual => "manual",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Security => "Security / CVE patches (Recommended)",
            Self::All => "All official updates",
            Self::Manual => "Manual only",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Security => "auto (CVE)",
            Self::All => "auto (all)",
            Self::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "security" | "cve" => Ok(Self::Security),
            "all" | "auto" => Ok(Self::All),
            "manual" | "off" | "none" => Ok(Self::Manual),
            _ => Err(AppError::BadRequest(
                "Auto-upgrade policy must be security, all, or manual.".to_string(),
            )),
        }
    }
}

impl Display for AutoUpgradePolicy {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
