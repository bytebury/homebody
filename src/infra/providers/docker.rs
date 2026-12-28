use crate::domain::compute_provider::ComputeProvider;
use crate::domain::value_objects::orchestrator::{ProviderKind, ProviderStatus};
use crate::infra::providers::{ComputeDriver, DeployOutcome, DeploySpec, ProviderHealth};
use crate::prelude::*;
use async_trait::async_trait;
use tokio::process::Command;

pub struct DockerDriver;

impl DockerDriver {
    fn command(provider: &ComputeProvider) -> Command {
        let mut cmd = Command::new("docker");
        let endpoint = provider.endpoint.trim();
        if !endpoint.is_empty() && endpoint != "unix:///var/run/docker.sock" {
            cmd.arg("-H").arg(endpoint);
        }
        cmd
    }

    fn container_name(spec: &DeploySpec) -> String {
        format!(
            "hb-{}-{}-{}",
            spec.project_slug, spec.environment_slug, spec.service_slug
        )
    }

    fn network_name(spec: &DeploySpec) -> String {
        format!("homebody-{}-{}", spec.project_slug, spec.environment_slug)
    }
}

#[async_trait]
impl ComputeDriver for DockerDriver {
    fn kind(&self) -> ProviderKind {
        ProviderKind::SelfHosted
    }

    async fn health_check(&self, provider: &ComputeProvider) -> ProviderHealth {
        let output = Self::command(provider)
            .args([
                "info",
                "--format",
                "Docker {{.ServerVersion}} · {{.ContainersRunning}} running / {{.Containers}} total",
            ])
            .output()
            .await;

        match output {
            Ok(out) if out.status.success() => {
                let info = String::from_utf8_lossy(&out.stdout).trim().to_string();
                ProviderHealth {
                    status: ProviderStatus::Connected,
                    message: if info.is_empty() {
                        "Docker Engine reachable".to_string()
                    } else {
                        info
                    },
                }
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let lower = stderr.to_ascii_lowercase();
                let message = if lower.contains("permission denied")
                    && lower.contains("docker.sock")
                {
                    "Permission denied on /var/run/docker.sock — add this user to the docker group (`sudo usermod -aG docker $USER`, then restart session) or run Homebody via systemd (`scripts/install.sh`).".to_string()
                } else if stderr.is_empty() {
                    "Docker daemon returned a non-zero exit status.".to_string()
                } else {
                    stderr
                        .lines()
                        .next()
                        .unwrap_or("Docker unreachable")
                        .to_string()
                };
                ProviderHealth {
                    status: ProviderStatus::Degraded,
                    message,
                }
            }
            Err(err) => ProviderHealth {
                status: ProviderStatus::Unconfigured,
                message: format!("Docker CLI unavailable: {err}"),
            },
        }
    }

    async fn deploy(&self, provider: &ComputeProvider, spec: &DeploySpec) -> Result<DeployOutcome> {
        let container = Self::container_name(spec);
        let network = Self::network_name(spec);
        let mut logs = String::new();
        logs.push_str(&format!(
            "[homebody] target=self_hosted endpoint={}\n",
            if provider.endpoint.is_empty() {
                "unix:///var/run/docker.sock"
            } else {
                provider.endpoint.as_str()
            }
        ));

        if spec.image.trim().is_empty() {
            logs.push_str(&format!(
                "[homebody] git source '{}' (branch '{}') queued; configure a container image or build runner plugin to compile from Git.\n",
                spec.git_repo, spec.git_branch
            ));
            return Ok(DeployOutcome {
                succeeded: false,
                runtime_ref: String::new(),
                summary: "No container image set (Git builder plugin required)".to_string(),
                logs,
            });
        }

        // Ensure isolated per-environment bridge network exists so sibling services
        // can reach each other by `<slug>.homebody.internal` alias.
        let net_out = Self::command(provider)
            .args(["network", "create", "--driver", "bridge", &network])
            .output()
            .await;
        match net_out {
            Ok(out) if out.status.success() => {
                logs.push_str(&format!("[docker] created bridge network '{network}'\n"));
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("already exists") {
                    logs.push_str(&format!("[docker] using bridge network '{network}'\n"));
                } else {
                    logs.push_str(&format!(
                        "[docker] network check failed: {}\n",
                        stderr.trim()
                    ));
                    return Ok(DeployOutcome {
                        succeeded: false,
                        runtime_ref: String::new(),
                        summary: "Docker daemon unreachable".to_string(),
                        logs,
                    });
                }
            }
            Err(err) => {
                logs.push_str(&format!("[docker] failed to invoke docker: {err}\n"));
                return Ok(DeployOutcome {
                    succeeded: false,
                    runtime_ref: String::new(),
                    summary: "Docker CLI unavailable".to_string(),
                    logs,
                });
            }
        }

        // Remove previous container instance if present.
        let _ = Self::command(provider)
            .args(["rm", "-f", &container])
            .output()
            .await;

        // Security-first container defaults:
        // - Never publish host `-p` ports (zero accidental WAN exposure via Docker's iptables rules)
        // - Always attach to an isolated per-environment bridge network
        // - Prevent privilege escalation inside containers
        // - Auto-restart across host reboots / power outages
        let mut run = Self::command(provider);
        run.args([
            "run",
            "-d",
            "--restart",
            "unless-stopped",
            "--security-opt",
            "no-new-privileges:true",
            "--name",
            &container,
            "--network",
            &network,
            "--network-alias",
            &format!("{}.homebody.internal", spec.service_slug),
            "--label",
            "managed-by=homebody",
            "--label",
            &format!("homebody.project={}", spec.project_slug),
            "--label",
            &format!("homebody.environment={}", spec.environment_slug),
            "--label",
            &format!("homebody.service={}", spec.service_slug),
        ]);

        for (k, v) in &spec.env_vars {
            run.arg("-e").arg(format!("{k}={v}"));
        }

        run.arg(&spec.image);
        if !spec.start_command.trim().is_empty() {
            for part in spec.start_command.split_whitespace() {
                run.arg(part);
            }
        }

        logs.push_str(&format!(
            "[docker] launching '{}' from image '{}' on internal port {}\n",
            container, spec.image, spec.internal_port
        ));

        match run.output().await {
            Ok(out) if out.status.success() => {
                let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let short_id = id.chars().take(12).collect::<String>();
                logs.push_str(&format!("[docker] container running: {short_id}\n"));
                Ok(DeployOutcome {
                    succeeded: true,
                    runtime_ref: short_id,
                    summary: format!("Deployed {} on Docker Engine", spec.image),
                    logs,
                })
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                logs.push_str(&format!("[docker] run failed:\n{stderr}\n"));
                Ok(DeployOutcome {
                    succeeded: false,
                    runtime_ref: String::new(),
                    summary: "Docker container failed to start".to_string(),
                    logs,
                })
            }
            Err(err) => {
                logs.push_str(&format!("[docker] execution error: {err}\n"));
                Ok(DeployOutcome {
                    succeeded: false,
                    runtime_ref: String::new(),
                    summary: "Docker execution error".to_string(),
                    logs,
                })
            }
        }
    }

    async fn stop(&self, provider: &ComputeProvider, runtime_id: &str) -> Result<String> {
        if runtime_id.trim().is_empty() {
            return Ok("Service had no active container.".to_string());
        }
        let out = Self::command(provider)
            .args(["rm", "-f", runtime_id])
            .output()
            .await;
        match out {
            Ok(res) if res.status.success() => {
                Ok(format!("Stopped Docker container {runtime_id}."))
            }
            Ok(res) => Ok(format!(
                "Docker stop returned: {}",
                String::from_utf8_lossy(&res.stderr).trim()
            )),
            Err(err) => Ok(format!("Docker CLI unavailable while stopping: {err}")),
        }
    }
}
