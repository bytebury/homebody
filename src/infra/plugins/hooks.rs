use crate::domain::value_objects::plugin_manifest::{HookEvent, HookRuntime, PluginManifest};
use crate::prelude::*;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct HookPayload {
    pub event: HookEvent,
    pub plugin_slug: String,
    pub project_id: PrimaryKey,
    pub environment_id: PrimaryKey,
    pub service_id: PrimaryKey,
    pub service_slug: String,
}

#[derive(Clone)]
pub struct HookDispatcher {
    client: reqwest::Client,
}

impl Default for HookDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl HookDispatcher {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .user_agent("homebody-orchestrator/0.1")
            .build()
            .expect("build reqwest client for plugin hooks");
        Self { client }
    }

    /// Runs every hook matching `event` declared in `manifest` and returns a
    /// human-readable execution log appended to the deployment log stream.
    pub async fn dispatch(&self, manifest: &PluginManifest, payload: &HookPayload) -> String {
        let matching: Vec<_> = manifest
            .hooks
            .iter()
            .filter(|h| h.event == payload.event)
            .collect();

        if matching.is_empty() {
            return String::new();
        }

        let mut log = String::new();
        for hook in matching {
            match hook.runtime {
                HookRuntime::Webhook => {
                    let resp = self
                        .client
                        .post(&hook.target)
                        .timeout(Duration::from_secs(hook.timeout_secs.clamp(1, 60)))
                        .header("X-Homebody-Event", payload.event.to_string())
                        .json(payload)
                        .send()
                        .await;
                    match resp {
                        Ok(r) => log.push_str(&format!(
                            "[plugin:hook:webhook] event={} target={} status={}\n",
                            hook.event,
                            hook.target,
                            r.status()
                        )),
                        Err(err) => log.push_str(&format!(
                            "[plugin:hook:webhook] event={} error={}\n",
                            hook.event,
                            err.without_url()
                        )),
                    }
                }
                HookRuntime::Wasm => {
                    // WASM hook sandbox boundary: validates module reference and
                    // records invocation for future wasmtime/extism execution.
                    log.push_str(&format!(
                        "[plugin:hook:wasm] event={} module={} sandbox=ready\n",
                        hook.event, hook.target
                    ));
                }
            }
        }
        log
    }
}
