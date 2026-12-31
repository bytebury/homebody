//! Runtime route synchronization and active health probing for the bundled
//! native **Load Balancer** plugin (`load-balancer`).
//!
//! Zero extra containers: routes live in [`crate::infra::app_proxy`] alongside
//! Homebody's built-in reverse proxy, automatically expanding multi-replica
//! local services and probing backends on their configured interval without
//! waking sleeping serverless apps.

use crate::domain::load_balancer::{
    LoadBalancerBackend, LoadBalancerConfig, validate_external_backend_url,
};
use crate::domain::service::Service;
use crate::domain::value_objects::orchestrator::ServiceStatus;
use crate::infra::app_proxy::{self, ProxyBackend, ProxyRouteRule, UpstreamHealthSnapshot};
use crate::infra::plugins::hooks;
use crate::infra::{cloudflare, docker, node};
use crate::prelude::*;
use sqlx::PgPool;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

/// LCM of 1..=8 (`840`) so splitting a backend weight across 1..=8 replicas
/// produces exact integer weights with zero rounding skew.
const REPLICA_WEIGHT_LCM: u32 = 840;

static LOCAL_PROBE_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(4))
        .user_agent("Homebody-LB-HealthCheck/1.0")
        .build()
        .expect("build reqwest client for local load balancer health prober")
});

/// Aggregated live runtime telemetry for a single Load Balancer backend row,
/// rendered in the Load Balancer Service Inspector panel.
#[derive(Debug, Clone, Default)]
pub struct BackendLiveStatus {
    pub healthy: bool,
    pub sleeping: bool,
    pub replica_count: usize,
    pub healthy_replicas: usize,
    pub active_connections: usize,
    pub total_requests: u64,
    pub last_latency_ms: Option<u64>,
    pub last_status: Option<u16>,
}

/// Resolves all currently live proxy upstream URLs for a local service
/// (including all active-color running replicas `1..=8`).
pub async fn resolve_service_upstreams(
    svc: &Service,
    project_slug: &str,
    env_slug: &str,
    live_ports: Option<&HashMap<String, String>>,
) -> Vec<String> {
    if svc.is_native_builtin_plugin() {
        return Vec::new();
    }
    let runtime_id = (!svc.runtime_id.trim().is_empty()).then_some(svc.runtime_id.as_str());
    if node::is_container_mode() {
        let mut urls = docker::resolve_container_replica_proxy_targets(
            project_slug,
            env_slug,
            svc.slug.as_str(),
            svc.internal_port,
            runtime_id,
        )
        .await;
        if urls.is_empty() && cloudflare::is_valid_loopback_target(&svc.local_url) {
            urls.push(svc.local_url.clone());
        }
        return urls;
    }

    let mut urls = if let Some(map) = live_ports {
        docker::collect_service_replica_urls(
            map,
            project_slug,
            env_slug,
            svc.slug.as_str(),
            runtime_id,
        )
    } else {
        let live_map = docker::batch_inspect_live_loopback_urls().await;
        docker::collect_service_replica_urls(
            &live_map,
            project_slug,
            env_slug,
            svc.slug.as_str(),
            runtime_id,
        )
    };

    if urls.is_empty() && cloudflare::is_valid_loopback_target(&svc.local_url) {
        urls.push(svc.local_url.clone());
    }
    urls
}

/// Builds the live [`BackendLiveStatus`] summary for a backend row in the UI.
pub async fn snapshot_backend_status(
    backend: &LoadBalancerBackend,
    services_by_id: &HashMap<PrimaryKey, Service>,
    project_slug: &str,
    env_slug: &str,
    live_ports: Option<&HashMap<String, String>>,
) -> BackendLiveStatus {
    if let Some(target_sid) = backend.target_service_id {
        let Some(svc) = services_by_id.get(&target_sid) else {
            return BackendLiveStatus::default();
        };
        if svc.status == ServiceStatus::Sleeping || app_proxy::is_service_sleeping(target_sid) {
            return BackendLiveStatus {
                healthy: false,
                sleeping: true,
                replica_count: svc.effective_replicas() as usize,
                ..Default::default()
            };
        }
        if svc.status != ServiceStatus::Running {
            return BackendLiveStatus {
                healthy: false,
                sleeping: false,
                replica_count: 0,
                ..Default::default()
            };
        }
        let upstreams = resolve_service_upstreams(svc, project_slug, env_slug, live_ports).await;
        return aggregate_snapshots(&upstreams);
    }

    let ext = backend.external_url.trim();
    if ext.is_empty() {
        return BackendLiveStatus::default();
    }
    aggregate_snapshots(&[ext.trim_end_matches('/').to_string()])
}

fn aggregate_snapshots(upstreams: &[String]) -> BackendLiveStatus {
    if upstreams.is_empty() {
        return BackendLiveStatus::default();
    }
    let mut healthy_replicas = 0usize;
    let mut active_connections = 0usize;
    let mut total_requests = 0u64;
    let mut latency_sum = 0u64;
    let mut latency_count = 0u64;
    let mut last_status = None;

    for u in upstreams {
        let snap: UpstreamHealthSnapshot = app_proxy::snapshot_upstream_health(u);
        if snap.healthy {
            healthy_replicas += 1;
        }
        active_connections = active_connections.saturating_add(snap.active_connections);
        total_requests = total_requests.saturating_add(snap.total_requests);
        if let Some(ms) = snap.last_latency_ms {
            latency_sum = latency_sum.saturating_add(ms);
            latency_count += 1;
        }
        if last_status.is_none() {
            last_status = snap.last_status;
        }
    }

    BackendLiveStatus {
        healthy: healthy_replicas > 0,
        sleeping: false,
        replica_count: upstreams.len(),
        healthy_replicas,
        active_connections,
        total_requests,
        last_latency_ms: latency_sum.checked_div(latency_count),
        last_status,
    }
}

/// Rebuilds `app_proxy` routes for every active `load-balancer` plugin across
/// all environments using a single shared `docker ps` snapshot.
pub async fn sync_all_routes(db: &PgPool) {
    sync_all_routes_with_ports(db, None).await;
}

/// Same as [`sync_all_routes`], reusing an already-collected `live_ports` map
/// when called from the periodic watchdog reconciliation.
pub async fn sync_all_routes_with_ports(
    db: &PgPool,
    existing_live_ports: Option<&HashMap<String, String>>,
) {
    let Ok(configs) = LoadBalancerConfig::list_all_active(db).await else {
        return;
    };
    if configs.is_empty() {
        return;
    }
    let owned_ports;
    let live_ports = match existing_live_ports {
        Some(m) => Some(m),
        None if !node::is_container_mode() => {
            owned_ports = docker::batch_inspect_live_loopback_urls().await;
            Some(&owned_ports)
        }
        None => None,
    };
    let env_ids: HashSet<PrimaryKey> = configs.iter().map(|c| c.environment_id).collect();
    for env_id in env_ids {
        sync_environment_routes_with_ports(db, env_id, live_ports).await;
    }
}

/// Rebuilds `app_proxy` routes for any `load-balancer` plugins in
/// `environment_id`.
pub async fn sync_environment_routes(db: &PgPool, environment_id: PrimaryKey) {
    sync_environment_routes_with_ports(db, environment_id, None).await;
}

async fn sync_environment_routes_with_ports(
    db: &PgPool,
    environment_id: PrimaryKey,
    existing_live_ports: Option<&HashMap<String, String>>,
) {
    let Ok(services) = Service::list_for_environment(db, environment_id).await else {
        return;
    };
    let lb_services: Vec<&Service> = services
        .iter()
        .filter(|s| s.is_load_balancer_plugin())
        .collect();
    if lb_services.is_empty() {
        return;
    }

    let env_meta = sqlx::query!(
        r#"
        SELECT p.slug AS project_slug, e.slug AS env_slug
          FROM environments e
          JOIN projects p ON p.id = e.project_id
         WHERE e.id = $1
        "#,
        environment_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten();
    let Some(env_meta) = env_meta else {
        return;
    };

    let service_ids: Vec<PrimaryKey> = services.iter().map(|s| s.id).collect();
    let (domains_by_service, configs, telemetry_attached) = tokio::join!(
        Service::list_domains_for_services(db, &service_ids),
        LoadBalancerConfig::list_for_environment(db, environment_id),
        async {
            match Service::find_active_telemetry_for_environment(db, environment_id).await {
                Ok(Some(tel)) => tel
                    .telemetry_attached_ids()
                    .into_iter()
                    .collect::<HashSet<_>>(),
                _ => HashSet::new(),
            }
        }
    );
    let domains_by_service = domains_by_service.unwrap_or_default();
    let configs_by_service: HashMap<PrimaryKey, LoadBalancerConfig> = configs
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.service_id, c))
        .collect();
    let owned_ports;
    let live_ports = match existing_live_ports {
        Some(m) => Some(m),
        None if !node::is_container_mode() => {
            owned_ports = docker::batch_inspect_live_loopback_urls().await;
            Some(&owned_ports)
        }
        None => None,
    };
    let services_by_id: HashMap<PrimaryKey, &Service> =
        services.iter().map(|s| (s.id, s)).collect();
    let proxy_target = app_proxy::proxy_target_url();

    for lb_svc in lb_services {
        let mut entries: Vec<(String, bool)> = domains_by_service
            .get(&lb_svc.id)
            .map(|list| {
                list.iter()
                    .map(|d| {
                        (
                            d.url.clone(),
                            matches!(
                                d.provider.as_str(),
                                "cloudflare" | "connect" | "connect_custom"
                            ),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if lb_svc.public_domain.starts_with("https://")
            && !entries.iter().any(|(u, _)| u == &lb_svc.public_domain)
        {
            entries.push((lb_svc.public_domain.clone(), true));
        }

        if lb_svc.status != ServiceStatus::Running {
            for (url, _) in &entries {
                app_proxy::remove_route(url);
            }
            continue;
        }

        let Some(cfg) = configs_by_service.get(&lb_svc.id) else {
            continue;
        };
        let backends = LoadBalancerBackend::list_for_config(db, cfg.id)
            .await
            .unwrap_or_default();

        let rules = build_proxy_rules(
            &backends,
            &services_by_id,
            &env_meta.project_slug,
            &env_meta.env_slug,
            live_ports,
        )
        .await;

        let telemetry_enabled = telemetry_attached.contains(&lb_svc.id);
        for (url, sync_tunnel) in &entries {
            if rules.is_empty() {
                app_proxy::remove_route(url);
                continue;
            }
            app_proxy::register_load_balancer_route(app_proxy::LoadBalancerRouteRegistration {
                public_domain: url,
                lb_service_id: lb_svc.id,
                project_id: lb_svc.project_id,
                environment_id: lb_svc.environment_id,
                algorithm: cfg.parsed_algorithm(),
                sticky_sessions: cfg.sticky_sessions,
                unhealthy_threshold: cfg.unhealthy_threshold.clamp(1, 10) as u32,
                rules: rules.clone(),
                telemetry_enabled,
            });
            if *sync_tunnel && !crate::infra::connect::is_relay_enabled() {
                let _ = cloudflare::sync_hostname_target(db, url, &proxy_target).await;
            }
        }
    }
}

async fn build_proxy_rules(
    backends: &[LoadBalancerBackend],
    services_by_id: &HashMap<PrimaryKey, &Service>,
    project_slug: &str,
    env_slug: &str,
    live_ports: Option<&HashMap<String, String>>,
) -> Vec<ProxyRouteRule> {
    let mut grouped: BTreeMap<String, Vec<ProxyBackend>> = BTreeMap::new();

    for b in backends {
        if !b.enabled {
            continue;
        }
        let prefix = if b.path_prefix.trim().is_empty() {
            "/".to_string()
        } else {
            b.path_prefix.clone()
        };
        let base_weight = b.weight.clamp(1, 1000) as u32;

        if let Some(target_sid) = b.target_service_id {
            let Some(svc) = services_by_id.get(&target_sid) else {
                continue;
            };
            if svc.is_native_builtin_plugin() {
                continue;
            }
            if !matches!(svc.status, ServiceStatus::Running | ServiceStatus::Sleeping) {
                continue;
            }
            let upstreams =
                resolve_service_upstreams(svc, project_slug, env_slug, live_ports).await;
            if upstreams.is_empty() {
                continue;
            }
            // Scale by LCM(1..=8) = 840 before dividing by replica count so
            // adding replicas preserves exact weighted/canary proportions even
            // for small weights like 1 vs 2.
            let per_replica_weight =
                (base_weight.saturating_mul(REPLICA_WEIGHT_LCM) / upstreams.len() as u32).max(1);
            let label = if b.label.trim().is_empty() {
                svc.name.clone()
            } else {
                b.label.clone()
            };
            let entry = grouped.entry(prefix).or_default();
            for u in upstreams {
                entry.push(ProxyBackend {
                    service_id: svc.id,
                    upstream_url: u,
                    weight: per_replica_weight,
                    is_backup: b.is_backup,
                    label: label.clone(),
                    region: b.region.clone(),
                });
            }
        } else {
            let raw = b.external_url.trim();
            let Ok(clean) = validate_external_backend_url(raw) else {
                continue;
            };
            let label = if b.label.trim().is_empty() {
                clean.clone()
            } else {
                b.label.clone()
            };
            grouped.entry(prefix).or_default().push(ProxyBackend {
                service_id: 0,
                upstream_url: clean,
                weight: base_weight.saturating_mul(REPLICA_WEIGHT_LCM),
                is_backup: b.is_backup,
                label,
                region: b.region.clone(),
            });
        }
    }

    let mut rules: Vec<ProxyRouteRule> = grouped
        .into_iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(path_prefix, backends)| ProxyRouteRule::new(path_prefix, backends))
        .collect();
    rules.sort_by(|a, b| {
        b.path_prefix
            .len()
            .cmp(&a.path_prefix.len())
            .then_with(|| a.path_prefix.cmp(&b.path_prefix))
    });
    rules
}

/// Spawns the lightweight background health prober for all active Load
/// Balancer plugins. Respects each balancer's `health_interval_secs`, uses
/// DNS-rebinding-safe SSRF protection for external HTTPS backends, and never
/// wakes sleeping serverless services.
pub fn start_health_prober(db: Arc<PgPool>) {
    if crate::infra::connect::is_relay_enabled() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(8)).await;
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_probed: HashMap<PrimaryKey, Instant> = HashMap::new();
        let mut idle_ticks: u32 = 0;

        loop {
            interval.tick().await;
            // When no Load Balancers exist on this host, only check Postgres
            // every 30s (6 ticks) to keep idle Raspberry Pis whisper-quiet.
            if last_probed.is_empty() && !app_proxy::has_any_load_balancer_route() {
                idle_ticks = idle_ticks.saturating_add(1);
                if idle_ticks % 6 != 1 {
                    continue;
                }
            } else {
                idle_ticks = 0;
            }
            probe_due_load_balancers(&db, &mut last_probed).await;
        }
    });
}

async fn probe_due_load_balancers(db: &PgPool, last_probed: &mut HashMap<PrimaryKey, Instant>) {
    let Ok(configs) = LoadBalancerConfig::list_all_active(db).await else {
        return;
    };
    if configs.is_empty() {
        last_probed.clear();
        return;
    }

    let active_cfg_ids: HashSet<PrimaryKey> = configs.iter().map(|c| c.id).collect();
    last_probed.retain(|k, _| active_cfg_ids.contains(k));

    let now = Instant::now();
    let due: Vec<LoadBalancerConfig> = configs
        .into_iter()
        .filter(|c| {
            let interval = Duration::from_secs(c.health_interval_secs.clamp(5, 300) as u64);
            last_probed
                .get(&c.id)
                .is_none_or(|prev| now.saturating_duration_since(*prev) >= interval)
        })
        .collect();
    if due.is_empty() {
        return;
    }

    // Load backends for due configs first so we skip `docker ps` completely
    // when all due backends are external HTTPS URLs or we're in container mode.
    let mut backends_by_cfg: HashMap<PrimaryKey, Vec<LoadBalancerBackend>> = HashMap::new();
    let mut needs_local_ports = false;
    for cfg in &due {
        if let Ok(list) = LoadBalancerBackend::list_for_config(db, cfg.id).await
            && !list.is_empty()
        {
            if list
                .iter()
                .any(|b| b.enabled && b.target_service_id.is_some())
            {
                needs_local_ports = true;
            }
            backends_by_cfg.insert(cfg.id, list);
        }
    }

    let live_ports = if needs_local_ports && !node::is_container_mode() {
        Some(docker::batch_inspect_live_loopback_urls().await)
    } else {
        None
    };

    // Cache per-environment service list + slugs across multiple LBs in one env.
    let mut env_cache: HashMap<PrimaryKey, (String, String, HashMap<PrimaryKey, Service>)> =
        HashMap::new();

    for cfg in due {
        last_probed.insert(cfg.id, now);
        let Some(backends) = backends_by_cfg.get(&cfg.id) else {
            continue;
        };

        let has_local = backends
            .iter()
            .any(|b| b.enabled && b.target_service_id.is_some());
        if has_local && !env_cache.contains_key(&cfg.environment_id) {
            let (services_res, env_meta) = tokio::join!(
                Service::list_for_environment(db, cfg.environment_id),
                sqlx::query!(
                    r#"
                    SELECT p.slug AS project_slug, e.slug AS env_slug
                      FROM environments e
                      JOIN projects p ON p.id = e.project_id
                     WHERE e.id = $1
                    "#,
                    cfg.environment_id
                )
                .fetch_optional(db)
            );
            if let (Ok(services), Ok(Some(meta))) = (services_res, env_meta) {
                let by_id: HashMap<PrimaryKey, Service> =
                    services.into_iter().map(|s| (s.id, s)).collect();
                env_cache.insert(
                    cfg.environment_id,
                    (meta.project_slug, meta.env_slug, by_id),
                );
            }
        }

        let health_path = if cfg.health_path.starts_with('/') {
            cfg.health_path.as_str()
        } else {
            "/"
        };
        let threshold = cfg.unhealthy_threshold.clamp(1, 10) as u32;

        let mut probe_targets: Vec<String> = Vec::new();
        for b in backends {
            if !b.enabled {
                continue;
            }
            if let Some(target_sid) = b.target_service_id {
                let Some((project_slug, env_slug, services_by_id)) =
                    env_cache.get(&cfg.environment_id)
                else {
                    continue;
                };
                let Some(svc) = services_by_id.get(&target_sid) else {
                    continue;
                };
                // Never wake sleeping serverless containers during health probes.
                if svc.status == ServiceStatus::Sleeping
                    || app_proxy::is_service_sleeping(target_sid)
                {
                    continue;
                }
                if svc.status != ServiceStatus::Running {
                    continue;
                }
                let upstreams =
                    resolve_service_upstreams(svc, project_slug, env_slug, live_ports.as_ref())
                        .await;
                probe_targets.extend(upstreams);
            } else if let Ok(clean) = validate_external_backend_url(b.external_url.trim()) {
                probe_targets.push(clean);
            }
        }
        probe_targets.sort();
        probe_targets.dedup();

        // Bound concurrency per LB check to avoid hammering small hosts.
        for chunk in probe_targets.chunks(8) {
            let mut set = tokio::task::JoinSet::new();
            for upstream in chunk {
                let url = format!("{upstream}{health_path}");
                let upstream_key = upstream.clone();
                let is_external = upstream.starts_with("https://");
                set.spawn(async move {
                    let started = Instant::now();
                    // External HTTPS backends MUST go through the DNS-rebinding-safe
                    // `PublicOnlyDnsResolver` client so private/loopback IPs are blocked.
                    let req = if is_external {
                        hooks::public_http_client()
                            .get(&url)
                            .header(reqwest::header::USER_AGENT, "Homebody-LB-HealthCheck/1.0")
                            .timeout(Duration::from_secs(4))
                    } else {
                        LOCAL_PROBE_CLIENT.get(&url)
                    };
                    match req.send().await {
                        Ok(resp) => {
                            let code = resp.status().as_u16();
                            let ok = code < 500 && code != 429;
                            let ms = started.elapsed().as_millis() as u64;
                            app_proxy::record_upstream_probe_result(
                                &upstream_key,
                                ok,
                                Some(code),
                                Some(ms),
                                threshold,
                            );
                        }
                        Err(_) => {
                            let ms = started.elapsed().as_millis() as u64;
                            app_proxy::record_upstream_probe_result(
                                &upstream_key,
                                false,
                                None,
                                Some(ms),
                                threshold,
                            );
                        }
                    }
                });
            }
            while set.join_next().await.is_some() {}
        }
    }
}
