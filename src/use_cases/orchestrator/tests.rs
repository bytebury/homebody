use super::*;

#[test]
fn dedupes_multiple_plugin_installs_with_sequential_suffixes() {
    let mut existing = std::collections::HashSet::new();
    let (n1, s1) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
    assert_eq!(n1, "Cron Scheduler");
    assert_eq!(s1.as_str(), "cron-scheduler");
    existing.insert(s1.to_string());

    let (n2, s2) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
    assert_eq!(n2, "Cron Scheduler 2");
    assert_eq!(s2.as_str(), "cron-scheduler-2");
    existing.insert(s2.to_string());

    let (n3, s3) = dedupe_service_name_and_slug("Cron Scheduler", &existing).unwrap();
    assert_eq!(n3, "Cron Scheduler 3");
    assert_eq!(s3.as_str(), "cron-scheduler-3");
}
use crate::domain::user::Role;
use crate::infra::plugins;
use crate::test_support::insert_user;
use std::sync::Arc;

#[test]
fn matches_github_repo_urls_across_https_ssh_and_token_formats() {
    let candidates = vec![
        "https://github.com/bytebury/homebody.git".to_string(),
        "https://github.com/bytebury/homebody".to_string(),
    ];
    assert!(git_repo_matches(
        "https://github.com/Bytebury/Homebody",
        &candidates
    ));
    assert!(git_repo_matches(
        "git@github.com:bytebury/homebody.git",
        &candidates
    ));
    assert!(git_repo_matches(
        "https://ghp_token@github.com/bytebury/homebody.git",
        &candidates
    ));
    assert!(!git_repo_matches(
        "https://github.com/bytebury/other",
        &candidates
    ));
}

#[sqlx::test]
async fn project_settings_and_pro_team_gating(pool: sqlx::PgPool) {
    let free_user = insert_user(&pool, "free@example.com", Role::Free, "127.0.0.1").await;
    let pro_user = insert_user(&pool, "pro@example.com", Role::Professional, "127.0.0.1").await;
    let teammate = insert_user(&pool, "teammate@example.com", Role::Free, "127.0.0.1").await;

    // Free accounts cannot create teams; Professional accounts can.
    assert!(
        Team::create(&pool, &free_user, "Blocked Team", "bolt")
            .await
            .is_err()
    );
    let team = Team::create(&pool, &pro_user, "Core Infra", "shield")
        .await
        .unwrap();
    assert_eq!(team.logo, "shield");
    Team::add_member(&pool, team.id, &teammate.email, "member")
        .await
        .unwrap();

    let orch = OrchestratorUseCases::new(Arc::new(pool.clone()));
    let project = orch
        .create_project_with_options(&pro_user, "My App", "Initial", "coffee", Some(team.id))
        .await
        .unwrap();
    assert_eq!(project.logo, "coffee");
    assert_eq!(project.team_id, Some(team.id));
    assert!(project.auto_deploy);
    assert!(!project.pr_environments);
    assert!(project.cdn_caching);

    // Team member sees the team's project; unrelated free user does not.
    let teammate_visible = Project::list_visible(&pool, &teammate).await.unwrap();
    assert_eq!(teammate_visible.len(), 1);
    assert_eq!(teammate_visible[0].id, project.id);
    assert!(
        Project::list_visible(&pool, &free_user)
            .await
            .unwrap()
            .is_empty()
    );

    // Edit project settings (name, description, logo, PR envs, auto_deploy, CDN caching).
    let updated = orch
        .update_project(
            &pro_user,
            project.id,
            UpdateProject {
                name: "My Renamed App".to_string(),
                description: "Updated desc".to_string(),
                logo: "gamepad".to_string(),
                team_id: Some(team.id),
                auto_deploy: false,
                pr_environments: true,
                pr_base_environment_id: None,
                cdn_caching: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.name, "My Renamed App");
    assert_eq!(updated.description, "Updated desc");
    assert_eq!(updated.logo, "gamepad");
    assert!(!updated.auto_deploy);
    assert!(updated.pr_environments);
    assert!(!updated.cdn_caching);
}

#[sqlx::test]
async fn project_plugin_install_and_idor_protection(pool: sqlx::PgPool) {
    plugins::seed_builtin_plugins(&pool).await.unwrap();
    // Seeding is idempotent across restarts.
    plugins::seed_builtin_plugins(&pool).await.unwrap();

    let owner = insert_user(&pool, "owner@example.com", Role::Free, "127.0.0.1").await;
    let intruder = insert_user(&pool, "intruder@example.com", Role::Free, "127.0.0.2").await;

    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));
    let project = uc
        .create_project(&owner, "Cozy Stack", "In-house homelab")
        .await
        .unwrap();
    assert_eq!(project.slug.as_str(), "cozy-stack");

    // Production environment is created automatically.
    let envs = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].slug.as_str(), "production");

    // Installing official postgres plugin wires DATABASE_URL and bumps install_count.
    let pg_service = uc
        .install_plugin(
            &owner,
            "postgres",
            project.id,
            None,
            Some("Primary DB"),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
    assert_eq!(pg_service.slug.as_str(), "primary-db");
    assert!(pg_service.env_vars.contains_key("DATABASE_URL"));
    assert!(pg_service.env_vars.contains_key("POSTGRES_PASSWORD"));
    let pg_plugin = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
    assert_eq!(pg_plugin.install_count, 1);

    // Create an app service and link DATABASE_URL from Primary DB in one click.
    let app_service = uc
        .create_service(
            &owner,
            project.id,
            envs[0].id,
            "Web API",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();
    uc.link_service_env(&owner, app_service.id, pg_service.id, "DATABASE_URL", None)
        .await
        .unwrap();
    let reloaded_app = Service::find_by_id(&pool, app_service.id).await.unwrap();
    assert_eq!(
        reloaded_app
            .env_vars
            .get("DATABASE_URL")
            .map(String::as_str),
        Some("${{primary-db.DATABASE_URL}}")
    );
    let resolved = reloaded_app.resolve_env_vars(&[pg_service.clone(), reloaded_app.clone()]);
    assert_eq!(resolved.linked_count, 1);
    assert_eq!(
        resolved.resolved.get("DATABASE_URL"),
        pg_service.env_vars.get("DATABASE_URL")
    );

    // Unlinking removes the reference cleanly.
    uc.unlink_service_env(&owner, app_service.id, "DATABASE_URL")
        .await
        .unwrap();
    let unlinked = Service::find_by_id(&pool, app_service.id).await.unwrap();
    assert!(!unlinked.env_vars.contains_key("DATABASE_URL"));

    // Link-all wires all primary exported vars (DATABASE_URL + PGHOST) at once.
    let linked_n = uc
        .link_all_primary_from_sibling(&owner, app_service.id, pg_service.id)
        .await
        .unwrap();
    assert!(linked_n >= 2);

    // Renaming Primary DB -> Postgres Main automatically migrates sibling ${{...}} references.
    uc.rename_service(&owner, pg_service.id, "Postgres Main")
        .await
        .unwrap();
    let renamed_pg = Service::find_by_id(&pool, pg_service.id).await.unwrap();
    assert_eq!(renamed_pg.name, "Postgres Main");
    assert_eq!(renamed_pg.slug.as_str(), "postgres-main");
    let migrated_app = Service::find_by_id(&pool, app_service.id).await.unwrap();
    assert_eq!(
        migrated_app
            .env_vars
            .get("DATABASE_URL")
            .map(String::as_str),
        Some("${{postgres-main.DATABASE_URL}}")
    );

    // Intruder cannot link vars on owner's service.
    assert!(matches!(
        uc.link_service_env(
            &intruder,
            app_service.id,
            pg_service.id,
            "DATABASE_URL",
            None
        )
        .await,
        Err(AppError::Forbidden(_))
    ));

    // Publishing a community plugin works end-to-end.
    let community_toml = r#"
[plugin]
slug = "nats-jetstream"
name = "NATS JetStream"
version = "2.10.0"
author = "community"
description = "Cloud-native messaging system."
category = "runtime"

[runtime]
image = "nats:2.10-alpine"
internal_port = 4222

[[exports]]
key = "NATS_URL"
template = "nats://{{INTERNAL_HOST}}:{{PORT}}"
"#;
    let community = uc
        .register_community_plugin(&owner, community_toml, "https://github.com/example/nats")
        .await
        .unwrap();
    assert!(!community.is_official);
    assert_eq!(community.slug.as_str(), "nats-jetstream");

    // IDOR checks: intruder cannot mutate owner's project, service, or community plugin.
    assert!(matches!(
        uc.delete_project(&intruder, project.id).await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        uc.update_service_env(&intruder, pg_service.id, "FOO=bar")
            .await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        uc.delete_plugin(&intruder, community.id).await,
        Err(AppError::Forbidden(_))
    ));
}

#[sqlx::test]
async fn plugin_registry_sync_respects_auto_upgrade_policies_and_never_downgrades(
    pool: sqlx::PgPool,
) {
    plugins::seed_builtin_plugins(&pool).await.unwrap();
    let owner = insert_user(&pool, "ops@example.com", Role::Admin, "127.0.0.1").await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    let project = uc.create_project(&owner, "Ops Stack", "").await.unwrap();
    let pg_auto = uc
        .install_plugin(
            &owner,
            "postgres",
            project.id,
            None,
            Some("PG Auto"),
            &BTreeMap::new(),
        )
        .await
        .unwrap();
    let pg_manual = uc
        .install_plugin(
            &owner,
            "postgres",
            project.id,
            None,
            Some("PG Manual"),
            &BTreeMap::new(),
        )
        .await
        .unwrap();

    // Default is Security; switch pg_manual to Manual.
    assert_eq!(pg_auto.auto_upgrade, AutoUpgradePolicy::Security);
    uc.set_service_auto_upgrade(&owner, pg_manual.id, AutoUpgradePolicy::Manual)
        .await
        .unwrap();

    // Simulate a CVE security patch published on homebody.cloud for postgres.
    let pg_before = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
    let patched_toml = pg_before
        .manifest_toml
        .replace(
            &format!("version = \"{}\"", pg_before.version),
            "version = \"17.99.1\"",
        )
        .replace("postgres:17-alpine", "postgres:17.99-alpine");
    let entry = RegistryPluginEntry {
        slug: "postgres".to_string(),
        name: pg_before.name.clone(),
        version: "17.99.1".to_string(),
        author: pg_before.author.clone(),
        description: pg_before.description.clone(),
        category: pg_before.category,
        source_url: pg_before.source_url.clone(),
        icon: pg_before.icon.clone(),
        manifest_toml: patched_toml,
        runtime_image: "postgres:17.99-alpine".to_string(),
        is_security_update: true,
        security_advisory: "CVE-2026-9999: Patched memory bug".to_string(),
        updated_at: Utc::now(),
    };

    let report = uc.apply_registry_entries(&[entry]).await.unwrap();
    assert_eq!(report.plugins_updated, 1);
    assert_eq!(report.services_auto_upgraded, 1);
    assert_eq!(report.cve_alerts_sent, 1);

    // Restarting / re-seeding built-ins MUST NOT downgrade 17.99.1 back to builtin.
    plugins::seed_builtin_plugins(&pool).await.unwrap();
    let pg_after = Plugin::find_by_slug(&pool, "postgres").await.unwrap();
    assert_eq!(pg_after.version, "17.99.1");
    assert!(pg_after.is_security_update);

    // pg_auto was upgraded quietly; pg_manual still shows a pending CVE update notice.
    let pg_auto_after = Service::find_by_id(&pool, pg_auto.id).await.unwrap();
    assert_eq!(pg_auto_after.plugin_version, "17.99.1");
    assert_eq!(pg_auto_after.image, "postgres:17.99-alpine");
    assert!(pg_auto_after.update_notice(&pg_after).is_none());

    let pg_manual_after = Service::find_by_id(&pool, pg_manual.id).await.unwrap();
    let notice = pg_manual_after
        .update_notice(&pg_after)
        .expect("manual service should have pending CVE notice");
    assert!(notice.is_security_update);
    assert_eq!(notice.latest_version, "17.99.1");
}

#[sqlx::test]
async fn scheduled_service_deletion_keeps_running_and_supports_restore_and_purge(
    pool: sqlx::PgPool,
) {
    let owner = insert_user(&pool, "del-owner@example.com", Role::Free, "127.0.0.1").await;
    let intruder = insert_user(&pool, "del-intruder@example.com", Role::Free, "127.0.0.2").await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    let project = uc.create_project(&owner, "Grace Stack", "").await.unwrap();
    let envs = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap();
    let env_id = envs[0].id;

    let svc = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Web App",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();
    Service::update_runtime_state(&pool, svc.id, ServiceStatus::Running, "cid-123", true)
        .await
        .unwrap();

    // Deleting schedules teardown 7 days out and keeps the service running.
    uc.delete_service(&owner, svc.id).await.unwrap();
    let scheduled = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert!(scheduled.is_scheduled_for_deletion());
    assert_eq!(scheduled.status, ServiceStatus::Running);
    assert!(
        Service::list_for_environment(&pool, env_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        Service::list_scheduled_for_deletion(&pool, env_id)
            .await
            .unwrap()
            .len(),
        1
    );

    // Intruder cannot restore or immediately purge.
    assert!(matches!(
        uc.restore_service(&intruder, svc.id).await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        uc.purge_service_now(&intruder, svc.id).await,
        Err(AppError::Forbidden(_))
    ));

    // Restoring returns the service to the active canvas cleanly.
    uc.restore_service(&owner, svc.id).await.unwrap();
    let restored = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert!(!restored.is_scheduled_for_deletion());
    assert_eq!(
        Service::list_for_environment(&pool, env_id)
            .await
            .unwrap()
            .len(),
        1
    );

    // Background auto-purge removes expired scheduled deletions automatically.
    uc.delete_service(&owner, svc.id).await.unwrap();
    sqlx::query!(
        "UPDATE services SET scheduled_delete_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
        svc.id
    )
    .execute(&pool)
    .await
    .unwrap();
    let purged = uc.purge_expired_scheduled_deletions().await.unwrap();
    assert_eq!(purged, 1);
    assert!(Service::find_by_id(&pool, svc.id).await.is_err());

    // Immediate purge deletes right away without waiting 7 days.
    let svc2 = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Temp Worker",
            ServiceSourceKind::Image,
            "alpine:latest",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();
    uc.delete_service(&owner, svc2.id).await.unwrap();
    uc.purge_service_now(&owner, svc2.id).await.unwrap();
    assert!(Service::find_by_id(&pool, svc2.id).await.is_err());
}

#[sqlx::test]
async fn idor_regression_team_roles_domains_and_backups(pool: sqlx::PgPool) {
    let owner = insert_user(
        &pool,
        "idor-owner@example.com",
        Role::Professional,
        "127.0.0.1",
    )
    .await;
    let team_admin = insert_user(&pool, "idor-admin@example.com", Role::Free, "127.0.0.2").await;
    let team_member = insert_user(&pool, "idor-member@example.com", Role::Free, "127.0.0.3").await;
    let outsider = insert_user(&pool, "idor-outsider@example.com", Role::Free, "127.0.0.4").await;

    let team = Team::create(&pool, &owner, "Security Team", "shield")
        .await
        .unwrap();
    Team::add_member(&pool, team.id, &team_admin.email, "admin")
        .await
        .unwrap();
    Team::add_member(&pool, team.id, &team_member.email, "member")
        .await
        .unwrap();

    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));
    let project = uc
        .create_project_with_options(&owner, "Team App", "Desc", "rocket", Some(team.id))
        .await
        .unwrap();

    // Read vs Write RBAC for team roles:
    Project::ensure_user_can_read(&pool, &team_member, &project)
        .await
        .expect("team member can read team project");
    assert!(matches!(
        Project::ensure_user_can_write(&pool, &team_member, &project).await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        Project::ensure_user_can_read(&pool, &outsider, &project).await,
        Err(AppError::Forbidden(_))
    ));

    // Read-only member cannot mutate project settings; team admin can edit name/desc
    // but cannot reassign team_id.
    let base_update = UpdateProject {
        name: "Renamed".to_string(),
        description: "Updated".to_string(),
        logo: "rocket".to_string(),
        team_id: Some(team.id),
        auto_deploy: true,
        pr_environments: false,
        pr_base_environment_id: None,
        cdn_caching: true,
    };
    assert!(matches!(
        uc.update_project(&team_member, project.id, base_update.clone())
            .await,
        Err(AppError::Forbidden(_))
    ));
    let admin_updated = uc
        .update_project(&team_admin, project.id, base_update.clone())
        .await
        .expect("team admin can edit project settings");
    assert_eq!(admin_updated.name, "Renamed");

    let mut steal_team = base_update;
    steal_team.team_id = None;
    assert!(matches!(
        uc.update_project(&team_admin, project.id, steal_team).await,
        Err(AppError::Forbidden(_))
    ));

    // Cross-service domain hijacking is blocked with Conflict.
    let envs = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap();
    let env_id = envs[0].id;
    let svc_a = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Service A",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();
    let svc_b = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Service B",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();

    Service::upsert_domain(
        &pool,
        svc_a.id,
        "app.example.com",
        "https://app.example.com",
        "cloudflare",
        "zone-1",
    )
    .await
    .unwrap();
    assert!(matches!(
        Service::upsert_domain(
            &pool,
            svc_b.id,
            "app.example.com",
            "https://app.example.com",
            "cloudflare",
            "zone-1",
        )
        .await,
        Err(AppError::Conflict(_))
    ));

    // Backup parent-child IDOR: triggering or deleting a backup for svc_a via svc_b's path is rejected.
    assert!(matches!(
        uc.trigger_service_backup(&owner, project.id, svc_b.id, svc_a.id)
            .await,
        Err(AppError::NotFound(_))
    ));
    let backup_id: i32 = sqlx::query_scalar!(
            r#"
            INSERT INTO service_backups (
                project_id, environment_id, service_id, service_name, engine,
                trigger_kind, status, storage_backend, storage_key, size_bytes, encrypted, summary, logs
            )
            VALUES ($1, $2, $3, 'Service A', 'volume', 'manual', 'succeeded', 'local', 'missing.hbbk', 0, TRUE, 'ok', '')
            RETURNING id
            "#,
            project.id,
            env_id,
            svc_a.id,
        )
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(matches!(
        uc.delete_service_backup(&owner, project.id, svc_b.id, backup_id)
            .await,
        Err(AppError::NotFound(_))
    ));
    assert!(matches!(
        uc.download_service_backup(&outsider, project.id, svc_a.id, backup_id)
            .await,
        Err(AppError::Forbidden(_))
    ));

    // Backups must outlast deleted services/databases and deleted projects.
    sqlx::query!(
            "UPDATE service_backups SET project_name = $1, environment_name = 'Production' WHERE id = $2",
            project.name,
            backup_id
        )
        .execute(&pool)
        .await
        .unwrap();
    Service::delete(&pool, svc_a.id).await.unwrap();
    let after_svc_delete = crate::infra::backups::ServiceBackup::find_by_id(&pool, backup_id)
        .await
        .expect("backup must survive service deletion");
    assert_eq!(after_svc_delete.service_id, None);
    assert_eq!(after_svc_delete.project_id, Some(project.id));
    assert_eq!(after_svc_delete.environment_id, Some(env_id));
    assert!(after_svc_delete.is_service_deleted());

    let env_backups =
        crate::infra::backups::ServiceBackup::list_for_environment(&pool, project.id, env_id, 20)
            .await
            .unwrap();
    assert!(env_backups.iter().any(|b| b.id == backup_id));

    Project::delete(&pool, project.id).await.unwrap();
    let after_proj_delete = crate::infra::backups::ServiceBackup::find_by_id(&pool, backup_id)
        .await
        .expect("backup must survive project deletion");
    assert_eq!(after_proj_delete.project_id, None);
    assert_eq!(after_proj_delete.environment_id, None);
    assert_eq!(after_proj_delete.service_id, None);
    assert_eq!(after_proj_delete.service_name, "Service A");
    assert_eq!(after_proj_delete.environment_name, "Production");
}

#[sqlx::test]
async fn project_templates_and_base_environment_cloning(pool: sqlx::PgPool) {
    use crate::domain::project_template::ProjectTemplate;

    plugins::seed_builtin_plugins(&pool).await.unwrap();
    ProjectTemplate::seed_builtin_templates(&pool)
        .await
        .unwrap();

    let owner = insert_user(&pool, "tpl-owner@example.com", Role::Admin, "127.0.0.1").await;

    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    // 1. Official template deploys services + remaps native plugin attachments.
    let (project, created_count) = uc
        .create_project_from_template(&owner, "cozy-postgres-stack", "Starter App", "", "", None)
        .await
        .expect("official template should deploy cleanly");
    assert_eq!(created_count, 4);

    let envs = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap();
    let prod = &envs[0];
    let prod_svcs = Service::list_for_environment(&pool, prod.id).await.unwrap();
    assert_eq!(prod_svcs.len(), 4);
    let prod_pg = prod_svcs
        .iter()
        .find(|s| s.name == "PostgreSQL 18")
        .expect("postgres installed");
    let prod_backups = prod_svcs
        .iter()
        .find(|s| s.is_backups_plugin())
        .expect("backups installed");
    assert!(
        prod_backups.backups_attached_ids().contains(&prod_pg.id),
        "backups plugin should auto-attach to PostgreSQL 18"
    );

    let tpl = ProjectTemplate::find_by_slug(&pool, "cozy-postgres-stack")
        .await
        .unwrap();
    assert_eq!(tpl.use_count, 1);

    // 2. Unapproved pending community templates cannot be deployed.
    let pending_toml = r#"
[template]
slug = "pending-community-stack"
name = "Pending Community Stack"
author = "someone"
description = "Waiting for review"

[[services]]
name = "Cache"
plugin = "redis"
"#;
    ProjectTemplate::submit(&pool, pending_toml, owner.id, false)
        .await
        .unwrap();
    assert!(matches!(
        uc.create_project_from_template(
            &owner,
            "pending-community-stack",
            "Blocked App",
            "",
            "",
            None,
        )
        .await,
        Err(AppError::NotFound(_))
    ));

    // 2b. Export-then-redeploy preserves generated plugin secrets (never wiped to "")
    //     and strips/blanks literal secrets safely.
    let plugins_all = Plugin::list_all(&pool).await.unwrap();
    let plugins_by_id: HashMap<PrimaryKey, Plugin> =
        plugins_all.into_iter().map(|p| (p.id, p)).collect();
    let exported_toml = crate::domain::project_template::TemplateManifest::export_from_environment(
        crate::domain::project_template::TemplateMetadata {
            slug: "exported-starter-stack".into(),
            name: "Exported Starter Stack".into(),
            version: "1.0.0".into(),
            author: "owner".into(),
            description: "Round-trip export test".into(),
            category: "fullstack".into(),
            logo: "bolt".into(),
        },
        &prod_svcs,
        &plugins_by_id,
    )
    .unwrap();
    ProjectTemplate::submit(&pool, &exported_toml, owner.id, true)
        .await
        .unwrap();
    let (redeployed_proj, redeployed_cnt) = uc
        .create_project_from_template(
            &owner,
            "exported-starter-stack",
            "Redeployed App",
            "",
            "",
            None,
        )
        .await
        .expect("round-trip exported template should deploy cleanly");
    assert_eq!(redeployed_cnt, 4);
    let redeployed_env = Environment::list_for_project(&pool, redeployed_proj.id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let redeployed_svcs = Service::list_for_environment(&pool, redeployed_env.id)
        .await
        .unwrap();
    let redeployed_pg = redeployed_svcs
        .iter()
        .find(|s| s.name == "PostgreSQL 18")
        .unwrap();
    assert!(
        redeployed_pg
            .env_vars
            .get("POSTGRES_PASSWORD")
            .is_some_and(|p| !p.is_empty()),
        "redeployed postgres must retain freshly generated POSTGRES_PASSWORD"
    );
    assert!(
        redeployed_pg
            .env_vars
            .get("DATABASE_URL")
            .is_some_and(|u| u.starts_with("postgres://") || u.starts_with("postgresql://")),
        "redeployed postgres must retain generated DATABASE_URL"
    );

    // 2c. Template referencing missing plugin fails pre-flight without leaving orphaned project.
    let broken_toml = r#"
[template]
slug = "missing-plugin-stack"
name = "Missing Plugin Stack"

[[services]]
name = "Mystery"
plugin = "does-not-exist-plugin"
"#;
    ProjectTemplate::submit(&pool, broken_toml, owner.id, true)
        .await
        .unwrap();
    let before_count = Project::list_visible(&pool, &owner).await.unwrap().len();
    assert!(
        uc.create_project_from_template(
            &owner,
            "missing-plugin-stack",
            "Never Created",
            "",
            "",
            None,
        )
        .await
        .is_err()
    );
    assert_eq!(
        Project::list_visible(&pool, &owner).await.unwrap().len(),
        before_count,
        "failed template deploy must not leave behind an orphaned project"
    );

    // 2d. Apply template onto an existing environment works cleanly.
    let added = uc
        .apply_template_to_environment(
            &owner,
            "sqlite-edge-stack",
            redeployed_proj.id,
            redeployed_env.id,
            &BTreeMap::new(),
        )
        .await
        .expect("apply_template_to_environment should succeed");
    assert_eq!(added, 3);

    // 3. Creating a new environment from a base environment clones services,
    //    preserves serverless + private status-page privacy, and remaps attachments.
    Service::update_serverless(&pool, prod_pg.id, true, 30)
        .await
        .unwrap();
    let prod_status = prod_svcs
        .iter()
        .find(|s| s.is_status_page_plugin())
        .expect("status page installed");
    let prod_sp = crate::domain::status_page::StatusPage::find_by_service_id(&pool, prod_status.id)
        .await
        .unwrap()
        .unwrap();
    crate::domain::status_page::StatusPage::update_settings(
        &pool,
        prod_status.id,
        &prod_sp.public_slug,
        "Private Prod Status",
        "Internal only",
        false,
        120,
    )
    .await
    .unwrap();

    let staging = uc
        .create_environment_with_options(&owner, project.id, "Staging", Some(prod.id), true)
        .await
        .expect("staging cloned from prod");
    assert_eq!(staging.base_environment_id, Some(prod.id));
    let staging_svcs = Service::list_for_environment(&pool, staging.id)
        .await
        .unwrap();
    assert_eq!(staging_svcs.len(), 4);
    let staging_pg = staging_svcs
        .iter()
        .find(|s| s.name == "PostgreSQL 18")
        .expect("cloned postgres");
    assert_ne!(staging_pg.id, prod_pg.id);
    assert!(
        staging_pg.serverless,
        "serverless must be preserved on clone"
    );
    assert_eq!(staging_pg.idle_timeout_minutes, 30);
    assert_eq!(
        staging_pg
            .env_vars
            .get("POSTGRES_PASSWORD")
            .map(String::as_str),
        Some(""),
        "blank_secrets=true must clear sensitive literal env vars"
    );
    let staging_status = staging_svcs
        .iter()
        .find(|s| s.is_status_page_plugin())
        .expect("cloned status page");
    let staging_sp =
        crate::domain::status_page::StatusPage::find_by_service_id(&pool, staging_status.id)
            .await
            .unwrap()
            .unwrap();
    assert!(
        !staging_sp.is_public,
        "cloning a private status page must preserve is_public = false"
    );
    assert_eq!(staging_sp.check_interval_secs, 120);
    let staging_backups = staging_svcs
        .iter()
        .find(|s| s.is_backups_plugin())
        .expect("cloned backups");
    assert!(
        staging_backups
            .backups_attached_ids()
            .contains(&staging_pg.id),
        "cloned backups must point to cloned postgres ID"
    );
    assert!(
        !staging_backups.backups_attached_ids().contains(&prod_pg.id),
        "cloned backups must never point to production postgres ID"
    );

    // 3b. Manual `pr-*` environment names are reserved.
    assert!(matches!(
        uc.create_environment(&owner, project.id, "PR 99", None)
            .await,
        Err(AppError::BadRequest(_))
    ));

    // 3c. Cross-project `attach_service_id` IDOR in `install_plugin` is blocked.
    let mut evil_cfg = BTreeMap::new();
    evil_cfg.insert("attach_service_id".to_string(), prod_pg.id.to_string());
    assert!(matches!(
        uc.install_plugin(
            &owner,
            "homebody-backups",
            redeployed_proj.id,
            Some(redeployed_env.id),
            Some("Evil Backups"),
            &evil_cfg,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));

    // 4. Setting pr_base_environment_id works for same-project env and rejects cross-project env.
    let updated = uc
        .update_project(
            &owner,
            project.id,
            UpdateProject {
                name: project.name.clone(),
                description: project.description.clone(),
                logo: project.logo.clone(),
                team_id: project.team_id,
                auto_deploy: project.auto_deploy,
                pr_environments: true,
                pr_base_environment_id: Some(staging.id),
                cdn_caching: project.cdn_caching,
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.pr_base_environment_id, Some(staging.id));

    let other_project = uc
        .create_project(&owner, "Other Project", "")
        .await
        .unwrap();
    let other_env = Environment::list_for_project(&pool, other_project.id)
        .await
        .unwrap()
        .pop()
        .unwrap();

    assert!(matches!(
        uc.create_environment(&owner, project.id, "Cross Env", Some(other_env.id))
            .await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        uc.update_project(
            &owner,
            project.id,
            UpdateProject {
                name: project.name.clone(),
                description: project.description.clone(),
                logo: project.logo.clone(),
                team_id: project.team_id,
                auto_deploy: project.auto_deploy,
                pr_environments: true,
                pr_base_environment_id: Some(other_env.id),
                cdn_caching: project.cdn_caching,
            },
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
}

#[sqlx::test]
async fn update_service_start_command_validation_and_idor(pool: sqlx::PgPool) {
    let owner = insert_user(&pool, "cmd-owner@example.com", Role::Free, "127.0.0.1").await;
    let intruder = insert_user(&pool, "cmd-intruder@example.com", Role::Free, "127.0.0.2").await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    let project = uc.create_project(&owner, "Worker Stack", "").await.unwrap();
    let env_id = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap()[0]
        .id;

    let svc = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Database Refresh",
            ServiceSourceKind::Image,
            "alpine:3.20",
            "",
            "main",
            "npm run refresh",
            8080,
            "",
            "",
        )
        .await
        .unwrap();
    assert_eq!(svc.start_command, "npm run refresh");

    // Intruder cannot modify another user's start command.
    assert!(matches!(
        uc.update_service_start_command(&intruder, svc.id, "id")
            .await,
        Err(AppError::Forbidden(_))
    ));

    // Multiline start commands are rejected at both creation and update time.
    assert!(matches!(
        uc.create_service(
            &owner,
            project.id,
            env_id,
            "Bad Worker",
            ServiceSourceKind::Image,
            "alpine:3.20",
            "",
            "main",
            "echo hi\nid",
            8080,
            "",
            "",
        )
        .await,
        Err(AppError::BadRequest(_))
    ));
    assert!(matches!(
        uc.update_service_start_command(&owner, svc.id, "echo hi\nrm -rf /")
            .await,
        Err(AppError::BadRequest(_))
    ));

    // Owner can update and later clear back to image default.
    uc.update_service_start_command(&owner, svc.id, "  node scripts/refresh.js --force  ")
        .await
        .unwrap();
    let updated = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert_eq!(updated.start_command, "node scripts/refresh.js --force");

    uc.update_service_start_command(&owner, svc.id, "   ")
        .await
        .unwrap();
    let cleared = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert_eq!(cleared.start_command, "");
}

#[sqlx::test]
async fn update_service_resource_limits_enforces_idor_and_persists(pool: sqlx::PgPool) {
    let owner = insert_user(&pool, "limits-owner@example.com", Role::Free, "127.0.0.1").await;
    let intruder = insert_user(
        &pool,
        "limits-intruder@example.com",
        Role::Free,
        "127.0.0.2",
    )
    .await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    let project = uc.create_project(&owner, "Capped App", "").await.unwrap();
    let env_id = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap()[0]
        .id;

    let svc = uc
        .create_service(
            &owner,
            project.id,
            env_id,
            "Web",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            80,
            "",
            "",
        )
        .await
        .unwrap();

    let limits = crate::domain::service::ServiceLimits {
        cpu_limit_millicores: Some(500),
        memory_limit_mb: Some(512),
        pids_limit: Some(256),
    };

    // Intruder cannot change another user's container limits.
    assert!(matches!(
        uc.update_service_resource_limits(&intruder, project.id, svc.id, limits)
            .await,
        Err(AppError::Forbidden(_))
    ));

    // Owner can set and later clear limits.
    let rolled = uc
        .update_service_resource_limits(&owner, project.id, svc.id, limits)
        .await
        .unwrap();
    assert!(rolled.is_none());
    let saved = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert_eq!(saved.resource_limits(), limits);

    uc.update_service_resource_limits(
        &owner,
        project.id,
        svc.id,
        crate::domain::service::ServiceLimits::default(),
    )
    .await
    .unwrap();
    let cleared = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert!(!cleared.has_resource_limits());
}

#[sqlx::test]
async fn service_security_and_lifecycle_regressions(pool: sqlx::PgPool) {
    let owner = insert_user(&pool, "reg-owner@example.com", Role::Free, "127.0.0.1").await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));
    let project = uc.create_project(&owner, "Reg App", "").await.unwrap();
    let env = Environment::list_for_project(&pool, project.id)
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();

    // 1. Untrusted public_domain on create_service must never be stored.
    let svc = uc
        .create_service(
            &owner,
            project.id,
            env.id,
            "Web",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "https://victim.example.com",
            "",
        )
        .await
        .unwrap();
    assert!(svc.public_domain.is_empty());

    // 2. Switching Image -> Git updates source_kind accurately.
    uc.update_service_source(
        &owner,
        svc.id,
        "",
        "https://github.com/bytebury/homebody.git",
        "main",
        8080,
    )
    .await
    .unwrap();
    let switched = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert_eq!(switched.source_kind, ServiceSourceKind::Git);

    // 3. update_service_env_map preserves exact quotes & whitespace without dotenv corruption.
    let mut map = BTreeMap::new();
    map.insert("QUOTED".to_string(), "\"keep-me\"".to_string());
    map.insert("SPACED".to_string(), "  keep-spaces  ".to_string());
    uc.update_service_env_map(&owner, svc.id, map)
        .await
        .unwrap();
    let env_saved = Service::find_by_id(&pool, svc.id).await.unwrap();
    assert_eq!(
        env_saved.env_vars.get("QUOTED").map(String::as_str),
        Some("\"keep-me\"")
    );
    assert_eq!(
        env_saved.env_vars.get("SPACED").map(String::as_str),
        Some("  keep-spaces  ")
    );

    // 4. Deploying a service scheduled for deletion is rejected up front.
    uc.delete_service(&owner, svc.id).await.unwrap();
    let deploy_err = uc.deploy_service(&owner, svc.id).await.unwrap_err();
    assert!(matches!(deploy_err, AppError::BadRequest(_)));
}

#[sqlx::test]
async fn custom_domain_verification_prevents_squatting_and_preserves_primary_url(
    pool: sqlx::PgPool,
) {
    let squatter = insert_user(&pool, "squatter@example.com", Role::Free, "127.0.0.1").await;
    let real_owner = insert_user(&pool, "real-owner@example.com", Role::Free, "127.0.0.2").await;
    let third_user = insert_user(&pool, "third@example.com", Role::Free, "127.0.0.3").await;
    let uc = OrchestratorUseCases::new(Arc::new(pool.clone()));

    let proj_a = uc
        .create_project(&squatter, "Squatter App", "")
        .await
        .unwrap();
    let env_a = Environment::list_for_project(&pool, proj_a.id)
        .await
        .unwrap()[0]
        .id;
    let svc_a = uc
        .create_service(
            &squatter,
            proj_a.id,
            env_a,
            "API A",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();

    let proj_b = uc
        .create_project(&real_owner, "Real App", "")
        .await
        .unwrap();
    let env_b = Environment::list_for_project(&pool, proj_b.id)
        .await
        .unwrap()[0]
        .id;
    let svc_b = uc
        .create_service(
            &real_owner,
            proj_b.id,
            env_b,
            "School API",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();

    let proj_c = uc
        .create_project(&third_user, "Third App", "")
        .await
        .unwrap();
    let env_c = Environment::list_for_project(&pool, proj_c.id)
        .await
        .unwrap()[0]
        .id;
    let svc_c = uc
        .create_service(
            &third_user,
            proj_c.id,
            env_c,
            "API C",
            ServiceSourceKind::Image,
            "nginx:alpine",
            "",
            "main",
            "",
            8080,
            "",
            "",
        )
        .await
        .unwrap();

    // Real owner's service already has a working managed *.homebody.nexus domain.
    Service::upsert_domain(
        &pool,
        svc_b.id,
        "school-api-b.homebody.nexus",
        "https://school-api-b.homebody.nexus",
        "fleet",
        "",
    )
    .await
    .unwrap();
    assert_eq!(
        Service::find_by_id(&pool, svc_b.id)
            .await
            .unwrap()
            .public_domain,
        "https://school-api-b.homebody.nexus"
    );

    // 1. Squatter adds pending claim for schoolapi.org first.
    let pending_a = Service::upsert_pending_domain(
        &pool,
        svc_a.id,
        crate::domain::service::PendingDomainInput {
            hostname: "schoolapi.org",
            url: "https://schoolapi.org",
            provider: "fleet_custom",
            zone_id: "edge",
            verification_token: "token-squatter",
            ownership_txt_name: "_homebody-verify.schoolapi.org",
            ownership_txt_value: "hb-verify=token-squatter",
            last_error: "",
        },
    )
    .await
    .unwrap();
    assert!(pending_a.is_pending());
    assert!(
        Service::find_domain_owner(&pool, "schoolapi.org")
            .await
            .unwrap()
            .is_none(),
        "pending claims must never lock out real domain owners"
    );

    // 2. Real owner can STILL add their own pending claim with their own token,
    //    and their primary working URL remains https://school-api-b.homebody.nexus.
    let pending_b = Service::upsert_pending_domain(
        &pool,
        svc_b.id,
        crate::domain::service::PendingDomainInput {
            hostname: "schoolapi.org",
            url: "https://schoolapi.org",
            provider: "fleet_custom",
            zone_id: "edge",
            verification_token: "token-real-owner",
            ownership_txt_name: "_homebody-verify.schoolapi.org",
            ownership_txt_value: "hb-verify=token-real-owner",
            last_error: "",
        },
    )
    .await
    .unwrap();
    assert_eq!(pending_b.verification_token, "token-real-owner");
    assert_eq!(
        Service::find_by_id(&pool, svc_b.id)
            .await
            .unwrap()
            .public_domain,
        "https://school-api-b.homebody.nexus",
        "pending custom domain must not hijack the working Open App URL"
    );

    // 3. Real owner verifies ownership -> activates schoolapi.org, evicts squatter's
    //    pending claim, promotes primary URL, and blocks any third service.
    Service::update_domain_verification(
        &pool,
        svc_b.id,
        "schoolapi.org",
        crate::domain::service::DomainVerificationUpdate {
            verification_status: "active",
            zone_id: Some("zone-nexus"),
            cf_custom_hostname_id: Some("ch_real"),
            ownership_txt_name: None,
            ownership_txt_value: None,
            ssl_status: "active",
            last_error: "",
        },
    )
    .await
    .unwrap();

    assert_eq!(
        Service::find_domain_owner(&pool, "schoolapi.org")
            .await
            .unwrap(),
        Some(svc_b.id)
    );
    assert!(
        Service::find_service_domain(&pool, svc_a.id, "schoolapi.org")
            .await
            .unwrap()
            .is_none(),
        "squatter's unverified claim must be evicted when real owner verifies"
    );
    assert_eq!(
        Service::find_by_id(&pool, svc_b.id)
            .await
            .unwrap()
            .public_domain,
        "https://schoolapi.org"
    );

    let hijack = Service::upsert_pending_domain(
        &pool,
        svc_c.id,
        crate::domain::service::PendingDomainInput {
            hostname: "schoolapi.org",
            url: "https://schoolapi.org",
            provider: "fleet_custom",
            zone_id: "edge",
            verification_token: "token-c",
            ownership_txt_name: "_homebody-verify.schoolapi.org",
            ownership_txt_value: "hb-verify=token-c",
            last_error: "",
        },
    )
    .await;
    assert!(matches!(hijack, Err(AppError::Conflict(_))));

    // 4. Removing the custom domain restores the fallback *.homebody.nexus URL.
    Service::remove_domain(&pool, svc_b.id, "schoolapi.org")
        .await
        .unwrap();
    assert_eq!(
        Service::find_by_id(&pool, svc_b.id)
            .await
            .unwrap()
            .public_domain,
        "https://school-api-b.homebody.nexus"
    );
}
