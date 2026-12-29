#[cfg(all(feature = "identity-ory", feature = "identity-native"))]
compile_error!("features `identity-ory` and `identity-native` are mutually exclusive");
#[cfg(not(any(feature = "identity-ory", feature = "identity-native")))]
compile_error!("enable exactly one identity backend: `identity-ory` or `identity-native`");
#[cfg(all(feature = "oauth-ory", feature = "oauth-native"))]
compile_error!("features `oauth-ory` and `oauth-native` are mutually exclusive");
#[cfg(not(any(feature = "oauth-ory", feature = "oauth-native")))]
compile_error!(
    "enable exactly one OAuth backend: `oauth-ory` or `oauth-native`; valid builds are `--features identity-ory,oauth-ory` (the default), `identity-native,oauth-ory`, `identity-ory,oauth-native` and `identity-native,oauth-native`"
);

mod accounts;
mod admin;
mod app;
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
mod argon2_pool;
mod audit;
mod auth;
mod backend;
mod claim_template;
mod cli;
mod client_ip;
mod client_logo;
mod commercial;
mod config;
mod cookies;
mod csrf;
mod dashboard;
mod db;
mod discovery;
mod extractors;
mod flash;
mod flow_json;
mod flow_view;
mod format;
mod handoff;
mod healthcheck;
#[cfg(feature = "oauth-ory")]
mod hydra_front;
mod i18n;
mod identity;
#[cfg(feature = "identity-native")]
mod identity_native;
mod legal;
mod limits;
mod locale;
mod logo_cache;
mod mailer;
mod metrics;
mod oauth;
mod oauth_client_metadata;
#[cfg(feature = "oauth-native")]
mod oauth_native;
mod oidc_providers;
mod oidc_rp;
mod orgs;
#[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
mod ory;
mod outbound;
mod page_chrome;
mod posix;
mod profiles;
mod protected_resource;
mod rate_limit;
mod render;
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
mod reseal;
mod resource_registry;
mod saml;
mod schema;
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
mod seal;
mod secrets;
mod session_view;
mod settings;
mod short_code;
mod signed_cookie;
mod state;
mod static_assets;
mod theme;
mod theming;
mod web;
mod webhook;

pub mod fuzz_api;
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
pub mod native_test_support;

pub(crate) use web::{FlowQuery, render_error_boundary, safe_return_to};

use backend::OAuthBackend;
use clap::Parser as _;
use cli::{Cli, Cmd};
use std::process::ExitCode;

/// Process entry point: parse the CLI and run the server or a subcommand.
pub async fn run_cli() -> anyhow::Result<ExitCode> {
    let cmd = Cli::parse().cmd;
    if cmd.is_some() {
        init_cli_tracing();
    }
    match cmd {
        None => app::run().await.map(|()| ExitCode::SUCCESS),
        Some(Cmd::Healthcheck) => {
            let cfg = config::AppConfig::load()?;
            let code = healthcheck::cli(&cfg).await;
            // A plain return waits at runtime shutdown for a DNS lookup that outlives the timeout.
            std::process::exit(code)
        }
        Some(Cmd::AuditPrune) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            Ok(exit_code(audit::prune_cli(&cfg, &db).await))
        }
        Some(Cmd::UnverifiedPrune) => {
            let cfg = config::AppConfig::load()?;
            // Deletes go through Kratos's admin API but cascade to the local POSIX tables, so the pool is needed.
            let db = bootstrap_db(&cfg).await?;
            let identity_backend = cli_identity(&cfg, &db)?;
            let oauth_backend = cli_oauth(&cfg, &db)?;
            #[cfg(feature = "oauth-native")]
            cli_load_signing_keys(&oauth_backend).await;
            let code =
                identity::prune_unverified_cli(&cfg, &db, &identity_backend, &oauth_backend).await;
            #[cfg(feature = "oauth-native")]
            oauth_backend
                .drain_deliveries(oauth_native::DELIVERY_DRAIN)
                .await;
            Ok(exit_code(code))
        }
        Some(Cmd::DeleteIdentity { id, yes, force }) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            let identity_backend = cli_identity(&cfg, &db)?;
            let oauth_backend = cli_oauth(&cfg, &db)?;
            #[cfg(feature = "oauth-native")]
            cli_load_signing_keys(&oauth_backend).await;
            let code = identity::delete_identity_cli(
                &cfg,
                &db,
                &identity_backend,
                &oauth_backend,
                &id,
                yes,
                force,
            )
            .await;
            #[cfg(feature = "oauth-native")]
            oauth_backend
                .drain_deliveries(oauth_native::DELIVERY_DRAIN)
                .await;
            Ok(exit_code(code))
        }
        Some(Cmd::SetResourceClaim {
            id,
            key,
            value,
            remove: _,
        }) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            let identity_backend = cli_identity(&cfg, &db)?;
            Ok(exit_code(
                identity::set_resource_claim_cli(&identity_backend, &id, &key, value.as_deref())
                    .await,
            ))
        }
        Some(Cmd::PosixReconcile) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            let identity_backend = cli_identity(&cfg, &db)?;
            match posix::reconcile_orphans(&db, &identity_backend).await {
                Ok(n) => {
                    println!("posix-reconcile: removed {n} orphaned posix account(s)");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("posix-reconcile: {e:?}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Some(Cmd::PosixInitClient) => {
            let cfg = config::AppConfig::load()?;
            // Hydra needs no pool, so this verb works on a host without `forseti.db`.
            #[cfg(feature = "oauth-ory")]
            let oauth_backend = backend::HydraBackend::from_config(&cfg);
            #[cfg(feature = "oauth-native")]
            let oauth_backend = cli_oauth(&cfg, &bootstrap_db(&cfg).await?)?;
            match oauth::device::ensure_pam_client(&oauth_backend, &cfg.posix).await {
                Ok(oauth::device::EnsureOutcome::AlreadyExists) => {
                    println!(
                        "posix-init-client: client '{}' already exists — left untouched",
                        cfg.posix.pam_client_id
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Ok(oauth::device::EnsureOutcome::Created { secret }) => {
                    println!(
                        "posix-init-client: created confidential client '{}'",
                        cfg.posix.pam_client_id
                    );
                    if secret.is_empty() {
                        println!(
                            "  using the operator-supplied [posix].pam_client_secret from config"
                        );
                    } else {
                        // One-shot reveal: Hydra won't show the plaintext again.
                        println!(
                            "  client_secret (shown ONCE — store it in [posix].pam_client_secret):"
                        );
                        println!("    {secret}");
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("posix-init-client: {e:?}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        #[cfg(feature = "oauth-native")]
        Some(Cmd::RotateOauthKey { alg }) => {
            let Some(alg) = oauth_native::Alg::from_name(&alg) else {
                eprintln!("rotate-oauth-key: --alg must be RS256 or ES256");
                return Ok(ExitCode::from(2));
            };
            let cfg = config::AppConfig::load()?;
            let oauth_backend = cli_oauth(&cfg, &bootstrap_db(&cfg).await?)?;
            match oauth_backend.rotate_key(alg).await {
                Ok(rotated) => {
                    println!(
                        "rotate-oauth-key: {} published {}; it starts signing at {}, {} signs until then",
                        rotated.alg.name(),
                        rotated.pending,
                        rotated
                            .activate_at
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                        rotated.current
                    );
                    println!(
                        "  the first maintenance run after that retires {}; retired keys stay published for [oauth].refresh_token_max_age_secs plus a day",
                        rotated.current
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("rotate-oauth-key: {e:#}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        #[cfg(feature = "oauth-native")]
        Some(Cmd::RemoveOauthKey { kid }) => {
            let cfg = config::AppConfig::load()?;
            let oauth_backend = cli_oauth(&cfg, &bootstrap_db(&cfg).await?)?;
            match oauth_backend.remove_key(&kid).await {
                Ok(()) => {
                    println!("remove-oauth-key: removed {kid:?}");
                    println!(
                        "  running instances stop publishing and verifying with it after their next key reload, within an hour; restart them to drop it at once"
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("remove-oauth-key: {e:#}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        #[cfg(any(feature = "identity-native", feature = "oauth-native"))]
        Some(Cmd::Reseal) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            let cookie_secret = app::native_cookie_secret(&cfg)?;
            Ok(exit_code(reseal::cli(&db, &cookie_secret).await))
        }
        Some(Cmd::ReconcileClientMetadata) => {
            let cfg = config::AppConfig::load()?;
            let db = bootstrap_db(&cfg).await?;
            let oauth_backend = cli_oauth(&cfg, &db)?;
            match reconcile_client_metadata(&db, &oauth_backend, 500).await {
                Ok((stamped, seen)) => {
                    println!(
                        "reconcile-client-metadata: stamped {stamped} of {seen} Hydra client(s) as source=admin, verification=verified"
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("reconcile-client-metadata: {e:?}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}

/// A verb's `i32` status as a process exit code; anything outside `0..=255` is a failure.
fn exit_code(code: i32) -> ExitCode {
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}

/// Subcommands don't go through `app::run`'s JSON subscriber, so warnings from
/// `AppConfig::load` would otherwise be dropped. Stderr keeps stdout parseable.
fn init_cli_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .compact()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();
}

#[cfg(feature = "oauth-ory")]
fn cli_oauth(
    cfg: &config::AppConfig,
    db: &db::DbPool,
) -> anyhow::Result<std::sync::Arc<backend::OAuthImpl>> {
    Ok(backend::build_oauth(
        cfg,
        db,
        &secrets::Secrets::single(&[]),
    ))
}

#[cfg(feature = "oauth-native")]
fn cli_oauth(
    cfg: &config::AppConfig,
    db: &db::DbPool,
) -> anyhow::Result<std::sync::Arc<backend::OAuthImpl>> {
    let cookie_secret = app::native_cookie_secret(cfg)?;
    app::check_native_oauth(cfg)?;
    Ok(backend::build_oauth(cfg, db, &cookie_secret))
}

/// The logout tokens of the sessions a verb ends are signed with these keys.
#[cfg(feature = "oauth-native")]
async fn cli_load_signing_keys(oauth: &backend::OAuthImpl) {
    if let Err(e) = oauth.init().await {
        tracing::warn!(
            error = format!("{e:#}"),
            "oauth signing keys did not load; back-channel logout will fail"
        );
    }
}

// Kratos ignores the cookie secret; resolving it here would add the server's boot checks to the CLI.
#[cfg(feature = "identity-ory")]
fn cli_identity(
    cfg: &config::AppConfig,
    db: &db::DbPool,
) -> anyhow::Result<std::sync::Arc<backend::IdentityImpl>> {
    Ok(backend::build_identity(
        cfg,
        db,
        &secrets::Secrets::single(&[]),
    ))
}

#[cfg(feature = "identity-native")]
fn cli_identity(
    cfg: &config::AppConfig,
    db: &db::DbPool,
) -> anyhow::Result<std::sync::Arc<backend::IdentityImpl>> {
    let cookie_secret = app::native_cookie_secret(cfg)?;
    app::check_native_identity(cfg)?;
    Ok(backend::build_identity(cfg, db, &cookie_secret))
}

/// Shared DB prologue for the DB-touching subcommands: pool init + ping, then migrations unless skipped.
/// Migrations land tables a fresh DB lacks (e.g. audit_events + the sqlite trigger's `_forseti_meta` sentinel).
async fn bootstrap_db(cfg: &config::AppConfig) -> anyhow::Result<db::DbPool> {
    let db = db::DbPool::init_existing(&cfg.database)?;
    db.ping().await?;
    if !cfg.database.skip_migrations {
        db.run_migrations().await?;
    }
    Ok(db)
}

/// Walk the clients Hydra knows and write an `oauth_client_metadata` row for
/// the ones Forseti has none for, marking them operator-created and verified.
/// URL-shaped ids are skipped: such a client registered itself through CIMD.
///
/// A deploy step, not a boot task. Forseti's database and Hydra's are separate
/// servers, so no migration can enumerate Hydra's clients; and a half-finished
/// best-effort run at boot would transiently render legacy operator clients
/// unverified on the consent screen. Returns `(stamped, seen)`.
async fn reconcile_client_metadata(
    db: &db::DbPool,
    oauth: &backend::OAuthImpl,
    page_size: i64,
) -> anyhow::Result<(usize, usize)> {
    let (mut stamped, mut seen) = (0usize, 0usize);
    let mut page_token: Option<String> = None;
    loop {
        let (clients, next) = oauth
            .list_clients_page(page_size, page_token.as_deref(), None)
            .await?;
        for client in &clients {
            let Some(client_id) = client.client_id.as_deref().filter(|s| !s.is_empty()) else {
                continue;
            };
            seen += 1;
            if oauth::cimd::client_id_is_cimd(Some(client_id), true) {
                continue;
            }
            if oauth_client_metadata::backfill_legacy_admin(db, client_id).await? {
                stamped += 1;
                println!("  stamped {client_id}");
            }
        }
        match next {
            Some(next) => page_token = Some(next),
            None => return Ok((stamped, seen)),
        }
    }
}

#[cfg(all(test, feature = "oauth-native"))]
mod tests {
    use super::*;
    use crate::backend::oauth::OAuthClient;

    #[tokio::test]
    async fn reconcile_client_metadata_walks_every_page() {
        let cfg = config::AppConfig::test_fixture();
        let db = db::test_pool().await;
        let oauth = backend::build_oauth(&cfg, &db, &secrets::Secrets::single(&[0x42; 32]));
        for id in ["a", "b", "c"] {
            oauth
                .create_client(OAuthClient {
                    client_id: Some(id.to_string()),
                    redirect_uris: Some(vec!["https://app.example/cb".to_string()]),
                    token_endpoint_auth_method: Some("none".to_string()),
                    ..OAuthClient::default()
                })
                .await
                .unwrap();
        }
        assert_eq!(
            reconcile_client_metadata(&db, &oauth, 2).await.unwrap(),
            (3, 3)
        );
        assert_eq!(
            reconcile_client_metadata(&db, &oauth, 2).await.unwrap(),
            (0, 3)
        );
    }

    #[tokio::test]
    async fn reconcile_client_metadata_leaves_url_shaped_ids_without_a_row() {
        let cfg = config::AppConfig::test_fixture();
        let db = db::test_pool().await;
        let oauth = backend::build_oauth(&cfg, &db, &secrets::Secrets::single(&[0x42; 32]));
        let urls = ["https://mcp.example/c.json", "http://127.0.0.1:1/c.json"];
        for id in ["a", urls[0], urls[1]] {
            oauth
                .create_client(OAuthClient {
                    client_id: Some(id.to_string()),
                    redirect_uris: Some(vec!["https://app.example/cb".to_string()]),
                    token_endpoint_auth_method: Some("none".to_string()),
                    ..OAuthClient::default()
                })
                .await
                .unwrap();
        }
        assert_eq!(
            reconcile_client_metadata(&db, &oauth, 2).await.unwrap(),
            (1, 3)
        );
        for url in urls {
            assert!(
                oauth_client_metadata::get(&db, url)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
}
