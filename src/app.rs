//! Bootstrap + router composition. [`run`] is the single entry point invoked from `main`.

use std::future::IntoFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    extract::State,
    response::{IntoResponse, Response},
    routing::get,
};
use tokio_util::sync::CancellationToken;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::audit;
use crate::backend::OAuthBackend;
use crate::commercial::{self, LicenseHandle};
use crate::config::{AppConfig, CookieSecrets, DatabaseBackend, DatabaseConfig};
use crate::db::DbPool;
use crate::discovery;
use crate::handoff;
use crate::identity;
use crate::orgs;
use crate::profiles;
use crate::secrets::Secrets;
use crate::state::AppState;
use crate::static_assets;
use crate::webhook;
use crate::{accounts, admin, auth, dashboard, oauth, settings};

pub(crate) async fn healthz() -> &'static str {
    "ok"
}

/// A stale webhook worker is reported as degraded info in the body but stays
/// 200: page serving is unaffected, so it must not 503 the whole instance.
/// The threshold scales with the operator-configured poll interval (4x
/// `[webhook].tick_seconds`, floor 20s) so a slow tick can't trip a false stale.
pub(crate) async fn readyz(State(state): State<AppState>) -> Response {
    let threshold = worker_stale_threshold_secs(state.cfg.webhook.tick_seconds);
    let stale = state.webhook_worker.seconds_since_last_tick();
    if stale > threshold {
        return format!("ready (degraded: webhook worker stale, {stale}s since last tick)")
            .into_response();
    }
    #[cfg(feature = "identity-native")]
    {
        let threshold = worker_stale_threshold_secs(crate::identity_native::mail::TICK_SECS);
        let stale = state.identity.mail_worker().seconds_since_last_tick();
        if stale > threshold {
            return format!("ready (degraded: mail worker stale, {stale}s since last tick)")
                .into_response();
        }
    }
    "ready".into_response()
}

const PUBLIC_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// 503 rather than the default 408: the stall is ours, and 408 invites automatic client retries.
fn request_timeout_layer(timeout: Duration) -> TimeoutLayer {
    TimeoutLayer::with_status_code(axum::http::StatusCode::SERVICE_UNAVAILABLE, timeout)
}

fn worker_stale_threshold_secs(tick_seconds: u64) -> i64 {
    i64::try_from(tick_seconds.saturating_mul(4).max(20)).unwrap_or(i64::MAX)
}

/// Request span that records the path ONLY, never the query string.
///
/// Tower-http's `DefaultMakeSpan` records the whole URI, which puts every
/// invite token, claim/reveal token, SAML `code`/`state` and Hydra challenge
/// into the log stream — durable, shipped off-box, and readable by anyone with
/// log access. The path is what the operator actually needs.
#[derive(Clone, Copy)]
struct PathOnlyMakeSpan;

impl<B> tower_http::trace::MakeSpan<B> for PathOnlyMakeSpan {
    fn make_span(&mut self, request: &axum::http::Request<B>) -> tracing::Span {
        tracing::info_span!(
            "request",
            method = %request.method(),
            path = %request.uri().path(),
            version = ?request.version(),
        )
    }
}

pub(crate) async fn run() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // No `tower_http=debug`: its request/response events carry the
                // full URI, which is the very thing `PathOnlyMakeSpan` keeps out
                // of the log stream.
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cfg = AppConfig::load()?;

    #[cfg(feature = "identity-ory")]
    check_audit_webhook_token(&cfg);
    #[cfg(feature = "identity-ory")]
    if ignores_closed_registration(&cfg) {
        tracing::warn!(
            "[identity].registration_enabled = false has no effect on this build; close \
             registration with selfservice.flows.registration.enabled in Kratos's config."
        );
    }
    #[cfg(feature = "identity-native")]
    require_native_mail(&cfg);
    #[cfg(any(feature = "identity-native", feature = "oauth-native"))]
    let cookie_secret = native_cookie_secret(&cfg);
    if cfg.identity.privileged_session_minutes == 0 {
        eprintln!(
            "config error: [identity].privileged_session_minutes must be at least 1; \
             0 sends every settings change back to sign-in."
        );
        std::process::exit(1);
    }
    if let Err(msg) = cfg.webhook.validate() {
        eprintln!("config error: {msg}");
        std::process::exit(1);
    }
    #[cfg(feature = "identity-native")]
    if let Err(msg) = check_native_identity(&cfg) {
        eprintln!("config error: {msg}");
        std::process::exit(1);
    }
    #[cfg(feature = "oauth-native")]
    if let Err(msg) = check_native_oauth(&cfg) {
        eprintln!("config error: {msg}");
        std::process::exit(1);
    }
    if let Err(msg) = cfg.oauth.cimd.validate(&cfg.self_.url) {
        eprintln!("config error: {msg}");
        std::process::exit(1);
    }

    // Reject overlapping posix uid/gid bands at boot before a team gid can collide with a user gid on a host.
    cfg.posix.validate_bands()?;

    let db = DbPool::init(&cfg.database)?;
    db.ping().await?;
    maybe_run_migrations(&db, &cfg.database).await?;
    warn_if_sqlite_in_production(&db, &cfg.self_.url);
    import_config_resources(&db, &cfg.oauth.allowed_resource_audiences).await;

    // Load before the worker spins up so the JWKS endpoint is queryable by the first delivery.
    let mut signing_key = webhook::SigningKey::load_or_generate(
        std::path::Path::new(&cfg.webhook.signing_key_path),
        cfg.webhook.signing_alg,
    )?;
    if let Some(path) = &cfg.webhook.verification_jwks_path {
        signing_key.verification_jwks =
            webhook::load_verification_jwks(std::path::Path::new(path), &signing_key.kid)?.into();
    }
    webhook::check_queued_kids(&db, &signing_key).await?;

    // One Ctrl+C / SIGTERM fans out to the HTTP listeners and the webhook background tasks.
    let shutdown = CancellationToken::new();

    #[cfg(not(any(feature = "identity-native", feature = "oauth-native")))]
    let cookie_secret = resolve_cookie_secret(cfg.security.cookie_secret.as_ref(), &cfg.self_.url);
    let (identity, oauth) = crate::backend::build_backends(&cfg, &db, &cookie_secret);
    #[cfg(feature = "oauth-native")]
    oauth.init().await?;

    // Refuse to serve POSIX device auth against a PAM client Hydra reports as
    // public: Forseti holds the `device_code` on every host's behalf, so a
    // credential-less token endpoint hands that grant to anyone. Only fires
    // when device auth is actually configured and Hydra positively answers;
    // on the native backend a failed client read also stops the boot.
    if cfg.posix.pam_client_secret.is_some() {
        match crate::oauth::device::pam_client_is_public(&oauth, &cfg.posix).await {
            Ok(false) => {}
            Ok(true) => {
                eprintln!(
                    "config error: OAuth client '{}' has token_endpoint_auth_method = none. \
                     POSIX device auth requires a confidential client; reset it to \
                     client_secret_basic in Hydra and restart.",
                    cfg.posix.pam_client_id
                );
                std::process::exit(1);
            }
            Err(msg) => {
                eprintln!("config error: {msg}");
                std::process::exit(1);
            }
        }
    }

    if cfg.audit.ip_salt.as_deref().is_none_or(str::is_empty) {
        tracing::warn!(
            "[audit].ip_salt not configured; the audit IP-pseudonymization salt is derived \
             from [security].cookie_secret. Setting a dedicated [audit].ip_salt is recommended \
             (e.g. `openssl rand -hex 32`); note rotating the cookie secret rotates audit \
             ip_hash values as a side-effect."
        );
    }

    // Reconcile PENDING rows stranded by a crash between writing the rows and the Kratos delete, then drain CONFIRMED rows.
    if let Err(e) = webhook::reconcile_pending(&db, &identity).await {
        tracing::warn!(error = %e, "webhook reconcile_pending failed at startup");
    }
    // Every background task hands back its JoinHandle; `run` awaits them after
    // the listeners stop so an in-flight tick (a webhook drain in particular)
    // finishes its bookkeeping instead of being dropped with the runtime.
    let mut background: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    #[cfg(feature = "identity-native")]
    let hook_auth = Some(identity.hook_auth());
    #[cfg(not(feature = "identity-native"))]
    let hook_auth = None;
    let (webhook_worker, worker_task) =
        webhook::spawn_worker(db.clone(), cfg.webhook.clone(), hook_auth, shutdown.clone());
    background.push(worker_task);
    // Periodic reconcile (every 60s, rows older than 5 minutes) so stuck PENDING rows don't wait for the next restart.
    background.push(webhook::spawn_reconcile(
        db.clone(),
        identity.clone(),
        shutdown.clone(),
    ));

    // `store::load` falls back to `Unlicensed` on missing row or verification failure, so OSS and stale-key deployments boot cleanly.
    let grace_days = commercial::GRACE_DAYS;
    let license = LicenseHandle::new(commercial::LicenseStatus::Unlicensed, grace_days);
    license.swap(commercial::store::load(&db, license.verifier(), grace_days).await);
    // Status is otherwise only recomputed at boot / activate, so a license that booted Active never crosses into grace.
    background.push(commercial::spawn_reclassify(
        license.clone(),
        shutdown.clone(),
    ));

    // Hourly POSIX reconcile for identities deleted out-of-band via the Kratos admin API; never purges on a Kratos lookup error.
    background.push(crate::posix::spawn_reconcile(
        db.clone(),
        identity.clone(),
        shutdown.clone(),
    ));

    // Sweeps stale per-IP entries out of every keyed rate limiter built below.
    background.push(crate::rate_limit::spawn_retention(shutdown.clone()));

    #[cfg(feature = "identity-native")]
    background.push(crate::identity_native::mail::spawn_worker(
        identity.clone(),
        crate::identity_native::mail::Smtp::new(&cfg),
        shutdown.clone(),
    ));
    #[cfg(feature = "identity-native")]
    background.push(crate::identity_native::maintenance::spawn(
        db.clone(),
        shutdown.clone(),
    ));
    #[cfg(feature = "oauth-native")]
    background.push(crate::oauth_native::maintenance::spawn(
        oauth.clone(),
        shutdown.clone(),
    ));

    let cfg_public_bind = cfg.self_.bind.clone();
    let cfg_internal_bind = cfg.internal.bind.clone();
    let metrics_handle = crate::metrics::install_metrics_recorder();
    background.push(crate::metrics::spawn_upkeep(
        metrics_handle.clone(),
        shutdown.clone(),
    ));
    let ip_salt: Arc<str> = crate::audit::ip_salt(&cfg, cookie_secret.first()).into();

    let state = AppState {
        cfg: Arc::new(cfg),
        identity,
        oauth,
        db,
        webhook_worker,
        signing_key,
        license,
        cookie_secret,
        ip_salt,
        discovery: crate::state::DiscoveryCache::default(),
        idp_providers: crate::state::ProviderCache::default(),
        logo_cache: Arc::new(tokio::sync::Mutex::new(
            crate::logo_cache::LogoCache::default(),
        )),
        metrics_handle,
    };
    #[cfg(feature = "oauth-native")]
    let backchannel = state.oauth.clone();

    // Forseti-owned CSRF-protected forms/POSTs. The middleware mints `forseti_csrf` and appends `Set-Cookie`;
    // `/healthz`, `/readyz`, the kratos webhook, and static assets stay outside the layer (no forms).
    let csrf_routes = Router::new()
        .route("/", get(dashboard::root))
        .merge(auth::router(&state.cfg.proxy, &state.cfg.auth))
        .merge(settings::router(&state.cfg))
        .merge(orgs::settings_page::router())
        .merge(orgs::invite::router())
        .merge(orgs::join::router())
        .merge(orgs::domain_prompt::router())
        .merge(identity::claim_email::router(
            &state.cfg.proxy,
            &state.cfg.claim_email,
        ))
        .merge(profiles::router())
        .merge(oauth::router(&state.cfg.oauth, &state.cfg.proxy))
        .merge(accounts::router())
        .merge(handoff::router(&state.cfg.proxy, &state.cfg.handoff))
        .merge(admin::router());
    #[cfg(feature = "identity-native")]
    let csrf_routes = csrf_routes.merge(crate::identity_native::routes::router(&state.cfg));
    let csrf_routes = csrf_routes
        // One-shot secret reveals (client secrets, recovery codes, DCR + registration access
        // tokens, POSIX host secrets) render on these routes; none of them may reach a disk
        // cache or an intermediary.
        .route_layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::csrf::middleware,
        ))
        // Lazy auto-join into the Default org; cheap-skips when no Kratos session cookie is present.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::orgs::middleware::auto_join_default_org,
        ))
        // Persist a supported ?lang= query param to forseti_locale cookie so the
        // language switcher survives navigation without relying on Accept-Language.
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::locale::persist_locale_middleware,
        ));

    let public_app = Router::new()
        .merge(csrf_routes)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .merge(orgs::public_landing::router(
            &state.cfg.orgs,
            &state.cfg.proxy,
        ))
        .merge(crate::legal::router(&state.cfg.proxy))
        .merge(orgs::logo::router(&state.cfg.orgs, &state.cfg.proxy))
        .merge(crate::client_logo::router(
            &state.cfg.orgs,
            &state.cfg.proxy,
        ))
        // Public JWKS for outbound webhook signature verification (RFC 8417 SETs); outside the CSRF layer.
        .route(
            "/.well-known/webhook-jwks.json",
            get(webhook::jwks_endpoint),
        )
        .merge(discovery::router());
    // CIMD: augmented AS discovery (always), the gated Hydra front proxy,
    // and the rate-limited /oauth2/authorize shim — all public, outside CSRF.
    #[cfg(feature = "oauth-ory")]
    let public_app = public_app
        .merge(crate::hydra_front::well_known_router(&state.cfg.hydra))
        .merge(crate::hydra_front::router(&state.cfg.hydra))
        .merge(oauth::cimd_shim::router(
            &state.cfg.oauth,
            &state.cfg.proxy,
            &state.cfg.hydra,
        ));
    #[cfg(feature = "oauth-native")]
    let public_app = public_app.merge(crate::oauth_native::routes::router(&state.cfg));
    // SSO routes mount only when [saml] is configured; outside CSRF (Jackson's callback is a cross-site GET).
    let public_app = if state.cfg.saml.is_some() {
        public_app.merge(crate::saml::router())
    } else {
        public_app
    };
    // Native flow forms post to Forseti itself, which `'self'` already covers.
    #[cfg(feature = "identity-ory")]
    let identity_public_url = state.cfg.kratos.public_url.as_str();
    #[cfg(feature = "identity-native")]
    let identity_public_url = "";
    let form_action = csp_form_action(
        identity_public_url,
        &state.oauth.form_action_origins(),
        &state.cfg.security.extra_form_action,
    );
    let csp_value = axum::http::HeaderValue::from_str(&build_csp(
        &state.cfg.security.frame_ancestors,
        &form_action,
    ))
    .unwrap_or_else(|e| {
        eprintln!(
            "config error: [security].frame_ancestors {:?} is not a valid header value: {e}",
            state.cfg.security.frame_ancestors
        );
        std::process::exit(1);
    });

    let mut public_app = public_app
        .merge(static_assets::router())
        .layer(request_timeout_layer(PUBLIC_REQUEST_TIMEOUT))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit::middleware,
        ))
        .layer(axum::middleware::from_fn(
            crate::metrics::track_http_metrics,
        ))
        // No page here needs to leak its URL (often carrying tokens/state params) to a
        // third-party Location header via the Referer request header on outbound links.
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::REFERRER_POLICY,
            axum::http::HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_CONTENT_TYPE_OPTIONS,
            axum::http::HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            axum::http::header::CONTENT_SECURITY_POLICY,
            csp_value,
        ));
    if state.cfg.security.x_frame_options {
        public_app = public_app.layer(SetResponseHeaderLayer::overriding(
            axum::http::header::X_FRAME_OPTIONS,
            axum::http::HeaderValue::from_static("SAMEORIGIN"),
        ));
    }
    // `/join/confirm` and `/oauth/consent` must always be unframable (CSRF POST), overriding global config.
    let csp_sources = CspSources {
        frame_ancestors: state.cfg.security.frame_ancestors.clone(),
        form_action,
    };
    let public_app = public_app
        // Outermost: a panic in any handler becomes a 500 instead of a dropped
        // connection. A reset mid-response looks like a network fault to the
        // caller and tells an attacker probing for one exactly which input
        // crashed the worker.
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http().make_span_with(PathOnlyMakeSpan))
        .layer(axum::middleware::from_fn_with_state(
            csp_sources,
            strict_frame_for_sensitive,
        ))
        .with_state(state.clone());

    // Internal listener: machine-to-machine endpoints only. No CSRF, no readiness probes (those stay on the public listener).
    // `/metrics` is added AFTER the metrics/audit layers so scrapes aren't self-counted and don't generate audit noise.
    let internal_app = Router::new();
    #[cfg(feature = "identity-ory")]
    let internal_app = internal_app.merge(audit::kratos_webhook::router());
    #[cfg(feature = "oauth-native")]
    let internal_app = internal_app.merge(crate::oauth_native::routes::internal_router(&state.cfg));
    let internal_app = internal_app
        .merge(crate::posix::router(state.clone()))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            audit::internal_middleware,
        ))
        .layer(axum::middleware::from_fn(
            crate::metrics::track_http_metrics,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(PathOnlyMakeSpan))
        .layer(tower_http::catch_panic::CatchPanicLayer::new())
        .route(
            "/metrics",
            axum::routing::get(crate::metrics::metrics_handler),
        )
        .with_state(state);

    let public_addr: SocketAddr = cfg_public_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid [self].bind value '{cfg_public_bind}': {e}"))?;
    let internal_addr: SocketAddr = cfg_internal_bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid [internal].bind value '{cfg_internal_bind}': {e}"))?;
    tracing::info!("public listener on {public_addr}");
    tracing::info!("internal listener on {internal_addr}");

    let public_listener = tokio::net::TcpListener::bind(public_addr).await?;
    let internal_listener = tokio::net::TcpListener::bind(internal_addr).await?;

    let public_shutdown = shutdown.clone();
    let internal_shutdown = shutdown.clone();
    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        signal_shutdown.cancel();
    });

    // `into_make_service_with_connect_info` puts the TCP peer `SocketAddr` into request extensions so
    // `client_ip` (audit + rate limiters) can fall back to it.
    let public_fut = axum::serve(
        public_listener,
        public_app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        public_shutdown.cancelled().await;
    })
    .into_future();

    let internal_fut = axum::serve(
        internal_listener,
        internal_app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        internal_shutdown.cancelled().await;
    })
    .into_future();

    tokio::try_join!(public_fut, internal_fut)?;

    // Requests that ended sessions have finished; their back-channel logout tokens are in flight.
    #[cfg(feature = "oauth-native")]
    backchannel
        .drain_deliveries(crate::oauth_native::DELIVERY_DRAIN)
        .await;

    // Listeners are down; give the background tasks a bounded window to
    // finish their current tick before the runtime drops them.
    shutdown.cancel();
    let drained =
        tokio::time::timeout(BACKGROUND_GRACE, futures_util::future::join_all(background)).await;
    match drained {
        Ok(results) => {
            for r in results {
                if let Err(e) = r {
                    tracing::warn!(error = %e, "background task ended abnormally");
                }
            }
        }
        Err(_) => tracing::warn!(
            grace_secs = BACKGROUND_GRACE.as_secs(),
            "background tasks did not finish within the shutdown grace period"
        ),
    }

    Ok(())
}

/// Upper bound on the post-listener wait for background tasks. Covers one
/// webhook delivery attempt plus its outbox write.
const BACKGROUND_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

/// Run embedded migrations on startup unless `[database].skip_migrations` opts out
/// (for deploys that gate schema changes through a pipeline).
async fn maybe_run_migrations(db: &DbPool, cfg: &DatabaseConfig) -> anyhow::Result<()> {
    if cfg.skip_migrations {
        tracing::info!("database migrations skipped (skip_migrations = true)");
        return Ok(());
    }
    tracing::info!(backend = ?db.backend(), "running database migrations");
    db.run_migrations().await?;
    Ok(())
}

/// One-time idempotent import of the deprecated `[oauth].allowed_resource_audiences`
/// entries into the resource registry. Warns whenever the key is present —
/// its presence is the deprecation signal, regardless of whether rows were
/// newly inserted — so the operator cutover is: deploy, verify the rows at
/// `/admin/resources`, delete the key.
async fn import_config_resources(db: &DbPool, entries: &[String]) {
    if entries.is_empty() {
        return;
    }
    for entry in entries {
        let new = crate::resource_registry::NewResource {
            resource: entry.clone(),
            display_name: entry.clone(),
            org_id: orgs::DEFAULT_ORG_ID.to_string(),
            created_by: "config-import".to_string(),
        };
        if let Err(e) = crate::resource_registry::insert_ignore(db, new).await {
            tracing::error!(error = ?e, resource = %entry, "resource registry config import failed");
        }
    }
    tracing::warn!(
        entries = ?entries,
        "[oauth].allowed_resource_audiences is deprecated: entries were imported into the \
         resource registry; manage them at /admin/resources and remove the config key"
    );
}

/// Sqlite + a production-shaped Forseti URL is a multi-instance corruption footgun.
/// We can only see deployment shape from here, so we warn (and also surface it on `/admin/status`).
fn warn_if_sqlite_in_production(db: &DbPool, self_url: &str) {
    if db.backend() != DatabaseBackend::Sqlite {
        return;
    }
    if !DatabaseConfig::looks_like_production(self_url) {
        return;
    }
    tracing::warn!(
        self_url = %self_url,
        "sqlite + production-looking deployment; multi-instance setups will corrupt the database. Switch to Postgres for HA."
    );
}

/// Unset (empty string or empty list) means the audit webhook endpoint boots silently closed; always a deployment bug.
#[cfg(feature = "identity-ory")]
fn check_audit_webhook_token(cfg: &AppConfig) {
    if cfg.audit.webhook_token.is_unset() {
        eprintln!(
            "config error: audit.webhook_token must be set; the audit webhook endpoint \
             requires bearer authentication. Set it in config.toml (or via \
             FORSETI_AUDIT__WEBHOOK_TOKEN env var) and restart."
        );
        std::process::exit(1);
    }
    if let Err(msg) = cfg.audit.webhook_token.validate(&cfg.self_.url) {
        eprintln!("config error: {msg}");
        std::process::exit(1);
    }
    let weak = cfg.audit.webhook_token.weak_entries();
    if weak > 0 {
        tracing::warn!(
            count = weak,
            "audit.webhook_token entries are shorter than 32 bytes; \
             the endpoint authenticates audit writes and session revocation"
        );
    }
}

/// Kratos's own config closes registration; Forseti's key has no effect on this build.
#[cfg(feature = "identity-ory")]
fn ignores_closed_registration(cfg: &AppConfig) -> bool {
    !cfg.identity.registration_enabled
}

/// Codes only reach users by mail, and a disabled mailer reports every send as delivered.
#[cfg(feature = "identity-native")]
fn require_native_mail(cfg: &AppConfig) {
    if !cfg.email.as_ref().is_some_and(|e| e.enabled) {
        eprintln!(
            "config error: the native identity backend sends verification and recovery codes \
             by mail; configure [email] with enabled = true and restart."
        );
        std::process::exit(1);
    }
}

/// Longest accepted `[identity].session_lifespan_hours`: one year.
#[cfg(feature = "identity-native")]
const MAX_SESSION_LIFESPAN_HOURS: u32 = 8760;

#[cfg(feature = "identity-native")]
pub(crate) fn check_native_identity(cfg: &AppConfig) -> Result<(), String> {
    use crate::identity_native::password::{MAX_LENGTH, MIN_LENGTH_FLOOR};
    let identity = &cfg.identity;
    if !(1..=MAX_SESSION_LIFESPAN_HOURS).contains(&identity.session_lifespan_hours) {
        return Err(format!(
            "[identity].session_lifespan_hours must be between 1 and \
             {MAX_SESSION_LIFESPAN_HOURS}; 0 ends every session as soon as it starts."
        ));
    }
    if !(MIN_LENGTH_FLOOR..=MAX_LENGTH).contains(&identity.password_min_length) {
        return Err(format!(
            "[identity].password_min_length must be between {MIN_LENGTH_FLOOR} and {MAX_LENGTH}."
        ));
    }
    crate::identity_native::upstream::Upstream::from_config(
        &identity.oidc_providers,
        &cfg.self_.url,
        cfg.oauth.cimd.allow_private_targets,
    )?;
    crate::identity_native::mail_templates::MailTemplates::load(identity, &cfg.brand)?;
    crate::identity_native::hooks::Hooks::load(identity)?;
    Ok(())
}

/// `[self].url` is the issuer, so it must be a bare origin; the token lifetimes must fit together;
/// `[posix].hydra_issuer` only warns.
#[cfg(feature = "oauth-native")]
pub(crate) fn check_native_oauth(cfg: &AppConfig) -> Result<(), String> {
    use crate::oauth_native::{lifetimes::Lifetimes, maintenance};
    let self_url = &cfg.self_.url;
    let bare_origin = url::Url::parse(self_url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none()
    });
    if !bare_origin {
        return Err(format!(
            "[self].url must be an http(s) origin with no path, query, fragment or userinfo; \
             the built-in OAuth server uses it as the issuer. Got {self_url:?}."
        ));
    }
    Lifetimes::from_config(&cfg.oauth).check(maintenance::INTERVAL)?;
    if cfg.posix.hydra_issuer.is_some() {
        tracing::warn!(
            "[posix].hydra_issuer is set; it has no meaning on this build, where the issuer is \
             [self].url."
        );
    }
    Ok(())
}

/// The secret seals stored keys and secrets and keys code MACs, so an ephemeral fallback is refused.
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
pub(crate) fn native_cookie_secret(cfg: &AppConfig) -> Arc<Secrets> {
    if cfg
        .security
        .cookie_secret
        .as_ref()
        .is_none_or(CookieSecrets::is_unset)
    {
        eprintln!(
            "config error: [security].cookie_secret must be set; the native backends \
             derive their encryption and MAC keys from it. Generate one with `openssl rand -hex \
             32` (or via FORSETI_SECURITY__COOKIE_SECRET) and restart."
        );
        std::process::exit(1);
    }
    resolve_cookie_secret(cfg.security.cookie_secret.as_ref(), &cfg.self_.url)
}

/// Whether `key` is the commented example `cookie_secret` in config.example.toml.
fn is_example_cookie_secret(key: &[u8]) -> bool {
    hex::encode(key) == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

/// Materialise the cookie secrets, one per configured entry, first entry first. Hex string
/// preferred (`openssl rand -hex 32`); a 64-char value that isn't valid hex hard-fails boot (typo
/// guard), other lengths fall back to raw UTF-8 bytes; under 32 bytes hard-fails boot, and so
/// does an empty or duplicate entry. Missing config falls back to 32 per-process random bytes
/// with a warning (cookies won't survive restart) on dev URLs, but hard-fails on a
/// production-shaped URL: a per-process key silently rejects peers' cookies across an HA fleet.
pub(crate) fn resolve_cookie_secret(
    configured: Option<&CookieSecrets>,
    self_url: &str,
) -> Arc<Secrets> {
    if let Some(configured) = configured.filter(|c| !c.is_unset()) {
        return match cookie_secrets(configured.entries()) {
            Ok(secrets) => Arc::new(secrets),
            Err(msg) => {
                eprintln!("config error: {msg}");
                std::process::exit(1);
            }
        };
    }
    if DatabaseConfig::looks_like_production(self_url) {
        eprintln!(
            "config error: [security].cookie_secret is unset on a production-looking deployment \
             ({self_url}). A per-process ephemeral key silently rejects peers' signed cookies \
             across a multi-instance fleet. Generate one with `openssl rand -hex 32` (or via \
             FORSETI_SECURITY__COOKIE_SECRET) and restart."
        );
        std::process::exit(1);
    }
    use rand::RngExt;
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    tracing::warn!(
        "[security].cookie_secret not configured; generated ephemeral 32-byte key. \
         Flash, active-org, app-referrer and resource-claim link cookies will not survive restart. \
         Set [security].cookie_secret in production (e.g. `openssl rand -hex 32`)."
    );
    Arc::new(Secrets::single(&bytes))
}

/// Every entry decoded by [`cookie_secret_entry`]; an empty or duplicate entry is refused.
fn cookie_secrets(entries: &[String]) -> Result<Secrets, String> {
    let mut keys: Vec<Box<[u8]>> = Vec::with_capacity(entries.len());
    for raw in entries {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("[security].cookie_secret contains an empty entry".to_string());
        }
        let key = cookie_secret_entry(raw)?;
        if keys.contains(&key) {
            return Err("[security].cookie_secret contains a duplicate entry".to_string());
        }
        keys.push(key);
    }
    Ok(Secrets::new(keys))
}

/// One trimmed, non-empty entry as key bytes. Error text never echoes the value.
fn cookie_secret_entry(raw: &str) -> Result<Box<[u8]>, String> {
    let key: Box<[u8]> = match hex::decode(raw) {
        Ok(bytes) => bytes.into_boxed_slice(),
        // 64 chars is the `openssl rand -hex 32` shape; a silent raw-bytes
        // fallback would yield a different key than intended (HA cookie mismatch).
        Err(_) if raw.len() == 64 => {
            return Err(
                "[security].cookie_secret is 64 characters but is not valid \
                 hex. A 64-char secret is always treated as hex (`openssl rand -hex 32`); \
                 fix the typo (only 0-9a-f allowed), or use a different length to opt into \
                 raw-byte interpretation, and restart."
                    .to_string(),
            );
        }
        Err(_) => {
            static RAW_BYTES_WARN: std::sync::Once = std::sync::Once::new();
            RAW_BYTES_WARN.call_once(|| {
                tracing::warn!(
                    "[security].cookie_secret is not hex; interpreting it as raw UTF-8 \
                     bytes. Prefer a hex secret from `openssl rand -hex 32`."
                );
            });
            raw.as_bytes().to_vec().into_boxed_slice()
        }
    };
    if key.len() < 32 {
        return Err(format!(
            "[security].cookie_secret decodes to {} bytes; a minimum of 32 \
             bytes is required for a strong HMAC key. Generate one with `openssl rand -hex \
             32` (or via FORSETI_SECURITY__COOKIE_SECRET) and restart.",
            key.len()
        ));
    }
    if is_example_cookie_secret(&key) {
        return Err("[security].cookie_secret is the example value from \
             config.example.toml, which anyone can read. Generate one with `openssl rand \
             -hex 32` (or via FORSETI_SECURITY__COOKIE_SECRET) and restart."
            .to_string());
    }
    Ok(key)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

// omits default-src/script-src/style-src/img-src: those break WebAuthn/QR/Shape-2 forms
pub(crate) fn build_csp(frame_ancestors: &str, form_action: &str) -> String {
    format!(
        "object-src 'none'; base-uri 'self'; frame-ancestors {frame_ancestors}; \
         form-action {form_action}"
    )
}

/// `form-action` sources: `'self'` plus every origin a form POST is legitimately allowed to end
/// up at.
///
/// Kratos, because the login, registration, recovery, verification and settings forms take their
/// `action` verbatim from the Kratos flow JSON, which points at Kratos's own origin.
///
/// Hydra, because `form-action` is enforced across redirects in Chrome and Safari, not just on the
/// form's `action`: submitting the Kratos login form runs Kratos -> `/oauth/login` -> Hydra before
/// the chain terminates on a Forseti page. Leave Hydra out and the browser silently blocks that
/// navigation — the server logs a clean 303 and the user sits on an unchanged page.
///
/// No OAuth client origin appears here. Every Forseti handoff back to Hydra answers with a
/// document instead of a 303 ([`crate::oauth::continue_nav`]), so no chain reaches a client's
/// `redirect_uri` while it is still a form submission.
///
/// Hydra's browser-facing origin is its `urls.self.issuer`, which can differ from
/// `[hydra].public_url` (a container-reachable hostname vs `localhost`), so both are listed when
/// they differ. Origin only (scheme+host+port); CSP source expressions with a path would not match
/// the flow's action URL anyway.
fn csp_form_action(kratos_public_url: &str, oauth_origins: &[String], extra: &[String]) -> String {
    let mut sources = vec!["'self'".to_string()];
    for url in std::iter::once(kratos_public_url)
        .chain(oauth_origins.iter().map(String::as_str))
        .chain(extra.iter().map(String::as_str))
    {
        if let Some(origin) = csp_origin_source(url)
            && !sources.contains(&origin)
        {
            sources.push(origin);
        }
    }
    sources.join(" ")
}

/// `url`'s origin as a CSP source expression, or `None` if it isn't a plain
/// `scheme://host[:port]`.
///
/// A `;` is legal in a host and survives origin serialization — Hydra accepts
/// `https://a;sandbox/cb` as a redirect URI — while in a CSP header a `;` ends
/// the directive. Without this filter, registering that URI appends an
/// attacker-chosen directive (`sandbox`, say, which neuters the page) to the
/// header of whichever page allowlists that client.
pub(crate) fn csp_origin_source(url: &str) -> Option<String> {
    let origin = crate::csrf::url_origin(url)?;
    origin
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '/' | '[' | ']'))
        .then_some(origin)
}

/// Base CSP inputs the response-time middleware needs to rebuild the header for
/// a single response.
#[derive(Clone)]
pub(crate) struct CspSources {
    pub(crate) frame_ancestors: String,
    pub(crate) form_action: String,
}

/// Extra `form-action` origins for one response, attached by a handler that
/// knows where its form is allowed to end up.
///
/// One caller remains: the login, registration and linked-provider pages,
/// whose "Continue with <IdP>" buttons submit to Kratos and are redirected on
/// to the upstream provider. Kratos issues that hop, so Forseti can't
/// interpose a document on it the way it does for its own Hydra handoffs.
#[derive(Clone)]
pub(crate) struct ExtraFormAction(pub(crate) Vec<String>);

/// Ceiling on per-response extra origins. A client registers a handful of
/// redirect URIs in practice; the registration endpoint accepts far more, and
/// an unbounded list turns into a header big enough for a reverse proxy to
/// refuse the response.
const MAX_EXTRA_FORM_ACTION: usize = 16;

/// Attach the distinct origins of `uris` to `resp` as extra `form-action`
/// sources. Entries that aren't a plain `scheme://host[:port]` are skipped; a
/// client with none usable simply adds nothing. Additive: a page whose form can
/// reach both an OAuth client and an upstream IdP calls this once per set.
pub(crate) fn allow_form_action_to(resp: &mut Response, uris: &[String]) {
    let mut origins: Vec<String> = resp
        .extensions()
        .get::<ExtraFormAction>()
        .map(|e| e.0.clone())
        .unwrap_or_default();
    let before = origins.len();
    for uri in uris {
        if origins.len() >= MAX_EXTRA_FORM_ACTION {
            tracing::debug!(
                cap = MAX_EXTRA_FORM_ACTION,
                "form-action: extra origins capped; the rest are not allowlisted"
            );
            break;
        }
        if let Some(origin) = csp_origin_source(uri)
            && !origins.contains(&origin)
        {
            origins.push(origin);
        }
    }
    if origins.len() > before {
        resp.extensions_mut().insert(ExtraFormAction(origins));
    }
}

/// Forces `frame-ancestors 'none'` + `X-Frame-Options: DENY` on sensitive, state-changing pages,
/// overriding global config, and folds in any per-response [`ExtraFormAction`].
pub(crate) async fn strict_frame_for_sensitive(
    State(sources): State<CspSources>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let sensitive = matches!(req.uri().path(), "/join/confirm" | "/oauth/consent");
    let mut resp = next.run(req).await;
    let extra = resp.extensions().get::<ExtraFormAction>().cloned();

    if sensitive || extra.is_some() {
        let frame_ancestors = if sensitive {
            "'none'"
        } else {
            sources.frame_ancestors.as_str()
        };
        let form_action = match extra {
            Some(ExtraFormAction(origins)) if !origins.is_empty() => {
                format!("{} {}", sources.form_action, origins.join(" "))
            }
            _ => sources.form_action.clone(),
        };
        // A bad origin can only come from client metadata, so drop the addition
        // rather than the whole header if it won't serialise.
        if let Ok(v) = axum::http::HeaderValue::from_str(&build_csp(frame_ancestors, &form_action))
        {
            resp.headers_mut()
                .insert(axum::http::header::CONTENT_SECURITY_POLICY, v);
        }
    }
    if sensitive {
        resp.headers_mut().insert(
            axum::http::header::X_FRAME_OPTIONS,
            axum::http::HeaderValue::from_static("DENY"),
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::{
        ExtraFormAction, MAX_EXTRA_FORM_ACTION, allow_form_action_to, build_csp, cookie_secrets,
        csp_form_action, csp_origin_source, is_example_cookie_secret, resolve_cookie_secret,
        worker_stale_threshold_secs,
    };

    #[cfg(feature = "identity-native")]
    #[test]
    fn native_identity_bounds() {
        use super::check_native_identity;
        use crate::config::AppConfig;
        let ok = AppConfig::test_fixture();
        assert_eq!(ok.identity.password_min_length, 15);
        assert!(check_native_identity(&ok).is_ok());
        for (hours, accepted) in [(0, false), (1, true), (8760, true), (8761, false)] {
            let mut cfg = ok.clone();
            cfg.identity.session_lifespan_hours = hours;
            assert_eq!(check_native_identity(&cfg).is_ok(), accepted, "{hours}");
        }
        for (len, accepted) in [(7, false), (8, true), (256, true), (257, false)] {
            let mut cfg = ok.clone();
            cfg.identity.password_min_length = len;
            assert_eq!(check_native_identity(&cfg).is_ok(), accepted, "{len}");
        }
    }

    #[cfg(feature = "identity-native")]
    #[test]
    fn native_identity_checks_providers_with_the_private_target_hatch() {
        use super::check_native_identity;
        use crate::config::{AppConfig, OidcProviderConfig, OidcProviderKind};
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.oidc_providers = vec![OidcProviderConfig {
            id: "local".into(),
            kind: OidcProviderKind::Oidc,
            issuer: Some("http://127.0.0.1:8092/default".into()),
            client_id: "forseti".into(),
            client_secret: Some("s".into()),
            client_secret_env: None,
            scopes: None,
            id_token_signed_response_alg: None,
        }];
        let err = check_native_identity(&cfg).unwrap_err();
        assert!(err.contains("issuer URL must use https://"), "{err}");
        cfg.oauth.cimd.allow_private_targets = true;
        assert!(check_native_identity(&cfg).is_ok());
    }

    #[cfg(feature = "identity-native")]
    #[test]
    fn native_identity_checks_the_mail_templates() {
        use super::check_native_identity;
        use crate::config::AppConfig;
        let root = crate::identity_native::mail_templates::Scratch::new();
        let level = root.0.join("password_changed");
        std::fs::create_dir_all(&level).unwrap();
        std::fs::write(
            level.join("email.subject.j2"),
            "{{ t(\"mail-password-changed-subject\") }}",
        )
        .unwrap();
        std::fs::write(level.join("email.body.txt.j2"), "{% if %}").unwrap();
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.mail_template_dir = Some(root.0.display().to_string());
        let err = check_native_identity(&cfg).unwrap_err();
        assert!(
            err.contains("[identity].mail_template_dir")
                && err.contains("password_changed/email.body.txt.j2"),
            "{err}"
        );
        std::fs::write(level.join("email.body.txt.j2"), "{{ link }}").unwrap();
        let err = check_native_identity(&cfg).unwrap_err();
        assert!(
            err.starts_with("[identity].mail_template_dir: the password_changed mail in en")
                && err.contains("undefined"),
            "{err}"
        );
        std::fs::write(level.join("email.body.txt.j2"), "{{ changed_at }}").unwrap();
        assert!(check_native_identity(&cfg).is_ok());

        cfg.identity.mail_template_dir = None;
        cfg.brand.brand_primary = Some("rgb(48, 87, 225)".into());
        let err = check_native_identity(&cfg).unwrap_err();
        assert!(err.contains("[brand].brand_primary"), "{err}");
    }

    #[cfg(feature = "identity-native")]
    #[test]
    fn native_identity_checks_the_hooks() {
        use super::check_native_identity;
        use crate::backend::identity::FlowKind;
        use crate::config::{AppConfig, HookConfig, HookWhen};
        let hook = HookConfig {
            flow: FlowKind::Login,
            when: HookWhen::After,
            methods: Vec::new(),
            url: "http://127.0.0.1:4460/hooks".into(),
            method: "POST".into(),
            headers: std::collections::BTreeMap::new(),
            body: Some("base64://ZnVuY3Rpb24oY3R4KSBjdHgubm9wZQ==".into()),
            auth: None,
            response: Default::default(),
            can_interrupt: false,
        };
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.hooks = vec![
            HookConfig {
                body: None,
                ..hook.clone()
            },
            hook,
        ];
        let err = check_native_identity(&cfg).unwrap_err();
        assert!(
            err.starts_with("identity.hooks[1]: body fails on a sample ctx: ")
                && err.contains("nope"),
            "{err}"
        );
        cfg.identity.hooks.pop();
        assert!(check_native_identity(&cfg).is_ok());
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[test]
    fn the_codes_ci_config_passes_the_native_boot_checks() {
        use figment::Figment;
        use figment::providers::{Format as _, Toml};
        let path = format!(
            "{}/config.ci.native-oauth-codes.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let cfg: crate::config::AppConfig =
            Figment::new().merge(Toml::file(&path)).extract().unwrap();
        assert_eq!(cfg.identity.hooks.len(), 2);
        super::check_native_identity(&cfg).unwrap();
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
    #[test]
    fn the_saml_hooks_ci_config_passes_the_native_boot_checks() {
        use figment::Figment;
        use figment::providers::{Format as _, Toml};
        let path = format!(
            "{}/config.ci.native-saml-hooks.toml",
            env!("CARGO_MANIFEST_DIR")
        );
        let cfg: crate::config::AppConfig =
            Figment::new().merge(Toml::file(&path)).extract().unwrap();
        assert_eq!(cfg.identity.hooks.len(), 2);
        super::check_native_identity(&cfg).unwrap();
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn closed_registration_warns_on_the_kratos_build() {
        use super::ignores_closed_registration;
        use crate::config::AppConfig;
        let mut cfg = AppConfig::test_fixture();
        assert!(!ignores_closed_registration(&cfg));
        cfg.identity.registration_enabled = false;
        assert!(ignores_closed_registration(&cfg));
    }

    #[cfg(feature = "oauth-native")]
    #[test]
    fn native_oauth_wants_a_bare_origin_as_self_url() {
        use super::check_native_oauth;
        use crate::config::AppConfig;
        for (url, accepted) in [
            ("https://id.example.com", true),
            ("https://id.example.com/", true),
            ("http://localhost:3000", true),
            ("https://id.example.com/auth", false),
            ("https://id.example.com/auth/", false),
            ("https://id.example.com/?a=1", false),
            ("https://id.example.com?", false),
            ("https://id.example.com/#x", false),
            ("https://user@id.example.com", false),
            ("https://user:pw@id.example.com", false),
            ("ftp://id.example.com", false),
            ("id.example.com", false),
        ] {
            let mut cfg = AppConfig::test_fixture();
            cfg.self_.url = url.to_string();
            assert_eq!(check_native_oauth(&cfg).is_ok(), accepted, "{url}");
        }
    }

    #[cfg(feature = "oauth-native")]
    #[test]
    fn lifetime_boot_checks() {
        use super::check_native_oauth;
        use crate::config::AppConfig;
        // access, id, refresh, max age; the key the error names, or `None` when accepted.
        for (ttls, refused) in [
            ((None, None, None, None), None),
            ((Some(60), Some(120), Some(3720), Some(3720)), None),
            (
                (Some(86_400), Some(86_400), Some(90_000), Some(90_000)),
                None,
            ),
            ((Some(59), None, None, None), Some("access_token_ttl_secs")),
            (
                (None, None, None, Some(59)),
                Some("refresh_token_max_age_secs"),
            ),
            (
                (Some(3601), None, None, None),
                Some("access_token_ttl_secs"),
            ),
            (
                (None, Some(86_401), Some(100_000), Some(100_000)),
                Some("id_token_ttl_secs"),
            ),
            ((Some(60), Some(119), None, None), Some("id_token_ttl_secs")),
            (
                (None, None, Some(8_000_000), None),
                Some("refresh_token_ttl_secs"),
            ),
            (
                (None, None, Some(7199), None),
                Some("refresh_token_ttl_secs"),
            ),
        ] {
            let mut cfg = AppConfig::test_fixture();
            (
                cfg.oauth.access_token_ttl_secs,
                cfg.oauth.id_token_ttl_secs,
                cfg.oauth.refresh_token_ttl_secs,
                cfg.oauth.refresh_token_max_age_secs,
            ) = ttls;
            match (check_native_oauth(&cfg), refused) {
                (Ok(()), None) => {}
                (Err(e), Some(key)) => {
                    assert!(e.starts_with(&format!("[oauth].{key} ")), "{ttls:?}: {e}");
                }
                (got, _) => panic!("{ttls:?}: {got:?}"),
            }
        }
    }

    #[test]
    fn worker_stale_threshold_scales_with_tick_and_floors_at_20() {
        assert_eq!(worker_stale_threshold_secs(1), 20);
        assert_eq!(worker_stale_threshold_secs(5), 20);
        assert_eq!(worker_stale_threshold_secs(6), 24);
        assert_eq!(worker_stale_threshold_secs(60), 240);
        assert_eq!(worker_stale_threshold_secs(u64::MAX), i64::MAX);
    }

    #[test]
    fn cookie_secret_64_char_hex_decodes_to_32_bytes() {
        let hex64 = "ab".repeat(32);
        let key = resolve_cookie_secret(Some(&hex64.as_str().into()), "http://localhost:3000");
        assert_eq!(key.all().len(), 1);
        assert_eq!(key.first().len(), 32);
        assert!(key.first().iter().all(|b| *b == 0xab));
    }

    #[test]
    fn cookie_secret_non_hex_other_length_uses_raw_bytes() {
        let raw = "x".repeat(40);
        let key = resolve_cookie_secret(Some(&raw.as_str().into()), "http://localhost:3000");
        assert_eq!(key.first(), raw.as_bytes());
    }

    #[test]
    fn a_list_resolves_every_entry_in_order() {
        let list = crate::config::CookieSecrets::Many(vec!["ab".repeat(32), "x".repeat(40)]);
        let key = resolve_cookie_secret(Some(&list), "https://forseti.example.com");
        let entries: Vec<&[u8]> = key.all().collect();
        assert_eq!(entries, [[0xab; 32].as_slice(), "x".repeat(40).as_bytes()]);
    }

    #[test]
    fn duplicate_or_empty_entry_is_refused() {
        let (a, b) = ("ab".repeat(32), "cd".repeat(32));
        assert!(cookie_secrets(&[a.clone(), b.clone()]).is_ok());
        let empty = cookie_secrets(&[a.clone(), "  ".into()]).unwrap_err();
        assert!(empty.contains("empty entry"), "{empty}");
        let duplicate = cookie_secrets(&[a.clone(), b, a.clone()]).unwrap_err();
        assert!(duplicate.contains("duplicate entry"), "{duplicate}");
        // The same key spelled in upper-case hex is still the same key.
        let respelled = cookie_secrets(&[a.clone(), a.to_uppercase()]).unwrap_err();
        assert!(respelled.contains("duplicate entry"), "{respelled}");
        let short = cookie_secrets(&[a.clone(), "ab".repeat(8)]).unwrap_err();
        assert!(short.contains("decodes to 8 bytes"), "{short}");
        let example = cookie_secrets(&[a, "0123456789abcdef".repeat(4)]).unwrap_err();
        assert!(example.contains("example value"), "{example}");
        for msg in [empty, duplicate, respelled, short, example] {
            assert!(!msg.contains("abab") && !msg.contains("cdcd"), "{msg}");
        }
    }

    #[test]
    fn example_cookie_secret_is_recognised_after_decoding() {
        let example = "0123456789abcdef".repeat(4);
        assert!(is_example_cookie_secret(&hex::decode(&example).unwrap()));
        assert!(is_example_cookie_secret(
            &hex::decode(example.to_uppercase()).unwrap()
        ));
        let ci = "6369206e61746976652074657374206b6579206e6f742061207365637265742e";
        assert!(!is_example_cookie_secret(&hex::decode(ci).unwrap()));
        assert!(!is_example_cookie_secret(example.as_bytes()));
    }

    #[test]
    fn cookie_secret_unset_on_dev_url_is_ephemeral_32_bytes() {
        let key = resolve_cookie_secret(None, "http://localhost:3000");
        assert_eq!(key.all().len(), 1);
        assert_eq!(key.first().len(), 32);
    }

    #[test]
    fn csp_contains_safe_directives() {
        let csp = build_csp("'self'", "'self'");
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("base-uri 'self'"));
        assert!(csp.contains("frame-ancestors 'self'"));
        assert!(csp.contains("form-action 'self'"));
    }

    /// `form-action` is enforced across redirects, so leaving Hydra out silently
    /// breaks consent, logout and device approval: the POST lands, the server
    /// answers 303, and the browser refuses to follow it.
    #[test]
    fn form_action_allows_hydra_as_well_as_kratos() {
        let csp = csp_form_action(
            "http://localhost:4433",
            &[
                "http://localhost:4444".to_string(),
                "http://localhost:4444".to_string(),
            ],
            &[],
        );
        assert!(csp.contains("http://localhost:4433"), "kratos: {csp}");
        assert!(csp.contains("http://localhost:4444"), "hydra: {csp}");
        assert_eq!(csp.matches("http://localhost:4444").count(), 1, "{csp}");
    }

    /// Hydra's browser-facing origin is its issuer, which in the playground is a
    /// container-reachable hostname while `[hydra].public_url` stays localhost.
    /// Both have to be allowed.
    #[test]
    fn form_action_covers_an_issuer_that_differs_from_public_url() {
        let csp = csp_form_action(
            "http://localhost:4433",
            &[
                "http://localhost:4444".to_string(),
                "http://host.containers.internal:4444".to_string(),
            ],
            &[],
        );
        assert!(csp.contains("http://localhost:4444"), "{csp}");
        assert!(
            csp.contains("http://host.containers.internal:4444"),
            "{csp}"
        );
    }

    /// Escape hatch for an upstream Forseti can't derive (a provider added to
    /// kratos.yml by hand, or a host one of the built-ins bounces through).
    #[test]
    fn form_action_appends_operator_supplied_origins() {
        let csp = csp_form_action(
            "http://localhost:4433",
            &["http://localhost:4444".to_string()],
            &["https://idp.example.com/authorize".to_string()],
        );
        assert!(csp.ends_with("https://idp.example.com"), "{csp}");
    }

    /// A `;` in a host ends the CSP directive, so a redirect URI like
    /// `https://a;sandbox/cb` — which Hydra accepts — would otherwise append a
    /// `sandbox` directive to the page that allowlists that client.
    #[test]
    fn csp_origin_source_rejects_directive_separators() {
        assert_eq!(csp_origin_source("https://a;sandbox/cb"), None);
        assert_eq!(
            csp_origin_source("https://ok.example.com/cb").as_deref(),
            Some("https://ok.example.com")
        );
        assert_eq!(
            csp_origin_source("http://[::1]:4444/cb").as_deref(),
            Some("http://[::1]:4444")
        );
        // Opaque origins (custom schemes) carry no host to allow.
        assert_eq!(csp_origin_source("myapp://cb"), None);
    }

    #[test]
    fn form_action_drops_an_origin_carrying_a_separator() {
        let csp = csp_form_action(
            "http://localhost:4433",
            &[],
            &["https://a;sandbox".to_string()],
        );
        assert!(!csp.contains("sandbox"), "{csp}");
    }

    #[test]
    fn extra_form_action_is_capped() {
        let uris: Vec<String> = (0..40)
            .map(|i| format!("https://c{i}.example.com/cb"))
            .collect();
        let mut resp = axum::response::Response::new(axum::body::Body::empty());
        allow_form_action_to(&mut resp, &uris);
        let extra = resp
            .extensions()
            .get::<ExtraFormAction>()
            .expect("extra set");
        assert_eq!(extra.0.len(), MAX_EXTRA_FORM_ACTION);
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn form_action_from_the_backend_matches_the_config_derivation() {
        use crate::backend::OAuthBackend;

        let db = crate::db::test_pool().await;
        let public = "http://hydra:4444";
        let issuer = Some("https://id.example.com/hydra");
        let posix = Some("https://legacy.example.com/");
        for (hydra_issuer, posix_issuer, expected) in [
            (None, None, "http://hydra:4444"),
            (issuer, None, "https://id.example.com"),
            (None, posix, "http://hydra:4444 https://legacy.example.com"),
            (issuer, posix, "https://id.example.com"),
        ] {
            let mut cfg = crate::config::AppConfig::test_fixture();
            cfg.hydra.public_url = public.to_string();
            cfg.hydra.issuer = hydra_issuer.map(str::to_string);
            cfg.posix.hydra_issuer = posix_issuer.map(str::to_string);

            let oauth =
                crate::backend::build_oauth(&cfg, &db, &crate::secrets::Secrets::single(&[]));
            assert_eq!(
                csp_form_action("http://localhost:4433", &oauth.form_action_origins(), &[]),
                format!("'self' http://localhost:4433 {expected}"),
                "[hydra].issuer={hydra_issuer:?} [posix].hydra_issuer={posix_issuer:?}"
            );
        }
    }

    #[test]
    fn form_action_falls_back_to_self_on_unparseable_urls() {
        assert_eq!(csp_form_action("", &[], &[]), "'self'");
    }

    #[test]
    fn csp_omits_breaking_directives() {
        let csp = build_csp("'self'", "'self'");
        assert!(!csp.contains("default-src"));
        assert!(!csp.contains("script-src"));
        assert!(!csp.contains("style-src"));
        assert!(!csp.contains("img-src"));
    }

    #[test]
    fn csp_uses_configured_frame_ancestors() {
        let csp = build_csp("https://example.com", "'self'");
        assert!(csp.contains("frame-ancestors https://example.com"));
    }

    #[test]
    fn csp_form_action_allows_self_and_kratos_origin() {
        // Kratos renders its flow forms' action; a bare 'self' would break every login POST.
        assert_eq!(
            csp_form_action("http://127.0.0.1:4433/", &[], &[]),
            "'self' http://127.0.0.1:4433"
        );
        assert_eq!(
            csp_form_action("https://auth.example.com/self-service/login", &[], &[]),
            "'self' https://auth.example.com"
        );
    }

    #[test]
    fn csp_form_action_falls_back_to_self_on_unparseable_kratos_url() {
        assert_eq!(csp_form_action("not a url", &[], &[]), "'self'");
    }

    #[test]
    fn csp_form_action_lands_in_the_header() {
        let csp = build_csp(
            "'none'",
            &csp_form_action("https://auth.example.com", &[], &[]),
        );
        assert!(csp.contains("form-action 'self' https://auth.example.com"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    /// The per-response hook is what makes an allowlisted `form-action` workable
    /// for an authorization server: the client's registered redirect URIs are
    /// only knowable per request.
    #[test]
    fn extra_form_action_carries_distinct_client_origins() {
        let mut resp = axum::response::IntoResponse::into_response("ok");
        allow_form_action_to(
            &mut resp,
            &[
                "https://app.example.com/cb".to_string(),
                "https://app.example.com/other".to_string(),
                "https://other.example.com/cb".to_string(),
                "not a url".to_string(),
            ],
        );
        let extra = resp
            .extensions()
            .get::<ExtraFormAction>()
            .expect("origins attached");
        assert_eq!(
            extra.0,
            vec!["https://app.example.com", "https://other.example.com"]
        );
    }

    #[test]
    fn form_action_includes_an_allowed_issuer_origin() {
        let csp = csp_form_action(
            "http://localhost:4433",
            &[],
            &["http://host.containers.internal:8092/default".to_string()],
        );
        assert_eq!(
            csp,
            "'self' http://localhost:4433 http://host.containers.internal:8092"
        );
    }

    #[test]
    fn extra_form_action_absent_when_no_origin_is_usable() {
        let mut resp = axum::response::IntoResponse::into_response("ok");
        allow_form_action_to(&mut resp, &["not a url".to_string()]);
        assert!(resp.extensions().get::<ExtraFormAction>().is_none());
    }
}

#[cfg(test)]
mod span_tests {
    use super::PathOnlyMakeSpan;
    use std::sync::{Arc, Mutex};
    use tower_http::trace::MakeSpan;

    /// Shared buffer so the fmt subscriber's output can be asserted on. A span
    /// with no subscriber renders as `disabled` with no fields at all, which
    /// would make every "the secret isn't there" assertion pass vacuously.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("capture buffer")
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Emit one event inside the span `PathOnlyMakeSpan` builds for `uri`, and
    /// return everything the subscriber wrote.
    fn logged_for(uri: &str) -> String {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let req = axum::http::Request::builder()
                .method("GET")
                .uri(uri)
                .body(())
                .expect("build request");
            let span = PathOnlyMakeSpan.make_span(&req);
            let _entered = span.enter();
            tracing::info!("handled");
        });
        let bytes = capture.0.lock().expect("capture buffer").clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The finding: request URIs were logged whole, so invite/claim/reveal
    /// tokens, SAML `code`/`state` and Hydra challenges landed in the log
    /// stream. The span carries the path and nothing after the `?`.
    #[test]
    fn a_token_bearing_query_string_never_reaches_the_log() {
        let logged = logged_for("/invite/accept?token=super-secret-invite-token");
        assert!(
            logged.contains("/invite/accept"),
            "the path is still recorded: {logged}"
        );
        assert!(
            !logged.contains("super-secret-invite-token"),
            "the token must not be logged: {logged}"
        );
        assert!(
            !logged.contains("token="),
            "no query string at all: {logged}"
        );
    }

    #[test]
    fn the_saml_callback_query_never_reaches_the_log() {
        let logged = logged_for("/sso/callback?code=authz-code-value&state=nonce-value");
        assert!(logged.contains("/sso/callback"), "{logged}");
        assert!(!logged.contains("authz-code-value"), "{logged}");
        assert!(!logged.contains("nonce-value"), "{logged}");
    }

    #[test]
    fn the_hydra_challenge_never_reaches_the_log() {
        let logged = logged_for("/oauth/consent?consent_challenge=long-opaque-challenge-value");
        assert!(logged.contains("/oauth/consent"), "{logged}");
        assert!(!logged.contains("long-opaque-challenge-value"), "{logged}");
    }

    /// The span's own field set, so a future edit can't reintroduce a `uri`
    /// field and have the value assertions above still pass.
    #[test]
    fn the_span_declares_no_uri_field() {
        let req = axum::http::Request::builder()
            .uri("/x?y=z")
            .body(())
            .expect("build request");
        let span = PathOnlyMakeSpan.make_span(&req);
        let names: Vec<&str> = span
            .metadata()
            .expect("span metadata")
            .fields()
            .iter()
            .map(|f| f.name())
            .collect();
        assert!(names.contains(&"path"), "{names:?}");
        assert!(!names.contains(&"uri"), "{names:?}");
    }
}

#[cfg(test)]
mod timeout_tests {
    use std::time::Duration;

    use axum::{Router, body::Body, http::Request, http::StatusCode, routing::get};
    use tower::ServiceExt;

    use super::{PUBLIC_REQUEST_TIMEOUT, request_timeout_layer};

    fn app() -> Router {
        Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    "slow"
                }),
            )
            .route("/fast", get(|| async { "fast" }))
            .layer(request_timeout_layer(Duration::from_millis(50)))
    }

    async fn status(uri: &str) -> StatusCode {
        let req = Request::get(uri).body(Body::empty()).expect("request");
        app().oneshot(req).await.expect("infallible").status()
    }

    #[tokio::test]
    async fn a_stalled_handler_answers_503() {
        assert_eq!(status("/slow").await, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_fast_handler_is_untouched() {
        assert_eq!(status("/fast").await, StatusCode::OK);
    }

    #[test]
    fn the_public_app_mounts_the_timeout_inside_audit() {
        assert_eq!(PUBLIC_REQUEST_TIMEOUT, Duration::from_secs(30));
        let app = include_str!("app.rs");
        let start = app
            .find(".merge(static_assets::router())")
            .expect("static assets");
        let tail = &app[start..];
        let between = &tail[..tail.find("audit::middleware").expect("audit")];
        assert!(between.contains(".layer(request_timeout_layer(PUBLIC_REQUEST_TIMEOUT))"));

        let internal = &app[app.find("let internal_app").expect("internal_app")..];
        let block = &internal[..internal.find(".with_state(").expect("internal state")];
        assert!(!block.contains("request_timeout_layer"));
    }
}
