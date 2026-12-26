//! Host-authenticated RFC 8628 device-auth endpoints (`/posix/v1/device/*`),
//! gated by [`RequirePosixHost`]. The daemon initiates a device flow for a
//! named `username`, a human approves it in the browser, and Forseti binds the
//! approving identity to the named POSIX account before returning `approved`.
//!
//! The binding ([`evaluate_binding`]) is re-run LIVE at the poll that observes
//! the token: host scope and account state can change between init and approval,
//! so the init-time check is necessary but never sufficient.
//!
//! Codes (`device_code`/`user_code`) and tokens are NEVER logged.

use axum::extract::{Json as JsonBody, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::Instrument as _;

use crate::audit::{self, AuditCtx, AuditEvent, action};
use crate::audit_metadata;
use crate::backend::oauth::{DeviceTokenOutcome, TokenSet};
use crate::backend::{IdentityBackend, OAuthBackend};
use crate::posix::db::{self, DeviceSession, device_status};
use crate::posix::host_auth::RequirePosixHost;
use crate::posix::scope;
use crate::rate_limit;
use crate::state::AppState;
use crate::web::run_detached;

/// Second-factor `amr` values that satisfy a `force_mfa` host (R11). `pwd` is
/// deliberately absent: a password alone is never a second factor. A const
/// allowlist (not `len(amr) > 1`) so a future Kratos method can't silently count.
///
/// `mfa` is the RFC 8176 value Forseti now stamps for a genuine step-up (see
/// `oauth::login::amr_values`). The Kratos method names below it are what
/// Forseti stamped before that mapping landed; they stay so an id_token minted
/// by the previous build is still honoured during a rolling upgrade, and
/// because `newest_second_factor_at` matches Kratos session methods by these
/// same names (plus `code` at AAL2).
pub(crate) const SECOND_FACTOR_AMR: &[&str] = &[
    "mfa",
    "totp",
    "webauthn",
    "lookup_secret",
    "webauthn_v2",
    "totp_v2",
];

const AAL2: &str = "aal2";

// --- wire shapes ---------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DeviceInitRequest {
    pub username: String,
}

#[derive(Debug, Serialize)]
struct DeviceInitResponse {
    /// A code Forseti minted, NOT the one Hydra issued. The response keeps RFC
    /// 8628 §3.2's field name so the daemon (and any off-the-shelf device-flow
    /// client) reads it as the code to poll with, but the value is opaque and
    /// only redeemable at [`device_poll`]. Hydra's `device_code` is the grant
    /// credential of the confidential `forseti-linux-pam` client, which Forseti
    /// owns; shipping it to every enrolled host would put an AS credential in a
    /// sphere that cannot use it and must not hold it.
    device_code: String,
    user_code: String,
    verification_uri: String,
    /// Omitted for `force_mfa` hosts (R1): forces manual code entry and defeats
    /// one-click `verification_uri_complete` phishing.
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_uri_complete: Option<String>,
    interval: i64,
    expires_in: i64,
}

/// Mint the opaque code handed to the daemon: 32 CSPRNG bytes, base64url
/// unpadded. At least as strong as the Hydra `device_code` it stands in for
/// (RFC 8628 §5.2 asks for high entropy precisely because possession is the
/// grant).
fn mint_client_code() -> String {
    use base64::Engine;
    use rand::RngExt;
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Debug, Deserialize)]
pub struct DevicePollRequest {
    pub device_code: String,
}

/// Poll outcome returned to the daemon. `interval` rides on `pending` so Forseti
/// owns the daemon-side backoff (R12). `reason` is a coarse, non-sensitive
/// denial tag, never a code or token.
#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum DevicePollResponse {
    Pending { interval: i64 },
    Approved,
    Denied { reason: &'static str },
    Expired,
}

fn json_error(status: StatusCode) -> Response {
    status.into_response()
}

/// The configured PAM client secret, or `None` when unset/empty. An empty
/// secret sends `client_secret_basic` with a blank password (Hydra rejects it),
/// so callers treat a missing secret as a hard misconfig and never hit Hydra.
fn require_client_secret(cfg: &crate::config::PosixConfig) -> Option<String> {
    cfg.pam_client_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

// --- rate limit ----------------------------------------------------------

/// Coarse per-IP rate limit, one bucket each for `device/init` and `device/poll`.
/// A daemon polls about 12/min, so more than about five hosts behind one NAT exhaust
/// the shared poll bucket. Forseti's own backoff keeps Hydra's `slow_down` at bay.
//
// TODO(R12): replace with a host-id KeyExtractor reading the Basic-auth
// host_id so one compromised host can't exhaust the bucket for its NAT peers.
const DEVICE_RATE_PER_MINUTE: u32 = 60;

fn rate_limit_error(_err: tower_governor::GovernorError) -> Response {
    StatusCode::TOO_MANY_REQUESTS.into_response()
}

pub fn router(proxy: &crate::config::ProxyConfig) -> Router<AppState> {
    let init = rate_limit::single_window(
        Router::new().route("/posix/v1/device/init", post(device_init)),
        proxy,
        60_000,
        DEVICE_RATE_PER_MINUTE,
        rate_limit_error,
    );
    let poll = rate_limit::single_window(
        Router::new().route("/posix/v1/device/poll", post(device_poll)),
        proxy,
        60_000,
        DEVICE_RATE_PER_MINUTE,
        rate_limit_error,
    );
    init.merge(poll)
}

// --- device/init ---------------------------------------------------------

/// `POST /posix/v1/device/init {username}`: start a device flow for a named
/// account on this host. Account must be `enabled` AND visible on the host;
/// denied/unknown both return 404 so the host can't probe which it was.
async fn device_init(
    State(state): State<AppState>,
    host: RequirePosixHost,
    actx: AuditCtx,
    JsonBody(req): JsonBody<DeviceInitRequest>,
) -> Response {
    // A layer would read the body before `RequirePosixHost` refuses the caller.
    run_detached(init_session(state, host, actx, req).in_current_span()).await
}

async fn init_session(
    state: AppState,
    host: RequirePosixHost,
    actx: AuditCtx,
    req: DeviceInitRequest,
) -> Response {
    let cfg = &state.cfg.posix;
    let username = req.username;

    // Deny and unknown collapse to the same 404 (don't reveal which).
    let account = match db::account_by_username(&state.db, &username).await {
        Ok(Some(a)) => a,
        Ok(None) => return json_error(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!(error = ?e, "device_init: account lookup failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if account.enabled != 1 {
        return json_error(StatusCode::NOT_FOUND);
    }
    match scope::account_visible_on_host(&state.db, &host, &account).await {
        Ok(true) => {}
        Ok(false) => return json_error(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!(error = ?e, "device_init: scope check failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    let Some(secret) = require_client_secret(cfg) else {
        tracing::error!(
            "posix device auth is enabled but [posix].pam_client_secret is unset; run posix-init-client or set it"
        );
        return json_error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let authz = match state
        .oauth
        .device_authorization(&cfg.pam_client_id, &secret, "openid")
        .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = ?e, "device_init: hydra device_authorization failed");
            return json_error(StatusCode::BAD_GATEWAY);
        }
    };

    // A code UNIQUE collision (Ok(false)) is a rare Hydra clash; reject so the
    // daemon restarts the flow, never 500.
    // `seconds` panics on an out-of-range value; Hydra's field is untrusted input here.
    let expires_at = crate::db::rfc3339(
        Utc::now() + chrono::TimeDelta::try_seconds(authz.expires_in).unwrap_or_default(),
    );
    let client_code = mint_client_code();
    match db::insert_device_session(
        &state.db,
        &authz.device_code,
        &authz.user_code,
        &host.host_id,
        &username,
        &expires_at,
        &crate::posix::hash_token(&client_code),
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("device_init: device session code collision; rejecting init");
            return json_error(StatusCode::CONFLICT);
        }
        Err(e) => {
            tracing::error!(error = ?e, "device_init: insert_device_session failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    // Audit: hostname + username only, never codes.
    let ev = AuditEvent::new(action::POSIX_DEVICE_AUTH_INITIATED)
        .target(audit::target_kind::POSIX_ACCOUNT, username.clone())
        .with_ctx(&actx)
        .metadata(audit_metadata!(
            "host_id" => host.host_id.clone(),
            "username" => username.clone(),
            "force_mfa" => host.force_mfa,
        ));
    let _ = audit::log(&state.db, ev).await;

    // Suppress verification_uri_complete for force_mfa hosts (R1).
    let verification_uri_complete = if host.force_mfa {
        None
    } else {
        authz.verification_uri_complete
    };

    Json(DeviceInitResponse {
        device_code: client_code,
        user_code: authz.user_code,
        verification_uri: authz.verification_uri,
        verification_uri_complete,
        interval: authz.interval,
        expires_in: authz.expires_in,
    })
    .into_response()
}

// --- device/poll ---------------------------------------------------------

/// `POST /posix/v1/device/poll {device_code}`: poll for the flow's outcome.
/// The session MUST belong to the authenticated host. On a Hydra token, runs
/// the binding ([`evaluate_binding`]) before approving.
async fn device_poll(
    State(state): State<AppState>,
    host: RequirePosixHost,
    actx: AuditCtx,
    JsonBody(req): JsonBody<DevicePollRequest>,
) -> Response {
    run_detached(poll_session(state, host, actx, req).in_current_span()).await
}

async fn poll_session(
    state: AppState,
    host: RequirePosixHost,
    actx: AuditCtx,
    req: DevicePollRequest,
) -> Response {
    let cfg = &state.cfg.posix;
    let now = Utc::now();

    // Session must belong to THIS host (else 404, don't leak another host's flow).
    // `req.device_code` is the code minted in `device_init`, not Hydra's; it is
    // stored hashed, so a DB read never yields a redeemable code.
    let _ = db::lazy_prune_expired(&state.db, &crate::db::rfc3339(now)).await;
    let presented = crate::posix::hash_token(&req.device_code);
    let session = match db::device_session_by_client_code_hash(&state.db, &presented).await {
        Ok(Some(s)) if s.host_id == host.host_id => s,
        Ok(_) => return json_error(StatusCode::NOT_FOUND),
        Err(e) => {
            tracing::error!(error = ?e, "device_poll: session lookup failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    // Single-use: a replay after approve returns the settled state, never re-polls.
    match session.status.as_str() {
        device_status::APPROVED => return Json(DevicePollResponse::Approved).into_response(),
        device_status::DENIED => {
            return Json(DevicePollResponse::Denied { reason: "denied" }).into_response();
        }
        _ => {}
    }

    if session_expired(&session, &crate::db::rfc3339(now)) {
        let _ = db::deny_device_session(&state.db, &session.device_code).await;
        return Json(DevicePollResponse::Expired).into_response();
    }

    let Some(secret) = require_client_secret(cfg) else {
        tracing::error!(
            "posix device auth is enabled but [posix].pam_client_secret is unset; run posix-init-client or set it"
        );
        return json_error(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let outcome = match state
        .oauth
        .poll_device_token(&cfg.pam_client_id, &secret, &session.device_code)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(error = ?e, "device_poll: hydra poll failed");
            return json_error(StatusCode::BAD_GATEWAY);
        }
    };

    match outcome {
        DeviceTokenOutcome::Pending => Json(DevicePollResponse::Pending {
            interval: hydra_interval(false),
        })
        .into_response(),
        // On slow_down, hand the daemon a longer interval (R12) so it can't
        // push Forseti to breach Hydra's rate.
        DeviceTokenOutcome::SlowDown => Json(DevicePollResponse::Pending {
            interval: hydra_interval(true),
        })
        .into_response(),
        DeviceTokenOutcome::Expired => {
            let _ = db::deny_device_session(&state.db, &session.device_code).await;
            Json(DevicePollResponse::Expired).into_response()
        }
        DeviceTokenOutcome::Denied => {
            let _ = db::deny_device_session(&state.db, &session.device_code).await;
            audit_denied(&state, &actx, &host, &session, "user_denied").await;
            Json(DevicePollResponse::Denied { reason: "denied" }).into_response()
        }
        DeviceTokenOutcome::Token(token) => {
            handle_token(&state, &actx, &host, &session, &token).await
        }
    }
}

/// Binding entrypoint: validate the id_token, resolve the approver's account,
/// run [`evaluate_binding`], and atomically approve/deny. The atomic
/// `WHERE status='pending'` guard prevents a double-approve.
async fn handle_token(
    state: &AppState,
    actx: &AuditCtx,
    host: &RequirePosixHost,
    session: &DeviceSession,
    token: &TokenSet,
) -> Response {
    let cfg = &state.cfg.posix;

    // Validate the id_token: alg-pinned, iss/aud/azp/exp/iat.
    let Some(id_token) = token.id_token.as_deref() else {
        audit_denied(state, actx, host, session, "token_invalid").await;
        return deny_and_respond(state, session, "token_invalid").await;
    };
    // [posix].hydra_issuer overrides the backend issuer on the Ory build only.
    #[cfg(feature = "oauth-ory")]
    let issuer = cfg
        .hydra_issuer
        .as_deref()
        .unwrap_or_else(|| state.oauth.issuer());
    #[cfg(feature = "oauth-native")]
    let issuer = state.oauth.issuer();
    let claims = match state
        .oauth
        .verify_id_token(
            id_token,
            issuer,
            &cfg.pam_client_id,
            cfg.id_token_iat_window_secs,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "device_poll: id_token validation failed");
            audit_denied(state, actx, host, session, "token_invalid").await;
            return deny_and_respond(state, session, "token_invalid").await;
        }
    };

    let account = match db::account_by_identity(&state.db, &claims.sub).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            audit_denied(state, actx, host, session, "no_account").await;
            return deny_and_respond(state, session, "no_account").await;
        }
        Err(e) => {
            tracing::error!(error = ?e, "device_poll: account_by_identity failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    // Live binding: named-target match, enabled, scope, force_mfa.
    let scope_ok = match scope::account_visible_on_host(&state.db, host, &account).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = ?e, "device_poll: live scope check failed");
            return json_error(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    // Freshness comes from Kratos, not the id_token: this path has no Kratos
    // session cookie (a host-authenticated CLI poller on the internal
    // listener), and Hydra stamps `auth_time` when Forseti accepts the login,
    // so a days-old AAL2 session would clear the window. Only `force_mfa`
    // hosts pay the extra admin-API call; a lookup failure denies.
    let second_factor_at = if host.force_mfa {
        match state.identity.list_identity_sessions(&claims.sub).await {
            Ok(sessions) => newest_second_factor_at(&sessions),
            Err(e) => {
                tracing::warn!(error = ?e, "device_poll: session lookup for force_mfa failed");
                None
            }
        }
    } else {
        None
    };

    let now = Utc::now().timestamp();
    let decision = evaluate_binding(
        &BindingInputs {
            requested_username: &session.requested_username,
            account_username: &account.username,
            account_enabled: account.enabled == 1,
            scope_ok,
            host_force_mfa: host.force_mfa,
            acr: claims.acr.as_deref(),
            amr: &claims.amr,
            second_factor_at,
        },
        now,
        cfg.mfa_auth_time_window_secs as i64,
    );

    if let Err(reason) = decision {
        audit_denied(state, actx, host, session, reason).await;
        return deny_and_respond(state, session, reason).await;
    }

    // Atomic single-use approve; false means already terminal, never double-approve.
    match db::approve_device_session(&state.db, &session.device_code, &claims.sub).await {
        Ok(true) => {
            let ev = AuditEvent::new(action::POSIX_DEVICE_AUTH_APPROVED)
                .actor_user(&claims.sub, "")
                .target(audit::target_kind::POSIX_ACCOUNT, account.username.clone())
                .with_ctx(actx)
                .metadata(audit_metadata!(
                    "host_id" => host.host_id.clone(),
                    "username" => account.username.clone(),
                ));
            let _ = audit::log(&state.db, ev).await;
            Json(DevicePollResponse::Approved).into_response()
        }
        Ok(false) => {
            // Lost the race to a concurrent terminal transition; report what settled.
            match db::device_session_by_code(&state.db, &session.device_code).await {
                Ok(Some(s)) if s.status == device_status::APPROVED => {
                    Json(DevicePollResponse::Approved).into_response()
                }
                _ => Json(DevicePollResponse::Denied { reason: "denied" }).into_response(),
            }
        }
        Err(e) => {
            tracing::error!(error = ?e, "device_poll: approve_device_session failed");
            json_error(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Atomically deny (best-effort) and return the denial response.
async fn deny_and_respond(
    state: &AppState,
    session: &DeviceSession,
    reason: &'static str,
) -> Response {
    let _ = db::deny_device_session(&state.db, &session.device_code).await;
    Json(DevicePollResponse::Denied { reason }).into_response()
}

async fn audit_denied(
    state: &AppState,
    actx: &AuditCtx,
    host: &RequirePosixHost,
    session: &DeviceSession,
    reason: &'static str,
) {
    let ev = AuditEvent::new(action::POSIX_DEVICE_AUTH_DENIED)
        .target(
            audit::target_kind::POSIX_ACCOUNT,
            session.requested_username.clone(),
        )
        .with_ctx(actx)
        .severity(audit::severity::WARNING)
        .metadata(audit_metadata!(
            "host_id" => host.host_id.clone(),
            "username" => session.requested_username.clone(),
            "reason" => reason,
        ));
    let _ = audit::log(&state.db, ev).await;
}

// --- the pure binding decision -------------------------------------------

/// Inputs to the pure binding decision (no DB, no network); the I/O lives in
/// `handle_token`.
struct BindingInputs<'a> {
    requested_username: &'a str,
    account_username: &'a str,
    account_enabled: bool,
    /// Result of the LIVE `account_visible_on_host` re-check at poll time.
    scope_ok: bool,
    host_force_mfa: bool,
    acr: Option<&'a str>,
    amr: &'a [String],
    /// Unix seconds at which the approver last completed a SECOND factor,
    /// read off their Kratos sessions — not the id_token's `auth_time`, which
    /// Hydra stamps at accept time and which a days-old AAL2 session would
    /// therefore make look fresh. `None` denies a `force_mfa` host.
    second_factor_at: Option<i64>,
}

/// When the approver last completed a second factor, in Unix seconds.
///
/// Reads the identity's Kratos sessions: take the newest `authenticated_at`
/// among the ACTIVE AAL2 ones, then the newest second-factor `completed_at`
/// on that session. Picking a single session rather than scanning all of them
/// means a stale session's old step-up can't vouch for a fresh one, and vice
/// versa — the answer describes one coherent authentication.
fn newest_second_factor_at(sessions: &[crate::backend::identity::Session]) -> Option<i64> {
    let newest_aal2 = sessions
        .iter()
        .filter(|s| s.active == Some(true))
        .filter(|s| {
            matches!(
                s.authenticator_assurance_level,
                Some(crate::backend::identity::Aal::Aal2)
            )
        })
        .max_by_key(|s| {
            s.authenticated_at
                .as_deref()
                .and_then(crate::oauth::reauth::parse_rfc3339)
        })?;
    newest_aal2
        .authentication_methods
        .as_ref()?
        .iter()
        .filter(|m| match m.method.as_deref() {
            Some("code") => m.aal == Some(crate::backend::identity::Aal::Aal2),
            Some(name) => SECOND_FACTOR_AMR.contains(&name),
            None => false,
        })
        .filter_map(|m| {
            m.completed_at
                .as_deref()
                .and_then(crate::oauth::reauth::parse_rfc3339)
        })
        .max()
        .map(|t| t.timestamp())
}

/// The binding (R4 + R11). Returns `Ok(())` to approve or `Err(reason)` with a
/// coarse, non-sensitive denial tag. All required:
/// 1. The approver IS the named target: `account.username == requested`.
/// 2. The account is `enabled`.
/// 3. The account is visible on the host (LIVE scope re-check).
/// 4. For `force_mfa` hosts: `acr == "aal2"`, `amr` contains a pinned
///    second factor, and the approver's second factor was completed within
///    the freshness window.
fn evaluate_binding(
    inputs: &BindingInputs<'_>,
    now: i64,
    mfa_auth_time_window_secs: i64,
) -> Result<(), &'static str> {
    if inputs.account_username != inputs.requested_username {
        return Err("binding");
    }
    if !inputs.account_enabled {
        return Err("binding");
    }
    if !inputs.scope_ok {
        return Err("binding");
    }

    if inputs.host_force_mfa {
        if inputs.acr != Some(AAL2) {
            return Err("mfa_required");
        }
        let has_second_factor = inputs
            .amr
            .iter()
            .any(|m| SECOND_FACTOR_AMR.contains(&m.as_str()));
        if !has_second_factor {
            return Err("mfa_required");
        }
        match inputs.second_factor_at {
            Some(t) if now - t <= mfa_auth_time_window_secs && t <= now + 60 => {}
            _ => return Err("mfa_required"),
        }
    }

    Ok(())
}

// --- small helpers -------------------------------------------------------

/// Lexicographic expiry check on timestamps from `crate::db::rfc3339`.
fn session_expired(session: &DeviceSession, now_rfc3339: &str) -> bool {
    session.expires_at.as_str() < now_rfc3339
}

/// Daemon poll interval: 5s base (RFC 8628 default), 10s on a Hydra `slow_down`
/// so Forseti's own polling stays under Hydra's rate (R12).
fn hydra_interval(slow_down: bool) -> i64 {
    if slow_down { 10 } else { 5 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_inputs<'a>(
        requested: &'a str,
        username: &'a str,
        amr: &'a [String],
    ) -> BindingInputs<'a> {
        BindingInputs {
            requested_username: requested,
            account_username: username,
            account_enabled: true,
            scope_ok: true,
            host_force_mfa: false,
            acr: Some(AAL2),
            amr,
            second_factor_at: None,
        }
    }

    /// One Kratos session, as `list_identity_sessions` returns it.
    fn session(
        id: &str,
        active: bool,
        aal2: bool,
        authenticated_at: &str,
        methods: &[(&str, &str)],
    ) -> crate::backend::identity::Session {
        let mut s = crate::backend::identity::Session {
            id: id.to_string(),
            ..Default::default()
        };
        s.active = Some(active);
        s.authenticator_assurance_level = Some(if aal2 {
            crate::backend::identity::Aal::Aal2
        } else {
            crate::backend::identity::Aal::Aal1
        });
        s.authenticated_at = Some(authenticated_at.to_string());
        s.authentication_methods = Some(
            methods
                .iter()
                .map(
                    |(method, completed_at)| crate::backend::identity::AuthMethod {
                        method: Some((*method).to_string()),
                        completed_at: Some((*completed_at).to_string()),
                        ..Default::default()
                    },
                )
                .collect(),
        );
        s
    }

    fn unix(s: &str) -> i64 {
        crate::oauth::reauth::parse_rfc3339(s)
            .expect("test timestamp parses")
            .timestamp()
    }

    #[test]
    fn second_factor_at_reads_the_totp_completion_not_the_password() {
        let sessions = [session(
            "s1",
            true,
            true,
            "2026-01-01T10:00:00Z",
            &[
                ("password", "2026-01-01T09:00:00Z"),
                ("totp", "2026-01-01T10:00:00Z"),
            ],
        )];
        assert_eq!(
            newest_second_factor_at(&sessions),
            Some(unix("2026-01-01T10:00:00Z"))
        );
    }

    #[test]
    fn second_factor_at_picks_the_newest_active_aal2_session() {
        // The exact multi-session case: one stale AAL2 session and one fresh
        // one for the same identity. The fresh one must win.
        let sessions = [
            session(
                "stale",
                true,
                true,
                "2026-01-01T00:00:00Z",
                &[("totp", "2026-01-01T00:00:00Z")],
            ),
            session(
                "fresh",
                true,
                true,
                "2026-01-05T12:00:00Z",
                &[("totp", "2026-01-05T12:00:00Z")],
            ),
        ];
        assert_eq!(
            newest_second_factor_at(&sessions),
            Some(unix("2026-01-05T12:00:00Z"))
        );
    }

    #[test]
    fn second_factor_at_ignores_inactive_and_aal1_sessions() {
        let sessions = [
            // Newest, but revoked.
            session(
                "revoked",
                false,
                true,
                "2026-01-09T12:00:00Z",
                &[("totp", "2026-01-09T12:00:00Z")],
            ),
            // Newest live one, but only AAL1.
            session(
                "aal1",
                true,
                false,
                "2026-01-08T12:00:00Z",
                &[("password", "2026-01-08T12:00:00Z")],
            ),
            session(
                "live-aal2",
                true,
                true,
                "2026-01-05T12:00:00Z",
                &[("totp", "2026-01-05T12:00:00Z")],
            ),
        ];
        assert_eq!(
            newest_second_factor_at(&sessions),
            Some(unix("2026-01-05T12:00:00Z"))
        );
    }

    #[test]
    fn second_factor_at_counts_a_code_only_at_aal2() {
        use crate::backend::identity::Aal;
        let mut s = session(
            "s1",
            true,
            true,
            "2026-01-01T10:00:00Z",
            &[
                ("code", "2026-01-01T09:00:00Z"),
                ("code", "2026-01-01T10:00:00Z"),
            ],
        );
        let methods = s.authentication_methods.as_mut().unwrap();
        methods[0].aal = Some(Aal::Aal1);
        methods[1].aal = Some(Aal::Aal2);
        assert_eq!(
            newest_second_factor_at(std::slice::from_ref(&s)),
            Some(unix("2026-01-01T10:00:00Z"))
        );
        s.authentication_methods.as_mut().unwrap().pop();
        assert_eq!(newest_second_factor_at(&[s]), None);
    }

    #[test]
    fn second_factor_at_is_none_without_a_usable_session() {
        assert_eq!(newest_second_factor_at(&[]), None);
        // AAL2 claimed but no second-factor method on the session.
        let sessions = [session(
            "s1",
            true,
            true,
            "2026-01-01T10:00:00Z",
            &[("password", "2026-01-01T10:00:00Z")],
        )];
        assert_eq!(newest_second_factor_at(&sessions), None);
    }

    #[test]
    fn force_mfa_denies_when_the_second_factor_is_stale() {
        // Finding 2B: a days-old AAL2 session used to clear the window because
        // the freshness check read Hydra's `auth_time`.
        let amr = vec!["pwd".to_string(), "totp".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = Some(1000);
        assert_eq!(
            evaluate_binding(&inputs, 1000 + 86_400, 300),
            Err("mfa_required")
        );
    }

    #[test]
    fn force_mfa_denies_when_the_session_lookup_yielded_nothing() {
        // `None` is also what a failed Kratos lookup produces: fail closed.
        let amr = vec!["pwd".to_string(), "totp".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = None;
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("mfa_required"));
    }

    #[test]
    fn binding_approves_when_named_target_matches() {
        let amr = vec!["pwd".to_string()];
        let inputs = base_inputs("alice", "alice", &amr);
        assert!(evaluate_binding(&inputs, 1000, 300).is_ok());
    }

    #[test]
    fn binding_denies_wrong_user() {
        // Approver authenticated as bob but the flow named alice.
        let amr = vec!["pwd".to_string()];
        let inputs = base_inputs("alice", "bob", &amr);
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("binding"));
    }

    #[test]
    fn binding_denies_disabled_account() {
        let amr = vec!["pwd".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.account_enabled = false;
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("binding"));
    }

    #[test]
    fn binding_denies_out_of_scope() {
        let amr = vec!["pwd".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.scope_ok = false;
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("binding"));
    }

    #[test]
    fn force_mfa_denies_aal1() {
        let amr = vec!["pwd".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.acr = Some("aal1");
        inputs.second_factor_at = Some(1000);
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("mfa_required"));
    }

    #[test]
    fn force_mfa_denies_aal2_without_second_factor() {
        // acr says aal2 but amr carries only pwd, no real second factor.
        let amr = vec!["pwd".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = Some(1000);
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("mfa_required"));
    }

    #[test]
    fn force_mfa_approves_aal2_with_totp_fresh() {
        let amr = vec!["pwd".to_string(), "totp".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = Some(1000);
        assert!(evaluate_binding(&inputs, 1100, 300).is_ok());
    }

    #[test]
    fn force_mfa_approves_webauthn() {
        let amr = vec!["webauthn".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = Some(1000);
        assert!(evaluate_binding(&inputs, 1000, 300).is_ok());
    }

    #[test]
    fn force_mfa_denies_stale_auth_time() {
        // AAL2 + totp but the session is hours old → reject (R11 freshness).
        let amr = vec!["totp".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = Some(1000);
        assert_eq!(
            evaluate_binding(&inputs, 1000 + 3600, 300),
            Err("mfa_required")
        );
    }

    #[test]
    fn force_mfa_denies_missing_auth_time() {
        let amr = vec!["totp".to_string()];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.host_force_mfa = true;
        inputs.second_factor_at = None;
        assert_eq!(evaluate_binding(&inputs, 1000, 300), Err("mfa_required"));
    }

    #[test]
    fn minted_client_codes_are_unique_and_full_entropy() {
        let a = mint_client_code();
        let b = mint_client_code();
        assert_ne!(a, b);
        // 32 bytes base64url-unpadded.
        assert_eq!(a.len(), 43);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        );
    }

    #[test]
    fn non_mfa_host_ignores_acr() {
        // force_mfa false → acr/amr/auth_time are irrelevant.
        let amr: Vec<String> = vec![];
        let mut inputs = base_inputs("alice", "alice", &amr);
        inputs.acr = None;
        inputs.second_factor_at = None;
        assert!(evaluate_binding(&inputs, 1000, 300).is_ok());
    }

    #[test]
    fn require_client_secret_rejects_unset_and_empty() {
        let mut cfg = crate::config::PosixConfig::default();
        assert_eq!(require_client_secret(&cfg), None);
        cfg.pam_client_secret = Some(String::new().into());
        assert_eq!(require_client_secret(&cfg), None);
        cfg.pam_client_secret = Some("s3cret".into());
        assert_eq!(require_client_secret(&cfg).as_deref(), Some("s3cret"));
    }

    #[test]
    fn session_expiry_is_lexicographic() {
        let s = DeviceSession {
            device_code: "dc".into(),
            host_id: "h".into(),
            requested_username: "alice".into(),
            status: device_status::PENDING.into(),
            expires_at: "2026-06-23T00:10:00+00:00".into(),
        };
        assert!(!session_expired(&s, "2026-06-23T00:05:00+00:00"));
        assert!(session_expired(&s, "2026-06-23T00:11:00+00:00"));
    }

    #[cfg(feature = "oauth-ory")]
    mod dropped {
        use std::sync::Arc;
        use std::time::Duration;

        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::{Request, header};
        use tokio::sync::{Notify, mpsc};
        use tower::ServiceExt as _;

        use super::super::*;
        use crate::posix::test_harness::{
            HOST_ID, HOST_SECRET, ORG_ID, PEER, ResolverHarness, basic_auth,
        };

        /// Posts to `uri` against a Hydra that answers `status` and `answer`, and drops the
        /// request while Hydra still holds its answer back.
        async fn drop_during_hydra(
            uri: &str,
            body: serde_json::Value,
            status: StatusCode,
            answer: serde_json::Value,
        ) -> ResolverHarness {
            let (asked_tx, mut asked) = mpsc::channel::<()>(1);
            let release = Arc::new(Notify::new());
            let released = release.clone();
            let hydra = Router::new().fallback(move || {
                let (asked, released, answer) =
                    (asked_tx.clone(), released.clone(), answer.clone());
                async move {
                    asked.send(()).await.unwrap();
                    released.notified().await;
                    (status, Json(answer))
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = crate::config::AppConfig::test_fixture();
            cfg.hydra.public_url = format!("http://{}", listener.local_addr().unwrap());
            cfg.posix.pam_client_secret = Some(crate::config::Redacted("pam-secret".to_string()));
            tokio::spawn(async move { axum::serve(listener, hydra).await.unwrap() });

            let h = ResolverHarness::with_config(cfg).await;
            db::provision_account(
                h.db(),
                "alice-id",
                "alice",
                10_000,
                20_000,
                "/bin/bash",
                "/home",
            )
            .await
            .unwrap();
            crate::orgs::db::add_member_race_safe(
                h.db(),
                "alice-id",
                ORG_ID,
                crate::orgs::Role::Member,
            )
            .await
            .unwrap();
            db::insert_device_session(
                h.db(),
                "dc-poll",
                "UC-POLL",
                HOST_ID,
                "alice",
                "2999-01-01T00:00:00Z",
                &crate::posix::hash_token("client-code"),
            )
            .await
            .unwrap();

            let mut req = Request::post(uri)
                .header(header::AUTHORIZATION, basic_auth(HOST_ID, HOST_SECRET))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(std::net::SocketAddr::new(PEER, 40_000)));
            let app = router(&h.state.cfg.internal_proxy()).with_state(h.state.clone());
            let caller = tokio::spawn(app.oneshot(req));
            tokio::time::timeout(Duration::from_secs(5), asked.recv())
                .await
                .expect("Hydra was never asked")
                .unwrap();
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            release.notify_one();
            h
        }

        /// Waits until the session `device_code` has `status`.
        async fn settles(h: &ResolverHarness, device_code: &str, status: &str) -> bool {
            for _ in 0..200 {
                let row = db::device_session_by_code(h.db(), device_code)
                    .await
                    .unwrap();
                if row.is_some_and(|s| s.status == status) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }

        #[tokio::test]
        async fn a_dropped_init_still_stores_the_session() {
            let h = drop_during_hydra(
                "/posix/v1/device/init",
                serde_json::json!({ "username": "alice" }),
                StatusCode::OK,
                serde_json::json!({
                    "device_code": "dc-init",
                    "user_code": "UC-INIT",
                    "verification_uri": "https://id.example/oauth/device",
                }),
            )
            .await;
            assert!(settles(&h, "dc-init", device_status::PENDING).await);
        }

        #[tokio::test]
        async fn a_dropped_poll_still_settles_the_session() {
            let h = drop_during_hydra(
                "/posix/v1/device/poll",
                serde_json::json!({ "device_code": "client-code" }),
                StatusCode::BAD_REQUEST,
                serde_json::json!({ "error": "access_denied" }),
            )
            .await;
            assert!(settles(&h, "dc-poll", device_status::DENIED).await);
        }
    }
}
