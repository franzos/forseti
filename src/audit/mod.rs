//! Append-only audit event log — Phase 2 (minimal-compliant).
//!
//! One table, one write API, one read API. The vocabulary is string-keyed
//! constants (see [`action`]) so call sites are typo-checked and the
//! `audit_events.action` column can be indexed without enum surgery.
//!
//! ## Write path
//!
//! Synchronous diesel insert wrapped in [`log`]. The Result is `#[must_use]`
//! so a forgotten error path lights a warning: non-critical call sites
//! write `let _ = audit::log(...).await;` to explicitly drop, while
//! compliance-critical callers (account self-deletion, admin destructive
//! actions) propagate with `?` and react to the failure. Either way the
//! row is also emitted to stderr as a structured `audit_fallback` event
//! on insert failure, so log scrapes can recover dropped rows. Audit must
//! never break the request that produced the event — the fallback path
//! is the durability seam.
//!
//! ## Builder
//!
//! [`AuditEvent::new`] returns a fluent builder. Setters are **orthogonal**
//! — each touches exactly one concern. `.failed(err)` records the failure
//! but does not silently bump severity; callers who want a failed event at
//! `error` severity write `.failed(err).severity(severity::ERROR)`. This
//! is deliberate: tangled defaults cause "this builder method has to come
//! before that one or the result is wrong" footguns.
//!
//! ## Metadata
//!
//! `metadata` is operator-readable on `/admin/audit`. Callers must not
//! shove credentials, tokens, recovery codes, or unredacted request bodies
//! into it. [`SafeMetadata`] is the only way to construct the field, and
//! the constructor refuses any key matching a hard-coded deny-list. In
//! debug builds the offence panics; in release it drops the key and logs
//! a warning. Loud either way — a forgotten debug-paste in metadata can't
//! reach disk silently.
//!
//! ## Request context
//!
//! [`middleware`] runs once per request and stashes an [`AuditCtx`] in
//! request extensions. Handlers extract via the [`AuditCtx`] axum
//! extractor and pass it to [`AuditEvent::with_ctx`]. No per-call-site
//! `HeaderMap` plumbing.
//!
//! ## Append-only enforcement
//!
//! `audit_events` rejects UPDATE / DELETE via a BEFORE trigger in both
//! backends. The pruner is the only legitimate UPDATE/DELETE writer and
//! goes through [`prune_older_than`], which sets the backend-specific
//! override inside the same transaction as the DELETE. A crash mid-prune
//! rolls the open transaction back — no separate boot-time reset needed.

#[cfg(feature = "identity-ory")]
pub mod kratos_webhook;

use std::convert::Infallible;
use std::sync::Arc;
#[cfg(feature = "identity-ory")]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::{DbPool, lower};
use crate::db_interact;
use crate::schema::audit_events;
use crate::state::AppState;

// --- vocabulary ----------------------------------------------------------

/// String-keyed event names. Locked here as `const`s so call sites get
/// typo-checked at compile time without forcing the storage layer to deal
/// with an enum that grows every quarter.
///
/// Naming convention: `<domain>.<verb>`, lowercase, dot-separated.
pub mod action {
    // auth
    pub const AUTH_LOGIN: &str = "auth.login";
    pub const AUTH_LOGOUT: &str = "auth.logout";
    pub const AUTH_LOGIN_FAILED: &str = "auth.login_failed";
    // identity (flow-driven; emitted from the Kratos webhook or the native flows)
    pub const IDENTITY_CREATED: &str = "identity.created";
    pub const PASSWORD_CHANGED: &str = "password.changed";
    pub const PASSWORD_RECOVERED: &str = "password.recovered";
    pub const VERIFICATION_COMPLETED: &str = "verification.completed";
    /// Kratos fires no hook when a provider is linked or unlinked, so only the native build writes them.
    #[cfg(feature = "identity-native")]
    pub const IDENTITY_OIDC_LINKED: &str = "identity.oidc.linked";
    #[cfg(feature = "identity-native")]
    pub const IDENTITY_OIDC_UNLINKED: &str = "identity.oidc.unlinked";
    // mfa (flow-driven)
    pub const MFA_TOTP_ENROLLED: &str = "mfa.totp.enrolled";
    pub const MFA_TOTP_DISABLED: &str = "mfa.totp.disabled";
    pub const MFA_LOOKUP_REGENERATED: &str = "mfa.lookup.regenerated";
    /// Kratos fires no hook when lookup codes are removed, so only the native build writes it.
    #[cfg(feature = "identity-native")]
    pub const MFA_LOOKUP_DISABLED: &str = "mfa.lookup.disabled";
    pub const MFA_WEBAUTHN_ADDED: &str = "mfa.webauthn.added";
    pub const MFA_WEBAUTHN_REMOVED: &str = "mfa.webauthn.removed";
    // session (Forseti-mediated)
    pub const SESSION_REVOKED: &str = "session.revoked";
    pub const SESSIONS_BULK_REVOKED: &str = "sessions.bulk_revoked";
    // oauth (Forseti consent handler)
    pub const OAUTH_CONSENT_GRANTED: &str = "oauth.consent.granted";
    pub const OAUTH_CONSENT_DENIED: &str = "oauth.consent.denied";
    pub const OAUTH_CONSENT_REVOKED: &str = "oauth.consent.revoked";
    pub const OAUTH_ACCOUNT_SWITCH: &str = "oauth.account.switch";
    /// The native OAuth server could not deliver a back-channel logout token to a client.
    #[cfg(feature = "oauth-native")]
    pub const OAUTH_BACKCHANNEL_LOGOUT_FAILED: &str = "oauth.backchannel_logout.failed";
    /// Verification-state lookup against `oauth_client_metadata` failed
    /// (DB blip). The consent flow fails closed and shows the caution
    /// banner — this event gives operators a signal so they notice when
    /// a flaky table is silently flipping every client to unverified.
    pub const CONSENT_VERIFICATION_LOOKUP_FAILED: &str = "consent.verification_lookup_failed";
    // oauth — retired RFC 7591 DCR proxy. Nothing emits these anymore, but
    // historical rows still carry the strings; kept as the reference vocabulary.
    #[allow(dead_code)]
    pub const OAUTH_CLIENT_DCR_REGISTERED: &str = "oauth.client.dcr_registered";
    #[allow(dead_code)]
    pub const OAUTH_CLIENT_DCR_REJECTED: &str = "oauth.client.dcr_rejected";
    #[allow(dead_code)]
    pub const OAUTH_CLIENT_DCR_RATE_LIMITED: &str = "oauth.client.dcr_rate_limited";
    #[allow(dead_code)]
    pub const OAUTH_CLIENT_DCR_IAT_ISSUED: &str = "oauth.client.dcr_iat_issued";
    #[allow(dead_code)]
    pub const OAUTH_CLIENT_DCR_IAT_REVOKED: &str = "oauth.client.dcr_iat_revoked";
    // oauth — CIMD authorization shim
    pub const OAUTH_CIMD_CLIENT_SEEN: &str = "oauth.client.cimd_seen";
    pub const OAUTH_CIMD_CLIENT_REJECTED: &str = "oauth.client.cimd_rejected";
    // admin
    pub const ADMIN_CLIENT_CREATED: &str = "oauth.client.created";
    pub const ADMIN_CLIENT_UPDATED: &str = "oauth.client.updated";
    pub const ADMIN_CLIENT_DELETED: &str = "oauth.client.deleted";
    pub const ADMIN_CLIENT_SECRET_ROTATED: &str = "oauth.client.secret_rotated";
    pub const ADMIN_CLIENT_VERIFIED: &str = "oauth.client.verified";
    pub const ADMIN_CLIENT_UNVERIFIED: &str = "oauth.client.unverified";
    pub const ADMIN_CLIENT_CLAIM_ORG_CHANGED: &str = "oauth.client.claim_org_changed";
    /// The grants of a client ended because its claim org was saved.
    pub const ADMIN_CLIENT_GRANTS_ENDED: &str = "oauth.client.grants_ended";
    pub const ADMIN_CLIENT_LOGO_UPLOADED: &str = "oauth.client.logo_uploaded";
    pub const ADMIN_CLIENT_LOGO_REMOVED: &str = "oauth.client.logo_removed";
    pub const ADMIN_RESOURCE_CREATED: &str = "admin.resource.created";
    pub const ADMIN_RESOURCE_TOGGLED: &str = "admin.resource.toggled";
    pub const ADMIN_RESOURCE_DELETED: &str = "admin.resource.deleted";
    pub const ADMIN_RESOURCE_CLAIMS_UPDATED: &str = "admin.resource.claims_updated";
    pub const RESOURCE_SCOPES_CHANGED: &str = "resource.scopes_changed";
    pub const ADMIN_IDENTITY_DISABLED: &str = "admin.identity.disabled";
    pub const ADMIN_IDENTITY_ENABLED: &str = "admin.identity.enabled";
    pub const ADMIN_IDENTITY_DELETED: &str = "admin.identity.deleted";
    pub const ADMIN_IDENTITY_RECOVERY_CODE_MINTED: &str = "admin.identity.recovery_code_minted";
    pub const ADMIN_IDENTITY_SECOND_FACTORS_RESET: &str = "admin.identity.second_factors_reset";
    pub const ADMIN_IDENTITY_PASSWORD_REMOVED: &str = "admin.identity.password_removed";
    /// Hand-rolled "claim this email" flow has deleted an unverified
    /// identity that previously held a desired email address. Emitted at
    /// `critical` severity because it's a destructive identity-deletion
    /// initiated outside the admin surface.
    pub const IDENTITY_RECLAIMED: &str = "identity.reclaimed";
    /// `unverified-prune` deleted an identity whose addresses were never verified.
    pub const IDENTITY_PRUNED: &str = "identity.pruned";
    pub const ADMIN_SESSION_REVOKED: &str = "admin.session.revoked";
    // posix host enrollment (`src/admin/hosts.rs`)
    pub const HOST_ENROLLED: &str = "host.enrolled";
    pub const HOST_UPDATED: &str = "host.updated";
    pub const HOST_REVOKED: &str = "host.revoked";
    pub const HOST_SECRET_ROTATED: &str = "host.secret_rotated";
    // posix account provisioning (`src/admin/posix.rs`)
    pub const POSIX_ACCOUNT_PROVISIONED: &str = "posix.account.provisioned";
    pub const POSIX_ACCOUNT_ENABLED: &str = "posix.account.enabled";
    pub const POSIX_ACCOUNT_DISABLED: &str = "posix.account.disabled";
    pub const POSIX_ACCOUNT_DELETED: &str = "posix.account.deleted";
    pub const POSIX_SSH_KEY_ADDED: &str = "posix.ssh_key.added";
    pub const POSIX_SSH_KEY_REMOVED: &str = "posix.ssh_key.removed";
    // posix device-auth (RFC 8628; `src/posix/device.rs`). Metadata carries
    // hostname + username + a coarse reason ONLY — never device/user codes or
    // tokens (the SafeMetadata deny-list also blocks them).
    pub const POSIX_DEVICE_AUTH_INITIATED: &str = "posix.device_auth.initiated";
    pub const POSIX_DEVICE_AUTH_APPROVED: &str = "posix.device_auth.approved";
    pub const POSIX_DEVICE_AUTH_DENIED: &str = "posix.device_auth.denied";
    // posix offline-auth (M3a; `src/posix/offline.rs`). Metadata carries
    // username + host + a coarse reason ONLY — never the passphrase, verifier,
    // pepper, or verify_tag (the SafeMetadata deny-list also blocks them).
    pub const POSIX_OFFLINE_SECRET_SET: &str = "posix.offline.secret_set";
    pub const POSIX_OFFLINE_SECRET_CLEARED: &str = "posix.offline.secret_cleared";
    pub const POSIX_OFFLINE_AUTH_SUCCEEDED: &str = "posix.offline.auth_succeeded";
    pub const POSIX_OFFLINE_AUTH_FAILED: &str = "posix.offline.auth_failed";
    pub const ADMIN_WEBHOOK_REQUEUED: &str = "admin.webhook.requeued";
    pub const ADMIN_WEBHOOK_DISCARDED: &str = "admin.webhook.discarded";
    // profiles
    pub const PROFILE_UPDATED: &str = "profile.updated";
    pub const PROFILE_USERNAME_CHANGED: &str = "profile.username_changed";
    // orgs
    pub const ORG_INVITE_CREATED: &str = "org.invite.created";
    pub const ORG_INVITE_ACCEPTED: &str = "org.invite.accepted";
    pub const ORG_INVITE_REVOKED: &str = "org.invite.revoked";
    pub const ORG_RENAMED: &str = "org.renamed";
    pub const ORG_DELETED: &str = "org.deleted";
    pub const ORG_MEMBER_ADDED: &str = "org.member.added";
    pub const ORG_MEMBER_REMOVED: &str = "org.member.removed";
    pub const ORG_MEMBER_ROLE_CHANGED: &str = "org.member.role_changed";
    pub const ORG_VISIBILITY_CHANGED: &str = "org.visibility_changed";
    pub const ORG_ACCESS_MODE_CHANGED: &str = "org.access_mode.changed";
    pub const ORG_MEMBER_DIRECTORY_HIDDEN: &str = "org.member.directory_hidden";
    pub const ORG_MEMBER_DIRECTORY_UNHIDDEN: &str = "org.member.directory_unhidden";
    pub const ORG_BRANDING_UPDATED: &str = "org.branding.updated";
    pub const ORG_LOGO_UPLOADED: &str = "org.logo.uploaded";
    pub const ORG_LOGO_REMOVED: &str = "org.logo.removed";
    pub const ORG_PUBLIC_LOGIN_ENABLED: &str = "org.public_login.enabled";
    pub const ORG_PUBLIC_LOGIN_DISABLED: &str = "org.public_login.disabled";
    // org teams (`src/orgs/teams.rs`), wired by the teams settings surface.
    pub const ORG_TEAM_CREATED: &str = "org.team.created";
    pub const ORG_TEAM_RENAMED: &str = "org.team.renamed";
    pub const ORG_TEAM_DELETED: &str = "org.team.deleted";
    pub const ORG_TEAM_MEMBER_ADDED: &str = "org.team.member_added";
    pub const ORG_TEAM_MEMBER_REMOVED: &str = "org.team.member_removed";
    // org allowed domains (`src/orgs/domains.rs`), wired by the domains settings surface.
    pub const ORG_DOMAIN_ADDED: &str = "org.domain.added";
    pub const ORG_DOMAIN_VERIFIED: &str = "org.domain.verified";
    pub const ORG_DOMAIN_REMOVED: &str = "org.domain.removed";
    pub const ORG_DOMAIN_POLICY_CHANGED: &str = "org.domain.policy_changed";
    // self-service resource claims (`src/settings/resource_claims.rs`)
    pub const RESOURCE_CLAIM_LINKED: &str = "resource.claim.linked";
    pub const RESOURCE_CLAIM_LINK_FAILED: &str = "resource.claim.link_failed";
    pub const RESOURCE_CLAIM_REMOVED: &str = "resource.claim.removed";
    // account-self (#1)
    pub const ACCOUNT_SELF_DELETED: &str = "account.self_deleted";
    pub const ACCOUNT_EXPORTED: &str = "account.exported";
    pub const ACCOUNT_SWITCHED: &str = "account.switched";
    // commercial license (`src/commercial/`)
    pub const LICENSE_ACTIVATED: &str = "license.activated";
    pub const LICENSE_DEACTIVATED: &str = "license.deactivated";
    // RP-initiated account management (`src/handoff/`)
    pub const APP_REFERRER_ENTERED: &str = "app.referrer.entered";
    pub const APP_REFERRER_RETURNED: &str = "app.referrer.returned";
    // saml (commercial SSO bridge — `src/saml/`)
    pub const SAML_LOGIN_SUCCEEDED: &str = "saml.login.succeeded";
    pub const SAML_LOGIN_FAILED: &str = "saml.login.failed";
    pub const SAML_LOGIN_BLOCKED_UNVERIFIED: &str = "saml.login.blocked_unverified";
    pub const SAML_IDENTITY_JIT_CREATED: &str = "saml.identity.jit_created";
    pub const SAML_IDENTITY_LINKED: &str = "saml.identity.linked";
    /// An assertion matched a pre-existing identity, so the user was sent to
    /// prove they hold it before anything was linked (RFC 9700 §4.16).
    pub const SAML_LINK_CONFIRM_REQUIRED: &str = "saml.link.confirm_required";
    /// The user came back from that bounce holding the matched identity.
    pub const SAML_LINK_CONFIRMED: &str = "saml.link.confirmed";
    pub const ADMIN_SAML_CONNECTION_CREATED: &str = "admin.saml.connection_created";
    pub const ADMIN_SAML_CONNECTION_DELETED: &str = "admin.saml.connection_deleted";
    pub const ADMIN_SAML_CONNECTION_TOGGLED: &str = "admin.saml.connection_toggled";
    // JWT bearer grant trusted issuers (`src/admin/trusted_issuers.rs`)
    #[cfg(feature = "oauth-native")]
    pub const ADMIN_TRUSTED_ISSUER_ADDED: &str = "admin.trusted_issuer.added";
    #[cfg(feature = "oauth-native")]
    pub const ADMIN_TRUSTED_ISSUER_DELETED: &str = "admin.trusted_issuer.deleted";
}

#[allow(dead_code)]
pub mod severity {
    pub const INFO: &str = "info";
    pub const WARNING: &str = "warning";
    pub const ERROR: &str = "error";
    pub const CRITICAL: &str = "critical";
}

pub mod actor_kind {
    pub const USER: &str = "user";
    pub const ADMIN: &str = "admin";
    pub const SYSTEM: &str = "system";
    #[cfg(feature = "identity-ory")]
    pub const WEBHOOK: &str = "webhook";
}

pub mod target_kind {
    pub const IDENTITY: &str = "identity";
    pub const OAUTH_CLIENT: &str = "oauth_client";
    pub const SESSION: &str = "session";
    pub const WEBHOOK_OUTBOX: &str = "webhook_outbox";
    // Retired with the DCR proxy; historical rows still carry the string.
    #[allow(dead_code)]
    pub const DCR_IAT: &str = "dcr_iat";
    pub const RESOURCE: &str = "resource";
    pub const HOST: &str = "host";
    pub const POSIX_ACCOUNT: &str = "posix_account";
    pub const LICENSE: &str = "license";
    pub const ORG: &str = "org";
    pub const TEAM: &str = "team";
    pub const SAML_CONNECTION: &str = "saml_connection";
    #[cfg(feature = "oauth-native")]
    pub const TRUSTED_ISSUER: &str = "trusted_issuer";
}

// --- safe metadata -------------------------------------------------------

/// Sealed wrapper around a JSON object. The only way to construct one is
/// via [`SafeMetadata::from_pairs`] or the [`audit_metadata!`] macro, both
/// of which apply the sensitive-key deny-list at write time.
///
/// There is no `From<serde_json::Value>` impl. The newtype is the seam.
#[derive(Debug, Clone)]
pub struct SafeMetadata(serde_json::Value);

impl SafeMetadata {
    pub fn empty() -> Self {
        Self(serde_json::Value::Object(serde_json::Map::new()))
    }

    /// Construct from key/value pairs. Sensitive-looking keys are rejected
    /// (panic in debug, dropped + `warn!` in release).
    pub fn from_pairs(pairs: &[(&str, serde_json::Value)]) -> Self {
        let mut map = serde_json::Map::new();
        for (k, v) in pairs {
            if is_sensitive_key(k) {
                handle_sensitive(k);
                continue;
            }
            map.insert((*k).to_string(), v.clone());
        }
        Self(serde_json::Value::Object(map))
    }

    /// Construct from an arbitrary JSON object (e.g. a Kratos webhook
    /// payload). Applies the same sensitive-key deny-list as
    /// [`from_pairs`](Self::from_pairs) — keys are consumed by value so no
    /// surviving entry is cloned.
    #[cfg(feature = "identity-ory")]
    pub fn from_json_object(map: serde_json::Map<String, serde_json::Value>) -> Self {
        let mut out = serde_json::Map::new();
        for (k, v) in map {
            if is_sensitive_key(&k) {
                handle_sensitive(&k);
                continue;
            }
            out.insert(k, v);
        }
        Self(serde_json::Value::Object(out))
    }

    /// Union of two screened objects; keys in `other` win.
    pub fn merge(mut self, other: SafeMetadata) -> Self {
        if let (serde_json::Value::Object(a), serde_json::Value::Object(b)) = (&mut self.0, other.0)
        {
            a.extend(b);
        }
        self
    }

    fn into_value(self) -> serde_json::Value {
        self.0
    }

    /// Read-only view of the underlying object, for assertions in tests
    /// that need to confirm a key is present/absent.
    #[cfg(test)]
    pub(crate) fn as_value(&self) -> &serde_json::Value {
        &self.0
    }
}

/// Build a `SafeMetadata` from `"k" => expr` pairs. Values go through
/// `serde_json::json!`, which is restricted via clippy lint to this macro
/// only. Reject sensitive keys at construction time.
///
/// ```ignore
/// audit_metadata!(
///     "client_id" => client.id,
///     "client_name" => client.name,
/// )
/// ```
#[macro_export]
macro_rules! audit_metadata {
    ($($k:literal => $v:expr),* $(,)?) => {{
        $crate::audit::SafeMetadata::from_pairs(&[
            $(($k, ::serde_json::json!($v))),*
        ])
    }};
}

/// Substring match against a hand-curated deny-list. Case-insensitive.
fn is_sensitive_key(key: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "password",
        "secret",
        "token",
        "cookie",
        "authorization",
        "otp",
        "recovery",
        // Specific, not a bare "key" — that over-matched `api_key_id`,
        // `public_key_kid`, even `monkey`.
        "private_key",
        "api_key",
        "signing_key",
        "secret_key",
        "credential",
        // OAuth device-authorization grant: never log these. Specific needles,
        // not a bare "code" — that would over-match status_code/error_code.
        "device_code",
        "user_code",
        "verification_uri",
        // Offline-auth (M3a): the bare passphrase, the server-side Argon2id
        // verifier, the host pepper, and the host-side HMAC verify_tag must
        // never reach metadata.
        "passphrase",
        "verifier",
        "pepper",
        "verify_tag",
    ];
    let lower = key.to_lowercase();
    NEEDLES.iter().any(|n| lower.contains(n))
}

fn handle_sensitive(key: &str) {
    if cfg!(debug_assertions) {
        panic!(
            "audit::SafeMetadata: key '{key}' looks sensitive — audit metadata must not carry \
             credentials, tokens, or recovery codes. Use a generic shape ('client_id', 'flow_id') \
             or omit the field entirely."
        );
    }
    tracing::warn!(
        key,
        "audit::SafeMetadata: dropped sensitive-looking key from metadata"
    );
}

// --- audit ctx -----------------------------------------------------------

/// Per-request context filled in by [`middleware`]. Cheap to clone (three
/// `Option<String>`s) so handlers can extract it once and pass `&AuditCtx`
/// to every `with_ctx` call.
#[derive(Clone, Debug, Default)]
pub struct AuditCtx {
    pub ip_hash: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
}

impl<S> axum::extract::FromRequestParts<S> for AuditCtx
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<AuditCtx>()
            .cloned()
            .unwrap_or_default())
    }
}

/// Cap a User-Agent header at 512 chars so a hostile client can't bloat
/// audit rows with the RFC-permitted 64 KB string.
pub(crate) fn cap_user_agent(raw: &str) -> String {
    raw.chars().take(512).collect()
}

/// Accept an `X-Request-Id` header value only if it's all ASCII-printable
/// (0x20..=0x7E) and at most 128 chars. Anything else (newlines, control
/// chars, oversize) returns `None` so the caller can fall through to a
/// freshly minted UUID.
fn accept_request_id(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }
    if raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Axum middleware that derives the per-request audit context once and
/// stashes it in request extensions. Mounted globally in `app::run` so
/// every handler sees the same shape.
pub async fn middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if crate::client_ip::forwarded_for_ignored(req.headers(), &state.cfg.proxy) {
        crate::client_ip::warn_forwarded_for_ignored_once();
    }
    with_ctx(&state, &state.cfg.proxy, req, next).await
}

/// [`middleware`] for the internal listener, under `[internal]` proxy trust.
pub async fn internal_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let proxy = state.cfg.internal_proxy();
    with_ctx(&state, &proxy, req, next).await
}

async fn with_ctx(
    state: &AppState,
    proxy: &crate::config::ProxyConfig,
    mut req: Request,
    next: Next,
) -> Response {
    let salt = &state.ip_salt;
    let headers = req.headers();
    let peer_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip());
    let ip = crate::client_ip::client_ip(headers, proxy, peer_ip);
    let ip_hash = ip.map(|ip| hash_ip(&ip.to_string(), salt));
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(cap_user_agent);
    // CWE-117: reject control chars / oversize values from the X-Request-Id
    // header so attackers can't forge log lines.
    let request_id = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(accept_request_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let ctx = AuditCtx {
        ip_hash,
        user_agent,
        request_id: Some(request_id),
    };
    req.extensions_mut().insert(ctx);
    next.run(req).await
}

/// Derive the deployment IP salt. Operator override via `[audit].ip_salt`
/// takes precedence; otherwise the salt is `SHA-256(domain || cookie_secret)`.
/// v1 derived from `self.url` — public information, so anyone holding an
/// audit dump could recompute the salt and brute-force the IPv4 space.
pub fn ip_salt(cfg: &AppConfig, cookie_secret: &[u8]) -> String {
    if let Some(s) = cfg.audit.ip_salt.as_ref()
        && !s.is_empty()
    {
        return s.clone();
    }
    const DOMAIN: &[u8] = b"forseti::audit::ip-salt::v2";
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(cookie_secret);
    hex::encode(h.finalize())
}

fn hash_ip(ip: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b"::");
    h.update(ip.as_bytes());
    hex::encode(h.finalize())
}

// --- builder -------------------------------------------------------------

/// Fluent builder for one audit row. Construct via [`AuditEvent::new`]
/// with a vocabulary const from [`action`], chain setters, then call
/// [`log`] to persist.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    action: &'static str,
    actor_kind: &'static str,
    actor_id: Option<String>,
    actor_email: Option<String>,
    target_kind: Option<&'static str>,
    target_id: Option<String>,
    org_id: Option<String>,
    ip_hash: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    severity: &'static str,
    success: bool,
    metadata: SafeMetadata,
    err_msg: Option<String>,
}

impl AuditEvent {
    /// Start a new event. Defaults: `actor_kind = system`, `severity = info`,
    /// `success = true`, empty metadata.
    pub fn new(action: &'static str) -> Self {
        Self {
            action,
            actor_kind: actor_kind::SYSTEM,
            actor_id: None,
            actor_email: None,
            target_kind: None,
            target_id: None,
            org_id: None,
            ip_hash: None,
            user_agent: None,
            request_id: None,
            severity: severity::INFO,
            success: true,
            metadata: SafeMetadata::empty(),
            err_msg: None,
        }
    }

    pub fn actor_user(mut self, id: impl Into<String>, email: impl Into<String>) -> Self {
        self.actor_kind = actor_kind::USER;
        self.actor_id = Some(id.into());
        self.actor_email = Some(email.into());
        self
    }

    pub fn actor_admin(mut self, id: impl Into<String>, email: impl Into<String>) -> Self {
        self.actor_kind = actor_kind::ADMIN;
        self.actor_id = Some(id.into());
        self.actor_email = Some(email.into());
        self
    }

    /// Webhook source (e.g. `"kratos"`). Recorded into `actor_email` for
    /// display so the admin view can show "Kratos" in the actor column
    /// without a special-case render path.
    #[cfg(feature = "identity-ory")]
    pub fn actor_webhook(mut self, source: impl Into<String>) -> Self {
        self.actor_kind = actor_kind::WEBHOOK;
        self.actor_email = Some(source.into());
        self
    }

    /// Unattended process (e.g. `"cli"`, `"unverified-prune"`), recorded into
    /// `actor_email` for display like [`actor_webhook`](Self::actor_webhook).
    pub fn actor_system(mut self, source: impl Into<String>) -> Self {
        self.actor_kind = actor_kind::SYSTEM;
        self.actor_email = Some(source.into());
        self
    }

    pub fn target(mut self, kind: &'static str, id: impl Into<String>) -> Self {
        self.target_kind = Some(kind);
        self.target_id = Some(id.into());
        self
    }

    /// The org whose owner may read the row, when neither the target nor `metadata.org_id` names it.
    pub fn org(mut self, id: Option<String>) -> Self {
        self.org_id = id;
        self
    }

    /// Merge ip_hash / user_agent / request_id from the request context.
    /// Existing values on the builder are preserved — callers can override
    /// individual fields before or after this call.
    pub fn with_ctx(mut self, ctx: &AuditCtx) -> Self {
        if self.ip_hash.is_none() {
            self.ip_hash.clone_from(&ctx.ip_hash);
        }
        if self.user_agent.is_none() {
            self.user_agent.clone_from(&ctx.user_agent);
        }
        if self.request_id.is_none() {
            self.request_id.clone_from(&ctx.request_id);
        }
        self
    }

    pub fn metadata(mut self, value: SafeMetadata) -> Self {
        self.metadata = value;
        self
    }

    /// Adds `extra` to the metadata already set.
    pub fn merge_metadata(mut self, extra: SafeMetadata) -> Self {
        self.metadata = self.metadata.merge(extra);
        self
    }

    /// Record the failure. Sets `success = false` and stashes the error
    /// message under `metadata.error` at write time. Severity is
    /// **unchanged** — callers who want a failed event at error severity
    /// write `.failed(err).severity(severity::ERROR)` explicitly.
    pub fn failed(mut self, err: impl Into<String>) -> Self {
        self.success = false;
        self.err_msg = Some(err.into());
        self
    }

    pub fn severity(mut self, s: &'static str) -> Self {
        self.severity = s;
        self
    }

    pub fn critical(self) -> Self {
        self.severity(severity::CRITICAL)
    }
}

// --- diesel models -------------------------------------------------------

#[derive(Insertable, Clone)]
#[diesel(table_name = audit_events)]
struct NewAuditEvent {
    id: String,
    created_at: String,
    actor_kind: String,
    actor_id: Option<String>,
    actor_email: Option<String>,
    action: String,
    target_kind: Option<String>,
    target_id: Option<String>,
    org_id: Option<String>,
    ip_hash: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    severity: String,
    success: i32,
    metadata: String,
}

/// Full row projection used by `/admin/audit`. `success` is INTEGER in the
/// schema (0/1) for cross-backend parity; the admin view renders it as a
/// boolean.
#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = audit_events)]
pub struct AuditRow {
    pub id: String,
    pub created_at: String,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub actor_email: Option<String>,
    pub action: String,
    pub target_kind: Option<String>,
    pub target_id: Option<String>,
    pub org_id: Option<String>,
    pub ip_hash: Option<String>,
    pub user_agent: Option<String>,
    pub request_id: Option<String>,
    pub severity: String,
    pub success: i32,
    pub metadata: String,
}

impl AuditRow {
    pub fn succeeded(&self) -> bool {
        self.success != 0
    }
}

// --- write API ----------------------------------------------------------

/// Persist `event`. Returns the insert error if the row failed to land
/// in the DB; the row is also emitted to stderr as a structured
/// `audit_fallback` event so it stays recoverable from log scrapes
/// regardless of how the caller reacts.
///
/// Audit must never break the request that produced it. Non-critical
/// callers write `let _ = audit::log(...).await;` to explicitly drop the
/// error after the fallback has run. Compliance-critical callers
/// (account self-deletion, admin destructive actions) propagate with `?`
/// or log loudly so operators see the dropped row in their primary
/// stream as well as the `audit_fallback` target.
///
/// The Result is `#[must_use]` — a forgotten `let _` lights a warning.
#[must_use = "audit::log returns Result; use `let _ = ...` to ignore or `?` to propagate"]
pub async fn log(db: &DbPool, event: AuditEvent) -> anyhow::Result<()> {
    // Shared, so the fallback still has the row when the pool or the insert fails.
    let row = Arc::new(build_row(event)?);
    let insert = row.clone();
    // The block keeps the macro's `?` from skipping the fallback.
    let outcome: anyhow::Result<()> = async {
        db_interact!(db, |conn| {
            diesel::insert_into(audit_events::table)
                .values(&*insert)
                .execute(conn)
        })?;
        Ok(())
    }
    .await;
    if let Err(e) = &outcome {
        AUDIT_WRITE_FAILURES.fetch_add(1, Ordering::Relaxed);
        tracing::error!(error = ?e, action = %row.action, "audit log write failed");
        emit_audit_fallback(&row);
    }
    outcome
}

/// Persist `events` as one multi-row insert (all-or-nothing). Returns the
/// number of rows written on success; on failure every row is emitted via the
/// `audit_fallback` stream (like [`log`]) and the error is returned, meaning
/// zero rows landed.
#[must_use = "audit::log_batch returns Result; use `?` or handle the error"]
pub async fn log_batch(db: &DbPool, events: Vec<AuditEvent>) -> anyhow::Result<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let rows: Vec<NewAuditEvent> = events
        .into_iter()
        .map(build_row)
        .collect::<anyhow::Result<_>>()?;
    let count = rows.len();
    let outcome: anyhow::Result<(Vec<NewAuditEvent>, Result<(), diesel::result::Error>)> = async {
        let pair = db_interact!(db, |conn| {
            let res = diesel::insert_into(audit_events::table)
                .values(&rows)
                .execute(conn)
                .map(|_| ());
            Ok::<_, diesel::result::Error>((rows, res))
        })?;
        Ok(pair)
    }
    .await;
    match outcome {
        Ok((_, Ok(()))) => Ok(count),
        Ok((rows, Err(e))) => {
            AUDIT_WRITE_FAILURES.fetch_add(count as u64, Ordering::Relaxed);
            tracing::error!(error = ?e, count, "audit batch write failed");
            for row in &rows {
                emit_audit_fallback(row);
            }
            Err(e.into())
        }
        Err(e) => {
            AUDIT_WRITE_FAILURES.fetch_add(count as u64, Ordering::Relaxed);
            tracing::error!(error = ?e, count, "audit batch write failed (pool/interact)");
            Err(e)
        }
    }
}

/// Process-lifetime counter of audit rows that failed to land in the DB.
/// Incremented inside the error branch of [`log`]; surfaced
/// on `/admin/status` so operators have a single place to notice when
/// audit writes start dropping (DB blip, schema drift, disk full).
///
/// In-process only — no Prometheus. A counter that resets on Forseti
/// restart is the right shape for the "did anything weird happen since
/// the last boot?" question; we have structured `audit_fallback` log
/// lines for the durable view.
static AUDIT_WRITE_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Total audit writes that failed in this process. See
/// [`AUDIT_WRITE_FAILURES`].
pub fn audit_write_failures_total() -> u64 {
    AUDIT_WRITE_FAILURES.load(Ordering::Relaxed)
}

/// Unix-epoch seconds of the most recent successful Kratos-webhook
/// payload to land at `/internal/audit/kratos`. `0` = never since boot.
///
/// Tracked in-process (rather than derived from the audit table) because
/// the webhook handler attributes events to the *user* — `actor_kind =
/// user` — when `actor_id` is present, so querying the table for
/// `actor_kind = webhook` would show "never" on every healthy deployment.
/// See `src/audit/kratos_webhook.rs::build_kratos_event`.
#[cfg(feature = "identity-ory")]
static LAST_KRATOS_WEBHOOK_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Record that a Kratos webhook payload was just processed. Called from
/// `src/audit/kratos_webhook.rs::receive` on the success path.
#[cfg(feature = "identity-ory")]
pub fn record_kratos_webhook_received() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    LAST_KRATOS_WEBHOOK_EPOCH.store(now, Ordering::Relaxed);
}

/// Unix-epoch seconds of the most recent Kratos-webhook receipt, or
/// `None` if no payload has landed since boot.
#[cfg(feature = "identity-ory")]
pub fn last_kratos_webhook_epoch() -> Option<u64> {
    let n = LAST_KRATOS_WEBHOOK_EPOCH.load(Ordering::Relaxed);
    if n == 0 { None } else { Some(n) }
}

/// In-process count of Kratos-webhook payloads rejected for a malformed
/// body or unknown action — a Kratos contract / config mismatch. Resets
/// on boot; surfaced on `/admin/status`.
#[cfg(feature = "identity-ory")]
static KRATOS_WEBHOOK_REJECTED: AtomicU64 = AtomicU64::new(0);

/// Record a rejected Kratos webhook payload (malformed body / unknown
/// action). Called from `src/audit/kratos_webhook.rs::receive`.
#[cfg(feature = "identity-ory")]
pub fn record_kratos_webhook_rejected() {
    KRATOS_WEBHOOK_REJECTED.fetch_add(1, Ordering::Relaxed);
}

/// Total Kratos webhook payloads rejected in this process. See
/// [`KRATOS_WEBHOOK_REJECTED`].
#[cfg(feature = "identity-ory")]
pub fn kratos_webhook_rejected_total() -> u64 {
    KRATOS_WEBHOOK_REJECTED.load(Ordering::Relaxed)
}

/// In-process index of the `[audit].webhook_token` accept-list entry that
/// last authenticated a Kratos webhook request; `-1` = never matched since
/// boot. Surfaced on `/admin/status` so an operator mid-rotation can see
/// whether traffic has moved off the old entry yet.
#[cfg(feature = "identity-ory")]
static KRATOS_WEBHOOK_LAST_MATCHED_INDEX: AtomicI64 = AtomicI64::new(-1);

/// Record which accept-list entry matched. Called from
/// `src/audit/kratos_webhook.rs::receive` on successful auth.
#[cfg(feature = "identity-ory")]
pub fn record_kratos_webhook_matched(idx: usize) {
    KRATOS_WEBHOOK_LAST_MATCHED_INDEX.store(idx as i64, Ordering::Relaxed);
}

/// Index of the accept-list entry that last matched, or `None` if none has
/// matched since boot. See [`KRATOS_WEBHOOK_LAST_MATCHED_INDEX`].
#[cfg(feature = "identity-ory")]
pub fn kratos_webhook_last_matched_index() -> Option<usize> {
    match KRATOS_WEBHOOK_LAST_MATCHED_INDEX.load(Ordering::Relaxed) {
        n if n < 0 => None,
        n => Some(n as usize),
    }
}

/// In-process count of Kratos-webhook rows written with a freshness flag
/// (stale / future-dated `issued_at`). Resets on boot; surfaced on
/// `/admin/status`.
#[cfg(feature = "identity-ory")]
static KRATOS_WEBHOOK_FRESHNESS_ANOMALIES: AtomicU64 = AtomicU64::new(0);

/// Record a freshness-flagged Kratos webhook row (stale / future). Called
/// from `src/audit/kratos_webhook.rs::receive`.
#[cfg(feature = "identity-ory")]
pub fn record_kratos_webhook_freshness_anomaly() {
    KRATOS_WEBHOOK_FRESHNESS_ANOMALIES.fetch_add(1, Ordering::Relaxed);
}

/// Total freshness-flagged Kratos webhook rows in this process. See
/// [`KRATOS_WEBHOOK_FRESHNESS_ANOMALIES`].
#[cfg(feature = "identity-ory")]
pub fn kratos_webhook_freshness_anomalies_total() -> u64 {
    KRATOS_WEBHOOK_FRESHNESS_ANOMALIES.load(Ordering::Relaxed)
}

/// Emit the dropped row as a structured `audit_fallback`-targeted error
/// line. Field names mirror the DB schema so a stderr scraper can
/// reconstruct the row without a translation layer. Operators should
/// route this target to a durable log sink (file + log shipper) so audit
/// loss is recoverable end-to-end.
///
/// All 15 columns of `audit_events` are emitted, including the request-
/// context fields (`ip_hash`, `user_agent`, `request_id`) that come in
/// via `AuditCtx`. These are compliance-relevant on critical callers
/// (those that propagate the `log` Result with `?`) — an account-deletion
/// row recovered from stderr without the originating IP/UA defeats half
/// the point of keeping it.
fn emit_audit_fallback(row: &NewAuditEvent) {
    tracing::error!(
        target: "audit_fallback",
        id = %row.id,
        created_at = %row.created_at,
        action = %row.action,
        actor_kind = %row.actor_kind,
        actor_id = ?row.actor_id,
        actor_email = ?row.actor_email,
        target_kind = ?row.target_kind,
        target_id = ?row.target_id,
        org_id = ?row.org_id,
        ip_hash = ?row.ip_hash,
        user_agent = ?row.user_agent,
        request_id = ?row.request_id,
        severity = %row.severity,
        success = row.success,
        metadata = %row.metadata,
        "audit row dropped from DB; recoverable from this line"
    );
}

/// Canonical spelling for `audit_events.created_at`. Writes, filter bounds
/// and the prune cutoff must all go through here: the column is TEXT and
/// compared lexicographically, so a bound in a different RFC3339 spelling
/// (trailing `Z`, or seconds-only) mis-sorts against the stored `+00:00`
/// values and drops or admits rows inside the boundary second.
fn created_at_text(ts: DateTime<Utc>) -> String {
    crate::db::rfc3339(ts)
}

fn build_row(event: AuditEvent) -> anyhow::Result<NewAuditEvent> {
    let mut meta = event.metadata.into_value();
    if let Some(err) = event.err_msg
        && let serde_json::Value::Object(ref mut map) = meta
    {
        map.insert("error".to_string(), serde_json::Value::String(err));
    }
    // SAML rows can name people from outside the org, so its owner never gets them.
    let org_id = if event.action.contains("saml.") {
        None
    } else {
        event
            .org_id
            .or_else(|| {
                let is_org = event.target_kind == Some(target_kind::ORG);
                event.target_id.clone().filter(|_| is_org)
            })
            .or_else(|| meta.get("org_id")?.as_str().map(String::from))
    };
    Ok(NewAuditEvent {
        id: Uuid::new_v4().to_string(),
        created_at: created_at_text(Utc::now()),
        actor_kind: event.actor_kind.to_string(),
        actor_id: event.actor_id,
        actor_email: event.actor_email,
        action: event.action.to_string(),
        target_kind: event.target_kind.map(String::from),
        target_id: event.target_id,
        org_id,
        ip_hash: event.ip_hash,
        user_agent: event.user_agent,
        request_id: event.request_id,
        severity: event.severity.to_string(),
        success: if event.success { 1 } else { 0 },
        metadata: serde_json::to_string(&meta)?,
    })
}

// --- read API -----------------------------------------------------------

/// Filter for [`query`]. `action_exact` and `action_prefix` are mutually
/// usable but `action_exact` wins if both are set (callers shouldn't pass
/// both anyway). `since` / `until` are typed `DateTime<Utc>` so an invalid
/// timestamp can't reach the SQL `>=`/`<` comparison and silently return
/// the wrong row set — each is re-serialised through [`created_at_text`]
/// before the comparison so lexicographic order matches chronological order
/// against the `created_at` TEXT column.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub actor_id: Option<String>,
    /// Case-insensitive substring match against `actor_email`. Pushed into
    /// SQL via `LOWER(actor_email) LIKE LOWER('%needle%')` so the page's
    /// `total` count reflects the *filtered* row count, not the count
    /// after a Rust-side post-filter on the SQL `LIMIT` page.
    pub actor_email_contains: Option<String>,
    pub target_id: Option<String>,
    pub action_exact: Option<String>,
    pub action_prefix: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub severity: Option<String>,
    /// Restrict the rows to events tagged with this `org_id`. Used by
    /// org-scoped admin (`/admin/audit?org=<slug>`) to scope the view
    /// to a single org without leaking other orgs' events. `None` →
    /// Forseti-wide.
    pub org_id: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

/// Backslash-escape the SQL LIKE metacharacters (`\`, `%`, `_`) in a
/// user-supplied substring so it matches literally under an `ESCAPE '\'`
/// clause. The backslash itself is escaped first to avoid double-escaping.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Fetch a single event by id. Used by the `/admin/audit/{id}` detail
/// page so an operator can inspect the full metadata + request context
/// without the summary table having to carry them.
pub async fn find_by_id(db: &DbPool, event_id: &str) -> anyhow::Result<Option<AuditRow>> {
    use crate::schema::audit_events::dsl as ae;
    let event_id = event_id.to_string();
    let row = db_interact!(db, |conn| {
        ae::audit_events
            .filter(ae::id.eq(&event_id))
            .select(AuditRow::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

pub async fn query(db: &DbPool, filter: AuditFilter) -> anyhow::Result<(Vec<AuditRow>, i64)> {
    let limit = filter.limit.clamp(1, 200);
    let offset = filter.offset.max(0);
    let f = filter;

    let (rows, total) = db_interact!(db, |conn| {
        use crate::schema::audit_events::dsl as a;

        macro_rules! apply_filters {
            ($q:expr, $f:expr) => {{
                let mut q = $q;
                let f = $f;
                if let Some(v) = f.actor_id.as_deref() {
                    q = q.filter(a::actor_id.eq(v.to_string()));
                }
                if let Some(v) = f.actor_email_contains.as_deref() {
                    // Escape the LIKE metacharacters in the admin-supplied
                    // substring rather than stripping them, so an email with
                    // a literal `_`/`%`/`\` matches itself instead of acting
                    // as a wildcard or widening the match. The explicit
                    // `ESCAPE '\'` is required on sqlite, which has no default
                    // escape char (postgres defaults to `\` but we set it on
                    // both for parity).
                    let trimmed = v.trim().to_lowercase();
                    if !trimmed.is_empty() {
                        let escaped = escape_like(&trimmed);
                        q = q.filter(
                            lower(a::actor_email)
                                .like(format!("%{escaped}%"))
                                .escape('\\'),
                        );
                    }
                }
                if let Some(v) = f.target_id.as_deref() {
                    q = q.filter(a::target_id.eq(v.to_string()));
                }
                if let Some(v) = f.action_exact.as_deref() {
                    q = q.filter(a::action.eq(v.to_string()));
                } else if let Some(v) = f.action_prefix.as_deref() {
                    let needle = v.trim();
                    if !needle.is_empty() {
                        let escaped = escape_like(needle);
                        q = q.filter(a::action.like(format!("{escaped}%")).escape('\\'));
                    }
                }
                if let Some(v) = f.since.as_ref() {
                    q = q.filter(a::created_at.ge(created_at_text(*v)));
                }
                if let Some(v) = f.until.as_ref() {
                    q = q.filter(a::created_at.lt(created_at_text(*v)));
                }
                if let Some(v) = f.severity.as_deref() {
                    q = q.filter(a::severity.eq(v.to_string()));
                }
                if let Some(v) = f.org_id.as_deref() {
                    q = q.filter(a::org_id.eq(v.to_string()));
                }
                q
            }};
        }

        let total: i64 = apply_filters!(a::audit_events.into_boxed(), &f)
            .count()
            .get_result(conn)?;
        if total <= offset {
            return Ok((Vec::new(), total));
        }

        let rows: Vec<AuditRow> = apply_filters!(a::audit_events.into_boxed(), &f)
            .order((a::created_at.desc(), a::id.desc()))
            .limit(limit)
            .offset(offset)
            .select(AuditRow::as_select())
            .load(conn)?;

        Ok::<_, diesel::result::Error>((rows, total))
    })?;

    Ok((rows, total))
}

// --- prune --------------------------------------------------------------

/// Delete rows older than `days`. Goes through the trigger-override
/// machinery — the lock is set inside the same transaction as the DELETE,
/// so a crash mid-prune rolls back atomically (no boot-time reset needed).
/// On sqlite each chunk of [`SQLITE_PRUNE_CHUNK`] rows is such a transaction.
///
/// Returns the number of rows deleted. The caller is expected to be the
/// CLI subcommand or an operator-driven cron; this is **not** wired into
/// the HTTP server.
pub async fn prune_older_than(db: &DbPool, days: i64) -> anyhow::Result<usize> {
    let cutoff = created_at_text(Utc::now() - chrono::Duration::days(days));
    match db {
        DbPool::Sqlite(_) => prune_sqlite(db, cutoff).await,
        DbPool::Postgres(_) => prune_postgres(db, cutoff).await,
    }
}

/// Rows one sqlite transaction deletes; other writers wait for its write lock.
const SQLITE_PRUNE_CHUNK: usize = 1000;

/// Waiting writers poll for the lock up to 100 ms apart, so back-to-back chunks would starve them.
const SQLITE_PRUNE_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);

async fn prune_sqlite(db: &DbPool, cutoff: String) -> anyhow::Result<usize> {
    let mut deleted = 0;
    loop {
        let n = prune_sqlite_chunk(db, cutoff.clone()).await?;
        deleted += n;
        if n < SQLITE_PRUNE_CHUNK {
            return Ok(deleted);
        }
        tokio::time::sleep(SQLITE_PRUNE_PAUSE).await;
    }
}

async fn prune_sqlite_chunk(db: &DbPool, cutoff: String) -> anyhow::Result<usize> {
    let count = db_interact!(db, |conn| {
        // sqlite has no session-scoped settings, so we use a sentinel row
        // in `_forseti_meta`. INSERT OR REPLACE keeps the operation
        // idempotent if the row hasn't been seeded yet.
        conn.transaction::<usize, diesel::result::Error, _>(|c| {
            diesel::sql_query(
                "INSERT OR REPLACE INTO _forseti_meta (key, value, created_at) \
                 VALUES ('audit_purge_lock', 'true', datetime('now'))",
            )
            .execute(c)?;

            // diesel rejects a subquery on the table being deleted from.
            let n = diesel::sql_query(format!(
                "DELETE FROM audit_events WHERE id IN (SELECT id FROM audit_events \
                 WHERE created_at < $1 ORDER BY created_at LIMIT {SQLITE_PRUNE_CHUNK})"
            ))
            .bind::<diesel::sql_types::Text, _>(&cutoff)
            .execute(c)?;

            diesel::sql_query(
                "INSERT OR REPLACE INTO _forseti_meta (key, value, created_at) \
                 VALUES ('audit_purge_lock', 'false', datetime('now'))",
            )
            .execute(c)?;

            Ok(n)
        })
    })?;
    Ok(count)
}

async fn prune_postgres(db: &DbPool, cutoff: String) -> anyhow::Result<usize> {
    let count = db_interact!(db, |conn| {
        conn.transaction::<usize, diesel::result::Error, _>(|c| {
            // `SET LOCAL` scopes to the current transaction; rollback /
            // commit clears it automatically.
            diesel::sql_query("SET LOCAL app.audit_purge = 'true'").execute(c)?;

            use crate::schema::audit_events::dsl as a;
            let n = diesel::delete(a::audit_events.filter(a::created_at.lt(cutoff.clone())))
                .execute(c)?;

            Ok(n)
        })
    })?;
    Ok(count)
}

// --- CLI helper ---------------------------------------------------------

/// Entry point for `forseti audit-prune`. Reads `[audit].audit_retention_days`,
/// runs [`prune_older_than`], prints the count to stdout. Returns the
/// process exit code (0 on success, 1 on failure).
pub async fn prune_cli(cfg: &AppConfig, db: &DbPool) -> i32 {
    let days = cfg.audit.audit_retention_days;
    match prune_older_than(db, days).await {
        Ok(n) => {
            println!("audit-prune: deleted {n} rows older than {days} days");
            0
        }
        Err(e) => {
            eprintln!("audit-prune: {e:?}");
            1
        }
    }
}

#[cfg(test)]
mod middleware_sanitiser_tests {
    use super::{accept_request_id, cap_user_agent};

    #[test]
    fn cap_user_agent_passes_through_short() {
        assert_eq!(cap_user_agent(""), "");
        assert_eq!(cap_user_agent("Mozilla/5.0"), "Mozilla/5.0");
    }

    #[test]
    fn cap_user_agent_keeps_exactly_512() {
        let s: String = "a".repeat(512);
        assert_eq!(cap_user_agent(&s).chars().count(), 512);
    }

    #[test]
    fn cap_user_agent_truncates_513() {
        let s: String = "a".repeat(513);
        assert_eq!(cap_user_agent(&s).chars().count(), 512);
    }

    #[test]
    fn cap_user_agent_truncates_on_char_boundary() {
        // Multi-byte chars must not be sliced mid-codepoint.
        let s: String = "é".repeat(600);
        let out = cap_user_agent(&s);
        assert_eq!(out.chars().count(), 512);
        assert!(out.chars().all(|c| c == 'é'));
    }

    #[test]
    fn accept_request_id_accepts_ascii_printable() {
        assert_eq!(
            accept_request_id("abc-123_XYZ.~").as_deref(),
            Some("abc-123_XYZ.~")
        );
    }

    #[test]
    fn accept_request_id_rejects_empty() {
        assert_eq!(accept_request_id(""), None);
    }

    #[test]
    fn accept_request_id_rejects_newline() {
        assert_eq!(accept_request_id("abc\ndef"), None);
        assert_eq!(accept_request_id("abc\r\nLogged-In: yes"), None);
    }

    #[test]
    fn accept_request_id_rejects_control_chars() {
        assert_eq!(accept_request_id("abc\x00def"), None);
        assert_eq!(accept_request_id("abc\tdef"), None);
        assert_eq!(accept_request_id("abc\x7fdef"), None);
    }

    #[test]
    fn accept_request_id_rejects_non_ascii() {
        assert_eq!(accept_request_id("café"), None);
    }

    #[test]
    fn accept_request_id_boundary_lengths() {
        let s128: String = "a".repeat(128);
        let s129: String = "a".repeat(129);
        assert_eq!(accept_request_id(&s128).as_deref(), Some(s128.as_str()));
        assert_eq!(accept_request_id(&s129), None);
    }
}

#[cfg(all(test, feature = "identity-ory"))]
mod kratos_webhook_epoch_tests {
    //! Locks the atomic-counter contract for the `last_kratos_webhook_epoch`
    //! signal that drives `/admin/status`'s "last webhook received" row.
    //! Regression for the bug where the status template rendered "never"
    //! even after a successful webhook because the timer wasn't being
    //! stamped.
    //!
    //! This test is serial-only (mutates a process-global atomic);
    //! `cargo test --test-threads=1` is the project default already.
    use super::{last_kratos_webhook_epoch, record_kratos_webhook_received};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn record_then_read_yields_recent_epoch() {
        // Capture the baseline — another test in this module may have
        // already stamped it. We assert relative to a "before record" clock
        // rather than `None`.
        let _before_state = last_kratos_webhook_epoch();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        record_kratos_webhook_received();
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let got = last_kratos_webhook_epoch().expect("Some(n) after record");
        assert!(
            got >= before && got <= after + 1,
            "epoch {got} should sit in [{before}, {after}] (+1 grace)"
        );
    }
}

#[cfg(test)]
mod sensitive_key_tests {
    use super::is_sensitive_key;

    #[test]
    fn rejects_true_secrets() {
        for k in [
            "password",
            "client_secret",
            "access_token",
            "session_cookie",
            "Authorization",
            "otp_code",
            "recovery_codes",
            "private_key",
            "api_key",
            "signing_key",
            "secret_key",
            "credential",
            "device_code",
            "user_code",
            "verification_uri",
            "passphrase",
            "offline_passphrase",
            "verifier",
            "verifier_phc",
            "pepper",
            "host_pepper",
            "verify_tag",
        ] {
            assert!(is_sensitive_key(k), "{k} should be rejected");
        }
    }

    #[test]
    fn allows_offline_benign_keys() {
        // The offline-auth audit events carry only these coarse fields.
        for k in ["username", "host_id", "reason"] {
            assert!(!is_sensitive_key(k), "{k} should be allowed");
        }
    }

    #[test]
    fn allows_benign_key_substrings() {
        // The bare "key" needle used to over-match these. (`api_key_id` is
        // intentionally NOT here: it contains the specific `api_key` needle, so
        // it's redacted — harmless for an id, and safer than a carve-out.)
        for k in ["public_key_kid", "monkey", "keyboard_layout"] {
            assert!(!is_sensitive_key(k), "{k} should be allowed");
        }
    }

    #[test]
    fn device_auth_needles_are_specific() {
        // The device-auth needles must not over-match a bare "code" — a *_code
        // suffix on a benign field is common and must stay allowed.
        for k in ["status_code", "country_code", "error_code"] {
            assert!(!is_sensitive_key(k), "{k} should be allowed");
        }
    }
}

#[cfg(test)]
mod ip_salt_tests {
    use super::{hash_ip, ip_salt};
    use crate::config::AppConfig;

    #[test]
    fn operator_override_wins() {
        let mut cfg = AppConfig::test_fixture();
        cfg.audit.ip_salt = Some("operator-salt".into());
        assert_eq!(ip_salt(&cfg, b"cookie-secret"), "operator-salt");
    }

    #[test]
    fn empty_override_falls_back_to_derivation() {
        let mut cfg = AppConfig::test_fixture();
        cfg.audit.ip_salt = Some(String::new());
        assert_eq!(
            ip_salt(&cfg, b"cookie-secret"),
            ip_salt(&AppConfig::test_fixture(), b"cookie-secret")
        );
    }

    #[test]
    fn fallback_depends_on_cookie_secret_not_self_url() {
        let mut a = AppConfig::test_fixture();
        a.self_.url = "https://other.example".into();
        let b = AppConfig::test_fixture();
        assert_eq!(ip_salt(&a, b"cookie-secret"), ip_salt(&b, b"cookie-secret"));
        assert_ne!(ip_salt(&b, b"secret-one"), ip_salt(&b, b"secret-two"));
    }

    #[test]
    fn hash_ip_is_deterministic_and_salted() {
        assert_eq!(
            hash_ip("192.0.2.1", "salt-a"),
            hash_ip("192.0.2.1", "salt-a")
        );
        assert_ne!(
            hash_ip("192.0.2.1", "salt-a"),
            hash_ip("192.0.2.1", "salt-b")
        );
        assert_ne!(
            hash_ip("192.0.2.1", "salt-a"),
            hash_ip("192.0.2.2", "salt-a")
        );
    }
}

#[cfg(test)]
mod escape_like_tests {
    use super::escape_like;

    #[test]
    fn escapes_metacharacters() {
        assert_eq!(escape_like("a_b"), "a\\_b");
        assert_eq!(escape_like("a%b"), "a\\%b");
        assert_eq!(escape_like("a\\b"), "a\\\\b");
        assert_eq!(escape_like("plain"), "plain");
    }

    #[test]
    fn literal_underscore_not_over_matched() {
        // Under `... LIKE '%<escaped>%' ESCAPE '\'`, the escaped pattern for
        // `a_b` is `a\_b`, which matches the literal three-char string `a_b`
        // but NOT `axb`. The escape pass is what guarantees that.
        let needle = "a_b";
        let escaped = escape_like(needle);
        assert_eq!(escaped, "a\\_b");
        assert!(
            escaped.contains("\\_"),
            "underscore must be backslash-escaped"
        );
    }
}

#[cfg(test)]
mod created_at_boundary_tests {
    //! `created_at` is TEXT, so `since`/`until` are lexicographic string
    //! comparisons. These pin the boundary second: `since` is inclusive
    //! (`>=`), `until` is exclusive (`<`), and both must agree with the
    //! spelling the write path stores.
    use super::*;
    use crate::orgs::db::test_pool;
    use chrono::{TimeZone, Timelike};

    async fn insert_at(db: &DbPool, id: &str, ts: DateTime<Utc>) {
        insert_action_at(db, id, ts, "test.boundary").await;
    }

    pub(super) async fn insert_action_at(db: &DbPool, id: &str, ts: DateTime<Utc>, action: &str) {
        let row = NewAuditEvent {
            id: id.to_string(),
            created_at: created_at_text(ts),
            actor_kind: actor_kind::SYSTEM.to_string(),
            actor_id: None,
            actor_email: None,
            action: action.to_string(),
            target_kind: None,
            target_id: None,
            org_id: None,
            ip_hash: None,
            user_agent: None,
            request_id: None,
            severity: severity::INFO.to_string(),
            success: 1,
            metadata: "{}".to_string(),
        };
        let res: anyhow::Result<()> = async {
            db_interact!(db, |conn| {
                diesel::insert_into(audit_events::table)
                    .values(&row)
                    .execute(conn)
                    .map(|_| ())
            })?;
            Ok(())
        }
        .await;
        res.expect("insert test audit row");
    }

    fn at(h: u32, m: u32, s: u32, nanos: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2025, 1, 1, h, m, s)
            .unwrap()
            .with_nanosecond(nanos)
            .unwrap()
    }

    pub(super) async fn ids(db: &DbPool, filter: AuditFilter) -> Vec<String> {
        let (rows, _) = query(db, filter).await.expect("query");
        let mut out: Vec<String> = rows.into_iter().map(|r| r.id).collect();
        out.sort();
        out
    }

    #[tokio::test]
    async fn boundary_second_is_inclusive_for_since_and_exclusive_for_until() {
        let db = test_pool().await;
        let boundary = at(12, 0, 0, 0);
        insert_at(&db, "before", at(11, 59, 59, 999_000_000)).await;
        insert_at(&db, "exact", boundary).await;
        insert_at(&db, "within", at(12, 0, 0, 500_000_000)).await;

        let base = AuditFilter {
            limit: 50,
            ..Default::default()
        };

        assert_eq!(
            ids(
                &db,
                AuditFilter {
                    since: Some(boundary),
                    ..base.clone()
                }
            )
            .await,
            vec!["exact".to_string(), "within".to_string()]
        );

        assert_eq!(
            ids(
                &db,
                AuditFilter {
                    until: Some(boundary),
                    ..base
                }
            )
            .await,
            vec!["before".to_string()]
        );
    }
}

#[cfg(test)]
mod action_prefix_tests {
    use super::created_at_boundary_tests::{ids, insert_action_at};
    use super::*;
    use crate::orgs::db::test_pool;

    async fn prefix(db: &DbPool, p: &str) -> Vec<String> {
        ids(
            db,
            AuditFilter {
                action_prefix: Some(p.to_string()),
                limit: 50,
                ..Default::default()
            },
        )
        .await
    }

    #[tokio::test]
    async fn prefix_matches_metacharacters_literally() {
        let db = test_pool().await;
        let ts = Utc::now();
        insert_action_at(&db, "a", ts, "posix.ssh_key_added").await;
        insert_action_at(&db, "b", ts, "posix.sshXkey_added").await;
        insert_action_at(&db, "c", ts, "auth.login").await;

        assert_eq!(prefix(&db, "posix.ssh_key").await, vec!["a".to_string()]);
        assert_eq!(
            prefix(&db, "posix.").await,
            vec!["a".to_string(), "b".to_string()]
        );
        assert!(prefix(&db, "%").await.is_empty());
    }
}

#[cfg(test)]
mod prune_tests {
    use super::created_at_boundary_tests::insert_action_at;
    use super::*;
    use crate::orgs::db::test_pool;

    async fn exec(db: &DbPool, sql: &str) -> anyhow::Result<usize> {
        let sql = sql.to_string();
        Ok(db_interact!(db, |c| { diesel::sql_query(sql).execute(c) })?)
    }

    async fn rows_left(db: &DbPool) -> i64 {
        let (_, total) = query(db, AuditFilter::default()).await.unwrap();
        total
    }

    #[tokio::test]
    async fn an_interrupted_prune_keeps_its_chunks_and_the_guard() {
        let db = test_pool().await;
        exec(
            &db,
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500) \
             INSERT INTO audit_events (id, created_at, actor_kind, action) \
             SELECT 'old-' || i, '2020-01-01T00:00:00.' || printf('%06d', i) || '+00:00', \
             'system', 'test.old' FROM n",
        )
        .await
        .unwrap();
        insert_action_at(&db, "new", Utc::now(), "test.new").await;
        exec(
            &db,
            "CREATE TRIGGER interrupt BEFORE DELETE ON audit_events WHEN OLD.id = 'old-1400' \
             BEGIN SELECT RAISE(ABORT, 'interrupted'); END",
        )
        .await
        .unwrap();

        let err = prune_older_than(&db, 90).await.unwrap_err();
        assert!(format!("{err:#}").contains("interrupted"), "{err:#}");
        assert_eq!(rows_left(&db).await, 501);
        exec(&db, "DROP TRIGGER interrupt").await.unwrap();
        let err = exec(&db, "DELETE FROM audit_events WHERE id = 'new'")
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("append-only"), "{err:#}");

        assert_eq!(prune_older_than(&db, 90).await.unwrap(), 500);
        assert_eq!(rows_left(&db).await, 1);
    }

    #[tokio::test]
    async fn a_page_past_the_end_is_empty_and_keeps_the_total() {
        let db = test_pool().await;
        insert_action_at(&db, "a", Utc::now(), "test.page").await;
        let filter = AuditFilter {
            limit: 50,
            offset: 50,
            ..Default::default()
        };
        let (rows, total) = query(&db, filter).await.unwrap();
        assert_eq!((rows.len(), total), (0, 1));
    }
}

#[cfg(test)]
mod org_tag_tests {
    use super::*;

    #[test]
    fn a_row_takes_its_org_from_the_event_the_target_or_the_metadata() {
        let tag = |event: AuditEvent| build_row(event).unwrap().org_id;
        let in_metadata = || audit_metadata!("org_id" => "o1");
        for (event, org) in [
            (
                AuditEvent::new(action::ORG_LOGO_UPLOADED).target(target_kind::ORG, "o1"),
                Some("o1"),
            ),
            (
                AuditEvent::new(action::ORG_TEAM_CREATED)
                    .target(target_kind::TEAM, "t1")
                    .metadata(in_metadata()),
                Some("o1"),
            ),
            (
                AuditEvent::new(action::ADMIN_CLIENT_UPDATED)
                    .target(target_kind::OAUTH_CLIENT, "c1")
                    .org(Some("o1".into())),
                Some("o1"),
            ),
            (
                AuditEvent::new(action::ADMIN_CLIENT_UPDATED)
                    .target(target_kind::OAUTH_CLIENT, "c1"),
                None,
            ),
            (
                AuditEvent::new(action::SAML_LOGIN_FAILED).metadata(in_metadata()),
                None,
            ),
            (
                AuditEvent::new(action::SAML_LOGIN_SUCCEEDED).target(target_kind::ORG, "o1"),
                None,
            ),
            (
                AuditEvent::new(action::ADMIN_SAML_CONNECTION_CREATED)
                    .target(target_kind::SAML_CONNECTION, "o1")
                    .metadata(in_metadata()),
                None,
            ),
            (
                AuditEvent::new(action::ORG_TEAM_CREATED)
                    .metadata(audit_metadata!("org_id" => serde_json::Value::Null)),
                None,
            ),
        ] {
            let what = format!("{event:?}");
            assert_eq!(tag(event).as_deref(), org, "{what}");
        }
    }
}

#[cfg(test)]
mod fallback_tests {
    use super::*;
    use crate::app::span_tests::Capture;

    #[tokio::test]
    async fn a_row_lost_to_a_closed_pool_is_logged() {
        let db = crate::db::test_pool().await;
        let DbPool::Sqlite(pool) = &db else {
            panic!("a sqlite test pool");
        };
        pool.close();
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let event = AuditEvent::new(action::ADMIN_SESSION_REVOKED)
            .target(target_kind::SESSION, "session-7".to_string());
        assert!(log(&db, event).await.is_err());
        drop(guard);

        let logged = capture.text();
        let line = logged
            .lines()
            .find(|l| l.contains("audit_fallback"))
            .unwrap_or_else(|| panic!("no fallback line: {logged}"));
        assert!(line.contains(action::ADMIN_SESSION_REVOKED), "{line}");
        assert!(line.contains("session-7"), "{line}");
    }
}
