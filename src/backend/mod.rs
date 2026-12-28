//! Domain types the app works with; the Ory implementation converts at its boundary. The OAuth types follow Hydra's admin API shapes.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::Result;
use axum::http::HeaderMap;
use serde_json::{Map, Value};

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::flow_view::Flow;
use crate::oauth::claims_request::GrantedClaims;
use crate::secrets::Secrets;

use identity::{
    BrowserSession, CourierStatus, FlowFetch, FlowHooks, FlowHooksOutcome, FlowInit, FlowKind,
    FlowOutcome, Identity, IdentityState, PasswordRemoved, RecoveryCode, SecondFactorsReset,
    SelfServiceError, Session, SessionOrigin, WhoamiOutcome,
};
use oauth::{
    ConsentRequest, ConsentSession, DeviceAuthorization, DeviceTokenOutcome, GrantPath,
    IdTokenClaims, JwkSummary, LoginAccept, LoginRequest, LogoutAccepted, LogoutRequest,
    OAuthClient, OidcDiscovery, RedirectTo,
};

pub mod identity;
pub mod oauth;

#[cfg(feature = "oauth-ory")]
pub use crate::ory::HydraBackend;
#[cfg(feature = "identity-ory")]
pub use crate::ory::KratosBackend;

#[cfg(feature = "identity-native")]
pub use crate::identity_native::NativeBackend;
#[cfg(feature = "oauth-native")]
pub use crate::oauth_native::NativeOAuth;

#[cfg(feature = "identity-ory")]
pub type IdentityImpl = KratosBackend;
#[cfg(feature = "identity-native")]
pub type IdentityImpl = NativeBackend;
#[cfg(feature = "oauth-ory")]
pub type OAuthImpl = HydraBackend;
#[cfg(feature = "oauth-native")]
pub type OAuthImpl = NativeOAuth;

/// Hydra keeps its own state, so it ignores the pool and the cookie secret.
#[cfg(feature = "oauth-ory")]
pub fn build_oauth(cfg: &AppConfig, _db: &DbPool, _cookie_secret: &Secrets) -> Arc<OAuthImpl> {
    HydraBackend::from_config(cfg)
}

#[cfg(feature = "oauth-native")]
pub fn build_oauth(cfg: &AppConfig, db: &DbPool, cookie_secret: &Secrets) -> Arc<OAuthImpl> {
    NativeOAuth::new(cfg, db, cookie_secret)
}

/// Kratos keeps its own state, so it ignores the pool and the cookie secret.
#[cfg(feature = "identity-ory")]
pub fn build_identity(
    cfg: &AppConfig,
    _db: &DbPool,
    _cookie_secret: &Secrets,
) -> Arc<IdentityImpl> {
    KratosBackend::from_config(cfg)
}

#[cfg(feature = "identity-native")]
pub fn build_identity(cfg: &AppConfig, db: &DbPool, cookie_secret: &Secrets) -> Arc<IdentityImpl> {
    NativeBackend::new(cfg, db, cookie_secret)
}

/// The server's backends, sharing one pool of Argon2 permits so password and client secret
/// hashing together stay within the CPU count.
#[cfg(all(feature = "identity-native", feature = "oauth-native"))]
pub fn build_backends(
    cfg: &AppConfig,
    db: &DbPool,
    cookie_secret: &Secrets,
) -> (Arc<IdentityImpl>, Arc<OAuthImpl>) {
    let permits = crate::argon2_pool::permits();
    (
        NativeBackend::with_permits(cfg, db, cookie_secret, Arc::clone(&permits)),
        NativeOAuth::with_permits(cfg, db, cookie_secret, permits),
    )
}

/// The server's backends; at most one of them hashes with Argon2.
#[cfg(not(all(feature = "identity-native", feature = "oauth-native")))]
pub fn build_backends(
    cfg: &AppConfig,
    db: &DbPool,
    cookie_secret: &Secrets,
) -> (Arc<IdentityImpl>, Arc<OAuthImpl>) {
    (
        build_identity(cfg, db, cookie_secret),
        build_oauth(cfg, db, cookie_secret),
    )
}

/// Identities, sessions and self-service flows.
#[allow(async_fn_in_trait)]
pub trait IdentityBackend: Send + Sync + 'static {
    async fn whoami(&self, cookie: Option<&str>) -> Result<WhoamiOutcome>;
    fn has_session_cookie(&self, headers: &HeaderMap) -> bool;
    fn clear_session_cookie(&self, secure: bool) -> Vec<String>;
    async fn tear_down_session(&self, cookie: &str);
    async fn fetch_logout_url(&self, cookie: &str) -> Result<Option<String>>;

    fn flow_init_url(&self, kind: FlowKind, init: FlowInit<'_>) -> String;
    async fn get_flow(&self, kind: FlowKind, flow_id: &str, cookie: &str) -> Result<FlowFetch>;
    /// Resolve the `?flow=` id: `None` is [`FlowOutcome::Init`], otherwise [`Self::get_flow`] decides.
    async fn resolve_flow(
        &self,
        kind: FlowKind,
        flow_id: Option<&str>,
        cookie: &str,
    ) -> FlowOutcome {
        let Some(flow_id) = flow_id else {
            return FlowOutcome::Init;
        };
        match self.get_flow(kind, flow_id, cookie).await {
            Ok(FlowFetch::Ok(flow)) => FlowOutcome::Ready(flow),
            Ok(FlowFetch::Gone { return_to }) => FlowOutcome::Reinit { return_to },
            Ok(FlowFetch::PrivilegedRequired(reason)) => FlowOutcome::Privileged(reason),
            Err(e) => FlowOutcome::Error(e),
        }
    }
    /// Whether self-registration is open. Kratos builds answer `true`: Forseti can't read
    /// Kratos's `selfservice.flows.registration.enabled`.
    fn registration_enabled(&self) -> bool {
        true
    }
    async fn verify_known_email(&self, flow: &Flow, email: &str, cookie: &str) -> Result<()>;
    async fn get_self_service_error(&self, error_id: &str) -> Result<Option<SelfServiceError>>;
    async fn probe_oidc_provider_ids(&self) -> Result<Vec<String>>;

    async fn list_my_sessions(&self, cookie: Option<&str>) -> Result<Vec<Session>>;
    async fn revoke_session(&self, id: &str, cookie: Option<&str>) -> Result<()>;
    async fn revoke_other_sessions(&self, cookie: Option<&str>) -> Result<u64>;
    async fn list_identity_sessions(&self, identity_id: &str) -> Result<Vec<Session>>;
    async fn list_identity_sessions_all(&self, identity_id: &str) -> Result<Vec<Session>>;
    async fn active_session_ids(&self, identity_id: &str) -> Result<HashSet<String>>;
    async fn is_session_active(&self, identity_id: &str, kratos_session_id: &str) -> Result<bool>;
    async fn admin_get_session(&self, id: &str) -> Result<Session>;
    /// One page and the token of the next, `None` on the last page.
    async fn admin_list_all_sessions(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        active: Option<bool>,
    ) -> Result<(Vec<Session>, Option<String>)>;
    async fn admin_revoke_session(&self, id: &str) -> Result<()>;
    /// Revoke every session of the identity; none left counts as done.
    async fn admin_revoke_identity_sessions(&self, id: &str) -> Result<()>;

    async fn admin_get_identity(&self, id: &str) -> Result<Identity>;
    async fn admin_get_identity_optional(&self, id: &str) -> Result<Option<Identity>>;
    async fn admin_get_identity_full(&self, id: &str) -> Result<Identity>;
    async fn admin_get_identity_full_optional(&self, id: &str) -> Result<Option<Identity>>;
    async fn list_identities(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        credentials_identifier: Option<&str>,
    ) -> Result<Vec<Identity>>;
    async fn admin_list_identities_by_ids(&self, ids: Vec<String>) -> Result<Vec<Identity>>;
    async fn admin_find_identity_by_email(&self, email: &str) -> Result<Option<(Identity, bool)>>;
    async fn admin_create_identity_verified(
        &self,
        schema_id: &str,
        email: &str,
        first: &str,
        last: &str,
    ) -> Result<Option<Identity>>;
    async fn admin_set_identity_language(&self, id: &str, lang: &str) -> Result<Identity>;
    async fn admin_update_identity_state(&self, id: &str, state: IdentityState)
    -> Result<Identity>;
    async fn admin_set_metadata_admin_key(&self, id: &str, key: &str, value: &str) -> Result<()>;
    async fn admin_remove_metadata_admin_key(&self, id: &str, key: &str) -> Result<bool>;
    async fn admin_delete_identity(&self, id: &str) -> Result<()>;
    /// Delete the identity's TOTP, lookup codes and security keys; passkeys stay.
    async fn admin_reset_second_factors(&self, id: &str) -> Result<SecondFactorsReset>;
    /// Delete the identity's password and end its sessions; `None` when it has none.
    async fn admin_remove_password(&self, id: &str) -> Result<Option<PasswordRemoved>>;
    async fn admin_create_recovery_code(&self, identity_id: &str) -> Result<RecoveryCode>;
    /// Hand the browser a session for an identity the server has already authenticated.
    /// `return_to` must already be validated by the caller.
    async fn establish_browser_session(
        &self,
        identity_id: &str,
        return_to: &str,
        origin: SessionOrigin<'_>,
    ) -> Result<BrowserSession>;
    async fn list_identity_schemas(&self) -> Result<Vec<String>>;
    /// Whether an organization's identity provider is all that vouches for the session. Kratos keeps
    /// a SAML sign-in as a recovery link's session, so there the answer is always `false`.
    async fn vouched_by_saml_only(&self, _session_id: &str) -> Result<bool> {
        Ok(false)
    }
    /// Run the flow hooks of a sign-in Forseti completes itself (SAML); without hooks all pass.
    async fn run_flow_hooks(&self, _hooks: FlowHooks<'_>) -> Result<FlowHooksOutcome> {
        Ok(FlowHooksOutcome::Passed)
    }

    async fn courier_backlog(&self, status: CourierStatus, page_size: i64) -> Result<u64>;
    async fn health_alive(&self) -> Result<()>;
    async fn health_ready(&self) -> Result<()>;
    async fn version(&self) -> Result<String>;
}

/// OAuth2/OIDC authorization server: login, consent and logout challenges, clients and grants.
#[allow(async_fn_in_trait)]
pub trait OAuthBackend: Send + Sync + 'static {
    async fn get_login_request(&self, challenge: &str) -> Result<LoginRequest>;
    async fn accept_login_request(
        &self,
        challenge: &str,
        accept: LoginAccept,
    ) -> Result<RedirectTo>;
    async fn reject_login_request(
        &self,
        challenge: &str,
        error: &str,
        error_description: &str,
    ) -> Result<RedirectTo>;
    async fn get_consent_request(&self, challenge: &str) -> Result<ConsentRequest>;
    #[allow(clippy::too_many_arguments)]
    async fn accept_consent_request(
        &self,
        challenge: &str,
        grant_scope: Vec<String>,
        grant_audience: Vec<String>,
        path: GrantPath,
        id_token_session: Value,
        access_token_session: Map<String, Value>,
        claims: GrantedClaims,
    ) -> Result<RedirectTo>;
    async fn reject_consent_request(
        &self,
        challenge: &str,
        error: &str,
        error_description: &str,
    ) -> Result<RedirectTo>;
    async fn get_logout_request(&self, challenge: &str) -> Result<LogoutRequest>;
    async fn accept_logout_request(&self, challenge: &str) -> Result<LogoutAccepted>;
    /// Resolves the request without ending any session or notifying any client.
    async fn reject_logout_request(&self, challenge: &str) -> Result<()>;

    async fn device_authorization(
        &self,
        client_id: &str,
        client_secret: &str,
        scope: &str,
    ) -> Result<DeviceAuthorization>;
    async fn poll_device_token(
        &self,
        client_id: &str,
        client_secret: &str,
        device_code: &str,
    ) -> Result<DeviceTokenOutcome>;
    async fn verify_id_token(
        &self,
        id_token: &str,
        issuer: &str,
        client_id: &str,
        iat_window_secs: u64,
    ) -> Result<IdTokenClaims>;

    /// One page of clients and the token of the next page, `None` on the last.
    async fn list_clients_page(
        &self,
        page_size: i64,
        page_token: Option<&str>,
        client_name: Option<&str>,
    ) -> Result<(Vec<OAuthClient>, Option<String>)>;
    async fn get_client(&self, id: &str) -> Result<OAuthClient>;
    async fn get_client_opt(&self, id: &str) -> Result<Option<OAuthClient>>;
    async fn create_client(&self, client: OAuthClient) -> Result<OAuthClient>;
    async fn update_client(&self, id: &str, client: OAuthClient) -> Result<OAuthClient>;
    async fn delete_client(&self, id: &str) -> Result<()>;
    async fn add_client_audiences(
        &self,
        client_id: &str,
        on_record: &[String],
        granted: &[String],
    ) -> Result<()>;
    async fn rotate_client_secret(&self, id: &str) -> Result<OAuthClient>;

    async fn list_consent_sessions_by_subject(&self, subject: &str) -> Result<Vec<ConsentSession>>;
    async fn revoke_consent_sessions_for_subject(&self, subject: &str) -> Result<()>;
    async fn revoke_consent_sessions_by_request_id(&self, consent_request_id: &str) -> Result<()>;
    async fn list_consent_sessions_by_login_session(
        &self,
        subject: &str,
        sid: &str,
    ) -> Result<Vec<ConsentSession>>;
    async fn revoke_consent_sessions_for_client(
        &self,
        subject: &str,
        client_id: &str,
    ) -> Result<()>;
    /// End every grant to a client; `false` when the server can only do so per subject.
    async fn revoke_consent_sessions_of_client(&self, client_id: &str) -> Result<bool>;
    async fn revoke_login_sessions_for_subject(&self, subject: &str) -> Result<()>;
    async fn revoke_login_session_by_sid(&self, sid: &str) -> Result<()>;

    async fn health_alive(&self) -> Result<()>;
    async fn health_ready(&self) -> Result<()>;
    async fn version(&self) -> Result<String>;
    async fn signing_keys(&self) -> Result<Vec<JwkSummary>>;
    async fn fetch_discovery(&self) -> Result<(OidcDiscovery, Value)>;

    /// The issuer RPs see in tokens and discovery.
    fn issuer(&self) -> &str;
    /// Origins a browser form submission may pass through on its way to the authorization server.
    fn form_action_origins(&self) -> Vec<String>;
}

// Handlers, `tokio::spawn` and `JoinSet` need the futures `Send`; this fails to compile if one is not.
const _: fn(&IdentityImpl, &OAuthImpl) = |identity, oauth| {
    fn require_send<T: Send>(_: T) {}
    require_send(identity.whoami(None));
    require_send(identity.resolve_flow(FlowKind::Login, None, ""));
    require_send(OAuthBackend::get_login_request(oauth, ""));
    require_send(OAuthBackend::fetch_discovery(oauth));
};

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registration_is_open_by_default() {
        let db = crate::db::test_pool().await;
        let identity = build_identity(
            &AppConfig::test_fixture(),
            &db,
            &Secrets::single(&[0x42; 32]),
        );
        assert!(identity.registration_enabled());
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn identity_and_oauth_share_the_boot_semaphore() {
        let cfg = AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let secret = Secrets::single(&[0x42; 32]);
        let (identity, oauth) = build_backends(&cfg, &db, &secret);
        assert!(Arc::ptr_eq(identity.hash_permits(), oauth.hash_permits()));
        let (other, _) = build_backends(&cfg, &db, &secret);
        assert!(!Arc::ptr_eq(identity.hash_permits(), other.hash_permits()));
        let (identity, oauth) = (
            build_identity(&cfg, &db, &secret),
            build_oauth(&cfg, &db, &secret),
        );
        assert!(!Arc::ptr_eq(identity.hash_permits(), oauth.hash_permits()));
    }
}
