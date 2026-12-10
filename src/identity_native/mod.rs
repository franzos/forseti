//! Native identity backend: identities, credentials, sessions and self-service flows in Forseti's own database.

use std::sync::Arc;

use tokio::sync::{Notify, Semaphore};

use crate::config::{AppConfig, IdentityConfig};
use crate::db::DbPool;
use crate::rate_limit::KeyedQuota;
use crate::seal;
use crate::seal::random_bytes;
use crate::secrets::Secrets;
use crate::signed_cookie::derive_subkey;
use crate::webhook::WorkerHandle;

mod backend;
mod codes;
mod errors;
mod failures;
mod flows;
mod lookup;
pub(crate) mod mail;
pub(crate) mod maintenance;
pub(crate) mod password;
pub(crate) mod routes;
pub(crate) mod seed;
mod session;
mod store;
#[cfg(test)]
mod test_authenticator;
#[cfg(test)]
mod test_support;
mod totp;
mod ui;
pub(crate) mod upstream;
mod webauthn;

pub(crate) use store::keys::SecondFactorsReset;

pub struct NativeBackend {
    db: DbPool,
    settings: IdentityConfig,
    /// `[self].url` without a trailing slash.
    self_url: String,
    /// `[self].url` is https: session cookies are `Secure` and `__Host-` prefixed.
    https: bool,
    /// `[brand].name`, or Forseti: the issuer in authenticator apps and the site in notice mail.
    site_name: String,
    /// `[brand].support_email`, if set: the contact in the address-change notice.
    support_email: Option<String>,
    keys: Keys,
    /// Operator cookie secrets; [`crate::signed_cookie::SignedCookie`] derives per-cookie keys from them.
    cookie_secret: Secrets,
    limiters: Limiters,
    hash_permits: Arc<Semaphore>,
    breach_check: Option<password::BreachCheck>,
    /// Heartbeat of the mail worker, read by `/readyz`.
    mail_worker: WorkerHandle,
    /// Wakes the mail worker as soon as a row is queued.
    mail_wake: Arc<Notify>,
    upstream: upstream::Upstream,
    /// `[admin].allowed_emails`; a provider sign-up never creates an identity for one.
    admin: crate::config::AdminConfig,
    /// `None` when `[self].url` is not a secure context; no WebAuthn is offered then.
    webauthn: Option<webauthn_rs::Webauthn>,
}

/// Keys each in-process attempt counter tracks at most; see [`KeyedQuota::bounded`] for a full map.
const LIMITER_MAX_KEYS: usize = 10_000;

/// Per-identity cap on second-factor attempts, and separately on passkey attempts, in [`ATTEMPT_WINDOW`].
const SECOND_FACTOR_ATTEMPTS: usize = 10;

/// Per-identity cap on email, password and WebAuthn key change attempts in [`ATTEMPT_WINDOW`].
const SETTINGS_CHANGES: usize = 10;

const ATTEMPT_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Codes mailed to one address per [`RECIPIENT_WINDOW`], verification and recovery together.
const RECIPIENT_MAILS: usize = 5;

const RECIPIENT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// Code guesses against one address per [`CODE_GUESS_WINDOW`], across every code mailed to it.
const CODE_GUESSES: usize = 15;

const CODE_GUESS_WINDOW: std::time::Duration = std::time::Duration::from_secs(60 * 60);

/// In-process attempt counters; the per-IP limits are `tower_governor` layers in [`routes`].
struct Limiters {
    /// Password attempts, keyed by [`store::address_key`] of the identifier.
    password: KeyedQuota,
    /// TOTP and lookup-code attempts, keyed by identity id.
    second_factor: KeyedQuota,
    /// Email, password and WebAuthn key changes in settings, keyed by identity id.
    settings_changes: KeyedQuota,
    /// Code mail requests, keyed by [`store::address_key`] of the address typed.
    recipient: KeyedQuota,
    /// Guesses on any code, keyed by [`store::address_key`] of the code's address.
    code_guesses: KeyedQuota,
}

impl Limiters {
    fn new(settings: &IdentityConfig) -> Self {
        let quota = |limit: usize| KeyedQuota::bounded(ATTEMPT_WINDOW, limit, LIMITER_MAX_KEYS);
        Self {
            password: quota(settings.login_identifier_rate_per_15m as usize),
            second_factor: quota(SECOND_FACTOR_ATTEMPTS),
            settings_changes: quota(SETTINGS_CHANGES),
            recipient: KeyedQuota::bounded(RECIPIENT_WINDOW, RECIPIENT_MAILS, LIMITER_MAX_KEYS),
            code_guesses: KeyedQuota::bounded(CODE_GUESS_WINDOW, CODE_GUESSES, LIMITER_MAX_KEYS),
        }
    }
}

/// Subkeys of the operator cookie secret, one per purpose.
#[derive(Debug)]
struct Keys {
    seal: seal::SealKey,
    code_mac: codes::MacKey,
    lookup_mac: codes::MacKey,
    logout: codes::MacKey,
    upstream_pkce: upstream::PkceKey,
}

const SEAL_LABEL: &[u8] = b"forseti::identity::seal::v1";

/// Reseal every TOTP credential secret under the first entry of `secrets`.
pub(crate) async fn reseal_totp(db: &DbPool, secrets: &Secrets) -> anyhow::Result<seal::Tally> {
    store::reseal_totp(db, &seal::SealKey::from_secrets(secrets, SEAL_LABEL)).await
}

/// Reseal every queued mail payload under the first entry of `secrets`.
pub(crate) async fn reseal_mail(db: &DbPool, secrets: &Secrets) -> anyhow::Result<seal::Tally> {
    mail::reseal_queued(db, &seal::SealKey::from_secrets(secrets, SEAL_LABEL)).await
}

impl Keys {
    fn derive(secrets: &Secrets) -> Self {
        Self {
            seal: seal::SealKey::from_secrets(secrets, SEAL_LABEL),
            code_mac: codes::MacKey::from_secrets(secrets, b"forseti::identity::code-mac::v1"),
            lookup_mac: codes::MacKey::from_secrets(secrets, b"forseti::identity::lookup-mac::v1"),
            logout: codes::MacKey::from_secrets(secrets, b"forseti::identity::logout::v1"),
            // Derived per request, never verified against a stored value: the first entry only.
            upstream_pkce: upstream::PkceKey(derive_subkey(
                secrets.first(),
                b"forseti::identity::upstream-pkce::v1",
            )),
        }
    }
}

impl NativeBackend {
    /// A backend with Argon2 permits of its own.
    pub fn new(cfg: &AppConfig, db: &DbPool, cookie_secret: &Secrets) -> Arc<Self> {
        Self::with_permits(cfg, db, cookie_secret, crate::argon2_pool::permits())
    }

    /// `hash_permits` bounds Argon2 runs; the server shares one with the OAuth backend.
    pub fn with_permits(
        cfg: &AppConfig,
        db: &DbPool,
        cookie_secret: &Secrets,
        hash_permits: Arc<Semaphore>,
    ) -> Arc<Self> {
        Arc::new(Self::build(cfg, db, cookie_secret, hash_permits))
    }

    fn build(
        cfg: &AppConfig,
        db: &DbPool,
        cookie_secret: &Secrets,
        hash_permits: Arc<Semaphore>,
    ) -> Self {
        let brand = cfg.brand.name.trim();
        let site_name = if brand.is_empty() { "Forseti" } else { brand };
        Self {
            db: db.clone(),
            settings: cfg.identity.clone(),
            self_url: cfg.self_.url.trim_end_matches('/').to_string(),
            https: cfg.self_.is_https(),
            site_name: site_name.to_string(),
            support_email: cfg
                .brand
                .support_email
                .as_deref()
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(str::to_string),
            keys: Keys::derive(cookie_secret),
            cookie_secret: cookie_secret.clone(),
            limiters: Limiters::new(&cfg.identity),
            hash_permits,
            breach_check: cfg
                .identity
                .password_breach_check
                .then(password::BreachCheck::new),
            mail_worker: WorkerHandle::new(),
            mail_wake: Arc::new(Notify::new()),
            // Both entry points run `app::check_native_identity` first, which builds the same value.
            upstream: upstream::Upstream::from_config(
                &cfg.identity.oidc_providers,
                &cfg.self_.url,
                cfg.oauth.cimd.allow_private_targets,
            )
            .expect("[identity].oidc_providers is checked before the backend is built"),
            admin: cfg.admin.clone(),
            webauthn: webauthn::relying_party(&cfg.self_.url, site_name),
        }
    }

    /// Heartbeat of the mail worker.
    pub(crate) fn mail_worker(&self) -> &WorkerHandle {
        &self.mail_worker
    }

    #[cfg(all(test, feature = "oauth-native"))]
    pub(crate) fn hash_permits(&self) -> &Arc<Semaphore> {
        &self.hash_permits
    }

    #[cfg(test)]
    pub(crate) fn for_test(db: &DbPool) -> Arc<Self> {
        Self::new(
            &AppConfig::test_fixture(),
            db,
            &Secrets::single(&[0x42; 32]),
        )
    }

    /// [`NativeBackend::new`] with the GitHub provider's endpoints at `github`.
    #[cfg(test)]
    pub(crate) fn with_github(
        cfg: &AppConfig,
        db: &DbPool,
        cookie_secret: &[u8],
        github: upstream::GithubUrls,
    ) -> Arc<Self> {
        let mut built = Self::build(
            cfg,
            db,
            &Secrets::single(cookie_secret),
            crate::argon2_pool::permits(),
        );
        built.upstream = built.upstream.with_github_urls(github);
        Arc::new(built)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_use_their_labels_and_stay_out_of_debug() {
        let secret = [0x42; 32];
        let keys = Keys::derive(&Secrets::single(&secret));
        let sealed = keys.seal.seal("p", "b", b"x");
        let by_label = seal::SealKey::new(&derive_subkey(&secret, b"forseti::identity::seal::v1"));
        assert_eq!(by_label.open("p", "b", &sealed).as_deref(), Some(&b"x"[..]));
        let code = codes::MacKey::new(derive_subkey(&secret, b"forseti::identity::code-mac::v1"));
        let lookup =
            codes::MacKey::new(derive_subkey(&secret, b"forseti::identity::lookup-mac::v1"));
        assert_eq!(keys.code_mac.hex(&["a"]), code.hex(&["a"]));
        assert_eq!(keys.lookup_mac.hex(&["a"]), lookup.hex(&["a"]));
        let logout = codes::MacKey::new(derive_subkey(&secret, b"forseti::identity::logout::v1"));
        assert_eq!(keys.logout.hex(&["a"]), logout.hex(&["a"]));
        assert_ne!(keys.code_mac.hex(&["a"]), keys.lookup_mac.hex(&["a"]));
        assert_ne!(keys.code_mac.hex(&["a"]), keys.logout.hex(&["a"]));
        assert_eq!(
            keys.upstream_pkce.0,
            derive_subkey(&secret, b"forseti::identity::upstream-pkce::v1")
        );

        assert_eq!(
            format!("{keys:?}"),
            "Keys { seal: SealKey(..), code_mac: MacKey(..), lookup_mac: MacKey(..), logout: MacKey(..), upstream_pkce: PkceKey(..) }"
        );
    }
}
