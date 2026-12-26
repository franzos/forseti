//! Native identity backend: identities, credentials, sessions and self-service flows in Forseti's own database.

use std::sync::Arc;

use axum::http::{HeaderMap, Method, Uri};
use tokio::sync::{Notify, Semaphore};

use crate::config::{AppConfig, BrandConfig, IdentityConfig};
use crate::db::DbPool;
use crate::locale::LanguageIdentifier;
use crate::rate_limit::{KeyedQuota, MAX_KEYS};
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
pub(crate) mod hooks;
mod lookup;
pub(crate) mod mail;
pub(crate) mod mail_templates;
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
#[cfg(test)]
pub(crate) use test_support::{aal1_session, identity_with_totp};
mod totp;
mod ui;
pub(crate) mod upstream;
mod webauthn;

pub struct NativeBackend {
    db: DbPool,
    settings: IdentityConfig,
    /// `[self].url` without a trailing slash.
    self_url: String,
    /// `[self].url` is https: session cookies are `Secure` and `__Host-` prefixed.
    https: bool,
    /// `[brand].name`, or Forseti: the issuer in authenticator apps.
    site_name: String,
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
    mail_templates: Arc<mail_templates::MailTemplates>,
    hooks: Arc<hooks::Hooks>,
}

/// The request behind a flow step: the locale of mail it queues for an identity without a
/// `preferred_language`, and the method, URL and headers a flow hook receives.
#[derive(Debug)]
pub(crate) struct RequestMeta {
    pub(crate) locale: LanguageIdentifier,
    pub(crate) method: String,
    /// `[self].url` with the request's path and query.
    pub(crate) url: String,
    /// Lowercase names in request order, only those on `[identity].hook_header_allowlist`.
    pub(crate) headers: Vec<(String, String)>,
    /// When the request's `before` hooks must be done.
    pub(crate) hooks_until: tokio::time::Instant,
}

impl RequestMeta {
    pub(crate) fn new(
        cfg: &AppConfig,
        locale: LanguageIdentifier,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Self {
        Self::of(
            &cfg.self_.url,
            &cfg.identity.hook_header_allowlist,
            locale,
            method,
            uri,
            headers,
        )
    }

    fn of(
        self_url: &str,
        allowed: &[String],
        locale: LanguageIdentifier,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Self {
        let headers = headers
            .iter()
            .filter(|(name, _)| {
                allowed
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(name.as_str()))
            })
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
            .collect();
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        Self {
            locale,
            method: method.to_string(),
            url: format!("{}{path}", self_url.trim_end_matches('/')),
            headers,
            hooks_until: Self::hook_deadline(),
        }
    }

    fn hook_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + flows::BLOCKING_BUDGET
    }

    /// An English `GET` without headers.
    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self::with_locale("en")
    }

    #[cfg(test)]
    pub(crate) fn with_locale(tag: &str) -> Self {
        Self {
            locale: tag.parse().expect("test locale parses"),
            method: "GET".to_string(),
            url: "http://localhost:3000/".to_string(),
            headers: Vec::new(),
            hooks_until: Self::hook_deadline(),
        }
    }
}

/// `[brand].name`, or Forseti when it is blank.
fn site_name(brand: &BrandConfig) -> &str {
    let name = brand.name.trim();
    if name.is_empty() { "Forseti" } else { name }
}

/// `[brand].support_email`, when it is set and not blank.
fn support_email(brand: &BrandConfig) -> Option<&str> {
    brand
        .support_email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
}

/// Per-identity cap on second-factor attempts, and separately on passkey attempts, in [`ATTEMPT_WINDOW`].
const SECOND_FACTOR_ATTEMPTS: usize = 10;

/// Per-identity cap on email, password and WebAuthn key change attempts in [`ATTEMPT_WINDOW`].
const SETTINGS_CHANGES: usize = 10;

const ATTEMPT_WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Codes mailed to one address per [`RECIPIENT_WINDOW`], verification, recovery and sign-in together.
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
        let quota = |limit: usize| KeyedQuota::bounded(ATTEMPT_WINDOW, limit, MAX_KEYS);
        Self {
            password: quota(settings.login_identifier_rate_per_15m as usize),
            second_factor: quota(SECOND_FACTOR_ATTEMPTS),
            settings_changes: quota(SETTINGS_CHANGES),
            recipient: KeyedQuota::bounded(RECIPIENT_WINDOW, RECIPIENT_MAILS, MAX_KEYS),
            code_guesses: KeyedQuota::bounded(CODE_GUESS_WINDOW, CODE_GUESSES, MAX_KEYS),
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
        let site_name = site_name(&cfg.brand);
        Self {
            db: db.clone(),
            settings: cfg.identity.clone(),
            self_url: cfg.self_.url.trim_end_matches('/').to_string(),
            https: cfg.self_.is_https(),
            site_name: site_name.to_string(),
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
            mail_templates: Arc::new(
                mail_templates::MailTemplates::load(&cfg.identity, &cfg.brand)
                    .expect("mail templates are checked before the backend is built"),
            ),
            hooks: Arc::new(
                hooks::Hooks::load(&cfg.identity)
                    .expect("[[identity.hooks]] is checked before the backend is built"),
            ),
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
    fn request_meta_keeps_only_allowlisted_headers() {
        let mut cfg = AppConfig::test_fixture();
        assert_eq!(cfg.identity.hook_header_allowlist.len(), 17);
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("user-agent", "UA/1"),
            ("cookie", "forseti_session=s"),
            ("authorization", "Bearer t"),
            ("accept-language", "de"),
            ("accept-language", "fr;q=0.5"),
            ("x-custom", "1"),
        ] {
            headers.append(name, value.parse().unwrap());
        }
        let uri: Uri = "/self-service/login?flow=f".parse().unwrap();
        let de: LanguageIdentifier = "de".parse().unwrap();
        let req = RequestMeta::new(&cfg, de.clone(), &Method::POST, &uri, &headers);
        assert_eq!(req.locale, de);
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "http://localhost:3000/self-service/login?flow=f");
        let mut kept = req.headers;
        kept.sort();
        assert_eq!(
            kept,
            [
                ("accept-language".to_string(), "de".to_string()),
                ("accept-language".to_string(), "fr;q=0.5".to_string()),
                ("user-agent".to_string(), "UA/1".to_string()),
            ]
        );

        cfg.identity.hook_header_allowlist = vec!["X-Custom".into()];
        let req = RequestMeta::new(&cfg, de, &Method::GET, &uri, &headers);
        assert_eq!(req.headers, [("x-custom".to_string(), "1".to_string())]);
    }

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
