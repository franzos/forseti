//! Native OAuth2/OIDC authorization server: client registrations, signing keys, discovery, the
//! JWKS, the authorization endpoint with its login and consent challenges, OP login sessions,
//! consent grants, the token endpoint, revocation, introspection, userinfo and the device
//! authorization grant, the JWT bearer grant, RP-initiated logout and back-channel logout.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use arc_swap::ArcSwapOption;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::seal::{SealKey, Tally};
use crate::secrets::Secrets;

mod assertion;
mod authorize;
mod backend;
mod challenge;
mod claims;
pub(crate) mod clients;
mod device;
mod discovery;
mod grantless;
mod grants;
mod jwt;
mod keys;
pub(crate) mod lifetimes;
mod logout;
pub(crate) mod maintenance;
mod response;
mod revocation;
pub(crate) mod routes;
mod sessions;
#[cfg(test)]
pub(crate) mod test_support;
mod token_endpoint;
mod tokens;
pub(crate) mod trusted_issuers;
mod userinfo;

pub(crate) use device::normalize_user_code;
pub(crate) use keys::Alg;

/// HKDF label of the key that seals private signing keys at rest.
const SEAL_LABEL: &[u8] = b"forseti::oauth::seal::v1";

/// Lifetime of an authorization code.
pub(crate) const CODE_TTL_SECS: i64 = 600;
/// Time an authorization request has from authorize to the code.
pub(crate) const FLOW_TTL_SECS: i64 = 30 * 60;
/// Longest remembered login; `remember_for = 0` asks for it.
pub(crate) const REMEMBER_CAP_SECS: i64 = 30 * 24 * 60 * 60;
/// Shortest gap between two key reloads; bounds what unknown `kid`s and JWKS requests can cost.
/// The JWKS rechecks the stored `kid`s at most this often.
const KEY_RELOAD_INTERVAL: Duration = Duration::from_secs(2);
/// How long verifiers may cache the JWKS.
pub(crate) const JWKS_MAX_AGE_SECS: u64 = 300;
/// How long shutdown and the session-ending CLI verbs wait for back-channel logout deliveries:
/// one delivery's timeout plus slack.
pub(crate) const DELIVERY_DRAIN: Duration = Duration::from_secs(5);

/// Reseal every stored private signing key under the first entry of `secrets`.
pub(crate) async fn reseal_keys(db: &DbPool, secrets: &Secrets) -> anyhow::Result<Tally> {
    keys::reseal(db, &SealKey::from_secrets(secrets, SEAL_LABEL)).await
}

/// The JWKS as served, and when the stored `kid`s were last compared with `keys`.
pub(crate) struct JwksDoc {
    pub(crate) keys: Arc<keys::KeySet>,
    pub(crate) body: Arc<str>,
    checked: Instant,
}

pub struct NativeOAuth {
    db: DbPool,
    /// Operator cookie secrets; signing and sealing keys derive from them.
    cookie_secret: Secrets,
    /// `[self].url` without a trailing slash.
    issuer: String,
    lifetimes: lifetimes::Lifetimes,
    seal: Arc<SealKey>,
    keys: Arc<ArcSwapOption<keys::KeySet>>,
    /// When the last reload finished; held for the whole reload.
    last_reload: Arc<Mutex<Option<Instant>>>,
    #[cfg(test)]
    key_loads: Arc<std::sync::atomic::AtomicUsize>,
    jwks: ArcSwapOption<JwksDoc>,
    /// Held while the JWKS is rechecked, so concurrent requests list the stored keys once.
    jwks_refresh: Mutex<()>,
    #[cfg(test)]
    kid_listings: std::sync::atomic::AtomicUsize,
    /// Bounds concurrent Argon2 runs on operator-supplied client secrets.
    hash_permits: Arc<Semaphore>,
    /// `[oauth.cimd].allow_private_targets`, which back-channel logout delivery, `jwks_uri`
    /// fetches and client registration share.
    allow_private_targets: bool,
    /// Key sets fetched from client `jwks_uri`s.
    assertion_keys: assertion::KeyCache,
    /// `request_uri` fetch attempts per client id.
    request_uri_fetches: authorize::RequestUriLimit,
    /// Back-channel logout deliveries in flight; finished ones are reaped on the next spawn.
    deliveries: std::sync::Mutex<JoinSet<()>>,
}

impl NativeOAuth {
    /// A backend with Argon2 permits of its own.
    pub fn new(cfg: &AppConfig, db: &DbPool, cookie_secret: &Secrets) -> Arc<Self> {
        Self::with_permits(cfg, db, cookie_secret, crate::argon2_pool::permits())
    }

    /// `hash_permits` bounds Argon2 runs; the server shares one with the identity backend.
    pub fn with_permits(
        cfg: &AppConfig,
        db: &DbPool,
        cookie_secret: &Secrets,
        hash_permits: Arc<Semaphore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db: db.clone(),
            cookie_secret: cookie_secret.clone(),
            issuer: cfg.self_.url.trim_end_matches('/').to_string(),
            lifetimes: lifetimes::Lifetimes::from_config(&cfg.oauth),
            seal: Arc::new(SealKey::from_secrets(cookie_secret, SEAL_LABEL)),
            keys: Arc::new(ArcSwapOption::empty()),
            last_reload: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            key_loads: Arc::default(),
            jwks: ArcSwapOption::empty(),
            jwks_refresh: Mutex::new(()),
            #[cfg(test)]
            kid_listings: std::sync::atomic::AtomicUsize::new(0),
            hash_permits,
            allow_private_targets: cfg.oauth.cimd.allow_private_targets,
            assertion_keys: assertion::KeyCache::new(),
            request_uri_fetches: authorize::RequestUriLimit::new(),
            deliveries: std::sync::Mutex::new(JoinSet::new()),
        })
    }

    #[cfg(all(test, feature = "identity-native"))]
    pub(crate) fn hash_permits(&self) -> &Arc<Semaphore> {
        &self.hash_permits
    }

    /// Loads the signing keys, generating one for each algorithm without an active key. Fails when
    /// a stored key does not open under the cookie secret.
    pub async fn init(&self) -> anyhow::Result<()> {
        let keys = keys::load_or_bootstrap(&self.db, &self.seal).await?;
        self.keys.store(Some(Arc::new(keys)));
        Ok(())
    }

    /// The keys as last loaded.
    pub(crate) fn keys(&self) -> anyhow::Result<Arc<keys::KeySet>> {
        self.keys
            .load_full()
            .context("OAuth signing keys are not loaded")
    }

    /// Replaces the loaded keys with the stored ones, at most once per [`KEY_RELOAD_INTERVAL`]
    /// after the previous reload finished; a call inside the interval returns at once. On error
    /// the loaded keys stay.
    pub(crate) async fn reload_keys(&self) -> anyhow::Result<()> {
        let (db, seal, store) = (self.db.clone(), self.seal.clone(), self.keys.clone());
        let last_reload = self.last_reload.clone();
        #[cfg(test)]
        let key_loads = self.key_loads.clone();
        // Spawned so a caller that goes away cannot abort a reload that already holds the lock.
        tokio::spawn(async move {
            let mut last = last_reload.lock_owned().await;
            if last.is_some_and(|t| t.elapsed() < KEY_RELOAD_INTERVAL) {
                return Ok(());
            }
            #[cfg(test)]
            key_loads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let loaded = keys::load(&db, &seal).await;
            *last = Some(Instant::now());
            store.store(Some(Arc::new(loaded?)));
            Ok(())
        })
        .await
        .context("OAuth signing key reload task")?
    }

    /// [`jwt::verify`] against the loaded keys; a token whose `kid` they lack triggers one
    /// [`Self::reload_keys`] and one retry.
    pub(crate) async fn verify_jwt(
        &self,
        token: &str,
        typ: jwt::Typ,
        audience: Option<&str>,
    ) -> anyhow::Result<Value> {
        self.verify_reloading(token, |keys| {
            jwt::verify(keys, &self.issuer, token, typ, audience)
        })
        .await
    }

    /// [`jwt::verify_hint`]: an ID token this server issued, its `exp` unchecked, with the same
    /// reload as [`Self::verify_jwt`].
    pub(crate) async fn verify_hint(&self, token: &str) -> anyhow::Result<Value> {
        self.verify_reloading(token, |keys| jwt::verify_hint(keys, &self.issuer, token))
            .await
    }

    /// The non-empty `sub` of a hint that passes [`Self::verify_hint`].
    pub(crate) async fn hint_subject(&self, token: &str) -> Option<String> {
        let claims = self.verify_hint(token).await.ok()?;
        claims["sub"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    async fn verify_reloading(
        &self,
        token: &str,
        check: impl Fn(&keys::KeySet) -> anyhow::Result<Value>,
    ) -> anyhow::Result<Value> {
        let keys = self.keys()?;
        let first = check(&keys);
        if first.is_ok() || !jwt::has_unknown_kid(&keys, token) {
            return first;
        }
        if let Err(e) = self.reload_keys().await {
            tracing::warn!(error = %e, "oauth signing keys reload failed; keeping the loaded keys");
            return first;
        }
        check(&*self.keys()?)
    }

    /// Waits up to `within` for the back-channel logout deliveries in flight; the ones still
    /// running then are aborted. `false` when any was.
    pub(crate) async fn drain_deliveries(&self, within: Duration) -> bool {
        let mut set = std::mem::take(
            &mut *self
                .deliveries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let finished =
            tokio::time::timeout(within, async { while set.join_next().await.is_some() {} })
                .await
                .is_ok();
        if !finished {
            tracing::warn!(
                pending = set.len(),
                "oauth back-channel logout deliveries still running at the drain deadline"
            );
        }
        finished
    }

    /// The JWKS, rechecked against the stored `kid`s at most once per [`KEY_RELOAD_INTERVAL`]
    /// and reloaded when they differ. A failed listing or reload is logged and the loaded keys are
    /// served until the next recheck.
    pub(crate) async fn published_jwks(&self) -> anyhow::Result<Arc<JwksDoc>> {
        if let Some(doc) = self.fresh_jwks() {
            return Ok(doc);
        }
        let _refresh = self.jwks_refresh.lock().await;
        if let Some(doc) = self.fresh_jwks() {
            return Ok(doc);
        }
        #[cfg(test)]
        self.kid_listings
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match keys::stored_kids(&self.db).await {
            Ok(mut stored) => {
                stored.sort_unstable();
                if stored != self.keys()?.kids()
                    && let Err(e) = self.reload_keys().await
                {
                    tracing::warn!(error = %e, "oauth signing keys reload failed; keeping the loaded keys");
                }
            }
            Err(e) => tracing::warn!(error = %e, "oauth signing key listing failed"),
        }
        let keys = self.keys()?;
        let body = match self.jwks.load_full() {
            Some(doc) if Arc::ptr_eq(&doc.keys, &keys) => doc.body.clone(),
            _ => serde_json::json!({ "keys": keys.public_jwks() })
                .to_string()
                .into(),
        };
        let doc = Arc::new(JwksDoc {
            keys,
            body,
            checked: Instant::now(),
        });
        self.jwks.store(Some(doc.clone()));
        Ok(doc)
    }

    fn fresh_jwks(&self) -> Option<Arc<JwksDoc>> {
        self.jwks
            .load_full()
            .filter(|doc| doc.checked.elapsed() < KEY_RELOAD_INTERVAL)
    }

    /// Stores a new signing key of `alg` as pending; it is published at once and signs from its
    /// activation time on.
    pub(crate) async fn rotate_key(&self, alg: Alg) -> anyhow::Result<keys::Rotated> {
        keys::rotate(&self.db, &self.seal, alg).await
    }

    /// Deletes the retired signing key `kid`. Running instances drop it at their next reload.
    pub(crate) async fn remove_key(&self, kid: &str) -> anyhow::Result<()> {
        keys::remove(&self.db, kid).await
    }
}

/// Whether `e` is a challenge refused because it was already used.
pub(crate) fn challenge_used(e: &anyhow::Error) -> bool {
    e.downcast_ref::<challenge::ChallengeError>() == Some(&challenge::ChallengeError::Used)
}

/// 32 random bytes, base64url: a challenge, verifier or code.
fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(crate::seal::random_bytes::<32>())
}

/// The stored form of a [`random_token`].
fn token_hash(token: &str) -> String {
    crate::seal::sha256_hex(token.as_bytes())
}

fn to_json<T: serde::Serialize + ?Sized>(v: &T) -> anyhow::Result<String> {
    serde_json::to_string(v).map_err(|e| anyhow::anyhow!("encode an OAuth column: {e}"))
}

fn from_json<T: serde::de::DeserializeOwned>(raw: &str) -> anyhow::Result<T> {
    serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("decode an OAuth column: {e}"))
}

fn parse_time(raw: &str) -> anyhow::Result<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|t| t.with_timezone(&chrono::Utc))
        .map_err(|e| anyhow::anyhow!("decode an OAuth timestamp: {e}"))
}

#[cfg(test)]
mod tests {
    use super::challenge::ChallengeError;
    use super::challenge_used;

    #[test]
    fn challenge_used_is_only_the_used_refusal() {
        assert!(challenge_used(&ChallengeError::Used.into()));
        assert!(challenge_used(
            &anyhow::Error::from(ChallengeError::Used).context("accept logout")
        ));
        for other in [ChallengeError::Unknown, ChallengeError::Unbound] {
            assert!(!challenge_used(&other.into()), "{other:?}");
        }
        assert!(!challenge_used(&anyhow::anyhow!(
            "oauth challenge already used"
        )));
    }
}
