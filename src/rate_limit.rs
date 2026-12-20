//! Shared per-IP rate-limit helper wrapping `tower_governor::GovernorLayer`. The error handler is
//! caller-supplied so JSON (the CIMD shim) and HTML (`/claim-email`) endpoints render their own shapes.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use axum::Router;
use axum::response::Response;
use tokio_util::sync::CancellationToken;
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::key_extractor::GlobalKeyExtractor;

use crate::client_ip::ClientIpKeyExtractor;
use crate::config::ProxyConfig;
use crate::state::AppState;

/// Global bucket derived for per-IP-only routes: the per-IP cap times this.
/// A ceiling on total traffic regardless of claimed source, so a
/// misconfigured proxy (or a forged forwarded-for chain) can't turn a
/// code-guess endpoint into an unbounded one.
const GLOBAL_BACKSTOP_FACTOR: u32 = 20;

/// Every keyed limiter registers a `retain_recent` closure here; without the
/// periodic sweep the per-IP maps grow unboundedly (memory-exhaustion DoS).
static RETAINERS: Mutex<Vec<Box<dyn Fn() + Send + Sync>>> = Mutex::new(Vec::new());

/// Spawn the single background sweep that drops stale per-IP entries from all
/// registered limiters. Wired to the same shutdown token as the other workers.
pub(crate) fn spawn_retention(shutdown: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = tick.tick() => {
                    // A poisoned registry still holds valid closures; keep pruning.
                    for retain in lock(&RETAINERS).iter() {
                        retain();
                    }
                    sweep_all();
                }
            }
        }
    })
}

/// Mount one `tower_governor` bucket onto `r`. The key extractor picks the trust model
/// (`ClientIpKeyExtractor` over `[proxy]`, or `GlobalKeyExtractor`). `total_ms` is the window,
/// `per_window` the burst cap; `per_window == 0` disables the bucket and returns `r` unmodified.
pub(crate) fn apply<K, F>(
    r: Router<AppState>,
    extractor: K,
    total_ms: u64,
    per_window: u32,
    error_handler: F,
) -> Router<AppState>
where
    K: tower_governor::key_extractor::KeyExtractor + Send + Sync + 'static,
    <K as tower_governor::key_extractor::KeyExtractor>::Key: Send + Sync + 'static,
    F: Fn(tower_governor::GovernorError) -> Response + Send + Sync + 'static,
{
    attach(
        r,
        extractor,
        total_ms,
        per_window,
        error_handler,
        Scope::Router,
    )
    .0
}

/// Which requests a bucket counts.
#[derive(Clone, Copy)]
enum Scope {
    /// Every request the router sees, its fallback included (`Router::layer`).
    Router,
    /// Only requests that match one of the router's routes (`Router::route_layer`).
    #[cfg_attr(
        not(any(feature = "identity-native", feature = "oauth-native")),
        allow(dead_code)
    )]
    Routes,
}

/// One token from a bucket for a key; `Err` carries the bucket's replenish interval.
type Take<Key> = Arc<dyn Fn(&Key) -> Result<(), std::time::Duration> + Send + Sync>;

/// Mount one bucket onto `r`; the second value takes a token from the same bucket, `None` when
/// the bucket is disabled.
fn attach<K, F>(
    r: Router<AppState>,
    extractor: K,
    total_ms: u64,
    per_window: u32,
    error_handler: F,
    scope: Scope,
) -> (Router<AppState>, Option<Take<K::Key>>)
where
    K: tower_governor::key_extractor::KeyExtractor + Send + Sync + 'static,
    <K as tower_governor::key_extractor::KeyExtractor>::Key: Send + Sync + 'static,
    F: Fn(tower_governor::GovernorError) -> Response + Send + Sync + 'static,
{
    if per_window == 0 {
        return (r, None);
    }
    let per_ms = (total_ms / per_window as u64).max(1);
    let Some(cfg) = GovernorConfigBuilder::default()
        .per_millisecond(per_ms)
        .burst_size(per_window)
        .key_extractor(extractor)
        .finish()
    else {
        return (r, None);
    };
    let cfg = Arc::new(cfg);
    let limiter = cfg.limiter().clone();
    RETAINERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(Box::new(move || limiter.retain_recent()));
    let limiter = cfg.limiter().clone();
    let take: Take<K::Key> = Arc::new(move |key| {
        limiter
            .check_key(key)
            .map(|_| ())
            .map_err(|refused| refused.quota().replenish_interval())
    });
    let layer = GovernorLayer::new(cfg).error_handler(error_handler);
    let r = match scope {
        Scope::Router => r.layer(layer),
        Scope::Routes => r.route_layer(layer),
    };
    (r, Some(take))
}

/// Plain-text `429` for browser-facing endpoints, with `Retry-After` when the
/// governor surfaces a wait time. `context` only labels the trace line. JSON
/// endpoints render their own shape instead.
pub(crate) fn plain_text_error(
    context: &'static str,
) -> impl Fn(tower_governor::GovernorError) -> Response + Copy {
    move |err| {
        let retry = match &err {
            tower_governor::GovernorError::TooManyRequests { wait_time, .. } => Some(*wait_time),
            _ => None,
        };
        tracing::trace!(error = ?err, context, "per-IP rate limit triggered");
        too_many_requests(retry)
    }
}

/// The plain-text `429` shared by the governor layers and in-handler quotas.
pub(crate) fn too_many_requests(retry_after_secs: Option<u64>) -> Response {
    let mut builder = Response::builder()
        .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
        .header("content-type", "text/plain; charset=utf-8");
    if let Some(s) = retry_after_secs {
        builder = builder.header("retry-after", s.to_string());
    }
    builder
        .body(axum::body::Body::from(
            "Too many requests. Wait a moment and try again.",
        ))
        .expect("static response is well-formed")
}

/// `Retry-After` seconds for a wait: rounded up, at least 1.
pub(crate) fn retry_after_secs(wait: std::time::Duration) -> u64 {
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    secs.max(1)
}

/// Attach one per-client bucket to `r`, keyed per `[proxy]`.
pub(crate) fn single_window<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    total_ms: u64,
    per_window: u32,
    error_handler: F,
) -> Router<AppState>
where
    F: Fn(tower_governor::GovernorError) -> Response + Send + Sync + 'static,
{
    let key = ClientIpKeyExtractor::from_config(proxy);
    apply(r, key, total_ms, per_window, error_handler)
}

/// Attach paired per-minute + per-hour per-client buckets to `r`, keyed per `[proxy]`.
pub(crate) fn dual_window<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    per_minute: u32,
    per_hour: u32,
    error_handler: F,
) -> Router<AppState>
where
    F: Fn(tower_governor::GovernorError) -> Response + Copy + Send + Sync + 'static,
{
    let key = ClientIpKeyExtractor::from_config(proxy);
    let r = apply(r, key, 60_000, per_minute, error_handler);
    apply(r, key, 3_600_000, per_hour, error_handler)
}

/// [`dual_window`] plus a derived global pair ([`GLOBAL_BACKSTOP_FACTOR`]
/// times each per-client cap) for routes that have no operator-facing
/// global knob of their own.
pub(crate) fn dual_window_with_backstop<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    per_minute: u32,
    per_hour: u32,
    error_handler: F,
) -> Router<AppState>
where
    F: Fn(tower_governor::GovernorError) -> Response + Copy + Send + Sync + 'static,
{
    dual_window_with_global(
        r,
        proxy,
        per_minute,
        per_hour,
        per_minute.saturating_mul(GLOBAL_BACKSTOP_FACTOR),
        per_hour.saturating_mul(GLOBAL_BACKSTOP_FACTOR),
        error_handler,
    )
}

/// Layer a global (all-callers-share-one-bucket) pair on top of `dual_window`'s
/// per-client pair. Per-client alone is bypassed by distributed signup and by
/// a forwarded-for chain the proxy failed to append to; the global bucket
/// bounds total traffic regardless of claimed source.
pub(crate) fn dual_window_with_global<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    per_minute: u32,
    per_hour: u32,
    global_per_minute: u32,
    global_per_hour: u32,
    error_handler: F,
) -> Router<AppState>
where
    F: Fn(tower_governor::GovernorError) -> Response + Copy + Send + Sync + 'static,
{
    let r = dual_window(r, proxy, per_minute, per_hour, error_handler);
    let r = apply(
        r,
        GlobalKeyExtractor,
        60_000,
        global_per_minute,
        error_handler,
    );
    apply(
        r,
        GlobalKeyExtractor,
        3_600_000,
        global_per_hour,
        error_handler,
    )
}

/// Paired per-minute + per-hour per-client buckets on the routes of `r` only, so an unmatched
/// request (the router's fallback, or another router's route after a merge) never counts.
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
pub(crate) fn route_dual_window<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    per_minute: u32,
    per_hour: u32,
    error_handler: F,
) -> Router<AppState>
where
    F: Fn(tower_governor::GovernorError) -> Response + Copy + Send + Sync + 'static,
{
    let key = ClientIpKeyExtractor::from_config(proxy);
    // The layer attached last runs first: a request the minute bucket refuses keeps its hour token.
    let (r, _) = attach(r, key, 3_600_000, per_hour, error_handler, Scope::Routes);
    attach(r, key, 60_000, per_minute, error_handler, Scope::Routes).0
}

/// [`route_dual_window`] in front of a global pair: a request the per-client buckets refuse never
/// reaches the global ones, so one client cannot drain the shared budget. The buckets are returned
/// as well, so a handler can charge them.
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
pub(crate) fn route_dual_window_then_global<F>(
    r: Router<AppState>,
    proxy: &ProxyConfig,
    per_minute: u32,
    per_hour: u32,
    global_per_minute: u32,
    global_per_hour: u32,
    error_handler: F,
) -> (Router<AppState>, SharedBuckets)
where
    F: Fn(tower_governor::GovernorError) -> Response + Copy + Send + Sync + 'static,
{
    let key = ClientIpKeyExtractor::from_config(proxy);
    // The layer attached last runs first.
    let (r, global_hour) = attach(
        r,
        GlobalKeyExtractor,
        3_600_000,
        global_per_hour,
        error_handler,
        Scope::Routes,
    );
    let (r, global_minute) = attach(
        r,
        GlobalKeyExtractor,
        60_000,
        global_per_minute,
        error_handler,
        Scope::Routes,
    );
    let (r, client_hour) = attach(r, key, 3_600_000, per_hour, error_handler, Scope::Routes);
    let (r, client_minute) = attach(r, key, 60_000, per_minute, error_handler, Scope::Routes);
    let buckets = SharedBuckets {
        client: [client_minute, client_hour].into_iter().flatten().collect(),
        global: [global_minute, global_hour].into_iter().flatten().collect(),
    };
    (r, buckets)
}

/// Buckets mounted as route layers that a handler charges as well, in the layers' order.
#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Clone, Default)]
pub(crate) struct SharedBuckets {
    client: Vec<Take<std::net::IpAddr>>,
    global: Vec<Take<()>>,
}

#[cfg(any(feature = "identity-native", feature = "oauth-native"))]
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
impl SharedBuckets {
    /// One token from each bucket for the client at `ip`, stopping at the first refusal as the
    /// layers do. `Err` carries the `Retry-After` seconds; no `ip` is refused like a request
    /// whose key cannot be extracted.
    pub(crate) fn admit(&self, ip: Option<std::net::IpAddr>) -> Result<(), Option<u64>> {
        let refused = |wait| Some(retry_after_secs(wait));
        if !self.client.is_empty() {
            let key = ip.map(crate::client_ip::limiter_key).ok_or(None)?;
            for take in &self.client {
                take(&key).map_err(refused)?;
            }
        }
        for take in &self.global {
            take(&()).map_err(refused)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RETAINERS is a process-global static; cargo runs tests in parallel
    // threads by default, so two tests asserting on its length race each
    // other (and a failing assert while a guard is alive poisons the mutex
    // for the rest of the suite). Serialize the RETAINERS-touching tests here.
    static TEST_SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn apply_registers_retainer_only_for_active_buckets() {
        let _guard = TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = RETAINERS.lock().unwrap().len();
        let key = ClientIpKeyExtractor::from_config(&ProxyConfig::default());
        let r: Router<AppState> = Router::new();
        let r = apply(r, key, 60_000, 0, plain_text_error("test"));
        let after_noop = RETAINERS.lock().unwrap().len();
        assert_eq!(after_noop, before);
        let _r = apply(r, key, 60_000, 5, plain_text_error("test"));
        let after_active = RETAINERS.lock().unwrap().len();
        assert_eq!(after_active, before + 1);
    }

    #[test]
    fn dual_window_with_global_registers_four_retainers() {
        let _guard = TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = RETAINERS.lock().unwrap().len();
        let r: Router<AppState> = Router::new();
        let _r = dual_window_with_global(
            r,
            &ProxyConfig::default(),
            10,
            60,
            120,
            1200,
            plain_text_error("test"),
        );
        let after = RETAINERS.lock().unwrap().len();
        assert_eq!(after, before + 4);
    }

    #[test]
    fn dual_window_with_backstop_registers_four_retainers() {
        let _guard = TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = RETAINERS.lock().unwrap().len();
        let r: Router<AppState> = Router::new();
        let _r =
            dual_window_with_backstop(r, &ProxyConfig::default(), 5, 30, plain_text_error("test"));
        let after = RETAINERS.lock().unwrap().len();
        assert_eq!(after, before + 4);
    }

    #[cfg(any(feature = "identity-native", feature = "oauth-native"))]
    #[test]
    fn shared_buckets_charge_the_layers_buckets_per_client_then_global() {
        let _guard = TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let r: Router<AppState> = Router::new().route("/", axum::routing::get(|| async {}));
        let (_r, buckets) = route_dual_window_then_global(
            r,
            &ProxyConfig::default(),
            2,
            100,
            3,
            100,
            plain_text_error("test"),
        );
        let a = Some("192.0.2.1".parse().unwrap());
        let b = Some("192.0.2.2".parse().unwrap());
        assert_eq!(buckets.admit(a), Ok(()));
        assert_eq!(buckets.admit(a), Ok(()));
        assert!(matches!(buckets.admit(a), Err(Some(s)) if s >= 1));
        assert_eq!(
            buckets.admit(b),
            Ok(()),
            "the refused client left the global bucket alone"
        );
        assert!(
            buckets.admit(b).is_err(),
            "the global bucket caps the total"
        );
        assert_eq!(buckets.admit(None), Err(None));
        assert_eq!(SharedBuckets::default().admit(None), Ok(()));
    }

    #[test]
    fn plain_text_error_is_429_with_retry_after() {
        let handler = plain_text_error("test");
        let resp = handler(tower_governor::GovernorError::TooManyRequests {
            wait_time: 7,
            headers: None,
        });
        assert_eq!(resp.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(resp.headers()["retry-after"], "7");
    }
}

/// A process-local "at most `limit` per `window` per key" counter, for
/// throttles that key on something the governor layer can't see — a recipient
/// address, an org id — rather than on the client IP.
///
/// Process-local on purpose, matching `orgs::domains`'s challenge cooldown: a
/// multi-instance deployment multiplies the effective rate by the instance
/// count, and the audit trail (every mint is logged with its actor) stays the
/// real backstop. A shared counter would need a round-trip on a path that is
/// otherwise a single insert.
pub(crate) struct KeyedQuota {
    inner: Arc<Inner>,
}

struct Inner {
    window: Duration,
    limit: usize,
    max_keys: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    map: HashMap<String, Vec<Instant>>,
    /// The keys of `map`, each once, in first-seen order; a probed key at its limit moves to the back.
    order: VecDeque<String>,
}

/// Keys a bounded [`KeyedQuota`] tracks at most; see [`KeyedQuota::bounded`] for a full map.
pub(crate) const MAX_KEYS: usize = 100_000;

/// Keys at the front of `order` a full [`KeyedQuota`] inspects for one to evict.
const EVICTION_PROBES: usize = 8;

/// Every [`KeyedQuota`] created, for [`sweep_all`].
static QUOTAS: Mutex<Vec<Weak<Inner>>> = Mutex::new(Vec::new());

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Drop expired attempts and keys from every live [`KeyedQuota`], and forget dropped quotas.
pub(crate) fn sweep_all() {
    let now = Instant::now();
    let live: Vec<Arc<Inner>> = {
        let mut quotas = lock(&QUOTAS);
        quotas.retain(|q| q.strong_count() > 0);
        quotas.iter().filter_map(Weak::upgrade).collect()
    };
    for quota in live {
        quota.sweep(now);
    }
}

impl KeyedQuota {
    #[cfg(test)]
    pub(crate) fn new(window: Duration, limit: usize) -> Self {
        Self::bounded(window, limit, usize::MAX)
    }

    /// `limit` attempts per key per `window`, tracking at most `max_keys` keys. A new key beyond
    /// that evicts the first of the [`EVICTION_PROBES`] earliest-seen keys still under its limit;
    /// a key at its limit is never evicted, and when every probed key is at its limit the new key
    /// is refused.
    pub(crate) fn bounded(window: Duration, limit: usize, max_keys: usize) -> Self {
        let inner = Arc::new(Inner {
            window,
            limit,
            max_keys: max_keys.max(1),
            state: Mutex::new(State::default()),
        });
        let mut quotas = lock(&QUOTAS);
        quotas.retain(|q| q.strong_count() > 0);
        quotas.push(Arc::downgrade(&inner));
        drop(quotas);
        Self { inner }
    }

    /// Record an attempt against `key`. `false` means the caller is over the
    /// limit and should refuse; the attempt is not recorded in that case, so a
    /// refused caller doesn't extend their own lockout.
    pub(crate) fn admit(&self, key: &str) -> bool {
        self.try_admit(key).is_ok()
    }

    /// [`Self::admit`], reporting on refusal how long until the oldest
    /// recorded attempt leaves the window.
    pub(crate) fn try_admit(&self, key: &str) -> Result<(), Duration> {
        self.try_admit_at(key, Instant::now())
    }

    fn try_admit_at(&self, key: &str, now: Instant) -> Result<(), Duration> {
        let q = &*self.inner;
        if q.limit == 0 {
            return Ok(());
        }
        let mut state = lock(&q.state);
        if let Some(times) = state.map.get_mut(key) {
            times.retain(|t| q.fresh(*t, now));
            if times.len() >= q.limit {
                let oldest = times.iter().min().copied().unwrap_or(now);
                return Err(q.window.saturating_sub(now.duration_since(oldest)));
            }
            times.push(now);
            return Ok(());
        }
        if state.map.len() >= q.max_keys {
            q.evict(&mut state, now)?;
        }
        state.map.insert(key.to_owned(), vec![now]);
        state.order.push_back(key.to_owned());
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        let state = lock(&self.inner.state);
        assert_eq!(
            state.order.len(),
            state.map.len(),
            "order tracks each key once"
        );
        state.map.len()
    }

    #[cfg(test)]
    fn has(&self, key: &str) -> bool {
        lock(&self.inner.state).map.contains_key(key)
    }
}

impl Inner {
    fn fresh(&self, t: Instant, now: Instant) -> bool {
        now.duration_since(t) < self.window
    }

    /// Free one slot. Evicting a key at its limit would reset it, so those move to the back and
    /// `Err` carries the wait until the first of them frees up.
    fn evict(&self, state: &mut State, now: Instant) -> Result<(), Duration> {
        let mut wait = self.window;
        for _ in 0..EVICTION_PROBES.min(state.order.len()) {
            let Some(key) = state.order.pop_front() else {
                break;
            };
            let Some(times) = state.map.get(&key) else {
                continue;
            };
            if times.iter().filter(|t| self.fresh(**t, now)).count() < self.limit {
                state.map.remove(&key);
                return Ok(());
            }
            if let Some(oldest) = times.iter().filter(|t| self.fresh(**t, now)).min() {
                wait = wait.min(self.window.saturating_sub(now.duration_since(*oldest)));
            }
            state.order.push_back(key);
        }
        Err(wait)
    }

    fn sweep(&self, now: Instant) {
        let mut state = lock(&self.state);
        let State { map, order } = &mut *state;
        map.retain(|_, times| {
            times.retain(|t| self.fresh(*t, now));
            !times.is_empty()
        });
        order.retain(|k| map.contains_key(k));
    }
}

#[cfg(test)]
mod keyed_quota_tests {
    use super::{KeyedQuota, QUOTAS, lock, sweep_all};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn the_first_n_are_admitted_and_the_next_is_not() {
        let q = KeyedQuota::new(HOUR, 3);
        assert!(q.admit("a@example.com"));
        assert!(q.admit("a@example.com"));
        assert!(q.admit("a@example.com"));
        assert!(!q.admit("a@example.com"), "the fourth is over the limit");
    }

    #[test]
    fn keys_are_independent() {
        let q = KeyedQuota::new(HOUR, 1);
        assert!(q.admit("a@example.com"));
        assert!(!q.admit("a@example.com"));
        assert!(
            q.admit("b@example.com"),
            "a different recipient is unaffected"
        );
    }

    #[test]
    fn a_refused_attempt_does_not_extend_the_lockout() {
        let q = KeyedQuota::new(Duration::from_millis(80), 1);
        let t0 = Instant::now();
        assert!(q.try_admit_at("a@example.com", t0).is_ok());
        assert!(
            q.try_admit_at("a@example.com", t0 + Duration::from_millis(40))
                .is_err()
        );
        assert!(
            q.try_admit_at("a@example.com", t0 + Duration::from_millis(100))
                .is_ok(),
            "the window is measured from the admitted attempt, not the refused one"
        );
    }

    #[test]
    fn try_admit_reports_a_wait_within_the_window() {
        let window = Duration::from_secs(60);
        let q = KeyedQuota::new(window, 2);
        assert!(q.try_admit("k").is_ok());
        assert!(q.try_admit("k").is_ok());
        let wait = q.try_admit("k").expect_err("third is over the limit");
        assert!(wait > Duration::ZERO && wait <= window, "{wait:?}");
    }

    #[test]
    fn retry_after_rounds_up_to_at_least_one_second() {
        use super::retry_after_secs;
        assert_eq!(retry_after_secs(Duration::ZERO), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(10)), 1);
        assert_eq!(retry_after_secs(Duration::from_secs(2)), 2);
        assert_eq!(retry_after_secs(Duration::from_millis(2001)), 3);
    }

    #[test]
    fn a_bounded_quota_evicts_the_stalest_key_under_its_limit() {
        let q = KeyedQuota::bounded(HOUR, 2, 3);
        let t0 = Instant::now();
        assert!(q.try_admit_at("a", t0).is_ok());
        assert!(q.try_admit_at("b", t0).is_ok());
        assert!(q.try_admit_at("victim", t0).is_ok());
        assert!(q.try_admit_at("victim", t0).is_ok());
        assert!(
            q.try_admit_at("c", t0).is_ok(),
            "a new key fits by evicting the stalest key under its limit"
        );
        assert_eq!(q.len(), 3);
        assert!(q.has("b"));
        assert!(!q.has("a"));
        assert!(!q.admit("victim"), "the key at its limit kept its count");
    }

    #[test]
    fn full_of_at_limit_keys_refuses_a_new_key() {
        let q = KeyedQuota::bounded(HOUR, 1, 3);
        let t0 = Instant::now();
        for k in ["a", "b", "c"] {
            assert!(q.try_admit_at(k, t0).is_ok());
        }
        let later = t0 + Duration::from_secs(10);
        let wait = q
            .try_admit_at("new", later)
            .expect_err("nothing is evictable");
        assert_eq!(wait, HOUR - Duration::from_secs(10));
        for k in ["a", "b", "c"] {
            assert!(
                q.try_admit_at(k, later).is_err(),
                "{k} is still at its limit"
            );
        }
        assert_eq!(q.len(), 3);
        assert!(!q.has("new"));
    }

    #[test]
    fn eviction_probes_are_bounded() {
        let q = KeyedQuota::bounded(HOUR, 2, 10);
        let t0 = Instant::now();
        for i in 0..9 {
            let k = format!("k{i}");
            assert!(q.try_admit_at(&k, t0).is_ok());
            assert!(q.try_admit_at(&k, t0).is_ok());
        }
        assert!(q.try_admit_at("free", t0).is_ok());
        assert!(
            q.try_admit_at("new", t0).is_err(),
            "the probed keys are all at their limit"
        );
        assert!(q.has("free"));
        assert!(
            q.try_admit_at("new", t0).is_ok(),
            "the probed keys moved behind the ones not yet probed"
        );
        assert!(!q.has("free"));
        assert_eq!(q.len(), 10);
    }

    #[test]
    fn admit_prunes_only_the_touched_key() {
        let window = Duration::from_secs(10);
        let q = KeyedQuota::new(window, 1);
        let t0 = Instant::now();
        assert!(q.try_admit_at("a", t0).is_ok());
        assert!(q.try_admit_at("b", t0).is_ok());
        let later = t0 + window;
        assert!(q.try_admit_at("a", later).is_ok(), "a's attempt expired");
        assert!(q.has("b"), "an untouched key waits for the sweep");
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn sweep_all_prunes_every_key() {
        let q = KeyedQuota::bounded(Duration::from_secs(1), 1, 10);
        let past = Instant::now()
            .checked_sub(Duration::from_secs(5))
            .expect("the monotonic clock is past 5 s");
        assert!(q.try_admit_at("a", past).is_ok());
        assert!(q.try_admit_at("b", past).is_ok());
        assert!(q.admit("c"));
        sweep_all();
        assert_eq!(q.len(), 1);
        assert!(q.has("c"));
        assert!(q.try_admit_at("a", Instant::now()).is_ok());
        assert_eq!(
            q.len(),
            2,
            "a key re-admitted after the sweep is tracked once"
        );
    }

    #[test]
    fn a_dropped_quota_leaves_the_registry() {
        let q = KeyedQuota::new(HOUR, 1);
        let weak = Arc::downgrade(&q.inner);
        let registered = || lock(&QUOTAS).iter().any(|r| r.ptr_eq(&weak));
        assert!(registered());
        drop(q);
        sweep_all();
        assert!(!registered());
    }

    #[test]
    fn a_zero_limit_disables_the_quota() {
        let q = KeyedQuota::new(HOUR, 0);
        for _ in 0..100 {
            assert!(q.admit("a@example.com"));
        }
    }
}
