//! Background outbox worker + reconciler scheduler + per-row HTTP delivery.
//!
//! ## Retry policy
//!
//! `1m * 2^attempt` with ±25% jitter, capped at 6h. Max 12 attempts and a
//! 72h max age — whichever fires first transitions the row to `DEAD`.
//! Defaults match Stripe-shape conventions.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use futures_util::StreamExt;
use reqwest::header::{ACCEPT, CONTENT_TYPE, COOKIE, HeaderMap, HeaderName, HeaderValue};
use tokio_util::sync::CancellationToken;

use crate::backend::IdentityImpl;
use crate::db::DbPool;
use crate::db_interact;
use crate::schema::webhook_outbox;

use super::outbox::{OutboxRow, kind, prune_finished, reconcile_pending, state};

/// The headers a queued hook call sends, from the hook's current config.
pub struct HookTarget {
    /// Configured static headers.
    pub headers: Vec<(String, String)>,
    pub auth: HeaderMap,
}

/// The [`HookTarget`] of the configured hook a queued row's `hook_ref` names, or `None` when no
/// hook has that ref.
pub type HookResolver = Arc<dyn Fn(&str) -> Option<HookTarget> + Send + Sync>;

/// One operator hook call, sent as Kratos's `web_hook` sends it.
pub(crate) struct HookCall<'a> {
    pub(crate) method: &'a reqwest::Method,
    pub(crate) url: &'a str,
    /// Configured static headers.
    pub(crate) headers: &'a [(String, String)],
    pub(crate) auth: &'a HeaderMap,
    /// Same on every attempt of one call.
    pub(crate) trigger_id: &'a str,
    pub(crate) body: &'a str,
}

impl HookCall<'_> {
    /// One attempt: the static headers, then auth, then `Content-Type: application/json` and the
    /// `Ory-Webhook-*` ids. The caller sets the timeout.
    pub(crate) fn request(
        &self,
        client: &reqwest::Client,
        request_id: &str,
    ) -> Result<reqwest::RequestBuilder, String> {
        let mut map = HeaderMap::new();
        for (name, value) in self.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("header {name:?} is not a valid name"))?;
            let value = HeaderValue::from_str(value)
                .map_err(|_| format!("header {name} has an invalid value"))?;
            map.insert(name, value);
        }
        for (name, value) in self.auth {
            let mut value = match map.get(COOKIE) {
                // Go's `AddCookie` joins a second cookie into the one header.
                Some(cookie) if name == COOKIE => {
                    HeaderValue::from_bytes(&[cookie.as_bytes(), b"; ", value.as_bytes()].concat())
                        .map_err(|_| "the cookie header has an invalid value".to_string())?
                }
                _ => value.clone(),
            };
            value.set_sensitive(true);
            map.insert(name.clone(), value);
        }
        map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        for (name, id) in [
            ("ory-webhook-trigger-id", self.trigger_id),
            ("ory-webhook-request-id", request_id),
        ] {
            let id = HeaderValue::from_str(id).map_err(|_| format!("{name} is not valid"))?;
            map.insert(HeaderName::from_static(name), id);
        }
        let req = client.request(self.method.clone(), self.url).headers(map);
        // Kratos sends the body with every method but TRACE.
        Ok(if *self.method == reqwest::Method::TRACE {
            req
        } else {
            req.body(self.body.to_owned())
        })
    }
}

/// A transport error with its causes and without the URL, which may carry userinfo.
pub(crate) fn transport_error(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut msg = format!("transport: {e}");
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        source = s.source();
    }
    msg
}

/// Heartbeat handle for the webhook worker. Exposes the unix-seconds
/// timestamp of the worker's last completed tick; `/readyz` reads this to
/// detect a stuck/dead worker without having to peek into tokio internals.
#[derive(Clone, Debug)]
pub struct WorkerHandle {
    last_tick: Arc<AtomicI64>,
}

impl WorkerHandle {
    pub(crate) fn new() -> Self {
        Self {
            last_tick: Arc::new(AtomicI64::new(Utc::now().timestamp())),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self::new()
    }

    /// Record a finished tick now.
    #[cfg(feature = "identity-native")]
    pub(crate) fn beat(&self) {
        self.last_tick
            .store(Utc::now().timestamp(), Ordering::Relaxed);
    }

    /// Pretend the last tick finished `secs` seconds ago.
    #[cfg(all(test, feature = "identity-native"))]
    pub(crate) fn last_beat_ago(&self, secs: i64) {
        self.last_tick
            .store(Utc::now().timestamp() - secs, Ordering::Relaxed);
    }

    /// Seconds since the worker last finished a tick (whether or not the
    /// tick did anything). A wedged or panicking worker shows up as a
    /// monotonically growing value here.
    pub fn seconds_since_last_tick(&self) -> i64 {
        Utc::now()
            .timestamp()
            .saturating_sub(self.last_tick.load(Ordering::Relaxed))
    }
}

/// Spawn a periodic reconcile task. Runs `reconcile_pending` at once and
/// then on a 60s interval, so stuck `PENDING` rows get processed without
/// waiting for a Forseti restart. `reconcile_pending` is bounded to rows older
/// than 5 minutes, so this can't interfere with in-flight saga steps.
/// The same tick runs [`prune_finished`], whose delete scans the table, and deletes one-time
/// secrets nobody opened; `reveal_ttl_seconds` is `[flash].reveal_ttl_seconds`.
///
/// Separate from [`spawn_worker`] on purpose: the worker drains
/// `CONFIRMED` rows (delivery), the reconciler resolves `PENDING`
/// rows stranded by a crash between outbox write and Kratos delete.
/// Different responsibilities, different cadences, no shared state
/// beyond the `DbPool` + identity backend handles.
pub fn spawn_reconcile(
    db: DbPool,
    identity: Arc<IdentityImpl>,
    reveal_ttl_seconds: u64,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("webhook reconcile task: shutdown received, exiting");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(e) = reconcile_pending(&db, &identity).await {
                        tracing::warn!(error = %e, "periodic webhook reconcile failed");
                    }
                    match prune_finished(&db).await {
                        Ok(0) => {}
                        Ok(rows) => tracing::info!(rows, "pruned finished webhook outbox rows"),
                        Err(e) => tracing::warn!(error = %e, "webhook outbox prune failed"),
                    }
                    match crate::flash::prune_secret_reveals(&db, reveal_ttl_seconds).await {
                        Ok(rows) => tracing::debug!(rows, "pruned unopened one-time secrets"),
                        Err(e) => tracing::warn!(error = %e, "one-time secret prune failed"),
                    }
                }
            }
        }
    })
}

/// Spawn the background outbox worker. Drains CONFIRMED rows, sends them,
/// applies retry/backoff on failure, transitions to DEAD when exhausted.
/// One worker per process; safe for sqlite (single-instance) and
/// acceptable for postgres single-active-instance deploys.
///
/// Each tick beats `handle`, the [`WorkerHandle`] in `AppState`, so `/readyz` can
/// detect a stalled worker; the returned [`JoinHandle`](tokio::task::JoinHandle) is
/// awaited by `app::run` after the listeners stop so an in-flight drain
/// finishes its bookkeeping. `drain_once` propagates errors via `anyhow`
/// and its callees never panic, so a failed tick is logged and the
/// supervisor keeps looping. `hooks` resolves operator hook rows; without it they go to `DEAD`.
pub fn spawn_worker(
    db: DbPool,
    cfg: crate::config::WebhookConfig,
    hooks: Option<HookResolver>,
    handle: &WorkerHandle,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    // Shared guarded client: no redirects (a 302 to an internal address
    // would bypass `validate_webhook_url`) and the DNS-rebinding resolver.
    let http = crate::outbound::client(false).clone();
    let last_tick = handle.last_tick.clone();
    let tick = Duration::from_secs(cfg.tick_seconds);
    tokio::spawn(async move {
        loop {
            // Check the shutdown token before kicking off another tick. A
            // drain already in flight runs to completion because `app::run`
            // awaits this task: RFC 8417 receivers may have accepted the SET
            // and the bookkeeping must land either way.
            if shutdown.is_cancelled() {
                tracing::info!("webhook worker: shutdown received, exiting");
                break;
            }
            let again = match drain_once(&db, &http, hooks.as_ref(), &cfg).await {
                Ok(d) => redrain_immediately(d),
                Err(e) => {
                    tracing::warn!(error = %e, "webhook worker tick failed");
                    false
                }
            };
            last_tick.store(Utc::now().timestamp(), Ordering::Relaxed);
            // The loop head re-checks the shutdown token before the next drain.
            if again {
                continue;
            }
            // Sleep, but wake immediately on shutdown so we don't
            // linger up to `tick_seconds` after the signal.
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("webhook worker: shutdown received during sleep, exiting");
                    break;
                }
                _ = tokio::time::sleep(tick) => {}
            }
        }
    })
}

/// Whole-request budget for one delivery attempt.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

const REFUSAL_BODY_LIMIT: usize = 4 * 1024;

const DRAIN_BATCH: usize = 32;

/// What one drain pass saw.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Drained {
    /// Candidate rows fetched.
    pub(crate) fetched: usize,
    /// Rows this worker actually claimed.
    pub(crate) claimed: usize,
}

/// A full batch suggests more backlog, so drain again without sleeping, but
/// only if a claim landed: a database that rejects every claim UPDATE would
/// otherwise spin.
fn redrain_immediately(d: Drained) -> bool {
    d.fetched >= DRAIN_BATCH && d.claimed > 0
}

/// The next batch of undelivered `CONFIRMED` rows due at `now`, oldest due first.
#[diesel::dsl::auto_type]
fn due_rows<'a>(now: &'a str) -> _ {
    let limit: i64 = DRAIN_BATCH as i64;
    let confirmed: &'static str = state::CONFIRMED;
    webhook_outbox::table
        .filter(webhook_outbox::state.eq(confirmed))
        .filter(webhook_outbox::delivered_at.is_null())
        .filter(webhook_outbox::next_attempt_at.le(now))
        .order(webhook_outbox::next_attempt_at.asc())
        .limit(limit)
}

/// `http` delivers SET rows; hook rows use the unguarded client.
pub(crate) async fn drain_once(
    db: &DbPool,
    http: &reqwest::Client,
    hooks: Option<&HookResolver>,
    cfg: &crate::config::WebhookConfig,
) -> anyhow::Result<Drained> {
    let now = crate::db::now_rfc3339();
    let candidates: Vec<OutboxRow> = db_interact!(db, |conn| {
        due_rows(&now).select(OutboxRow::as_select()).load(conn)
    })?;
    let fetched = candidates.len();

    const DRAIN_CONCURRENCY: usize = 6;
    let claimed = futures_util::stream::iter(candidates)
        .map(|row| process_outbox_row(db.clone(), http.clone(), row, hooks.cloned(), cfg.clone()))
        .buffer_unordered(DRAIN_CONCURRENCY)
        .filter(|claimed| std::future::ready(*claimed))
        .count()
        .await;
    Ok(Drained { fetched, claimed })
}

/// Claim and deliver a single outbox row; true iff the claim landed. A lost
/// claim race or a claim error is logged and dropped; the row stays visible
/// for the next tick.
async fn process_outbox_row(
    db: DbPool,
    http: reqwest::Client,
    row: OutboxRow,
    hooks: Option<HookResolver>,
    cfg: crate::config::WebhookConfig,
) -> bool {
    match try_claim(&db, &row, &cfg).await {
        Ok(true) => {
            deliver(&db, &http, row, hooks.as_ref(), &cfg).await;
            true
        }
        Ok(false) => false,
        Err(e) => {
            tracing::warn!(error = %e, row_id = %row.id, "webhook claim failed");
            false
        }
    }
}

/// Compare-and-swap claim. Returns true iff this worker won the race.
/// The claim pushes `next_attempt_at` out by `cfg.claim_lease_seconds`;
/// the terminal [`record_outcome`] overwrites it with the real next
/// attempt (or DEAD / delivered_at) regardless. Crash-safe: if the
/// worker dies after a successful claim, the row simply becomes visible
/// to other workers once the lease elapses.
async fn try_claim(
    db: &DbPool,
    row: &OutboxRow,
    cfg: &crate::config::WebhookConfig,
) -> anyhow::Result<bool> {
    let lease_until =
        crate::db::rfc3339(Utc::now() + chrono::Duration::seconds(cfg.claim_lease_seconds));
    let id = row.id.clone();
    let original_next = row.next_attempt_at.clone();
    let n: usize = db_interact!(db, |conn| {
        diesel::update(
            webhook_outbox::table
                .filter(webhook_outbox::id.eq(&id))
                .filter(webhook_outbox::state.eq(state::CONFIRMED))
                .filter(webhook_outbox::delivered_at.is_null())
                .filter(webhook_outbox::next_attempt_at.eq(&original_next)),
        )
        .set(webhook_outbox::next_attempt_at.eq(&lease_until))
        .execute(conn)
    })?;
    Ok(n > 0)
}

async fn deliver(
    db: &DbPool,
    http: &reqwest::Client,
    row: OutboxRow,
    hooks: Option<&HookResolver>,
    cfg: &crate::config::WebhookConfig,
) {
    let outcome = if row.kind == kind::HOOK {
        deliver_hook(&row, hooks).await
    } else {
        deliver_set(http, &row).await
    };

    if let Err(e) = record_outcome(db, &row, outcome, cfg).await {
        // The claim lease expires and `max_age_hours` ageing eventually
        // DEADs the row, so a failed bookkeeping write is recoverable on a
        // later tick — log and move on.
        tracing::error!(error = %e, row_id = %row.id, "webhook bookkeeping failed");
    }
}

async fn deliver_set(http: &reqwest::Client, row: &OutboxRow) -> DeliveryOutcome {
    // Re-check the stored target: a URL written straight to the Hydra client's
    // metadata never passed the admin form's guard. The reasons
    // `validate_webhook_url` returns never echo the URL, so a rejected target
    // can't carry userinfo into `last_error` (rendered on /admin/webhooks).
    match super::validate::validate_webhook_url(&row.url) {
        Err(reason) => {
            tracing::warn!(
                row_id = %row.id,
                client_id = row.client_id.as_deref(),
                reason = %reason,
                "webhook target rejected before send"
            );
            DeliveryOutcome::Failure(format!("rejected target URL: {reason}"))
        }
        Ok(()) => post_set(http, row, DELIVERY_TIMEOUT).await,
    }
}

/// `timeout` covers the whole attempt, the body of a refusal included.
async fn post_set(http: &reqwest::Client, row: &OutboxRow, timeout: Duration) -> DeliveryOutcome {
    // The payload column already holds the compact JWS minted at
    // enqueue time. `iat` inside the SET is bound to *that* moment, not
    // delivery time — RFC 8417 doesn't require recomputation on retry,
    // and re-signing per retry would invalidate any receiver-side
    // dedupe that hashed the body.
    let req = http
        .post(&row.url)
        .timeout(timeout)
        .header(CONTENT_TYPE, "application/secevent+jwt")
        .header(ACCEPT, "application/json")
        .header("X-Forseti-Event", &row.event_id)
        .body(row.payload.clone());

    match req.send().await {
        Ok(resp) if resp.status().is_success() => DeliveryOutcome::Success,
        Ok(resp) => {
            let status = resp.status();
            DeliveryOutcome::Failure(match refusal_code(resp).await {
                Some(code) => format!("HTTP {status}: {code}"),
                None => format!("HTTP {status}"),
            })
        }
        Err(e) => DeliveryOutcome::Failure(format!("transport: {e}")),
    }
}

/// The `err` code of an RFC 8935 section 2.3 error body. The receiver's text is untrusted and
/// ends up on `/admin/webhooks`, so only 1 to 64 characters of `[a-z_]` count as a code.
async fn refusal_code(resp: reqwest::Response) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Refusal {
        err: String,
    }
    let body = crate::outbound::read_capped(resp, REFUSAL_BODY_LIMIT)
        .await
        .ok()?;
    let Refusal { err } = serde_json::from_slice(&body).ok()?;
    ((1..=64).contains(&err.len()) && err.bytes().all(|b| b == b'_' || b.is_ascii_lowercase()))
        .then_some(err)
}

/// An operator hook row, sent to its configured target as stored: the hook URLs are operator
/// config, so private and loopback targets are allowed and `validate_webhook_url` is skipped.
async fn deliver_hook(row: &OutboxRow, hooks: Option<&HookResolver>) -> DeliveryOutcome {
    let Some(target) = hooks
        .zip(row.hook_ref.as_deref())
        .and_then(|(resolve, hook_ref)| resolve(hook_ref))
    else {
        return DeliveryOutcome::Dead(
            "hook is no longer configured: no [[identity.hooks]] entry has this row's flow, when, \
             url, method and methods"
                .into(),
        );
    };
    let method = row
        .method
        .as_deref()
        .and_then(|m| reqwest::Method::from_bytes(m.as_bytes()).ok());
    let Some(method) = method else {
        return DeliveryOutcome::Dead("stored method is not valid".into());
    };
    let call = HookCall {
        method: &method,
        url: &row.url,
        headers: &target.headers,
        auth: &target.auth,
        trigger_id: &row.event_id,
        body: &row.payload,
    };
    let request_id = uuid::Uuid::new_v4().to_string();
    let req = match call.request(crate::outbound::client(true), &request_id) {
        Ok(req) => req,
        Err(e) => return DeliveryOutcome::Dead(e),
    };
    match req.timeout(DELIVERY_TIMEOUT).send().await {
        Ok(resp) if resp.status().is_success() => DeliveryOutcome::Success,
        Ok(resp) => DeliveryOutcome::Failure(format!("HTTP {}", resp.status())),
        Err(e) => DeliveryOutcome::Failure(transport_error(e)),
    }
}

enum DeliveryOutcome {
    Success,
    Failure(String),
    /// Fails for good, without the retries.
    Dead(String),
}

async fn record_outcome(
    db: &DbPool,
    row: &OutboxRow,
    outcome: DeliveryOutcome,
    cfg: &crate::config::WebhookConfig,
) -> anyhow::Result<()> {
    let (err, dead) = match outcome {
        DeliveryOutcome::Success => {
            let now = crate::db::now_rfc3339();
            let id = row.id.clone();
            let new_attempts = row.attempts + 1;
            // A hook body can hold identity traits; a SET names only the subject.
            let payload = (row.kind == kind::HOOK).then_some("");
            db_interact!(db, |conn| {
                diesel::update(webhook_outbox::table.filter(webhook_outbox::id.eq(&id)))
                    .set((
                        payload.map(|p| webhook_outbox::payload.eq(p)),
                        webhook_outbox::delivered_at.eq(Some(now.clone())),
                        webhook_outbox::attempts.eq(new_attempts),
                        webhook_outbox::last_error.eq::<Option<String>>(None),
                    ))
                    .execute(conn)
            })?;
            tracing::info!(
                action = "webhook.delivered",
                row_id = %row.id,
                event_id = %row.event_id,
                client_id = row.client_id.as_deref(),
                attempts = row.attempts + 1,
                "webhook delivered"
            );
            return Ok(());
        }
        DeliveryOutcome::Failure(err) => (err, false),
        DeliveryOutcome::Dead(err) => (err, true),
    };
    let attempts = row.attempts + 1;
    let exhausted = dead
        || attempts >= cfg.max_attempts
        || aged_out(&row.id, &row.created_at, cfg.max_age_hours);
    let id = row.id.clone();
    if exhausted {
        let err_for_db = err.clone();
        db_interact!(db, |conn| {
            diesel::update(webhook_outbox::table.filter(webhook_outbox::id.eq(&id)))
                .set((
                    webhook_outbox::state.eq(state::DEAD),
                    webhook_outbox::attempts.eq(attempts),
                    webhook_outbox::last_error.eq(Some(err_for_db)),
                ))
                .execute(conn)
        })?;
        tracing::warn!(
            action = "webhook.dead_lettered",
            row_id = %row.id,
            event_id = %row.event_id,
            client_id = row.client_id.as_deref(),
            attempts,
            error = %err,
            "webhook dead-lettered"
        );
    } else {
        let next = crate::db::rfc3339(
            Utc::now()
                + chrono::Duration::seconds(backoff_seconds(attempts, cfg.backoff_cap_seconds)),
        );
        let err_for_db = err.clone();
        let next_for_log = next.clone();
        db_interact!(db, |conn| {
            diesel::update(webhook_outbox::table.filter(webhook_outbox::id.eq(&id)))
                .set((
                    webhook_outbox::attempts.eq(attempts),
                    webhook_outbox::next_attempt_at.eq(&next),
                    webhook_outbox::last_error.eq(Some(err_for_db)),
                ))
                .execute(conn)
        })?;
        tracing::info!(
            action = "webhook.retry_scheduled",
            row_id = %row.id,
            attempts,
            next_attempt_at = %next_for_log,
            error = %err,
            "webhook retry scheduled"
        );
    }
    Ok(())
}

fn aged_out(row_id: &str, created_at: &str, max_age_hours: i64) -> bool {
    match DateTime::parse_from_rfc3339(created_at) {
        Ok(created) => (Utc::now() - created.with_timezone(&Utc)).num_hours() >= max_age_hours,
        Err(e) => {
            // Fail closed: an unparseable timestamp is a poison row. Returning
            // `false` would retry it forever; instead treat it as aged-out so
            // the outbox transitions to DEAD on the next attempt.
            tracing::error!(
                row_id = %row_id,
                created_at,
                error = %e,
                "webhook outbox row has unparseable created_at; treating as aged-out"
            );
            true
        }
    }
}

/// Exponential backoff with ±25% jitter, capped at `cap_secs`.
fn backoff_seconds(attempt: i32, cap_secs: i64) -> i64 {
    use rand::RngExt;
    // Anything past 30d is operator misconfig — the outbox DEADs rows long
    // before that. Clamping here keeps the f64 jitter math well inside range
    // and stops a zero/negative `cap_secs` from panicking `random_range`.
    const MAX_CAP_SECS: i64 = 30 * 24 * 60 * 60;
    let cap_secs = cap_secs.clamp(1, MAX_CAP_SECS);
    let base: i64 = 60_i64.saturating_mul(1_i64 << attempt.min(20));
    let capped = base.min(cap_secs);
    let jitter_range = (capped as f64) * 0.25;
    let delta = if jitter_range > 0.0 {
        rand::rng().random_range(-jitter_range..=jitter_range) as i64
    } else {
        0
    };
    capped.saturating_add(delta).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::outbox::sqlite_plan;
    use super::super::test_receiver::{Receiver, Reply};
    use super::super::{find_by_id, insert_test_hook_row, requeue_dead};

    #[tokio::test]
    async fn the_drain_query_uses_the_drain_index() {
        use diesel::sql_types::{BigInt, Text};
        let db = crate::db::test_pool().await;
        let now = crate::db::now_rfc3339();
        let bound = now.clone();
        let plan = sqlite_plan(
            &db,
            due_rows(&now).select(OutboxRow::as_select()),
            move |q| {
                q.bind::<Text, _>(state::CONFIRMED)
                    .bind::<Text, _>(bound)
                    .bind::<BigInt, _>(DRAIN_BATCH as i64)
            },
        )
        .await;
        assert!(plan.contains("idx_webhook_outbox_drain"), "{plan}");
    }

    /// Resolves the ref `"ref"`, which [`insert_test_hook_row`] writes, to a bearer token.
    fn resolver() -> HookResolver {
        Arc::new(|hook_ref| {
            (hook_ref == "ref").then(|| {
                let mut auth = HeaderMap::new();
                auth.insert(
                    reqwest::header::AUTHORIZATION,
                    HeaderValue::from_static("Bearer hook-token"),
                );
                HookTarget {
                    headers: Vec::new(),
                    auth,
                }
            })
        })
    }

    async fn drain(db: &DbPool, hooks: Option<&HookResolver>) -> Drained {
        let cfg = crate::config::WebhookConfig::default();
        drain_once(db, crate::outbound::client(false), hooks, &cfg)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_hook_row_without_its_hook_goes_dead_at_once() {
        let db = crate::db::test_pool().await;
        let unresolved: HookResolver = Arc::new(|_| None);
        for hooks in [None, Some(&unresolved)] {
            let id = insert_test_hook_row(&db, state::CONFIRMED, "t", "http://127.0.0.1:9/h").await;
            assert_eq!(drain(&db, hooks).await.claimed, 1);
            let row = find_by_id(&db, &id).await.unwrap().unwrap();
            assert_eq!((row.state.as_str(), row.attempts), (state::DEAD, 1));
            assert!(
                row.last_error
                    .as_deref()
                    .is_some_and(|e| e.starts_with("hook is no longer configured")),
                "{:?}",
                row.last_error
            );
        }
    }

    #[tokio::test]
    async fn a_loopback_target_is_delivered_for_a_hook_and_refused_for_a_set() {
        let receiver = Receiver::start(Vec::new()).await;
        let url = receiver.url("/target");
        let db = crate::db::test_pool().await;
        let key = super::super::SigningKey::ephemeral();
        let issuers = super::super::SetIssuers {
            set: "https://forseti.example.com",
            subject: "https://forseti.example.com/hydra",
        };
        let event = uuid::Uuid::new_v4();
        let target = super::super::WebhookTarget {
            client_id: "rp".into(),
            url: url.clone(),
        };
        let ids =
            super::super::enqueue_pending(&db, &key, issuers, event, "u-1", Utc::now(), &[target])
                .await
                .unwrap();
        let [set] = &ids[..] else {
            panic!("one SET row");
        };
        super::super::confirm_event(&db, event).await.unwrap();
        let hook = insert_test_hook_row(&db, state::CONFIRMED, "trigger-1", &url).await;

        let hooks = resolver();
        assert_eq!(drain(&db, Some(&hooks)).await.claimed, 2);

        let set = find_by_id(&db, set).await.unwrap().unwrap();
        assert_eq!(set.attempts, 1);
        assert!(set.delivered_at.is_none());
        assert!(
            set.last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("rejected target URL: ")),
            "{:?}",
            set.last_error
        );

        let received = receiver.received();
        let [r] = &received[..] else {
            panic!("only the hook row is sent: {received:?}");
        };
        assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/target"));
        assert_eq!(r.body, r#"{"identity_id":"u-1"}"#);
        let header = |name: &str| r.headers.get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("authorization"), Some("Bearer hook-token"));
        assert_eq!(header("content-type"), Some("application/json"));
        assert_eq!(header("ory-webhook-trigger-id"), Some("trigger-1"));
        assert!(header("ory-webhook-request-id").is_some());
        assert_eq!(header("x-forseti-event"), None);
        let hook = find_by_id(&db, &hook).await.unwrap().unwrap();
        assert!(hook.delivered_at.is_some());
        assert_eq!(hook.payload, "", "a delivered hook keeps no personal data");

        assert!(!set.payload.is_empty());
        let cfg = crate::config::WebhookConfig::default();
        record_outcome(&db, &set, DeliveryOutcome::Success, &cfg)
            .await
            .unwrap();
        let delivered = find_by_id(&db, &set.id).await.unwrap().unwrap();
        assert!(delivered.delivered_at.is_some());
        assert_eq!(delivered.payload, set.payload);
    }

    /// A fresh confirmed SET row for `url`.
    async fn set_row(db: &DbPool, url: &str) -> OutboxRow {
        let issuers = super::super::SetIssuers {
            set: "https://forseti.example.com",
            subject: "https://forseti.example.com/hydra",
        };
        let target = super::super::WebhookTarget {
            client_id: "rp".into(),
            url: url.into(),
        };
        let event = uuid::Uuid::new_v4();
        let key = super::super::SigningKey::ephemeral();
        let ids =
            super::super::enqueue_pending(db, &key, issuers, event, "u-1", Utc::now(), &[target])
                .await
                .unwrap();
        super::super::confirm_event(db, event).await.unwrap();
        find_by_id(db, &ids[0]).await.unwrap().unwrap()
    }

    /// [`post_set`] with the unguarded client, since the guarded one refuses a loopback target.
    async fn post_and_record(db: &DbPool, row: &OutboxRow, timeout: Duration) -> OutboxRow {
        let outcome = post_set(crate::outbound::client(true), row, timeout).await;
        let cfg = crate::config::WebhookConfig::default();
        record_outcome(db, row, outcome, &cfg).await.unwrap();
        find_by_id(db, &row.id).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn a_refused_set_is_retried_with_the_receivers_code_as_last_error() {
        let refusal = r#"{"err":"invalid_key","description":"no key fits"}"#;
        let receiver = Receiver::start(vec![Reply::status(400).body(refusal)]).await;
        let db = crate::db::test_pool().await;
        let row = set_row(&db, &receiver.url("/purged")).await;
        let row = post_and_record(&db, &row, DELIVERY_TIMEOUT).await;
        assert_eq!(
            (row.state.as_str(), row.attempts, row.last_error.as_deref()),
            (
                state::CONFIRMED,
                1,
                Some("HTTP 400 Bad Request: invalid_key")
            )
        );

        let received = receiver.received();
        let [r] = &received[..] else {
            panic!("one request: {received:?}");
        };
        let header = |name: &str| r.headers.get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("accept"), Some("application/json"));
        assert_eq!(header("content-type"), Some("application/secevent+jwt"));
        assert_eq!(header("x-forseti-event"), Some(row.event_id.as_str()));
        assert_eq!(r.body, row.payload);

        let row = post_and_record(&db, &row, DELIVERY_TIMEOUT).await;
        assert!(row.delivered_at.is_some());
        assert_eq!(row.last_error, None);
    }

    #[tokio::test]
    async fn a_refusal_without_a_usable_code_keeps_the_plain_status() {
        let err = |code: &str| serde_json::json!({ "err": code }).to_string();
        let longest = "a".repeat(64);
        let oversized = serde_json::json!({
            "err": "invalid_key",
            "description": "x".repeat(REFUSAL_BODY_LIMIT),
        });
        let db = crate::db::test_pool().await;
        for (body, code) in [
            (err(&longest), Some(longest.as_str())),
            (err(&"a".repeat(65)), None),
            (err(""), None),
            (err("Invalid_Key"), None),
            (err("invalid-key"), None),
            (err("<b>invalid_key</b>"), None),
            (err("invalid_key\n"), None),
            (r#"{"err":400}"#.to_string(), None),
            (r#"{"error":"invalid_key"}"#.to_string(), None),
            ("<html>nope</html>".to_string(), None),
            (String::new(), None),
            (oversized.to_string(), None),
        ] {
            let receiver = Receiver::start(vec![Reply::status(400).body(&body)]).await;
            let row = set_row(&db, &receiver.url("/purged")).await;
            let row = post_and_record(&db, &row, DELIVERY_TIMEOUT).await;
            let expected = match code {
                Some(code) => format!("HTTP 400 Bad Request: {code}"),
                None => "HTTP 400 Bad Request".to_string(),
            };
            assert_eq!(row.last_error, Some(expected), "{body}");
            assert_eq!((row.state.as_str(), row.attempts), (state::CONFIRMED, 1));
        }
    }

    #[tokio::test]
    async fn a_refusal_whose_body_stalls_ends_with_the_timeout() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/purged", listener.local_addr().unwrap());
        let stalled = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let _ = conn.read(&mut [0; 4096]).await.unwrap();
            conn.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 99\r\n\r\n{\"err\":")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let db = crate::db::test_pool().await;
        let row = set_row(&db, &url).await;
        let row = tokio::time::timeout(
            Duration::from_secs(8),
            post_and_record(&db, &row, Duration::from_secs(1)),
        )
        .await
        .expect("the attempt ends with its timeout");
        stalled.abort();
        assert_eq!(row.last_error.as_deref(), Some("HTTP 400 Bad Request"));
        assert_eq!((row.state.as_str(), row.attempts), (state::CONFIRMED, 1));
    }

    #[tokio::test]
    async fn a_hook_row_reaches_a_hostname_the_guarded_client_refuses() {
        let receiver = Receiver::start_on_localhost(Vec::new()).await;
        let url = receiver.url("/named");
        let db = crate::db::test_pool().await;
        let id = insert_test_hook_row(&db, state::CONFIRMED, "t", &url).await;
        let hooks = resolver();
        assert_eq!(drain(&db, Some(&hooks)).await.claimed, 1);
        let row = find_by_id(&db, &id).await.unwrap().unwrap();
        assert!(row.delivered_at.is_some(), "{:?}", row.last_error);
        assert_eq!(receiver.received().len(), 1);

        let guarded = crate::outbound::client(false).post(&url).send().await;
        assert!(guarded.is_err(), "{guarded:?}");
        assert_eq!(receiver.received().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_hook_row_retries_on_the_worker_schedule() {
        let receiver = Receiver::start(vec![
            Reply::status(503).header("Retry-After", "0").body("busy"),
        ])
        .await;
        let db = crate::db::test_pool().await;
        let id = insert_test_hook_row(&db, state::CONFIRMED, "t", &receiver.url("/h")).await;
        // The helper's row is old enough to age out; a fresh one is retried.
        let (fresh, now) = (id.clone(), crate::db::now_rfc3339());
        let created_at = now.clone();
        let reset = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |conn| {
                diesel::update(webhook_outbox::table.filter(webhook_outbox::id.eq(&fresh)))
                    .set(webhook_outbox::created_at.eq(&created_at))
                    .execute(conn)
            })?)
        };
        reset.await.unwrap();
        let hooks = resolver();
        drain(&db, Some(&hooks)).await;
        let row = find_by_id(&db, &id).await.unwrap().unwrap();
        assert_eq!(
            (row.state.as_str(), row.attempts, row.last_error.as_deref()),
            (state::CONFIRMED, 1, Some("HTTP 503 Service Unavailable"))
        );
        assert!(row.next_attempt_at > now);
        assert!(!row.payload.is_empty(), "the retry needs the body");
        assert_eq!(receiver.received().len(), 1);
    }

    #[tokio::test]
    async fn a_requeued_dead_hook_row_is_delivered() {
        let receiver = Receiver::start(Vec::new()).await;
        let db = crate::db::test_pool().await;
        let id = insert_test_hook_row(&db, state::DEAD, "t", &receiver.url("/requeued")).await;
        let hooks = resolver();
        assert_eq!(drain(&db, Some(&hooks)).await.fetched, 0);
        assert!(requeue_dead(&db, &id).await.unwrap());
        assert_eq!(drain(&db, Some(&hooks)).await.claimed, 1);
        let row = find_by_id(&db, &id).await.unwrap().unwrap();
        assert!(row.delivered_at.is_some());
        assert_eq!(receiver.received().len(), 1);
    }

    #[tokio::test]
    async fn a_requeued_row_that_fails_once_is_retried() {
        let receiver = Receiver::start(vec![Reply::status(503)]).await;
        let db = crate::db::test_pool().await;
        let id = insert_test_hook_row(&db, state::DEAD, "t", &receiver.url("/requeued")).await;
        assert!(requeue_dead(&db, &id).await.unwrap());
        let hooks = resolver();
        assert_eq!(drain(&db, Some(&hooks)).await.claimed, 1);
        let row = find_by_id(&db, &id).await.unwrap().unwrap();
        assert_eq!((row.state.as_str(), row.attempts), (state::CONFIRMED, 1));
    }

    #[test]
    fn a_hook_request_joins_an_auth_cookie_and_drops_an_invalid_header() {
        let mut auth = HeaderMap::new();
        auth.insert(COOKIE, HeaderValue::from_static("k=v"));
        let headers = [
            ("Cookie".to_string(), "a=b".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ];
        let call = HookCall {
            method: &reqwest::Method::TRACE,
            url: "http://127.0.0.1:9/h",
            headers: &headers,
            auth: &auth,
            trigger_id: "t",
            body: "{}",
        };
        let req = call
            .request(crate::outbound::client(true), "r")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(req.headers()[COOKIE], "a=b; k=v");
        assert!(req.headers()[COOKIE].is_sensitive());
        assert_eq!(req.headers()[CONTENT_TYPE], "application/json");
        assert!(req.body().is_none());

        let bad = [("X-Bad".to_string(), "a\nb".to_string())];
        let call = HookCall {
            headers: &bad,
            method: &reqwest::Method::POST,
            ..call
        };
        assert!(call.request(crate::outbound::client(true), "r").is_err());
    }

    #[test]
    fn redrains_only_after_a_full_batch_with_a_claim() {
        for (fetched, claimed, again) in [
            (DRAIN_BATCH, 1, true),
            (DRAIN_BATCH, DRAIN_BATCH, true),
            (DRAIN_BATCH, 0, false),
            (DRAIN_BATCH - 1, DRAIN_BATCH - 1, false),
            (0, 0, false),
        ] {
            assert_eq!(
                redrain_immediately(Drained { fetched, claimed }),
                again,
                "{fetched} {claimed}"
            );
        }
    }

    #[test]
    fn backoff_grows_with_attempt_and_caps() {
        const CAP: i64 = 6 * 60 * 60;
        // Average across runs to smooth the ±25% jitter.
        let avg = |attempt: i32| -> f64 {
            let n = 50;
            (0..n)
                .map(|_| backoff_seconds(attempt, CAP) as f64)
                .sum::<f64>()
                / n as f64
        };
        let a1 = avg(1);
        let a3 = avg(3);
        let a6 = avg(6);
        assert!(
            a1 < a3,
            "attempt 1 ({}s) should be < attempt 3 ({}s)",
            a1,
            a3
        );
        assert!(
            a3 < a6,
            "attempt 3 ({}s) should be < attempt 6 ({}s)",
            a3,
            a6
        );
        for _ in 0..50 {
            let v = backoff_seconds(20, CAP);
            assert!(v >= (CAP as f64 * 0.74) as i64);
            assert!(v <= (CAP as f64 * 1.26) as i64);
        }
        for _ in 0..20 {
            assert!(backoff_seconds(0, CAP) >= 1);
        }
    }

    #[test]
    fn backoff_survives_misconfigured_cap() {
        // i64::MAX as cap_secs would overflow the f64 jitter math without the clamp.
        for attempt in [0, 5, 20] {
            let v = backoff_seconds(attempt, i64::MAX);
            assert!(v >= 1, "backoff must be positive, got {v}");
        }
        // Zero / negative caps must not panic random_range.
        assert!(backoff_seconds(3, 0) >= 1);
        assert!(backoff_seconds(3, -1) >= 1);
    }

    #[test]
    fn aged_out_boundary() {
        const MAX: i64 = 72;
        let fresh = crate::db::now_rfc3339();
        assert!(!aged_out("row-1", &fresh, MAX));
        let old = crate::db::rfc3339(Utc::now() - chrono::Duration::hours(MAX + 1));
        assert!(aged_out("row-2", &old, MAX));
        // Unparseable timestamp is treated as aged-out (fail-closed).
        assert!(aged_out("row-3", "not-a-date", MAX));
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn the_reconciler_settles_stuck_rows_as_soon_as_it_starts() {
        use crate::webhook::{SetIssuers, SigningKey, WebhookTarget, enqueue_pending, find_by_id};
        let db = crate::db::test_pool().await;
        let identity = IdentityImpl::for_test(&db);
        let issuers = SetIssuers {
            set: "https://forseti.example.com",
            subject: "https://forseti.example.com",
        };
        let target = WebhookTarget {
            client_id: "rp".into(),
            url: "https://rp.example.com/hook".into(),
        };
        let ids = enqueue_pending(
            &db,
            &SigningKey::ephemeral(),
            issuers,
            uuid::Uuid::new_v4(),
            "gone",
            Utc::now(),
            &[target],
        )
        .await
        .unwrap();
        let age = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                use diesel::prelude::*;
                diesel::update(crate::schema::webhook_outbox::table)
                    .set(crate::schema::webhook_outbox::created_at.eq("2000-01-01T00:00:00Z"))
                    .execute(c)
            })?)
        };
        age.await.unwrap();

        let shutdown = CancellationToken::new();
        let task = spawn_reconcile(db.clone(), identity, 60, shutdown.clone());
        let settled = tokio::time::timeout(Duration::from_secs(20), async {
            while find_by_id(&db, &ids[0]).await.unwrap().unwrap().state != state::CONFIRMED {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        shutdown.cancel();
        task.await.unwrap();
        assert!(settled.is_ok(), "still pending");
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn the_tick_deletes_unopened_secrets_past_the_larger_age() {
        use crate::flash::{CLAIM_CODE_TTL_SECONDS, SecretReveal, tests as reveals};
        for (reveal_ttl, young, old) in [
            (60, CLAIM_CODE_TTL_SECONDS - 60, CLAIM_CODE_TTL_SECONDS + 1),
            (3600, CLAIM_CODE_TTL_SECONDS + 60, 3601),
        ] {
            let db = crate::db::test_pool().await;
            let mut tokens = Vec::new();
            for age in [young, old] {
                let secret = SecretReveal::ClientSecretRotated { secret: "s".into() };
                let token = crate::flash::store_secret_reveal(&db, reveal_ttl, secret)
                    .await
                    .unwrap();
                reveals::age(&db, &token, age).await;
                tokens.push(token);
            }
            let shutdown = CancellationToken::new();
            let identity = IdentityImpl::for_test(&db);
            let task = spawn_reconcile(db.clone(), identity, reveal_ttl, shutdown.clone());
            let pruned = tokio::time::timeout(Duration::from_secs(20), async {
                while reveals::stored(&db, &tokens[1]).await {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            shutdown.cancel();
            task.await.unwrap();
            assert!(pruned.is_ok(), "still stored with a TTL of {reveal_ttl}");
            assert!(reveals::stored(&db, &tokens[0]).await);
        }
    }
}
