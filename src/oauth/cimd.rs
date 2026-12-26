//! Client resolution for URL-shaped client_ids per
//! draft-ietf-oauth-client-id-metadata-document, with per-IP and global limits
//! on client_ids not seen before and the matching client upserted. Fetching and
//! caching live in [`cimd_fetch`].

use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::CIMD_BASE_SCOPES;
use super::cimd_fetch::{self, CimdDocument};
use crate::audit::{self, AuditCtx, AuditEvent, action};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::backend::oauth::OAuthClient;
use crate::config::{CimdConfig, OAuthConfig};
use crate::limits::CimdIpLimit;
use crate::oauth_client_metadata::{self, source};
use crate::protected_resource;
use crate::rate_limit;
use crate::resource_registry;
use crate::state::AppState;

/// Cap on dropped scope names logged per request, and on each name's length.
const MAX_DROPPED_LOGGED: usize = 5;
const MAX_DROPPED_NAME_CHARS: usize = 64;
/// Cap on scope entries kept on the Hydra row (existing entries survive first).
const MAX_SCOPE_ENTRIES: usize = 256;
/// Cap on non-document `localhost` redirect literals kept on the Hydra row; past it the first
/// one not requested within [`LOGIN_LIFETIME`] is evicted.
const MAX_LOOPBACK_LITERALS: usize = 5;
/// Cap that literals requested within [`LOGIN_LIFETIME`] may grow the list to.
const MAX_LIVE_LOOPBACK_LITERALS: usize = 32;
/// Live literals one requester may own on a client's row; its next port evicts its own.
const MAX_LIVE_LITERALS_PER_REQUESTER: usize = 8;
/// How long a pending login can resume: Hydra's default `ttl.login_consent_request`.
const LOGIN_LIFETIME: Duration = Duration::from_secs(30 * 60);
const UPSERT_LOCK_ENTRIES: u64 = 1024;
/// Document field caps; the redirect caps match the native backend's request-URI limits.
const MAX_DOC_REDIRECT_URIS: usize = 20;
const MAX_DOC_REDIRECT_URI_BYTES: usize = 512;
pub(super) const MAX_CLIENT_NAME_CHARS: usize = 128;

/// Rate-limit defaults for `GET /oauth2/authorize`, mirroring the DCR proxy's:
/// per-IP 10/min + 100/hour, global 40/min + 400/hour, both for client_ids
/// not seen before only (see [`registered`]).
pub(crate) const DEFAULT_CIMD_IP_RATE_PER_MINUTE: u32 = 10;
pub(crate) const DEFAULT_CIMD_IP_RATE_PER_HOUR: u32 = 100;
const DEFAULT_CIMD_GLOBAL_RATE_PER_MINUTE: u32 = 40;
const DEFAULT_CIMD_GLOBAL_RATE_PER_HOUR: u32 = 400;

/// Standing-count ceilings, applied only when a brand-new client_id turns up.
/// The rate limits bound how fast clients can be registered; these bound how
/// many can exist, which is the part an unauthenticated caller with time on
/// their hands would otherwise run away with.
const DEFAULT_CIMD_MAX_CLIENTS: u32 = 500;
const DEFAULT_CIMD_MAX_CLIENTS_PER_HOST: u32 = 250;

/// Global per-minute and per-hour limits on document fetches for client_ids
/// not seen before (see [`registered`]). `0` disables a window.
pub(crate) struct CimdGlobalLimit {
    minute: rate_limit::KeyedQuota,
    hour: rate_limit::KeyedQuota,
}

impl CimdGlobalLimit {
    const KEY: &'static str = "cimd";

    fn new(per_minute: u32, per_hour: u32) -> Self {
        Self {
            minute: rate_limit::KeyedQuota::bounded(
                std::time::Duration::from_secs(60),
                per_minute as usize,
                rate_limit::MAX_KEYS,
            ),
            hour: rate_limit::KeyedQuota::bounded(
                std::time::Duration::from_secs(3600),
                per_hour as usize,
                rate_limit::MAX_KEYS,
            ),
        }
    }

    pub(crate) fn from_config(cimd: &CimdConfig) -> Self {
        Self::new(
            cimd.global_rate_per_minute
                .unwrap_or(DEFAULT_CIMD_GLOBAL_RATE_PER_MINUTE),
            cimd.global_rate_per_hour
                .unwrap_or(DEFAULT_CIMD_GLOBAL_RATE_PER_HOUR),
        )
    }

    /// `Err` carries the wait until the refusing window frees a slot.
    pub(crate) fn try_admit(&self) -> Result<(), std::time::Duration> {
        self.minute.try_admit(Self::KEY)?;
        self.hour.try_admit(Self::KEY)
    }
}

/// A `localhost` literal requested within [`LOGIN_LIFETIME`]: when last, and who first.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LiteralAge {
    at: Instant,
    owner: Arc<str>,
}

/// [`LiteralAge`] per `(client_id, literal)` on a Hydra row, in this process.
pub(crate) struct LoopbackAges(moka::sync::Cache<(String, String), LiteralAge>);

impl LoopbackAges {
    /// Room for [`MAX_LIVE_LOOPBACK_LITERALS`] per client the ceiling admits, or per default
    /// ceiling when it's lifted.
    pub(crate) fn from_config(cimd: &CimdConfig) -> Self {
        let clients = match cimd.max_clients.unwrap_or(DEFAULT_CIMD_MAX_CLIENTS) {
            0 => DEFAULT_CIMD_MAX_CLIENTS,
            n => n,
        };
        Self::new(u64::from(clients) * MAX_LIVE_LOOPBACK_LITERALS as u64)
    }

    fn new(capacity: u64) -> Self {
        Self(
            moka::sync::Cache::builder()
                .max_capacity(capacity)
                .time_to_live(LOGIN_LIFETIME)
                .build(),
        )
    }

    /// `None` when unknown or old: after a restart or on another replica eviction is by row order.
    fn live(&self, client_id: &str, literal: &str, now: Instant) -> Option<LiteralAge> {
        self.0
            .get(&(client_id.to_string(), literal.to_string()))
            .filter(|a| now.saturating_duration_since(a.at) < LOGIN_LIFETIME)
    }

    /// The first owner keeps a live literal, so a repeat request can't move it into another's quota.
    fn record(&self, client_id: &str, literal: &str, requester: &str, now: Instant) {
        let owner = self
            .live(client_id, literal, now)
            .map_or_else(|| Arc::from(requester), |a| a.owner);
        self.0.insert(
            (client_id.to_string(), literal.to_string()),
            LiteralAge { at: now, owner },
        );
    }

    /// After a row write: forget the literals `before` held and `after` doesn't, record `literal`.
    fn commit(
        &self,
        client_id: &str,
        before: &[String],
        after: &[String],
        literal: Option<&str>,
        requester: &str,
        now: Instant,
    ) {
        for u in before {
            if is_localhost_http(u) && !after.contains(u) {
                self.0.invalidate(&(client_id.to_string(), u.clone()));
            }
        }
        if let Some(literal) = literal {
            self.record(client_id, literal, requester, now);
        }
    }
}

/// The limiter key of the client IP, one shared owner without one.
fn requester_key(ip: Option<IpAddr>) -> String {
    ip.map_or_else(
        || "unknown".to_string(),
        |ip| crate::client_ip::limiter_key(ip).to_string(),
    )
}

/// Serialises the count against the ceilings and the insert of the row it lets in.
static NEW_ROW_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Serialises the writes to one client and its metadata row within this process.
static UPSERT_LOCKS: LazyLock<moka::sync::Cache<String, Arc<tokio::sync::Mutex<()>>>> =
    LazyLock::new(|| {
        moka::sync::Cache::builder()
            .max_capacity(UPSERT_LOCK_ENTRIES)
            .time_to_idle(Duration::from_secs(60))
            .build()
    });

/// Held while a client and its metadata row are written or deleted.
pub(crate) async fn lock_client(client_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = UPSERT_LOCKS.get_with(client_id.to_string(), Arc::default);
    lock.lock_owned().await
}

/// Whether `client_id` is URL-shaped, so it names a CIMD document. `http://`
/// counts only under `[oauth.cimd].allow_private_targets` (loopback fixture
/// servers).
pub(crate) fn client_id_is_cimd(client_id: Option<&str>, allow_private: bool) -> bool {
    client_id
        .is_some_and(|c| c.starts_with("https://") || (allow_private && c.starts_with("http://")))
}

/// The host of a CIMD client_id URL: what its operator provably controls, so
/// it labels the client ahead of the document's self-asserted `client_name`.
pub(crate) fn cimd_host(client_id: &str) -> Option<String> {
    url::Url::parse(client_id)
        .ok()?
        .host_str()
        .map(str::to_string)
}

/// Resolve a CIMD client from the request's parameters: fetch and validate its
/// document, then register or refresh the client. `Ok` without any work when
/// `client_id` is not URL-shaped; `Err` carries the response to send instead.
/// `ip` is charged per IP for a `client_id` that isn't [`registered`], and for one that is when
/// rejected or when it would evict another requester's live `localhost` literal.
pub(crate) async fn resolve(
    state: &AppState,
    actx: &AuditCtx,
    params: &[(String, String)],
    ip: Option<IpAddr>,
) -> Result<(), Response> {
    let param = |k: &str| {
        params
            .iter()
            .find(|(pk, _)| pk == k)
            .map(|(_, v)| v.as_str())
    };

    // Non-CIMD requests are passed through by the router's outer layer;
    // this check keeps the handler safe on its own.
    let Some(client_id) = param("client_id")
        .filter(|c| client_id_is_cimd(Some(c), state.cfg.oauth.cimd.allow_private_targets))
    else {
        return Ok(());
    };
    let client_id = client_id.to_string();
    let request_redirect_uri = param("redirect_uri").unwrap_or("").to_string();
    let requested_scope = param("scope").unwrap_or("").to_string();

    let meta_row = cimd_row(state, actx, &client_id, ip, true).await?;

    // A known client pays only on rejection, so many users behind one NAT can sign in to it.
    let known = registered(meta_row.as_ref());
    if !known {
        state.limits.cimd_ip.admit(ip)?;
    }

    let Ok(doc_url) = url::Url::parse(&client_id) else {
        return Err(reject(
            state,
            actx,
            &client_id,
            "client_id is not a valid URL",
            ip,
            known,
        )
        .await);
    };
    if let Some(reason) =
        host_policy_violation(&doc_url, &state.cfg.oauth.cimd.allowed_client_hosts)
    {
        return Err(reject(state, actx, &client_id, &reason, ip, known).await);
    }
    if !known {
        admit_globally(state, &client_id)?;
    }
    let doc = match cimd_fetch::fetch_document(state, &client_id, &doc_url).await {
        Ok(d) => d,
        Err(e) => return Err(reject(state, actx, &client_id, &e.to_string(), ip, known).await),
    };
    // On Ory a `localhost` port variant is stored for Hydra's exact match, so it must be storable.
    let matched = match match_redirect_uri(&request_redirect_uri, &doc.redirect_uris).filter(|m| {
        !cfg!(feature = "oauth-ory")
            || *m != RedirectMatch::LoopbackPort
            || !is_localhost_http(&request_redirect_uri)
            || storable_literal(&request_redirect_uri, &doc.redirect_uris)
    }) {
        Some(m) => m,
        None => {
            return Err(reject(
                state,
                actx,
                &client_id,
                "redirect_uri does not match the client metadata document",
                ip,
                known,
            )
            .await);
        }
    };

    let resources = request_resources(params);
    let scopes = discover_scopes(
        state,
        actx,
        doc.scope.as_deref(),
        &requested_scope,
        &resources,
    )
    .await;
    if !scopes.dropped.is_empty() {
        tracing::warn!(
            client_id,
            dropped = scopes.dropped.len(),
            names = ?scopes.dropped_for_log(),
            "cimd: requested scopes outside the allowlist kept off the client"
        );
    }

    // One Hydra read per warm authorize; the write path reads again under
    // its lock. Trade-off: the warm path could avoid it by also persisting the
    // known redirect set Forseti-side, but a second copy would drift.
    let mut existing = hydra_client(state, &client_id).await?;

    // Warm path: unchanged document + already-registered redirect_uri + no
    // allowlisted requested scope missing from the row means the Hydra row and
    // metadata row are both current, so every write is skipped.
    //
    // The scope term is load-bearing. `scope_union` is the only thing that
    // widens a CIMD client's ceiling, and the document hash is not a proxy for
    // it: the document belongs to the client vendor and stays byte-identical
    // for months, while a resource server's scopes reach the allowlist through
    // config. Once the operator adds one, the next request naming it misses
    // here and the union adds it. Dropped scopes are left out of the check, or
    // a request naming one would take the cold path every time. A full row
    // counts as covered: the union could not add the missing scope anyway.
    let doc_hash = hex::encode(doc.raw_hash);
    let row_scope = existing.as_ref().and_then(|c| c.scope.as_deref());
    let scope_covered = scopes_already_on_row(row_scope, &scopes.kept);
    let ceiling_full = !scope_covered && scope_ceiling_full(row_scope);
    if ceiling_full {
        tracing::warn!(
            client_id,
            "cimd: scope ceiling holds {MAX_SCOPE_ENTRIES} entries; requested scope not added"
        );
    }
    let warm = meta_row
        .as_ref()
        .is_some_and(|r| r.cimd_doc_hash.as_deref() == Some(doc_hash.as_str()))
        && existing
            .as_ref()
            .and_then(|c| c.redirect_uris.as_ref())
            .is_some_and(|uris| redirect_registered(&request_redirect_uri, uris))
        && (scope_covered || ceiling_full);

    // Native matches loopback ports at authorize, Hydra only on IP literals.
    let loopback_literal = (cfg!(feature = "oauth-ory")
        && matched == RedirectMatch::LoopbackPort
        && is_localhost_http(&request_redirect_uri))
    .then_some(request_redirect_uri.as_str());
    let now = Instant::now();
    let requester = requester_key(ip);
    let ages = &state.limits.cimd_loopback;
    if !warm {
        let _guard = lock_client(&client_id).await;
        // Another request or an operator's delete may have finished since the first read.
        let row = cimd_row(state, actx, &client_id, ip, known).await?;
        existing = hydra_client(state, &client_id).await?;
        if known && !registered(row.as_ref()) {
            state.limits.cimd_ip.admit(ip)?;
            admit_globally(state, &client_id)?;
        }
        if row.is_none() {
            // Not created by a CIMD flow, which would silently rewrite its redirects.
            if existing.is_some() {
                return Err(reject(
                    state,
                    actx,
                    &client_id,
                    "client_id is registered but not tracked as a CIMD client; \
                     an operator has to delete the client first",
                    ip,
                    false,
                )
                .await);
            }
            // Before the client: one left without a row by a cut request stays refused.
            insert_new_row(state, actx, &client_id, &doc_url, ip).await?;
        }
        let before = existing
            .as_ref()
            .and_then(|c| c.redirect_uris.clone())
            .unwrap_or_default();
        let redirect_uris = row_redirect_uris(
            &state.limits.cimd_ip,
            ip,
            &doc.redirect_uris,
            &before,
            loopback_literal,
            |u| ages.live(&client_id, u, now),
            now,
        )?;
        let after = redirect_uris.clone();
        let created = existing.is_none();
        if let Err(reason) = upsert_client(
            state,
            &client_id,
            &doc,
            existing,
            &scopes.kept,
            redirect_uris,
        )
        .await
        {
            tracing::error!(client_id, error = %reason, "cimd: hydra client upsert failed");
            if created && !registered(row.as_ref()) && create_refused(&reason) {
                drop_refused_row(state, &client_id).await;
            }
            return Err((
                StatusCode::BAD_GATEWAY,
                "cimd: client registration unavailable",
            )
                .into_response());
        }
        ages.commit(
            &client_id,
            &before,
            &after,
            loopback_literal,
            &requester,
            now,
        );
        if let Err(e) =
            oauth_client_metadata::set_cimd_doc_hash(&state.db, &client_id, &doc_hash).await
        {
            // Non-fatal: the flow is complete; the next visit just takes the cold path.
            tracing::warn!(error = ?e, client_id, "cimd: doc hash store failed");
        }
    } else if let Some(literal) = loopback_literal {
        ages.record(&client_id, literal, &requester, now);
    }

    let ev = AuditEvent::new(action::OAUTH_CIMD_CLIENT_SEEN)
        .with_ctx(actx)
        .target(audit::target_kind::OAUTH_CLIENT, client_id.clone())
        .metadata(audit_metadata!("client_id" => client_id));
    let _ = audit::log(&state.db, ev).await;

    Ok(())
}

/// Whether a failed create is known to have stored no client. A lost answer says nothing.
fn create_refused(error: &anyhow::Error) -> bool {
    #[cfg(feature = "oauth-ory")]
    {
        error.is::<crate::backend::oauth::ClientRefused>()
    }
    #[cfg(feature = "oauth-native")]
    {
        let _ = error;
        true
    }
}

/// Drops the row of a document the OAuth server refuses, or it would hold a ceiling slot that no
/// admin page shows. Runs under the client's lock, and only when the client is confirmed absent.
async fn drop_refused_row(state: &AppState, client_id: &str) {
    match state.oauth.get_client_opt(client_id).await {
        Ok(None) => {
            if let Err(e) = oauth_client_metadata::delete(&state.db, client_id).await {
                tracing::error!(error = ?e, client_id, "cimd: dropping a refused client's row failed");
            }
        }
        Ok(Some(_)) => {}
        Err(e) => {
            tracing::warn!(error = ?e, client_id, "cimd: refused client's row kept, client lookup failed");
        }
    }
}

/// Whether the row's client was registered at least once: the hash is stored after the client,
/// so a row without one is a first sighting that never finished.
fn registered(row: Option<&oauth_client_metadata::Row>) -> bool {
    row.is_some_and(|r| r.cimd_doc_hash.is_some())
}

/// The CIMD metadata row, or `None` when absent. A row of another source is refused, since a
/// CIMD flow must never mutate an admin/DCR client, and charged to `ip` with `charge`.
async fn cimd_row(
    state: &AppState,
    actx: &AuditCtx,
    client_id: &str,
    ip: Option<IpAddr>,
    charge: bool,
) -> Result<Option<oauth_client_metadata::Row>, Response> {
    match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(Some(row)) if row.source != source::CIMD => Err(reject(
            state,
            actx,
            client_id,
            "client_id collides with an existing non-CIMD client",
            ip,
            charge,
        )
        .await),
        Ok(row) => Ok(row),
        Err(e) => {
            tracing::error!(error = ?e, "cimd: client metadata lookup failed");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "cimd: metadata lookup unavailable",
            )
                .into_response())
        }
    }
}

/// Charge the global first-sighting windows; `Err` is the 429.
fn admit_globally(state: &AppState, client_id: &str) -> Result<(), Response> {
    state.limits.cimd_global.try_admit().map_err(|wait| {
        tracing::trace!(%client_id, "cimd: global first-sighting limit triggered");
        rate_limit::too_many_requests(Some(rate_limit::retry_after_secs(wait)))
    })
}

/// Insert the metadata row of a new client while the ceilings have room.
async fn insert_new_row(
    state: &AppState,
    actx: &AuditCtx,
    client_id: &str,
    doc_url: &url::Url,
    ip: Option<IpAddr>,
) -> Result<(), Response> {
    let _guard = NEW_ROW_LOCK.lock().await;
    if let Some(reason) = over_client_ceiling(state, doc_url).await {
        return Err(reject(state, actx, client_id, &reason, ip, false).await);
    }
    oauth_client_metadata::insert_or_get_cimd(&state.db, client_id, chrono::Utc::now())
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "cimd: metadata row insert failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "cimd: metadata write unavailable",
            )
                .into_response()
        })
}

/// The Hydra client, or `None` when absent; `Err` is the 502.
async fn hydra_client(state: &AppState, client_id: &str) -> Result<Option<OAuthClient>, Response> {
    state.oauth.get_client_opt(client_id).await.map_err(|e| {
        tracing::error!(client_id, error = %e, "cimd: hydra client lookup failed");
        (
            StatusCode::BAD_GATEWAY,
            "cimd: client registration unavailable",
        )
            .into_response()
    })
}

/// The reason a new CIMD client can't be registered right now, or `None` when
/// both ceilings still have room. A count failure refuses: the point of the
/// ceiling is that an unauthenticated caller can't grow the tables, and a DB
/// blip would otherwise be the way around it.
async fn over_client_ceiling(state: &AppState, doc_url: &url::Url) -> Option<String> {
    let cfg = &state.cfg.oauth.cimd;
    let max_total = cfg.max_clients.unwrap_or(DEFAULT_CIMD_MAX_CLIENTS);
    let max_host = cfg
        .max_clients_per_host
        .unwrap_or(DEFAULT_CIMD_MAX_CLIENTS_PER_HOST);
    if max_total == 0 && max_host == 0 {
        return None;
    }
    let origin = doc_url.origin().ascii_serialization();
    let (total, for_host) = match oauth_client_metadata::count_cimd(&state.db, &origin).await {
        Ok(counts) => counts,
        Err(e) => {
            tracing::error!(error = ?e, "cimd: client count failed");
            return Some("client registration is temporarily unavailable".to_string());
        }
    };
    if max_total > 0 && total >= max_total {
        tracing::warn!(
            total,
            max_total,
            "cimd: refusing a new client, global ceiling reached"
        );
        return Some("the CIMD client ceiling for this deployment has been reached".to_string());
    }
    if max_host > 0 && for_host >= max_host {
        tracing::warn!(
            %origin,
            for_host,
            max_host,
            "cimd: refusing a new client, per-host ceiling reached"
        );
        return Some("the CIMD client ceiling for this host has been reached".to_string());
    }
    None
}

/// Plain 400, never a redirect (the redirect_uri is untrusted); with `charge`, a spent `ip` gets the 429.
async fn reject(
    state: &AppState,
    actx: &AuditCtx,
    client_id: &str,
    reason: &str,
    ip: Option<IpAddr>,
    charge: bool,
) -> Response {
    if charge && let Err(limited) = state.limits.cimd_ip.admit(ip) {
        return limited;
    }
    tracing::warn!(client_id, reason, "cimd: authorization rejected");
    let ev = AuditEvent::new(action::OAUTH_CIMD_CLIENT_REJECTED)
        .with_ctx(actx)
        .severity(audit::severity::WARNING)
        .metadata(audit_metadata!("client_id" => client_id, "reason" => reason));
    let _ = audit::log(&state.db, ev).await;
    (StatusCode::BAD_REQUEST, format!("cimd: {reason}")).into_response()
}

/// `Some(reason)` when `[oauth.cimd].allowed_client_hosts` is non-empty and
/// the client_id URL's host is not on it (exact, case-insensitive). Empty
/// list = open (any host, consent-gated).
fn host_policy_violation(url: &url::Url, allowed: &[String]) -> Option<String> {
    if allowed.is_empty() {
        return None;
    }
    let host = url.host_str().unwrap_or("");
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(host)) {
        return None;
    }
    Some(format!(
        "client_id host {host:?} is not allowed by this server's [oauth.cimd].allowed_client_hosts policy"
    ))
}

/// Validate the parsed document per the CIMD draft's public-client subset.
/// `client_id` is the request's string, never a re-serialised `Url`.
pub(super) fn validate_doc(doc: &CimdDocument, client_id: &str) -> Result<(), String> {
    // Byte equality per the draft: the document must claim exactly the URL it was fetched from.
    if doc.client_id != client_id {
        return Err("document client_id does not equal the fetched URL".to_string());
    }
    if doc.token_endpoint_auth_method != "none" {
        return Err("only token_endpoint_auth_method \"none\" is supported".to_string());
    }
    // claude.ai's document also lists jwt-bearer; unsupported grants are dropped, not fatal.
    if !doc.grant_types.iter().any(|g| g == "authorization_code") {
        return Err("grant_types must include authorization_code".to_string());
    }
    if !doc.response_types.iter().any(|r| r == "code") {
        return Err("response_types must include code".to_string());
    }
    if doc.redirect_uris.is_empty() {
        return Err("redirect_uris must be a non-empty array of strings".to_string());
    }
    if doc.redirect_uris.len() > MAX_DOC_REDIRECT_URIS {
        return Err(format!(
            "redirect_uris must list at most {MAX_DOC_REDIRECT_URIS} entries"
        ));
    }
    for u in &doc.redirect_uris {
        if u.len() > MAX_DOC_REDIRECT_URI_BYTES {
            return Err(format!(
                "redirect_uri entry longer than {MAX_DOC_REDIRECT_URI_BYTES} bytes"
            ));
        }
        if !is_acceptable_redirect_entry(u) {
            return Err(format!(
                "redirect_uri entry not https or loopback http: {u}"
            ));
        }
        // RFC 6749 section 3.1.2; the store would refuse it after the row took a ceiling slot.
        if u.contains('#') || !store_accepts_web_uri(u) {
            return Err(format!(
                "redirect_uri entry with a fragment, userinfo or characters not allowed in a URI: {u}"
            ));
        }
    }
    Ok(())
}

fn supported_grant_types(requested: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter(|g| matches!(g.as_str(), "authorization_code" | "refresh_token"))
        .cloned()
        .collect()
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

fn is_localhost_http(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|u| u.scheme() == "http" && u.host_str() == Some("localhost"))
}

/// A `localhost` literal kept on the Hydra row: at most 512 bytes, no fragment or userinfo, and
/// a port variant of a document entry with the same query, byte for byte (none if it has none).
fn storable_literal(uri: &str, doc: &[String]) -> bool {
    uri.len() <= MAX_DOC_REDIRECT_URI_BYTES
        && url::Url::parse(uri).is_ok_and(|u| {
            u.scheme() == "http"
                && u.host_str() == Some("localhost")
                && u.fragment().is_none()
                && u.username().is_empty()
                && u.password().is_none()
                && doc.iter().any(|d| {
                    url::Url::parse(d).is_ok_and(|d| loopback_variant(&d, &u))
                        && raw_query(d) == raw_query(uri)
                })
        })
}

fn raw_query(uri: &str) -> Option<&str> {
    uri.split_once('#')
        .map_or(uri, |(u, _)| u)
        .split_once('?')
        .map(|(_, q)| q)
}

fn is_ip_loopback_http(uri: &str) -> bool {
    url::Url::parse(uri)
        .is_ok_and(|u| u.scheme() == "http" && matches!(u.host_str(), Some("127.0.0.1" | "[::1]")))
}

fn is_acceptable_redirect_entry(uri: &str) -> bool {
    let Ok(u) = url::Url::parse(uri) else {
        return false;
    };
    match u.scheme() {
        "https" => true,
        "http" => u.host_str().is_some_and(is_loopback_host),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectMatch {
    Exact,
    /// Matched a loopback document entry ignoring the port (RFC 8252 §7.3). On Ory a
    /// `localhost` literal is upserted onto the Hydra row; Hydra port-matches only IP literals.
    LoopbackPort,
}

/// Whether the client row already accepts `request_uri`: a loopback port matches its row entry
/// on native, and an IP-literal one on Ory, where only `localhost` needs a stored literal.
fn redirect_registered(request_uri: &str, row_uris: &[String]) -> bool {
    if cfg!(feature = "oauth-native") || is_ip_loopback_http(request_uri) {
        match_redirect_uri(request_uri, row_uris).is_some()
    } else {
        row_uris.iter().any(|u| u == request_uri)
    }
}

fn match_redirect_uri(request_uri: &str, doc_uris: &[String]) -> Option<RedirectMatch> {
    if doc_uris.iter().any(|d| d == request_uri) {
        return Some(RedirectMatch::Exact);
    }
    let req = url::Url::parse(request_uri).ok()?;
    if req.scheme() != "http" || !req.host_str().is_some_and(is_loopback_host) {
        return None;
    }
    doc_uris
        .iter()
        .any(|d| url::Url::parse(d).is_ok_and(|doc| loopback_variant(&doc, &req)))
        .then_some(RedirectMatch::LoopbackPort)
}

/// `req` is `doc` on its port, query aside: `http`, same host and path, and any port on an IP
/// literal (RFC 8252 section 7.3) or when `doc` names none.
fn loopback_variant(doc: &url::Url, req: &url::Url) -> bool {
    doc.scheme() == "http"
        && doc.host_str() == req.host_str()
        && doc.path() == req.path()
        && (matches!(doc.host_str(), Some("127.0.0.1" | "[::1]"))
            || doc.port().is_none()
            || doc.port() == req.port())
}

/// Scopes a CIMD request may union onto its client's Hydra row:
/// [`CIMD_BASE_SCOPES`], [`consent::SUPPORTED_SCOPES`](super::consent::SUPPORTED_SCOPES),
/// the keys of `[oauth].scope_descriptions`, `[oauth.cimd].client_scope_extra`
/// and the client document's own `scope`. The set is global, not per client.
struct ScopeAllowlist<'a> {
    allowed: std::collections::HashSet<&'a str>,
}

impl<'a> ScopeAllowlist<'a> {
    fn new(oauth: &'a OAuthConfig, doc_scope: Option<&'a str>) -> Self {
        let allowed = CIMD_BASE_SCOPES
            .iter()
            .chain(super::consent::SUPPORTED_SCOPES.iter())
            .copied()
            .chain(oauth.scope_descriptions.keys().map(String::as_str))
            .chain(
                oauth
                    .cimd
                    .client_scope_extra
                    .iter()
                    .flat_map(|e| e.split_whitespace()),
            )
            .chain(doc_scope.unwrap_or_default().split_whitespace())
            .filter(|s| !is_wildcard(s))
            .collect();
        Self { allowed }
    }

    /// Also admit the stored scopes of the registry rows the request names.
    fn with_registry(mut self, scopes: &'a [String]) -> Self {
        self.allowed.extend(
            scopes
                .iter()
                .map(String::as_str)
                .filter(|s| !is_wildcard(s)),
        );
        self
    }

    fn filter_requested<'r>(&self, requested: &'r str) -> ScopeFilter<'r> {
        let (kept, dropped): (Vec<&str>, Vec<&str>) = requested
            .split_whitespace()
            .partition(|s| !is_wildcard(s) && self.allowed.contains(s));
        ScopeFilter {
            kept: kept.join(" "),
            dropped,
        }
    }
}

/// `resource` values a request may name for registry scope lookup.
const MAX_REQUEST_RESOURCES: usize = 5;
/// One on-demand RFC 9728 re-fetch per registry resource per window.
pub(crate) const REFETCH_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// The request's `resource` values, trimmed, non-empty, at most
/// [`MAX_REQUEST_RESOURCES`].
fn request_resources(params: &[(String, String)]) -> Vec<&str> {
    params
        .iter()
        .filter(|(k, _)| k == "resource")
        .map(|(_, v)| v.trim())
        .filter(|v| !v.is_empty())
        .take(MAX_REQUEST_RESOURCES)
        .collect()
}

/// Counted rows any of `resources` names, deduplicated, in request order.
fn matched_rows<'a>(
    counted: &'a [resource_registry::ScopeRow],
    resources: &[&str],
) -> Vec<&'a resource_registry::ScopeRow> {
    let mut rows: Vec<&resource_registry::ScopeRow> = Vec::new();
    for raw in resources {
        if let Some(row) = resource_registry::match_counted(counted, raw)
            && !rows.iter().any(|r| r.id == row.id)
        {
            rows.push(row);
        }
    }
    rows
}

fn registry_scopes(rows: &[&resource_registry::ScopeRow]) -> Vec<String> {
    rows.iter().flat_map(|r| r.scopes.iter().cloned()).collect()
}

/// Filter the requested scopes against the global sources, then the stored
/// scopes of the registry rows the request's `resource=` values name, then,
/// if scopes are still dropped, once more after re-fetching one named row's
/// RFC 9728 document. The fetched URL comes from the stored row, never from
/// the request.
async fn discover_scopes<'r>(
    state: &AppState,
    actx: &AuditCtx,
    doc_scope: Option<&str>,
    requested: &'r str,
    resources: &[&str],
) -> ScopeFilter<'r> {
    let oauth = &state.cfg.oauth;
    let global = ScopeAllowlist::new(oauth, doc_scope).filter_requested(requested);
    if global.dropped.is_empty() || resources.is_empty() {
        return global;
    }
    let reg = match resource_registry::load_registry_scopes(&state.db).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = ?e, "cimd: registry scope lookup failed");
            return global;
        }
    };
    let rows = matched_rows(&reg.counted, resources);
    if rows.is_empty() {
        return global;
    }
    let stored = registry_scopes(&rows);
    let filter = ScopeAllowlist::new(oauth, doc_scope)
        .with_registry(&stored)
        .filter_requested(requested);
    if filter.dropped.is_empty() {
        return filter;
    }
    let Some(row) = rows.iter().find(|r| {
        protected_resource::has_fetchable_host(&r.resource)
            && state.limits.cimd_refetch.try_admit(&r.resource).is_ok()
    }) else {
        return filter;
    };
    let Some(check) = protected_resource::check(
        &row.resource,
        state.oauth.issuer(),
        oauth.cimd.allow_private_targets,
    )
    .await
    else {
        return filter;
    };
    let diff = match resource_registry::set_check_result(
        &state.db,
        row.id,
        check.status,
        check.scopes.as_deref(),
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = ?e, resource = %row.resource, "cimd: storing registry scopes failed");
            return filter;
        }
    };
    tracing::info!(
        resource = %row.resource,
        status = check.status,
        reason = check.reason.as_deref(),
        added = diff.as_ref().map_or(0, |d| d.added.len()),
        "cimd: re-fetched RFC 9728 metadata for a requested resource"
    );
    let Some(diff) = diff else {
        return filter;
    };
    let undescribed = resource_registry::undescribed_scopes(&oauth.scope_descriptions, &diff.added);
    if !undescribed.is_empty() {
        tracing::warn!(
            resource = %row.resource,
            count = undescribed.len(),
            names = ?scopes_for_log(&undescribed),
            "cimd: registry scopes without a description; the consent screen shows their raw names"
        );
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::RESOURCE_SCOPES_CHANGED)
            .with_ctx(actx)
            .target(audit::target_kind::RESOURCE, row.resource.clone())
            .metadata(audit_metadata!(
                "added" => diff.added.join(" "),
                "removed" => diff.removed.join(" "),
            )),
    )
    .await;
    let reg = match resource_registry::load_registry_scopes(&state.db).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = ?e, "cimd: registry scope lookup failed");
            return filter;
        }
    };
    if reg.budget_cut {
        tracing::warn!(
            budget = resource_registry::REGISTRY_SCOPE_BUDGET,
            "cimd: registry scopes exceed the budget; newer rows' scopes ignored"
        );
    }
    let stored = registry_scopes(&matched_rows(&reg.counted, resources));
    ScopeAllowlist::new(oauth, doc_scope)
        .with_registry(&stored)
        .filter_requested(requested)
}

/// Hydra's default `wildcard` strategy lets a `*` ceiling entry match other scopes.
fn is_wildcard(scope: &str) -> bool {
    scope.contains('*')
}

/// A request's `scope` split by [`ScopeAllowlist::filter_requested`].
struct ScopeFilter<'r> {
    /// Allowed entries, space-joined in request order.
    kept: String,
    dropped: Vec<&'r str>,
}

impl<'r> ScopeFilter<'r> {
    /// The dropped names bounded for a log line; the input is unauthenticated.
    fn dropped_for_log(&self) -> Vec<&'r str> {
        scopes_for_log(&self.dropped)
    }
}

/// Untrusted scope names bounded in count and length for a log line.
pub(crate) fn scopes_for_log<'s>(names: &[&'s str]) -> Vec<&'s str> {
    names
        .iter()
        .take(MAX_DROPPED_LOGGED)
        .map(|s| {
            s.char_indices()
                .nth(MAX_DROPPED_NAME_CHARS)
                .map_or(*s, |(i, _)| &s[..i])
        })
        .collect()
}

/// Whether every scope the request asks for is already on the Hydra row.
///
/// Gates the warm path: if the answer is no, the row needs a `scope_union`
/// write however unchanged the client's document is. An empty request asks
/// for nothing, so it is trivially covered.
fn scopes_already_on_row(existing_scope: Option<&str>, requested_scope: &str) -> bool {
    let have: std::collections::HashSet<&str> = existing_scope
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    requested_scope.split_whitespace().all(|s| have.contains(s))
}

/// Whether the Hydra row's `scope` already holds [`MAX_SCOPE_ENTRIES`] entries.
fn scope_ceiling_full(existing_scope: Option<&str>) -> bool {
    existing_scope
        .unwrap_or_default()
        .split_whitespace()
        .count()
        >= MAX_SCOPE_ENTRIES
}

/// The Hydra row's `scope` ceiling: existing entries (never shrink), then the
/// base scopes, `client_scope_extra`, the document's `scope` and the request's
/// `scope` values, deduplicated in that order and capped at
/// [`MAX_SCOPE_ENTRIES`], so request input never evicts operator or document
/// entries. `requested` must already be allowlisted. Returns the joined string
/// and whether the cap cut anything off.
fn scope_union(
    existing: Option<&str>,
    requested: &str,
    doc_scope: Option<&str>,
    extra: &[String],
) -> (String, bool) {
    let mut entries: Vec<String> = Vec::new();
    let mut push = |s: &str| {
        if !s.is_empty() && !entries.iter().any(|e| e == s) {
            entries.push(s.to_string());
        }
    };
    for s in existing.unwrap_or_default().split_whitespace() {
        push(s);
    }
    for s in CIMD_BASE_SCOPES {
        push(s);
    }
    for e in extra {
        for s in e.split_whitespace().filter(|s| !is_wildcard(s)) {
            push(s);
        }
    }
    for s in doc_scope
        .unwrap_or_default()
        .split_whitespace()
        .filter(|s| !is_wildcard(s))
    {
        push(s);
    }
    for s in requested.split_whitespace() {
        push(s);
    }
    let truncated = entries.len() > MAX_SCOPE_ENTRIES;
    entries.truncate(MAX_SCOPE_ENTRIES);
    (entries.join(" "), truncated)
}

/// Create or PUT-update the Hydra client for this CIMD URL. Updates start
/// from the existing record so unrelated fields — notably the `audience`
/// array the consent-time heal writes — survive Hydra's PUT-override.
/// Whether the native store takes an http(s) URI; it refuses fragments, userinfo and non-ASCII.
#[cfg(feature = "oauth-native")]
fn store_accepts_web_uri(uri: &str) -> bool {
    crate::oauth_native::clients::acceptable_web_uri(uri)
}

#[cfg(feature = "oauth-ory")]
fn store_accepts_web_uri(_: &str) -> bool {
    true
}

/// The document URIs, then on Ory the storable `localhost` literals carried over from `existing`
/// plus `literal`, in row order; `literal` counts as requested by `requester` at `now`. The
/// `true` means a live literal of another requester had to go.
fn merged_redirect_uris(
    doc: &[String],
    existing: &[String],
    literal: Option<&str>,
    requester: &str,
    age: impl Fn(&str) -> Option<LiteralAge>,
    now: Instant,
) -> (Vec<String>, bool) {
    let mut uris = doc.to_vec();
    if !cfg!(feature = "oauth-ory") {
        return (uris, false);
    }
    let current = |u: &str| Some(u) == literal;
    let mut extras: Vec<(&str, Option<LiteralAge>)> = Vec::new();
    for u in existing.iter().map(String::as_str).chain(literal) {
        if storable_literal(u, doc)
            && match_redirect_uri(u, doc) == Some(RedirectMatch::LoopbackPort)
            && !extras.iter().any(|(e, _)| *e == u)
        {
            let a = if current(u) {
                let owner = age(u).map_or_else(|| Arc::from(requester), |a| a.owner);
                Some(LiteralAge { at: now, owner })
            } else {
                age(u)
            };
            extras.push((u, a));
        }
    }
    while extras.len() > MAX_LOOPBACK_LITERALS {
        let Some(i) = extras.iter().position(|(u, a)| a.is_none() && !current(u)) else {
            break;
        };
        extras.remove(i);
    }
    let owned_by = |extras: &[(&str, Option<LiteralAge>)], owner: &str| {
        extras
            .iter()
            .filter(|(_, a)| a.as_ref().is_some_and(|a| &*a.owner == owner))
            .count()
    };
    while owned_by(&extras, requester) > MAX_LIVE_LITERALS_PER_REQUESTER {
        let Some(i) = extras
            .iter()
            .enumerate()
            .filter(|(_, (u, a))| !current(u) && a.as_ref().is_some_and(|a| &*a.owner == requester))
            .min_by_key(|(_, (_, a))| a.as_ref().map(|a| a.at))
            .map(|(i, _)| i)
        else {
            break;
        };
        extras.remove(i);
    }
    let mut evicts_foreign = false;
    while extras.len() > MAX_LIVE_LOOPBACK_LITERALS {
        let Some(i) = heaviest_owners_oldest(&extras, requester, literal) else {
            break;
        };
        extras.remove(i);
        evicts_foreign = true;
    }
    uris.extend(extras.iter().map(|(u, _)| (*u).to_string()));
    (uris, evicts_foreign)
}

/// Index of the least recently requested literal of the other requester owning the most live
/// ones; between equal owners, the one whose literal is older.
fn heaviest_owners_oldest(
    extras: &[(&str, Option<LiteralAge>)],
    requester: &str,
    literal: Option<&str>,
) -> Option<usize> {
    let mut owners: Vec<(&str, usize, usize, Instant)> = Vec::new();
    for (i, (u, a)) in extras.iter().enumerate() {
        let Some(a) = a else { continue };
        if Some(*u) == literal || &*a.owner == requester {
            continue;
        }
        match owners.iter_mut().find(|o| o.0 == &*a.owner) {
            Some(o) => {
                o.1 += 1;
                if a.at < o.3 {
                    (o.2, o.3) = (i, a.at);
                }
            }
            None => owners.push((&a.owner, 1, i, a.at)),
        }
    }
    owners
        .into_iter()
        .max_by(|x, y| x.1.cmp(&y.1).then(y.3.cmp(&x.3)))
        .map(|o| o.2)
}

/// [`merged_redirect_uris`], charging `ip` when another requester's live literal goes; `Err` is
/// the 429.
fn row_redirect_uris(
    limit: &CimdIpLimit,
    ip: Option<IpAddr>,
    doc: &[String],
    existing: &[String],
    literal: Option<&str>,
    age: impl Fn(&str) -> Option<LiteralAge>,
    now: Instant,
) -> Result<Vec<String>, Response> {
    let requester = requester_key(ip);
    let (uris, evicts_foreign) = merged_redirect_uris(doc, existing, literal, &requester, age, now);
    if evicts_foreign {
        limit.admit(ip)?;
    }
    Ok(uris)
}

async fn upsert_client(
    state: &AppState,
    client_id: &str,
    doc: &CimdDocument,
    existing: Option<OAuthClient>,
    requested_scope: &str,
    redirect_uris: Vec<String>,
) -> anyhow::Result<()> {
    let (scope, truncated) = scope_union(
        existing.as_ref().and_then(|c| c.scope.as_deref()),
        requested_scope,
        doc.scope.as_deref(),
        &state.cfg.oauth.cimd.client_scope_extra,
    );
    if truncated {
        tracing::warn!(
            client_id,
            cap = MAX_SCOPE_ENTRIES,
            "cimd: scope union exceeded the entry cap; truncated"
        );
    }

    let is_update = existing.is_some();
    let mut c = existing.unwrap_or_default();
    c.client_id = Some(client_id.to_string());
    c.client_name = doc.client_name.clone();
    // Scheme-gated on the way in as well as at render time, so a
    // `javascript:` value never reaches the Hydra client record.
    let allow_private = state.cfg.oauth.cimd.allow_private_targets;
    c.client_uri = doc
        .client_uri
        .as_deref()
        .and_then(|u| crate::web::safe_external_uri(u, allow_private))
        .filter(|u| store_accepts_web_uri(u));
    c.logo_uri = doc
        .logo_uri
        .as_deref()
        .and_then(|u| crate::web::safe_external_uri(u, allow_private))
        .filter(|u| store_accepts_web_uri(u));
    c.token_endpoint_auth_method = Some("none".to_string());
    c.grant_types = Some(supported_grant_types(&doc.grant_types));
    c.response_types = Some(vec!["code".to_string()]);
    c.scope = Some(scope);
    c.redirect_uris = Some(redirect_uris);
    if !is_update {
        c.skip_consent = Some(false);
    }

    if is_update {
        state.oauth.update_client(client_id, c).await?;
    } else {
        state.oauth.create_client(c).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn global_limit_admits_n_then_refuses() {
        let l = super::CimdGlobalLimit::new(3, 100);
        for _ in 0..3 {
            assert!(l.try_admit().is_ok());
        }
        let wait = l.try_admit().expect_err("fourth is over the minute window");
        assert!(wait <= std::time::Duration::from_secs(60), "{wait:?}");
    }

    #[test]
    fn global_limit_zero_disables_both_windows() {
        let l = super::CimdGlobalLimit::new(0, 0);
        for _ in 0..1000 {
            assert!(l.try_admit().is_ok());
        }
    }

    #[test]
    fn global_limit_hour_window_refuses() {
        let l = super::CimdGlobalLimit::new(0, 2);
        assert!(l.try_admit().is_ok());
        assert!(l.try_admit().is_ok());
        let wait = l.try_admit().expect_err("third is over the hour window");
        assert!(wait > std::time::Duration::from_secs(60), "{wait:?}");
    }

    #[test]
    fn global_limit_hour_refusal_still_uses_a_minute_slot() {
        let l = super::CimdGlobalLimit::new(3, 1);
        assert!(l.try_admit().is_ok());
        assert!(l.try_admit().is_err(), "hour window refuses");
        assert!(l.try_admit().is_err(), "hour window refuses");
        let wait = l.try_admit().expect_err("minute window is spent");
        assert!(
            wait <= std::time::Duration::from_secs(60),
            "the minute window refuses first: {wait:?}"
        );
    }

    #[tokio::test]
    async fn a_known_client_id_is_charged_per_ip_only_when_rejected() {
        use axum::http::{StatusCode, header};

        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.oauth.cimd.allow_private_targets = true;
        cfg.oauth.cimd.ip_rate_per_minute = Some(1);
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let state = crate::state::AppState::for_test(cfg, db, identity, &[0x42; 32]);
        // All refuse connections; the admin row is rejected as a non-CIMD collision.
        let (known, unseen, admin) = (
            "http://127.0.0.1:1/known",
            "http://127.0.0.1:1/unseen",
            "http://127.0.0.1:1/admin",
        );
        crate::oauth_client_metadata::insert_or_get_cimd(&state.db, known, chrono::Utc::now())
            .await
            .unwrap();
        crate::oauth_client_metadata::set_cimd_doc_hash(&state.db, known, "h")
            .await
            .unwrap();
        crate::oauth_client_metadata::backfill_legacy_admin(&state.db, admin)
            .await
            .unwrap();
        let resolve = |client_id: &str, ip: &str| {
            let params = vec![("client_id".to_string(), client_id.to_string())];
            let ip = Some(ip.parse().unwrap());
            let state = state.clone();
            async move {
                let actx = crate::audit::AuditCtx::default();
                super::resolve(&state, &actx, &params, ip)
                    .await
                    .unwrap_err()
            }
        };
        let rejections = || async {
            let filter = crate::audit::AuditFilter {
                action_exact: Some(crate::audit::action::OAUTH_CIMD_CLIENT_REJECTED.to_string()),
                limit: 100,
                ..Default::default()
            };
            crate::audit::query(&state.db, filter).await.unwrap().1
        };

        for (client_id, ip) in [
            (known, "192.0.2.7"),
            (unseen, "192.0.2.8"),
            (admin, "192.0.2.9"),
        ] {
            assert_eq!(
                resolve(client_id, ip).await.status(),
                StatusCode::BAD_REQUEST,
                "{client_id}"
            );
            let limited = resolve(client_id, ip).await;
            assert_eq!(
                limited.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "{client_id}"
            );
            assert!(limited.headers().contains_key(header::RETRY_AFTER));
        }
        assert_eq!(rejections().await, 3, "a 429 writes no audit row");
    }

    #[test]
    fn client_id_is_cimd_needs_a_url() {
        use super::client_id_is_cimd;
        assert!(client_id_is_cimd(Some("https://app.example/c.json"), false));
        assert!(!client_id_is_cimd(Some("forgejo"), false));
        assert!(!client_id_is_cimd(Some("http://127.0.0.1/c"), false));
        assert!(client_id_is_cimd(Some("http://127.0.0.1/c"), true));
        assert!(!client_id_is_cimd(None, true));
    }

    use super::{
        CimdDocument, LOGIN_LIFETIME, LiteralAge, LoopbackAges, MAX_DROPPED_LOGGED,
        MAX_DROPPED_NAME_CHARS, MAX_LIVE_LOOPBACK_LITERALS, MAX_SCOPE_ENTRIES, RedirectMatch,
        ScopeAllowlist, host_policy_violation, is_acceptable_redirect_entry, match_redirect_uri,
        merged_redirect_uris, redirect_registered, row_redirect_uris, scope_ceiling_full,
        scope_union, scopes_already_on_row, storable_literal, supported_grant_types, validate_doc,
    };
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const DOC_URL: &str = "https://claude.ai/oauth/claude-code-client-metadata";

    fn base_doc() -> CimdDocument {
        CimdDocument {
            raw_hash: [0u8; 32],
            client_id: DOC_URL.to_string(),
            client_name: None,
            client_uri: None,
            logo_uri: None,
            redirect_uris: vec![
                "http://localhost/callback".to_string(),
                "http://127.0.0.1/callback".to_string(),
            ],
            grant_types: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            response_types: vec!["code".to_string()],
            token_endpoint_auth_method: "none".to_string(),
            scope: None,
        }
    }

    #[test]
    fn valid_claude_shaped_doc_passes() {
        validate_doc(&base_doc(), DOC_URL).expect("valid doc");
    }

    #[test]
    fn client_id_mismatch_rejected() {
        assert!(validate_doc(&base_doc(), "https://claude.ai/other").is_err());
    }

    #[test]
    fn confidential_doc_rejected() {
        let mut d = base_doc();
        d.token_endpoint_auth_method = "client_secret_basic".to_string();
        assert!(validate_doc(&d, DOC_URL).is_err());
    }

    #[test]
    fn private_key_jwt_doc_rejected() {
        let mut d = base_doc();
        d.token_endpoint_auth_method = "private_key_jwt".to_string();
        assert!(validate_doc(&d, DOC_URL).is_err());
    }

    #[test]
    fn a_redirect_uri_with_a_fragment_is_rejected() {
        for uri in [
            "https://app.example/cb#frag",
            "https://app.example/cb#",
            "http://localhost/callback#frag",
        ] {
            let mut d = base_doc();
            d.redirect_uris.push(uri.to_string());
            assert!(validate_doc(&d, DOC_URL).is_err(), "{uri}");
        }
    }

    #[cfg(feature = "oauth-native")]
    #[test]
    fn a_redirect_uri_the_native_store_refuses_is_rejected() {
        for uri in [
            "https://u@app.example/cb",
            "https:app.example/cb",
            "https://app.example/c\u{e9}",
            "https://app.example/c b",
        ] {
            let mut d = base_doc();
            d.redirect_uris.push(uri.to_string());
            assert!(validate_doc(&d, DOC_URL).is_err(), "{uri}");
        }
    }

    #[test]
    fn foreign_grant_type_rejected() {
        let mut d = base_doc();
        d.grant_types = vec!["client_credentials".to_string()];
        assert!(validate_doc(&d, DOC_URL).is_err());
    }

    #[test]
    fn extra_grant_types_tolerated_and_filtered() {
        let mut d = base_doc();
        d.grant_types
            .push("urn:ietf:params:oauth:grant-type:jwt-bearer".to_string());
        d.grant_types.push("client_credentials".to_string());
        assert!(validate_doc(&d, DOC_URL).is_ok());
        assert_eq!(
            supported_grant_types(&d.grant_types),
            vec![
                "authorization_code".to_string(),
                "refresh_token".to_string()
            ]
        );
    }

    #[test]
    fn non_loopback_http_redirect_rejected() {
        assert!(!is_acceptable_redirect_entry("http://evil.example/cb"));
        assert!(is_acceptable_redirect_entry("https://app.example/cb"));
        assert!(is_acceptable_redirect_entry("http://[::1]:9999/cb"));
    }

    #[test]
    fn loopback_port_variant_matches() {
        let doc_uris = vec!["http://localhost/callback".to_string()];
        assert_eq!(
            match_redirect_uri("http://localhost:54321/callback", &doc_uris),
            Some(RedirectMatch::LoopbackPort)
        );
        assert_eq!(
            match_redirect_uri("http://localhost/callback", &doc_uris),
            Some(RedirectMatch::Exact)
        );
        let v6 = vec!["http://[::1]/callback".to_string()];
        assert_eq!(
            match_redirect_uri("http://[::1]:54321/callback", &v6),
            Some(RedirectMatch::LoopbackPort)
        );
        assert_eq!(
            match_redirect_uri("http://[::1]/callback", &v6),
            Some(RedirectMatch::Exact)
        );
        assert_eq!(match_redirect_uri("http://[::1]:1/other", &v6), None);
        assert_eq!(
            match_redirect_uri("http://127.0.0.1:54321/callback", &v6),
            None
        );
        // An IP literal's own port is one of any (RFC 8252 section 7.3).
        for host in ["127.0.0.1", "[::1]"] {
            let named = vec![format!("http://{host}:33418/")];
            let at = |rest: &str| match_redirect_uri(&format!("http://{host}{rest}"), &named);
            assert_eq!(at(":33418/"), Some(RedirectMatch::Exact), "{host}");
            assert_eq!(at(":54321/"), Some(RedirectMatch::LoopbackPort), "{host}");
            assert_eq!(at("/"), Some(RedirectMatch::LoopbackPort), "{host}");
            assert_eq!(at(":54321/other"), None, "{host}");
            assert!(redirect_registered(
                &format!("http://{host}:54321/"),
                &named
            ));
        }
        let named = strings(&[
            "http://127.0.0.1:33418/",
            "http://localhost:33418/",
            "https://127.0.0.1:33418/",
        ]);
        for uri in [
            "http://localhost:54321/",
            "http://[::1]:54321/",
            "https://127.0.0.1:54321/",
        ] {
            assert_eq!(match_redirect_uri(uri, &named), None, "{uri}");
        }
        assert!(!storable_literal("http://localhost:54321/", &named));
        // The port exception never applies off-loopback or across paths.
        assert_eq!(
            match_redirect_uri("http://localhost:1/other", &doc_uris),
            None
        );
        assert_eq!(
            match_redirect_uri(
                "http://evil.example:80/callback",
                &["http://evil.example/callback".to_string()]
            ),
            None
        );
    }

    #[test]
    fn redirect_uris_capped_at_20() {
        let mut d = base_doc();
        d.redirect_uris = (0..20)
            .map(|i| format!("https://app.example/cb{i}"))
            .collect();
        assert!(validate_doc(&d, DOC_URL).is_ok());
        d.redirect_uris.push("https://app.example/cb20".to_string());
        let err = validate_doc(&d, DOC_URL).unwrap_err();
        assert!(err.contains("at most 20"), "{err}");
    }

    #[test]
    fn redirect_uri_entry_capped_at_512_bytes() {
        let prefix = "https://app.example/";
        let mut d = base_doc();
        d.redirect_uris = vec![format!("{prefix}{}", "a".repeat(512 - prefix.len()))];
        assert!(validate_doc(&d, DOC_URL).is_ok());
        d.redirect_uris = vec![format!("{prefix}{}", "a".repeat(513 - prefix.len()))];
        let err = validate_doc(&d, DOC_URL).unwrap_err();
        assert!(err.contains("512 bytes"), "{err}");
    }

    #[test]
    fn an_ip_loopback_port_counts_as_registered_and_localhost_only_on_native() {
        let row = vec![
            "http://127.0.0.1/callback".to_string(),
            "http://[::1]/callback".to_string(),
            "http://localhost/callback".to_string(),
            "https://app.example/cb".to_string(),
        ];
        assert!(redirect_registered("http://127.0.0.1/callback", &row));
        assert!(redirect_registered("https://app.example/cb", &row));
        assert!(redirect_registered("http://127.0.0.1:43210/callback", &row));
        assert!(redirect_registered("http://[::1]:43210/callback", &row));
        assert_eq!(
            redirect_registered("http://localhost:43210/callback", &row),
            cfg!(feature = "oauth-native")
        );
        assert!(!redirect_registered("https://app.example:8443/cb", &row));
        assert!(!redirect_registered("http://127.0.0.1:43210/other", &row));

        let with_literal = vec!["http://localhost:43210/callback".to_string()];
        assert!(redirect_registered(
            "http://localhost:43210/callback",
            &with_literal
        ));
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn merged_redirect_uris_drops_stale_entries_and_ip_literals() {
        let doc = strings(&["http://127.0.0.1/callback", "http://localhost/callback"]);
        let existing = strings(&[
            "http://127.0.0.1/callback",
            "http://localhost/callback",
            "https://removed.example/cb",
            "http://localhost/old",
            "http://localhost:5/old",
            "http://127.0.0.1:43301/callback",
            "http://localhost:43302/callback",
            "http://localhost:43304/callback?x=1",
            "http://u@localhost:43305/callback",
        ]);
        let (merged, evicts) = merged_redirect_uris(
            &doc,
            &existing,
            Some("http://localhost:43303/callback"),
            "r",
            |_| None,
            later(),
        );
        assert!(!evicts);
        let mut expected = doc.clone();
        if cfg!(feature = "oauth-ory") {
            expected.extend(strings(&[
                "http://localhost:43302/callback",
                "http://localhost:43303/callback",
            ]));
        }
        assert_eq!(merged, expected);
    }

    #[test]
    fn merged_redirect_uris_caps_localhost_literals_oldest_first() {
        let doc = doc();
        let existing = literals(1..=5);
        // An empty age store is a restart: every stored literal is of unknown age.
        let store = LoopbackAges::new(64);
        let now = later();
        let live = |u: &str| store.live(CLIENT, u, now);
        let (merged, evicts) =
            merged_redirect_uris(&doc, &existing, Some(&port(99)), "r", live, now);
        assert!(!evicts);
        assert_eq!(merged, on_ory(literals((2..=5).chain([99]))));

        // A literal already on the row is not duplicated and evicts nothing.
        let (again, _) = merged_redirect_uris(&doc, &existing, Some(&port(1)), "r", live, now);
        assert_eq!(again, on_ory(existing));
    }

    const CLIENT: &str = "https://app.example/client.json";

    /// A test clock far enough from boot to subtract ages from.
    fn later() -> Instant {
        Instant::now() + Duration::from_secs(3600)
    }

    fn port(p: u16) -> String {
        format!("http://localhost:{p}/callback")
    }

    fn literals(ports: impl IntoIterator<Item = u16>) -> Vec<String> {
        ports.into_iter().map(port).collect()
    }

    fn doc() -> Vec<String> {
        strings(&["http://localhost/callback"])
    }

    /// The document URI, then `literals` on Ory only.
    fn on_ory(literals: Vec<String>) -> Vec<String> {
        let mut uris = doc();
        if cfg!(feature = "oauth-ory") {
            uris.extend(literals);
        }
        uris
    }

    /// Live ages from `(port, owner, seconds before now)`; any other literal is old.
    fn aged(
        now: Instant,
        entries: &[(u16, String, u64)],
    ) -> impl Fn(&str) -> Option<LiteralAge> + use<> {
        let map: HashMap<String, LiteralAge> = entries
            .iter()
            .map(|(p, owner, ago)| {
                let at = now - Duration::from_secs(*ago);
                (
                    port(*p),
                    LiteralAge {
                        at,
                        owner: Arc::from(owner.as_str()),
                    },
                )
            })
            .collect();
        move |u| map.get(u).cloned()
    }

    /// One owner per port, all requested `ago` seconds before now.
    fn singles(ports: impl IntoIterator<Item = u16>, ago: u64) -> Vec<(u16, String, u64)> {
        ports
            .into_iter()
            .map(|p| (p, format!("s{p}"), ago))
            .collect()
    }

    #[test]
    fn a_literal_is_live_for_the_login_lifetime_and_keeps_its_first_owner() {
        let store = LoopbackAges::new(64);
        let t0 = Instant::now();
        let lit = port(4000);
        assert!(
            store.live(CLIENT, &lit, t0).is_none(),
            "unknown counts as old"
        );
        store.record(CLIENT, &lit, "a", t0);
        let t1 = t0 + Duration::from_secs(600);
        store.record(CLIENT, &lit, "b", t1);
        let age = store
            .live(CLIENT, &lit, t1 + LOGIN_LIFETIME - Duration::from_secs(1))
            .expect("a repeat request refreshes it");
        assert_eq!((&*age.owner, age.at), ("a", t1), "the first owner keeps it");
        assert!(store.live(CLIENT, &lit, t1 + LOGIN_LIFETIME).is_none());
        assert!(
            store
                .live("https://other.example/c.json", &lit, t1)
                .is_none()
        );

        let t2 = t1 + LOGIN_LIFETIME;
        store.record(CLIENT, &lit, "b", t2);
        assert_eq!(&*store.live(CLIENT, &lit, t2).unwrap().owner, "b");
    }

    #[test]
    fn a_row_write_forgets_the_literals_it_dropped() {
        let store = LoopbackAges::new(64);
        let now = Instant::now();
        for p in 1..=3 {
            store.record(CLIENT, &port(p), "a", now);
        }
        let mut before = doc();
        before.extend(literals(1..=3));
        let mut after = doc();
        after.extend(literals([2, 3, 4]));
        store.commit(CLIENT, &before, &after, Some(&port(4)), "r", now);
        assert!(store.live(CLIENT, &port(1), now).is_none());
        assert!(store.live(CLIENT, &port(2), now).is_some());
        assert_eq!(&*store.live(CLIENT, &port(4), now).unwrap().owner, "r");
    }

    #[test]
    fn live_literals_are_kept_past_the_soft_cap() {
        let now = later();
        let age = aged(now, &singles(1..=5, 60));
        let (merged, evicts) =
            merged_redirect_uris(&doc(), &literals(1..=5), Some(&port(6)), "r", age, now);
        assert!(!evicts);
        assert_eq!(merged, on_ory(literals(1..=6)));
    }

    #[test]
    fn old_literals_make_room_before_live_ones() {
        let now = later();
        let age = aged(now, &singles([1, 3, 4, 6, 7], 60));
        let (merged, evicts) =
            merged_redirect_uris(&doc(), &literals(1..=7), Some(&port(8)), "r", age, now);
        assert!(!evicts);
        assert_eq!(merged, on_ory(literals([1, 3, 4, 6, 7, 8])));
    }

    #[test]
    fn the_requests_own_literal_is_never_evicted() {
        let now = later();
        let (merged, _) =
            merged_redirect_uris(&doc(), &literals(1..=6), Some(&port(1)), "r", |_| None, now);
        assert_eq!(merged, on_ory(literals([1, 3, 4, 5, 6])));
    }

    #[test]
    fn a_requesters_ninth_port_evicts_its_own_least_recent() {
        let now = later();
        let mut entries: Vec<(u16, String, u64)> = (1..=8)
            .map(|p| {
                (
                    p,
                    "r".to_string(),
                    if p == 3 { 900 } else { 100 + u64::from(p) },
                )
            })
            .collect();
        entries.extend([(20, "v".to_string(), 1000), (21, "v".to_string(), 1000)]);
        let row = literals((1..=8).chain([20, 21]));
        let (merged, evicts) =
            merged_redirect_uris(&doc(), &row, Some(&port(9)), "r", aged(now, &entries), now);
        assert!(!evicts, "the requester's own quota is never charged");
        assert_eq!(merged, on_ory(literals([1, 2, 4, 5, 6, 7, 8, 20, 21, 9])));
    }

    #[test]
    fn at_the_hard_cap_the_heaviest_other_requester_loses_its_least_recent() {
        let now = later();
        let mut entries = vec![(1, "v".to_string(), 1500)];
        entries.extend((2..=9).map(|p| (p, "h".to_string(), 1010 - u64::from(p))));
        entries.extend(singles(10..=32, 100));
        let (merged, evicts) = merged_redirect_uris(
            &doc(),
            &literals(1..=32),
            Some(&port(99)),
            "r",
            aged(now, &entries),
            now,
        );
        assert_eq!(
            merged,
            on_ory(literals([1].into_iter().chain(3..=32).chain([99])))
        );
        assert_eq!(evicts, cfg!(feature = "oauth-ory"));
    }

    #[test]
    fn the_hard_cap_holds_whatever_the_ages() {
        let now = later();
        let max = u16::try_from(MAX_LIVE_LOOPBACK_LITERALS).unwrap();
        let row = literals(1..=max + 8);
        let next = port(999);
        let age = aged(now, &singles(1..=max + 8, 100));
        let (merged, evicts) = merged_redirect_uris(&doc(), &row, Some(&next), "r", age, now);
        assert_eq!(merged.len(), on_ory(literals(1..=max)).len());
        assert_eq!(merged.last(), on_ory(vec![next.clone()]).last());
        assert_eq!(evicts, cfg!(feature = "oauth-ory"));

        let (merged, evicts) = merged_redirect_uris(&doc(), &row, Some(&next), "r", |_| None, now);
        assert!(!evicts);
        assert_eq!(
            merged,
            on_ory(
                literals(max + 5..=max + 8)
                    .into_iter()
                    .chain([next])
                    .collect()
            )
        );
    }

    #[test]
    fn only_evicting_another_requesters_live_literal_is_charged() {
        if !cfg!(feature = "oauth-ory") {
            return;
        }
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.oauth.cimd.ip_rate_per_minute = Some(1);
        let limits = crate::limits::AppLimits::new(&cfg);
        let ip: Option<std::net::IpAddr> = Some("192.0.2.7".parse().unwrap());
        let store = LoopbackAges::new(1024);
        let t0 = Instant::now();
        for p in 1..=32 {
            store.record(
                CLIENT,
                &port(p),
                &format!("s{p}"),
                t0 + Duration::from_secs(p.into()),
            );
        }
        let now = t0 + Duration::from_secs(60);
        let full = literals(1..=32);
        let plan = |row: &[String], next: u16, ip| {
            row_redirect_uris(
                &limits.cimd_ip,
                ip,
                &doc(),
                row,
                Some(&port(next)),
                |u| store.live(CLIENT, u, now),
                now,
            )
        };
        let snapshot = || {
            (1..=99)
                .map(|p| store.live(CLIENT, &port(p), now))
                .collect::<Vec<_>>()
        };

        let first = plan(&full, 99, ip).expect("the bucket has room");
        assert_eq!(first, on_ory(literals((2..=32).chain([99]))));
        let before = snapshot();
        let refused = plan(&full, 99, ip).unwrap_err();
        assert_eq!(refused.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
        assert!(
            refused
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER)
        );
        assert_eq!(snapshot(), before, "a 429 leaves the ages untouched");
        assert_eq!(
            plan(&full, 99, None).unwrap_err().status(),
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "no client IP is refused"
        );

        // With the bucket spent, an old literal at the hard cap still makes room uncharged.
        store.0.invalidate(&(CLIENT.to_string(), port(5)));
        let mixed = plan(&full, 99, ip).expect("an old literal goes first");
        assert_eq!(mixed, on_ory(literals((1..=4).chain(6..=32).chain([99]))));

        // And the requester's own quota is never charged.
        for p in 40..=47 {
            store.record(CLIENT, &port(p), "192.0.2.7", t0);
        }
        let own = plan(&literals(40..=47), 48, ip).expect("own quota is uncharged");
        assert_eq!(own, on_ory(literals(41..=48)));
    }

    #[test]
    fn a_stored_literal_carries_only_its_document_entrys_query_and_fits_512_bytes() {
        let long = format!("http://localhost/{}", "a".repeat(490));
        let doc = strings(&["http://localhost/callback", "http://localhost/q?a=1", &long]);
        let ok = |u: &str| storable_literal(u, &doc);
        assert!(ok("http://localhost:4000/callback"));
        assert!(!ok("http://localhost:4000/callback?x=1"));
        assert!(!ok("http://localhost:4000/callback?"));
        assert!(ok("http://localhost:4000/q?a=1"));
        assert!(!ok("http://localhost:4000/q?a=2"));
        assert!(!ok("http://localhost:4000/q"));
        assert!(!ok("http://localhost:4000/callback#f"));
        assert!(!ok("http://u@localhost:4000/callback"));
        assert!(!ok("http://127.0.0.1:4000/callback"));
        assert!(ok(&long.replace("localhost", "localhost:4000")));
        assert!(
            !ok(&long.replace("localhost", "localhost:40000")),
            "513 bytes"
        );

        let (merged, _) = merged_redirect_uris(
            &doc,
            &[],
            Some("http://localhost:4000/q?a=1"),
            "r",
            |_| None,
            later(),
        );
        let mut expected = doc.clone();
        if cfg!(feature = "oauth-ory") {
            expected.push("http://localhost:4000/q?a=1".to_string());
        }
        assert_eq!(merged, expected);
    }

    // --- host policy --------------------------------------------------------

    #[test]
    fn host_policy_open_when_list_empty() {
        let url = url::Url::parse("https://anything.example/doc").unwrap();
        assert_eq!(host_policy_violation(&url, &[]), None);
    }

    #[test]
    fn host_policy_matches_exact_host_case_insensitively() {
        let allowed = vec!["claude.ai".to_string()];
        let ok = url::Url::parse("https://claude.ai/oauth/meta").unwrap();
        assert_eq!(host_policy_violation(&ok, &allowed), None);
        // url normalises hosts to lowercase; a mixed-case config entry still matches.
        let mixed = vec!["Claude.AI".to_string()];
        assert_eq!(host_policy_violation(&ok, &mixed), None);
    }

    #[test]
    fn host_policy_rejects_unlisted_and_sub_hosts() {
        let allowed = vec!["claude.ai".to_string()];
        for raw in [
            "https://evil.example/doc",
            "https://sub.claude.ai/doc",
            "https://claude.ai.evil.example/doc",
        ] {
            let url = url::Url::parse(raw).unwrap();
            let reason = host_policy_violation(&url, &allowed).expect(raw);
            assert!(
                reason.contains("allowed_client_hosts"),
                "reason must name the policy: {reason}"
            );
        }
    }

    // --- warm-path scope gate ------------------------------------------------

    #[test]
    fn scopes_already_on_row_covers_subsets_and_ignores_order() {
        assert!(scopes_already_on_row(Some("openid app:read"), "app:read"));
        assert!(scopes_already_on_row(
            Some("openid app:read app:write"),
            "app:write openid"
        ));
        // Asking for nothing is trivially covered.
        assert!(scopes_already_on_row(Some("openid"), ""));
        assert!(scopes_already_on_row(None, ""));
    }

    #[test]
    fn scopes_already_on_row_spots_a_missing_scope() {
        assert!(!scopes_already_on_row(Some("openid app:read"), "app:write"));
        assert!(!scopes_already_on_row(None, "openid"));
        // One missing entry among several present ones is still a miss.
        assert!(!scopes_already_on_row(
            Some("openid app:read"),
            "openid app:read other:read"
        ));
    }

    /// The regression this gate exists for: a client registered by one
    /// resource server, whose document never changes, must still pick up a
    /// second resource server's scopes. Before the scope term the warm path
    /// short-circuited the union and Hydra answered `invalid_scope` forever.
    #[test]
    fn a_second_resource_servers_scopes_are_not_warm() {
        let existing = Some("openid offline_access stackpit:events:read");
        assert!(!scopes_already_on_row(
            existing,
            "openid formshive:forms:read"
        ));

        // ...and once the union has run, the same request is warm again.
        let (unioned, _) = scope_union(existing, "openid formshive:forms:read", None, &[]);
        assert!(scopes_already_on_row(
            Some(&unioned),
            "openid formshive:forms:read"
        ));
    }

    // --- scope union --------------------------------------------------------

    #[test]
    fn scope_union_bases_plus_requested_extra_and_doc_deduped() {
        let extra = vec!["app:admin".to_string()];
        let (scope, truncated) =
            scope_union(None, "openid app:read app:read", Some("app:doc"), &extra);
        assert_eq!(
            scope,
            "openid offline offline_access app:admin app:doc app:read"
        );
        assert!(!truncated);
    }

    #[test]
    fn scope_union_never_shrinks_existing_row_scope() {
        let (scope, _) = scope_union(Some("app:legacy openid"), "app:new", None, &[]);
        // Existing entries first, so a later cap can't evict them.
        assert_eq!(scope, "app:legacy openid offline offline_access app:new");
    }

    #[test]
    fn scope_union_caps_at_max_entries() {
        let requested: String = (0..MAX_SCOPE_ENTRIES + 10)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let (scope, truncated) = scope_union(None, &requested, None, &[]);
        assert_eq!(scope.split_whitespace().count(), MAX_SCOPE_ENTRIES);
        assert!(truncated);
        // The base scopes come before the flood, so they survive the cap.
        assert!(scope.starts_with("openid offline offline_access"));
    }

    #[test]
    fn scope_union_request_never_evicts_extra_or_doc_at_cap() {
        let extra: Vec<String> = (0..15).map(|i| format!("extra:{i}")).collect();
        let doc: String = (0..12)
            .map(|i| format!("doc:{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let requested: String = (0..MAX_SCOPE_ENTRIES + 10)
            .map(|i| format!("req:{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        let (scope, truncated) = scope_union(None, &requested, Some(&doc), &extra);
        assert!(truncated);
        let kept: Vec<&str> = scope.split_whitespace().collect();
        assert_eq!(kept.len(), MAX_SCOPE_ENTRIES);
        for s in extra
            .iter()
            .map(String::as_str)
            .chain(doc.split_whitespace())
        {
            assert!(kept.contains(&s), "{s} evicted: {scope}");
        }
    }

    // --- scope allowlist ----------------------------------------------------

    fn oauth_with_extras() -> crate::config::OAuthConfig {
        let mut oauth = crate::config::OAuthConfig::default();
        oauth
            .scope_descriptions
            .insert("desc:read".to_string(), "Read".to_string());
        oauth.cimd.client_scope_extra = vec!["extra:a extra:b".to_string()];
        oauth
    }

    #[test]
    fn allowlist_admits_each_source() {
        let oauth = oauth_with_extras();
        let f = ScopeAllowlist::new(&oauth, Some("doc:x doc:y"))
            .filter_requested("offline_access email desc:read extra:b doc:y");
        assert_eq!(f.kept, "offline_access email desc:read extra:b doc:y");
        assert!(f.dropped.is_empty(), "{:?}", f.dropped);
    }

    #[test]
    fn allowlist_drops_and_reports_junk() {
        let oauth = crate::config::OAuthConfig::default();
        let f = ScopeAllowlist::new(&oauth, None).filter_requested("openid junk:x email other");
        assert_eq!(f.kept, "openid email");
        assert_eq!(f.dropped, vec!["junk:x", "other"]);
    }

    #[test]
    fn allowlist_never_admits_wildcard_tokens() {
        let mut oauth = crate::config::OAuthConfig::default();
        oauth.cimd.client_scope_extra = vec!["x:* extra:ok".to_string()];
        let f = ScopeAllowlist::new(&oauth, Some("* app:read"))
            .filter_requested("* app:read x:* extra:ok");
        assert_eq!(f.kept, "app:read extra:ok");
        assert_eq!(f.dropped, vec!["*", "x:*"]);
    }

    #[test]
    fn scope_union_skips_wildcard_doc_and_extra_tokens() {
        let extra = vec!["e:* e:ok".to_string()];
        let (scope, _) = scope_union(None, "", Some("a:* b"), &extra);
        assert_eq!(scope, "openid offline offline_access e:ok b");
    }

    #[test]
    fn request_resources_collects_trims_and_caps() {
        let params: Vec<(String, String)> = [
            ("resource", " https://a.example.com/mcp "),
            ("scope", "openid"),
            ("resource", ""),
            ("resource", "   "),
            ("resource", "b"),
            ("resource", "c"),
            ("resource", "d"),
            ("resource", "e"),
            ("resource", "f"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        assert_eq!(
            super::request_resources(&params),
            vec!["https://a.example.com/mcp", "b", "c", "d", "e"]
        );
    }

    #[test]
    fn with_registry_admits_registry_scopes_but_not_junk_or_wildcards() {
        let oauth = crate::config::OAuthConfig::default();
        let reg = vec!["reg:read".to_string(), "reg:*".to_string()];
        let f = ScopeAllowlist::new(&oauth, None)
            .with_registry(&reg)
            .filter_requested("openid reg:read reg:* junk:x");
        assert_eq!(f.kept, "openid reg:read");
        assert_eq!(f.dropped, vec!["reg:*", "junk:x"]);
    }

    #[test]
    fn matched_rows_dedupes_in_request_order() {
        use crate::resource_registry::ScopeRow;
        let row = |id, resource: &str, scopes: &[&str]| ScopeRow {
            id,
            resource: resource.to_string(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
        };
        let counted = vec![
            row(1, "https://a.example.com/mcp", &["a:r"]),
            row(2, "https://b.example.com/mcp", &["b:r"]),
            row(3, "https://c.example.com/mcp", &["c:r"]),
        ];
        let rows = super::matched_rows(
            &counted,
            &[
                "https://b.example.com/mcp/",
                "https://unknown.example.com",
                "https://a.example.com/mcp",
                "https://b.example.com/mcp",
            ],
        );
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(super::registry_scopes(&rows), vec!["b:r", "a:r"]);
    }

    #[test]
    fn dropped_names_are_bounded_in_count_and_length() {
        let oauth = crate::config::OAuthConfig::default();
        let long = "\u{e9}".repeat(200);
        let requested = std::iter::repeat_n(long.as_str(), 10)
            .collect::<Vec<_>>()
            .join(" ");
        let f = ScopeAllowlist::new(&oauth, None).filter_requested(&requested);
        assert_eq!(f.dropped.len(), 10);
        let logged = f.dropped_for_log();
        assert_eq!(logged.len(), MAX_DROPPED_LOGGED);
        for n in logged {
            assert_eq!(n.chars().count(), MAX_DROPPED_NAME_CHARS);
        }
    }

    #[test]
    fn filtered_request_is_warm_against_a_row_with_its_allowed_scopes() {
        let oauth = oauth_with_extras();
        let row = Some("openid offline offline_access extra:a extra:b doc:x email");
        let requested = "openid email junk:x doc:x";
        assert!(!scopes_already_on_row(row, requested));
        let f = ScopeAllowlist::new(&oauth, Some("doc:x")).filter_requested(requested);
        assert!(scopes_already_on_row(row, &f.kept));
    }

    #[test]
    fn a_full_row_is_a_full_ceiling_and_union_adds_nothing() {
        let row: String = (0..MAX_SCOPE_ENTRIES)
            .map(|i| format!("old:{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(scope_ceiling_full(Some(&row)));
        assert!(!scope_ceiling_full(Some("openid email")));
        assert!(!scope_ceiling_full(None));
        let (scope, truncated) = scope_union(Some(&row), "email", None, &[]);
        assert_eq!(scope, row, "a full row takes no new entry");
        assert!(truncated);
    }
}

#[cfg(test)]
mod first_contact_tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use axum::http::{StatusCode, header};
    use axum::response::Response;
    use tokio::sync::Semaphore;

    use super::{OAuthClient, resolve};
    use crate::backend::OAuthBackend as _;
    use crate::config::AppConfig;
    use crate::oauth_client_metadata as ocm;
    use crate::state::AppState;

    const REDIRECT: &str = "http://127.0.0.1/callback";

    /// Hydra's client admin API over a map; a create answers `refuse` while it is set.
    #[cfg(feature = "oauth-ory")]
    #[derive(Clone, Default)]
    struct Hydra {
        clients: Arc<std::sync::Mutex<std::collections::HashMap<String, serde_json::Value>>>,
        refuse: Arc<std::sync::atomic::AtomicU16>,
    }

    #[cfg(feature = "oauth-ory")]
    impl Hydra {
        async fn start(self) -> String {
            use axum::Json;
            use axum::extract::{Path, State};
            use axum::response::IntoResponse as _;
            use serde_json::Value;

            async fn create(State(h): State<Hydra>, Json(c): Json<Value>) -> Response {
                let refuse = h.refuse.load(std::sync::atomic::Ordering::SeqCst);
                if refuse != 0 {
                    return StatusCode::from_u16(refuse).unwrap().into_response();
                }
                let id = c["client_id"].as_str().unwrap().to_string();
                let mut clients = h.clients.lock().unwrap();
                if clients.contains_key(&id) {
                    return StatusCode::CONFLICT.into_response();
                }
                clients.insert(id, c.clone());
                (StatusCode::CREATED, Json(c)).into_response()
            }
            async fn read(State(h): State<Hydra>, Path(id): Path<String>) -> Response {
                match h.clients.lock().unwrap().get(&id) {
                    Some(c) => Json(c.clone()).into_response(),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
            async fn replace(
                State(h): State<Hydra>,
                Path(id): Path<String>,
                Json(c): Json<Value>,
            ) -> Response {
                h.clients.lock().unwrap().insert(id, c.clone());
                Json(c).into_response()
            }
            async fn remove(State(h): State<Hydra>, Path(id): Path<String>) -> StatusCode {
                h.clients.lock().unwrap().remove(&id);
                StatusCode::NO_CONTENT
            }
            let app = axum::Router::new()
                .route("/admin/clients", axum::routing::post(create))
                .route(
                    "/admin/clients/{id}",
                    axum::routing::get(read).put(replace).delete(remove),
                )
                .with_state(self);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            base
        }
    }

    async fn state(edit: impl FnOnce(&mut AppConfig)) -> AppState {
        let mut cfg = AppConfig::test_fixture();
        cfg.oauth.cimd.allow_private_targets = true;
        #[cfg(feature = "oauth-ory")]
        {
            cfg.hydra.admin_url = Hydra::default().start().await;
        }
        edit(&mut cfg);
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        AppState::for_test(cfg, db, identity, &[0x42; 32])
    }

    /// A client document whose fetch waits for a permit of `gate`.
    struct Doc {
        url: String,
        gate: Arc<Semaphore>,
        fetched: Arc<Semaphore>,
    }

    impl Doc {
        async fn held(redirect_uri: &str) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/doc", listener.local_addr().unwrap());
            let body = serde_json::json!({
                "client_id": url,
                "redirect_uris": [redirect_uri],
                "grant_types": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_method": "none",
            })
            .to_string();
            let gate = Arc::new(Semaphore::new(0));
            let fetched = Arc::new(Semaphore::new(0));
            let (g, f) = (gate.clone(), fetched.clone());
            let app = axum::Router::new().route(
                "/doc",
                axum::routing::get(move || {
                    let (g, f, body) = (g.clone(), f.clone(), body.clone());
                    async move {
                        f.add_permits(1);
                        let _permit = g.acquire().await.unwrap();
                        ([(header::CONTENT_TYPE, "application/json")], body)
                    }
                }),
            );
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self { url, gate, fetched }
        }

        async fn open(redirect_uri: &str) -> String {
            let doc = Self::held(redirect_uri).await;
            doc.gate.add_permits(1);
            doc.url
        }

        async fn wait_for_fetch(&self) {
            self.fetched.acquire().await.unwrap().forget();
        }
    }

    async fn authorize(
        state: &AppState,
        client_id: &str,
        redirect_uri: &str,
        scope: &str,
    ) -> Result<(), Response> {
        let params = [
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("scope", scope),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        resolve(state, &crate::audit::AuditCtx::default(), &params, Some(ip)).await
    }

    async fn status(state: &AppState, client_id: &str) -> StatusCode {
        match authorize(state, client_id, REDIRECT, "openid").await {
            Ok(()) => StatusCode::OK,
            Err(resp) => resp.status(),
        }
    }

    async fn insert_row(state: &AppState, client_id: &str) {
        ocm::insert_or_get_cimd(&state.db, client_id, chrono::Utc::now())
            .await
            .unwrap();
    }

    async fn insert_client(state: &AppState, client_id: &str, scope: &str) {
        let client = OAuthClient {
            client_id: Some(client_id.to_string()),
            redirect_uris: Some(vec![REDIRECT.to_string()]),
            grant_types: Some(vec!["authorization_code".to_string()]),
            response_types: Some(vec!["code".to_string()]),
            token_endpoint_auth_method: Some("none".to_string()),
            scope: Some(scope.to_string()),
            ..OAuthClient::default()
        };
        state.oauth.create_client(client).await.unwrap();
    }

    async fn stored_hash(state: &AppState, client_id: &str) -> Option<String> {
        ocm::get(&state.db, client_id)
            .await
            .unwrap()
            .and_then(|r| r.cimd_doc_hash)
    }

    async fn scopes(state: &AppState, client_id: &str) -> Vec<String> {
        let client = state.oauth.get_client(client_id).await.unwrap();
        client
            .scope
            .unwrap()
            .split_whitespace()
            .map(str::to_string)
            .collect()
    }

    #[tokio::test]
    async fn a_row_without_a_client_is_completed_and_charged_as_a_first_sighting() {
        let per_ip = |cfg: &mut AppConfig| cfg.oauth.cimd.ip_rate_per_minute = Some(1);
        let global = |cfg: &mut AppConfig| cfg.oauth.cimd.global_rate_per_minute = Some(1);
        for state in [state(per_ip).await, state(global).await] {
            let url = Doc::open(REDIRECT).await;
            insert_row(&state, &url).await;
            assert_eq!(status(&state, &url).await, StatusCode::OK);
            assert!(state.oauth.get_client(&url).await.is_ok());
            assert!(stored_hash(&state, &url).await.is_some());

            let other = Doc::open(REDIRECT).await;
            assert_eq!(status(&state, &other).await, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(status(&state, &url).await, StatusCode::OK, "seen by then");
        }
    }

    #[tokio::test]
    async fn a_client_with_a_row_and_no_hash_keeps_working() {
        let state = state(|cfg| {
            cfg.oauth.cimd.ip_rate_per_minute = Some(1);
            cfg.oauth.cimd.max_clients = Some(1);
        })
        .await;
        let url = Doc::open(REDIRECT).await;
        insert_row(&state, &url).await;
        insert_client(&state, &url, "openid mcp:read").await;
        for _ in 0..3 {
            assert_eq!(status(&state, &url).await, StatusCode::OK);
        }
        assert!(scopes(&state, &url).await.contains(&"mcp:read".to_string()));
    }

    #[tokio::test]
    async fn two_first_requests_at_once_both_succeed_and_keep_both_scopes() {
        let state = state(|cfg| cfg.oauth.cimd.max_clients = Some(1)).await;
        for _ in 0..5 {
            let url = Doc::open(REDIRECT).await;
            let (a, b) = tokio::join!(
                authorize(&state, &url, REDIRECT, "openid email"),
                authorize(&state, &url, REDIRECT, "openid profile"),
            );
            assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
            let scopes = scopes(&state, &url).await;
            for s in ["email", "profile"] {
                assert!(scopes.contains(&s.to_string()), "{s} lost: {scopes:?}");
            }
            state.oauth.delete_client(&url).await.unwrap();
            ocm::delete(&state.db, &url).await.unwrap();
        }
    }

    #[tokio::test]
    async fn first_requests_of_different_clients_at_once_stay_under_the_ceiling() {
        let state = state(|cfg| {
            cfg.oauth.cimd.max_clients = Some(1);
            cfg.oauth.cimd.ip_rate_per_minute = Some(0);
        })
        .await;
        let mut urls = Vec::new();
        for _ in 0..8 {
            urls.push(Doc::open(REDIRECT).await);
        }
        let done = futures_util::future::join_all(urls.iter().map(|u| status(&state, u))).await;
        let admitted = done.iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(admitted, 1, "{done:?}");
        let (total, _) = ocm::count_cimd(&state.db, "http://127.0.0.1")
            .await
            .unwrap();
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn a_client_registered_while_the_document_is_fetched_is_not_refused() {
        let state = state(|_| {}).await;
        let doc = Doc::held(REDIRECT).await;
        let (done, ()) = tokio::join!(status(&state, &doc.url), async {
            doc.wait_for_fetch().await;
            insert_row(&state, &doc.url).await;
            insert_client(&state, &doc.url, "openid").await;
            doc.gate.add_permits(1);
        });
        assert_eq!(done, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_client_deleted_while_the_document_is_fetched_registers_as_a_first_sighting() {
        let state = state(|cfg| cfg.oauth.cimd.ip_rate_per_minute = Some(1)).await;
        let doc = Doc::held(REDIRECT).await;
        insert_client(&state, &doc.url, "openid").await;
        insert_row(&state, &doc.url).await;
        ocm::set_cimd_doc_hash(&state.db, &doc.url, "earlier")
            .await
            .unwrap();
        let (done, ()) = tokio::join!(status(&state, &doc.url), async {
            doc.wait_for_fetch().await;
            state.oauth.delete_client(&doc.url).await.unwrap();
            ocm::delete(&state.db, &doc.url).await.unwrap();
            doc.gate.add_permits(1);
        });
        assert_eq!(done, StatusCode::OK);
        assert!(stored_hash(&state, &doc.url).await.is_some());
        let other = Doc::open(REDIRECT).await;
        assert_eq!(status(&state, &other).await, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_client_without_a_row_is_refused_until_an_operator_deletes_it() {
        let state = state(|_| {}).await;
        let url = Doc::open(REDIRECT).await;
        insert_client(&state, &url, "openid").await;
        for _ in 0..2 {
            let resp = authorize(&state, &url, REDIRECT, "openid")
                .await
                .unwrap_err();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body).into_owned();
            assert!(
                body.contains("an operator has to delete the client"),
                "{body}"
            );
            assert!(ocm::get(&state.db, &url).await.unwrap().is_none());
        }
        state.oauth.delete_client(&url).await.unwrap();
        assert_eq!(status(&state, &url).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_document_with_a_fragment_redirect_uri_leaves_no_row() {
        let state = state(|_| {}).await;
        let redirect = "https://app.example/cb#frag";
        let url = Doc::open(redirect).await;
        let resp = authorize(&state, &url, redirect, "openid")
            .await
            .unwrap_err();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(ocm::get(&state.db, &url).await.unwrap().is_none());
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_document_hydra_refuses_leaves_no_row() {
        let hydra = Hydra::default();
        let admin_url = hydra.clone().start().await;
        let state = state(|cfg| cfg.hydra.admin_url = admin_url).await;
        for refusal in [400, 500] {
            let url = Doc::open(REDIRECT).await;
            hydra
                .refuse
                .store(refusal, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(status(&state, &url).await, StatusCode::BAD_GATEWAY);
            assert!(ocm::get(&state.db, &url).await.unwrap().is_none());
        }
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_failed_create_keeps_the_row_and_the_next_request_completes_it() {
        let hydra = Hydra::default();
        let admin_url = hydra.clone().start().await;
        let state = state(|cfg| cfg.hydra.admin_url = admin_url).await;
        let url = Doc::open(REDIRECT).await;
        hydra.refuse.store(503, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(status(&state, &url).await, StatusCode::BAD_GATEWAY);
        let row = ocm::get(&state.db, &url).await.unwrap().expect("row kept");
        assert_eq!(row.cimd_doc_hash, None);

        hydra.refuse.store(0, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(status(&state, &url).await, StatusCode::OK);
        assert!(stored_hash(&state, &url).await.is_some());
    }
}
