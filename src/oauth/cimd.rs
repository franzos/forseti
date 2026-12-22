//! Client resolution for URL-shaped client_ids per
//! draft-ietf-oauth-client-id-metadata-document, with a global limit on first
//! sightings of a client_id and the matching client upserted. Fetching and
//! caching live in [`cimd_fetch`].

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::CIMD_BASE_SCOPES;
use super::cimd_fetch::{self, CimdDocument};
use crate::audit::{self, AuditCtx, AuditEvent, action};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::backend::oauth::OAuthClient;
use crate::config::{CimdConfig, OAuthConfig};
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
/// Cap on non-document `localhost` redirect literals kept on the Hydra row (oldest evicted).
const MAX_LOOPBACK_LITERALS: usize = 5;
/// Document field caps; the redirect caps match the native backend's request-URI limits.
const MAX_DOC_REDIRECT_URIS: usize = 20;
const MAX_DOC_REDIRECT_URI_BYTES: usize = 512;
pub(super) const MAX_CLIENT_NAME_CHARS: usize = 128;

/// Rate-limit defaults for `GET /oauth2/authorize`, mirroring the DCR proxy's:
/// per-IP 10/min + 100/hour, global 40/min + 400/hour (first sightings only).
pub(crate) const DEFAULT_CIMD_IP_RATE_PER_MINUTE: u32 = 10;
pub(crate) const DEFAULT_CIMD_IP_RATE_PER_HOUR: u32 = 100;
const DEFAULT_CIMD_GLOBAL_RATE_PER_MINUTE: u32 = 40;
const DEFAULT_CIMD_GLOBAL_RATE_PER_HOUR: u32 = 400;

/// Standing-count ceilings, applied only when a brand-new client_id turns up.
/// The rate limits bound how fast clients can be registered; these bound how
/// many can exist, which is the part an unauthenticated caller with time on
/// their hands would otherwise run away with.
const DEFAULT_CIMD_MAX_CLIENTS: u32 = 500;
const DEFAULT_CIMD_MAX_CLIENTS_PER_HOST: u32 = 50;

/// Global per-minute and per-hour limits on document fetches for client_ids
/// with no metadata row yet. `0` disables a window.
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
pub(crate) async fn resolve(
    state: &AppState,
    actx: &AuditCtx,
    params: &[(String, String)],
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

    // Guard before any Hydra write: a CIMD flow must never mutate an admin/DCR client.
    let meta_row = match oauth_client_metadata::get(&state.db, &client_id).await {
        Ok(Some(row)) if row.source != source::CIMD => {
            return Err(reject(
                state,
                actx,
                &client_id,
                "client_id collides with an existing non-CIMD client",
            )
            .await);
        }
        Ok(row) => row,
        Err(e) => {
            tracing::error!(error = ?e, "cimd: client metadata lookup failed");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "cimd: metadata lookup unavailable",
            )
                .into_response());
        }
    };

    let Ok(doc_url) = url::Url::parse(&client_id) else {
        return Err(reject(state, actx, &client_id, "client_id is not a valid URL").await);
    };
    if let Some(reason) =
        host_policy_violation(&doc_url, &state.cfg.oauth.cimd.allowed_client_hosts)
    {
        return Err(reject(state, actx, &client_id, &reason).await);
    }
    if meta_row.is_none()
        && let Err(wait) = state.limits.cimd_global.try_admit()
    {
        tracing::trace!(%client_id, "cimd: global first-sighting limit triggered");
        return Err(rate_limit::too_many_requests(Some(
            rate_limit::retry_after_secs(wait),
        )));
    }
    let doc = match cimd_fetch::fetch_document(state, &client_id, &doc_url).await {
        Ok(d) => d,
        Err(e) => return Err(reject(state, actx, &client_id, &e.to_string()).await),
    };
    let matched = match match_redirect_uri(&request_redirect_uri, &doc.redirect_uris) {
        Some(m) => m,
        None => {
            return Err(reject(
                state,
                actx,
                &client_id,
                "redirect_uri does not match the client metadata document",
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

    // One Hydra read per authorize, shared by the warm-path check and the
    // upsert. Trade-off: the warm path could avoid it by also persisting the
    // known redirect set Forseti-side, but a second copy would drift.
    let existing = match state.oauth.get_client_opt(&client_id).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(client_id, error = %e, "cimd: hydra client lookup failed");
            return Err((
                StatusCode::BAD_GATEWAY,
                "cimd: client registration unavailable",
            )
                .into_response());
        }
    };

    // Known to Hydra but untracked by Forseti: refuse. The guard above catches
    // a client with a non-CIMD metadata row, but a client with NO row at all
    // is the more dangerous shape — it predates this table, or was created out
    // of band, and a CIMD document fetch would otherwise silently rewrite its
    // redirects and auth method. Mirrors `handoff::referrer_is_vouched`'s
    // "known-but-untracked = refuse".
    if existing.is_some() && meta_row.is_none() {
        return Err(reject(
            state,
            actx,
            &client_id,
            "client_id is already registered in Hydra but not tracked as a CIMD client",
        )
        .await);
    }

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

    // A row already present means this client_id is registered; only a first
    // sighting adds to the standing count, so only that is capped.
    if meta_row.is_none()
        && let Some(reason) = over_client_ceiling(state, &doc_url).await
    {
        return Err(reject(state, actx, &client_id, &reason).await);
    }

    if !warm {
        // Native matches loopback ports at authorize, Hydra only on IP literals.
        let loopback_literal = (cfg!(feature = "oauth-ory")
            && matched == RedirectMatch::LoopbackPort
            && is_localhost_http(&request_redirect_uri))
        .then_some(request_redirect_uri.as_str());
        if let Err(reason) = upsert_client(
            state,
            &client_id,
            &doc,
            existing,
            &scopes.kept,
            loopback_literal,
        )
        .await
        {
            tracing::error!(client_id, error = %reason, "cimd: hydra client upsert failed");
            return Err((
                StatusCode::BAD_GATEWAY,
                "cimd: client registration unavailable",
            )
                .into_response());
        }

        if let Err(e) =
            oauth_client_metadata::insert_or_get_cimd(&state.db, &client_id, chrono::Utc::now())
                .await
        {
            tracing::error!(error = ?e, "cimd: metadata row insert failed");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                "cimd: metadata write unavailable",
            )
                .into_response());
        }
        if let Err(e) =
            oauth_client_metadata::set_cimd_doc_hash(&state.db, &client_id, &doc_hash).await
        {
            // Non-fatal: the flow is complete; the next visit just takes the cold path.
            tracing::warn!(error = ?e, client_id, "cimd: doc hash store failed");
        }
    }

    let ev = AuditEvent::new(action::OAUTH_CIMD_CLIENT_SEEN)
        .with_ctx(actx)
        .target(audit::target_kind::OAUTH_CLIENT, client_id.clone())
        .metadata(audit_metadata!("client_id" => client_id));
    let _ = audit::log(&state.db, ev).await;

    Ok(())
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

/// Plain 400; never a redirect — the redirect_uri is not yet trusted here.
async fn reject(state: &AppState, actx: &AuditCtx, client_id: &str, reason: &str) -> Response {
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
    for d in doc_uris {
        let Ok(doc) = url::Url::parse(d) else {
            continue;
        };
        if doc.scheme() == "http"
            && doc.host_str() == req.host_str()
            && doc.path() == req.path()
            && (doc.port().is_none() || doc.port() == req.port())
        {
            return Some(RedirectMatch::LoopbackPort);
        }
    }
    None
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
/// Whether the native store takes a URI `safe_external_uri` passed (it also refuses fragments).
#[cfg(feature = "oauth-native")]
fn store_accepts_web_uri(uri: &str) -> bool {
    crate::oauth_native::clients::acceptable_web_uri(uri)
}

#[cfg(feature = "oauth-ory")]
fn store_accepts_web_uri(_: &str) -> bool {
    true
}

/// The document URIs, then on Ory the `localhost` literals carried over from `existing` plus
/// `literal`, oldest first and capped at [`MAX_LOOPBACK_LITERALS`].
fn merged_redirect_uris(doc: &[String], existing: &[String], literal: Option<&str>) -> Vec<String> {
    let mut uris = doc.to_vec();
    if !cfg!(feature = "oauth-ory") {
        return uris;
    }
    let mut extras: Vec<&str> = Vec::new();
    for u in existing.iter().map(String::as_str).chain(literal) {
        if is_localhost_http(u)
            && match_redirect_uri(u, doc) == Some(RedirectMatch::LoopbackPort)
            && !extras.contains(&u)
        {
            extras.push(u);
        }
    }
    let skip = extras.len().saturating_sub(MAX_LOOPBACK_LITERALS);
    uris.extend(extras[skip..].iter().map(|u| (*u).to_string()));
    uris
}

async fn upsert_client(
    state: &AppState,
    client_id: &str,
    doc: &CimdDocument,
    existing: Option<OAuthClient>,
    requested_scope: &str,
    loopback_literal: Option<&str>,
) -> anyhow::Result<()> {
    let redirect_uris = merged_redirect_uris(
        &doc.redirect_uris,
        existing
            .as_ref()
            .and_then(|c| c.redirect_uris.as_deref())
            .unwrap_or_default(),
        loopback_literal,
    );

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
        CimdDocument, MAX_DROPPED_LOGGED, MAX_DROPPED_NAME_CHARS, MAX_LOOPBACK_LITERALS,
        MAX_SCOPE_ENTRIES, RedirectMatch, ScopeAllowlist, host_policy_violation,
        is_acceptable_redirect_entry, match_redirect_uri, merged_redirect_uris,
        redirect_registered, scope_ceiling_full, scope_union, scopes_already_on_row,
        supported_grant_types, validate_doc,
    };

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
        ]);
        let merged = merged_redirect_uris(&doc, &existing, Some("http://localhost:43303/callback"));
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
        let doc = strings(&["http://localhost/callback"]);
        let existing: Vec<String> = (1..=MAX_LOOPBACK_LITERALS)
            .map(|p| format!("http://localhost:{p}/callback"))
            .collect();
        let merged = merged_redirect_uris(&doc, &existing, Some("http://localhost:99/callback"));
        let mut expected = doc.clone();
        if cfg!(feature = "oauth-ory") {
            expected.extend(existing[1..].iter().cloned());
            expected.push("http://localhost:99/callback".to_string());
        }
        assert_eq!(merged, expected);

        // A literal already on the row is not duplicated and evicts nothing.
        let again = merged_redirect_uris(&doc, &existing, Some("http://localhost:1/callback"));
        let mut expected = doc;
        if cfg!(feature = "oauth-ory") {
            expected.extend(existing);
        }
        assert_eq!(again, expected);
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
