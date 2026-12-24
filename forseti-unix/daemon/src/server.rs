use crate::cache::Cache;
use crate::config::Config;
use crate::device::{
    DeviceClient, DeviceFlowState, InitOutcome, SessionLookup, SessionStore, capped_expiry,
};
use crate::local_accounts::{
    DEFAULT_GROUP_PATH, DEFAULT_PASSWD_PATH, LocalAccounts, LocalGroups, LocalSet,
};
use crate::upstream::{Upstream, UpstreamStatus, is_valid_posix_name};
use anyhow::{Context, Result};
use forseti_unix_proto::offline_audit::{OfflineAuditEvent, OfflineAuditResult};
use forseti_unix_proto::{
    ClientRequest, ClientResponse, GroupEntry, MAX_REQUEST_FRAME, PamRequest, PamResponse,
    PasswdEntry,
};
use reqwest::StatusCode;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

/// Per-frame idle bound. A legitimate NSS/PAM caller writes its request frame
/// immediately; a peer that opens the (0666) socket and stalls a half-written
/// frame is a slowloris, so drop it well before it pins a task indefinitely.
const FRAME_READ_TIMEOUT: Duration = Duration::from_secs(10);

const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_CONNECTIONS: usize = 128;
/// Slots only uid 0 and the daemon's own uid can take.
const ROOT_RESERVED: usize = 32;
const MAX_CONNECTIONS_PER_UID: usize = 16;

const MISS_WINDOW: Duration = Duration::from_secs(60);
const MISS_LIMIT_PER_MIN: u32 = 120;
const MISS_LIMITER_PRUNE_AT: usize = 1024;

/// Key for a peer whose credentials could not be read; always unprivileged.
const UNKNOWN_PEER: u32 = u32::MAX;

const CACHE_PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// A stale entry answers after this; below the NSS client's 2 s timeout.
const STALE_ANSWER_AFTER: Duration = Duration::from_millis(1500);

struct Handler {
    upstream: Arc<Upstream>,
    cache: Cache,
    ttl_secs: u64,
    offline_max_lifetime_secs: u64,
    device: DeviceClient,
    sessions: SessionStore,
    session_cap_secs: u64,
    keystore: crate::offline::Keystore,
    local: LocalAccounts,
    local_groups: LocalGroups,
    own_uid: u32,
    misses: MissLimiter,
    frame_read_timeout: Duration,
}

/// sshd's PAM stack, nscd and the key helper run as one of these two.
fn is_privileged(peer_uid: Option<u32>, own_uid: u32) -> bool {
    peer_uid == Some(0) || peer_uid == Some(own_uid)
}

/// Fixed-window count of upstream-bound lookups per unprivileged peer uid.
#[derive(Default)]
struct MissLimiter {
    windows: Mutex<HashMap<u32, (Instant, u32)>>,
}

impl MissLimiter {
    fn admit(&self, uid: u32) -> bool {
        self.admit_at(uid, Instant::now())
    }

    fn admit_at(&self, uid: u32, now: Instant) -> bool {
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if windows.len() >= MISS_LIMITER_PRUNE_AT && !windows.contains_key(&uid) {
            windows.retain(|_, (start, _)| now.saturating_duration_since(*start) < MISS_WINDOW);
        }
        let (start, count) = windows.entry(uid).or_insert((now, 0));
        if now.saturating_duration_since(*start) >= MISS_WINDOW {
            *start = now;
            *count = 0;
        }
        if *count >= MISS_LIMIT_PER_MIN {
            return false;
        }
        *count += 1;
        true
    }
}

#[derive(Default)]
struct ConnCounts {
    total: usize,
    unprivileged: usize,
    per_uid: HashMap<u32, usize>,
}

/// Connection slots by peer uid. Refused connections are dropped, not queued.
struct Limits {
    own_uid: u32,
    counts: Mutex<ConnCounts>,
}

/// Holds one slot; releases it on drop.
struct ConnGuard {
    limits: Arc<Limits>,
    unprivileged_key: Option<u32>,
}

impl Limits {
    fn new(own_uid: u32) -> Self {
        Self {
            own_uid,
            counts: Mutex::new(ConnCounts::default()),
        }
    }

    fn counts(&self) -> MutexGuard<'_, ConnCounts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn try_admit(self: &Arc<Self>, peer_uid: Option<u32>) -> Option<ConnGuard> {
        let unprivileged_key =
            (!is_privileged(peer_uid, self.own_uid)).then(|| peer_uid.unwrap_or(UNKNOWN_PEER));
        let mut counts = self.counts();
        if counts.total >= MAX_CONNECTIONS {
            return None;
        }
        if let Some(key) = unprivileged_key {
            let held = counts.per_uid.get(&key).copied().unwrap_or(0);
            if held >= MAX_CONNECTIONS_PER_UID
                || counts.unprivileged >= MAX_CONNECTIONS - ROOT_RESERVED
            {
                return None;
            }
            counts.per_uid.insert(key, held + 1);
            counts.unprivileged += 1;
        }
        counts.total += 1;
        drop(counts);
        Some(ConnGuard {
            limits: Arc::clone(self),
            unprivileged_key,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut counts = self.limits.counts();
        counts.total = counts.total.saturating_sub(1);
        if let Some(key) = self.unprivileged_key {
            counts.unprivileged = counts.unprivileged.saturating_sub(1);
            if let Some(held) = counts.per_uid.get_mut(&key) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    counts.per_uid.remove(&key);
                }
            }
        }
    }
}

/// A frame is unambiguously one protocol or the other — `ClientRequest` (NSS,
/// world-callable) and `PamRequest` (device-auth, root-gated) have disjoint
/// variant names — so we decode by trying each in turn.
enum Frame {
    Nss(ClientRequest),
    Pam(PamRequest),
}

/// Peer-credential gate for `PamRequest` opcodes only (R2, security-critical).
///
/// Only root (sshd/login pre-auth context) may drive device-auth: `device/init`
/// is a confused-deputy lever (it mints a phishable `user_code`). kanidm does
/// not gate its password challenge; we must, because ours is phishable. NSS
/// opcodes other than `SshKeys` stay world-callable. Returns true iff the peer
/// may issue PamRequests.
fn pam_peer_allowed(peer_uid: Option<u32>) -> bool {
    // None == peer_cred() errored → fail closed.
    peer_uid == Some(0)
}

/// SshKeys is deliberately uncacheable: the resolver returns plain key lines
/// without the server-side `expires_at`, so the daemon can't re-check expiry —
/// caching would risk serving keys past their TTL. Always fetch fresh.
fn cache_key(req: &ClientRequest) -> Option<String> {
    match req {
        ClientRequest::PasswdByName(n) => Some(format!("passwd_name:{n}")),
        ClientRequest::PasswdByUid(u) => Some(format!("passwd_uid:{u}")),
        ClientRequest::PasswdAll => Some("passwd_all".to_string()),
        ClientRequest::GroupByName(n) => Some(format!("group_name:{n}")),
        ClientRequest::GroupByGid(g) => Some(format!("group_gid:{g}")),
        ClientRequest::GroupAll => Some("group_all".to_string()),
        ClientRequest::SshKeys(_) => None,
    }
}

/// Fail-soft "absent" response per request kind — never an Error frame, which
/// the NSS client would treat as "service unavailable".
fn empty_response(req: &ClientRequest) -> ClientResponse {
    match req {
        ClientRequest::PasswdByName(_) | ClientRequest::PasswdByUid(_) => {
            ClientResponse::Passwd(None)
        }
        ClientRequest::PasswdAll => ClientResponse::PasswdList(Vec::new()),
        ClientRequest::GroupByName(_) | ClientRequest::GroupByGid(_) => ClientResponse::Group(None),
        ClientRequest::GroupAll => ClientResponse::GroupList(Vec::new()),
        ClientRequest::SshKeys(_) => ClientResponse::SshKeys(Vec::new()),
    }
}

/// Group members are stripped too: supplementary groups come from member lists.
fn strip_local(resp: ClientResponse, local: &LocalSet) -> ClientResponse {
    // A central account under a local uid would share that user's files.
    let collides = |e: &PasswdEntry| local.names.contains(&e.name) || local.ids.contains(&e.uid);
    match resp {
        ClientResponse::Passwd(Some(e)) if collides(&e) => ClientResponse::Passwd(None),
        ClientResponse::PasswdList(mut v) => {
            v.retain(|e| !collides(e));
            ClientResponse::PasswdList(v)
        }
        ClientResponse::Group(Some(mut g)) => {
            g.members.retain(|m| !local.names.contains(m));
            ClientResponse::Group(Some(g))
        }
        ClientResponse::GroupList(mut v) => {
            for g in &mut v {
                g.members.retain(|m| !local.names.contains(m));
            }
            ClientResponse::GroupList(v)
        }
        other => other,
    }
}

/// A central group under a local name or gid would hand its members that local group's rights.
fn strip_local_groups(resp: ClientResponse, local: Option<&LocalSet>) -> ClientResponse {
    let collides =
        |g: &GroupEntry| local.is_none_or(|l| l.names.contains(&g.name) || l.ids.contains(&g.gid));
    match resp {
        ClientResponse::Group(Some(g)) if collides(&g) => ClientResponse::Group(None),
        ClientResponse::GroupList(mut v) => {
            v.retain(|g| !collides(g));
            ClientResponse::GroupList(v)
        }
        ClientResponse::Passwd(Some(e)) if local.is_some_and(|l| l.ids.contains(&e.gid)) => {
            ClientResponse::Passwd(None)
        }
        ClientResponse::PasswdList(mut v) => {
            v.retain(|e| local.is_none_or(|l| !l.ids.contains(&e.gid)));
            ClientResponse::PasswdList(v)
        }
        other => other,
    }
}

async fn fetch_upstream(upstream: &Upstream, req: &ClientRequest) -> Result<ClientResponse> {
    match req {
        ClientRequest::PasswdByName(n) => upstream.passwd_by_name(n).await,
        ClientRequest::PasswdByUid(u) => upstream.passwd_by_uid(*u).await,
        ClientRequest::PasswdAll => upstream.passwd_all().await,
        ClientRequest::GroupByName(n) => upstream.group_by_name(n).await,
        ClientRequest::GroupByGid(g) => upstream.group_by_gid(*g).await,
        ClientRequest::GroupAll => upstream.group_all().await,
        ClientRequest::SshKeys(n) => upstream.ssh_keys(n).await,
    }
}

/// Asks the server and caches its answer under `key`; logs a failure, as the caller may be gone.
async fn fetch_and_cache(
    upstream: Arc<Upstream>,
    cache: Cache,
    req: ClientRequest,
    key: Option<String>,
) -> Result<ClientResponse> {
    let resp = fetch_upstream(&upstream, &req)
        .await
        .inspect_err(|e| tracing::warn!(error = %e, "upstream request failed"))?;
    if let Some(k) = &key
        && let Err(e) = cache.put(k, &resp)
    {
        tracing::warn!(error = %e, key = %k, "cache write failed");
    }
    Ok(resp)
}

impl Handler {
    /// Fails closed for every name while the passwd file is unusable.
    fn refuse_name(&self, name: &str) -> bool {
        self.local.get().is_none_or(|l| l.names.contains(name))
    }

    #[cfg(test)]
    async fn dispatch(&self, req: ClientRequest) -> ClientResponse {
        self.dispatch_from(req, Some(0)).await
    }

    async fn dispatch_from(&self, req: ClientRequest, peer_uid: Option<u32>) -> ClientResponse {
        if matches!(req, ClientRequest::SshKeys(_)) && !is_privileged(peer_uid, self.own_uid) {
            return empty_response(&req);
        }
        if let ClientRequest::PasswdByName(n)
        | ClientRequest::GroupByName(n)
        | ClientRequest::SshKeys(n) = &req
            && !is_valid_posix_name(n)
        {
            return empty_response(&req);
        }

        let local = self.local.get();
        let refused = match &req {
            ClientRequest::SshKeys(n) => local.as_ref().is_none_or(|l| l.names.contains(n)),
            ClientRequest::PasswdByName(n) => local.as_ref().is_some_and(|l| l.names.contains(n)),
            _ => false,
        };
        if refused {
            return empty_response(&req);
        }

        let resp = self.lookup(&req, peer_uid).await;
        let resp = match local {
            Some(l) => strip_local(resp, &l),
            // Unfiltered so name resolution keeps working; keys and login refuse every name.
            None => resp,
        };
        strip_local_groups(resp, self.local_groups.get().as_deref())
    }

    /// Cache, then the miss limiter, then upstream, then the stale-cache fallback.
    async fn lookup(&self, req: &ClientRequest, peer_uid: Option<u32>) -> ClientResponse {
        let key = cache_key(req);

        if let Some(k) = &key
            && let Some(hit) = self.cache.get(k, self.ttl_secs)
        {
            return hit;
        }

        if !is_privileged(peer_uid, self.own_uid)
            && !self.misses.admit(peer_uid.unwrap_or(UNKNOWN_PEER))
        {
            tracing::debug!(?peer_uid, "miss limit reached; answering from cache");
            return self.stale_or_empty(req, key.as_deref());
        }

        let fetch = fetch_and_cache(
            Arc::clone(&self.upstream),
            self.cache.clone(),
            req.clone(),
            key.clone(),
        );
        let has_stale = key
            .as_deref()
            .is_some_and(|k| self.cache.get(k, self.offline_max_lifetime_secs).is_some());
        let fetched = if has_stale {
            // Spawned, so a slow answer still replaces the stale entry.
            match tokio::time::timeout(STALE_ANSWER_AFTER, tokio::spawn(fetch)).await {
                Ok(joined) => joined.unwrap_or_else(|e| Err(e.into())),
                Err(_) => {
                    tracing::warn!("upstream slow; answering from the stale entry");
                    return self.stale_or_empty(req, key.as_deref());
                }
            }
        } else {
            fetch.await
        };

        match fetched {
            Ok(resp) => resp,
            Err(e) => {
                // A 4xx other than 429 is the server refusing this host, so stale rows must not outlive their TTL.
                let server_refused = e
                    .downcast_ref::<UpstreamStatus>()
                    .is_some_and(|s| s.0.is_client_error() && s.0 != StatusCode::TOO_MANY_REQUESTS);
                if server_refused {
                    return empty_response(req);
                }
                self.stale_or_empty(req, key.as_deref())
            }
        }
    }

    fn stale_or_empty(&self, req: &ClientRequest, key: Option<&str>) -> ClientResponse {
        key.and_then(|k| self.cache.get(k, self.offline_max_lifetime_secs))
            .unwrap_or_else(|| empty_response(req))
    }

    /// Dispatch a root-gated PAM device-auth request. The caller has already
    /// verified peer credentials.
    async fn dispatch_pam(&self, req: PamRequest) -> PamResponse {
        match req {
            PamRequest::AuthBegin { username } => self.auth_begin(&username).await,
            PamRequest::AuthPoll { session_id } => self.auth_poll(&session_id).await,
            PamRequest::AccountAllowed { username } => self.account_allowed(&username).await,
            PamRequest::OfflineAuthStep { username, secret } => {
                self.offline_auth_step(&username, &secret).await
            }
        }
    }

    /// Local offline verification (server-unreachable path). Gates + verifies
    /// the passphrase against the keystore and queues an audit event. Runs on a
    /// blocking task so the synchronous Argon2id KDF doesn't stall the runtime.
    async fn offline_auth_step(&self, username: &str, secret: &str) -> PamResponse {
        use crate::offline::OfflineVerifyOutcome;
        let now = now_secs();
        let outcome = if self.refuse_name(username) {
            OfflineVerifyOutcome::NoCred
        } else {
            let ks = self.keystore.clone();
            let user = username.to_string();
            let pass = secret.to_string();
            tokio::task::spawn_blocking(move || ks.verify(&user, &pass, now))
                .await
                .unwrap_or(OfflineVerifyOutcome::Denied(
                    crate::offline::OfflineRefuseReason::LockedOut,
                ))
        };
        let (resp, result, reason) = match outcome {
            OfflineVerifyOutcome::Ok => (
                PamResponse::OfflineSuccess,
                OfflineAuditResult::Success,
                "ok".to_string(),
            ),
            OfflineVerifyOutcome::NoCred => (
                PamResponse::OfflineDenied {
                    reason: "no_cred".into(),
                },
                OfflineAuditResult::Denied,
                "no_cred".to_string(),
            ),
            OfflineVerifyOutcome::Denied(r) => (
                PamResponse::OfflineDenied {
                    reason: r.as_str().into(),
                },
                OfflineAuditResult::Denied,
                r.as_str().to_string(),
            ),
        };
        let event = OfflineAuditEvent {
            username: username.to_string(),
            result,
            reason,
            occurred_at: now,
        };
        let queued = serde_json::to_string(&event)
            .map_err(anyhow::Error::from)
            .and_then(|json| self.keystore.enqueue_audit(&json, now));
        if let Err(e) = queued {
            tracing::error!(error = %e, "failed to enqueue offline audit event");
        }
        resp
    }

    async fn auth_begin(&self, username: &str) -> PamResponse {
        if self.refuse_name(username) {
            return PamResponse::Unknown;
        }
        match self.device.init(username).await {
            // 404: not a Forseti account / not allowed here → PAM_IGNORE.
            // Server reached + denied here, so NO offline fallback.
            InitOutcome::Unknown => PamResponse::Unknown,
            // Server reached and refused; offline fallback would bypass the limit.
            InitOutcome::RateLimited => PamResponse::Denied {
                reason: "rate_limited".into(),
            },
            // The server refuses this host: an offline login would outlive a revocation.
            InitOutcome::Refused => PamResponse::Denied {
                reason: "refused".into(),
            },
            // Transport/server failure (server UNREACHABLE) is the only branch
            // eligible for offline auth: if a usable, non-expired cred exists,
            // signal OfflineAvailable; otherwise stay PAM_AUTHINFO_UNAVAIL.
            InitOutcome::Unavailable => {
                if self.keystore.has_usable_cred(username, now_secs()) {
                    PamResponse::OfflineAvailable
                } else {
                    PamResponse::Denied {
                        reason: "unavailable".into(),
                    }
                }
            }
            InitOutcome::Started(init) => {
                let expires_at =
                    capped_expiry(Instant::now(), init.expires_in, self.session_cap_secs);
                let state = DeviceFlowState {
                    device_code: init.device_code,
                    interval: init.interval,
                    expires_at,
                    username: Some(username.to_string()),
                };
                match self.sessions.insert(state) {
                    Some(session_id) => PamResponse::ShowDeviceCode {
                        session_id,
                        verification_uri: init.verification_uri,
                        user_code: init.user_code,
                        interval: init.interval,
                        expires_in: init.expires_in,
                    },
                    // Concurrent-session cap hit; treat as temporarily unavailable.
                    None => {
                        tracing::warn!("device session cap reached; refusing AuthBegin");
                        PamResponse::Denied {
                            reason: "unavailable".into(),
                        }
                    }
                }
            }
        }
    }

    async fn auth_poll(&self, session_id: &str) -> PamResponse {
        let state = match self.sessions.get_live(session_id) {
            SessionLookup::Found(s) => s,
            // Absent or past hard expiry.
            SessionLookup::Expired => {
                return PamResponse::Denied {
                    reason: "expired".into(),
                };
            }
        };
        // The name can turn local between AuthBegin and this poll.
        if state
            .username
            .as_deref()
            .is_some_and(|u| self.refuse_name(u))
        {
            self.sessions.remove(session_id);
            return PamResponse::Denied {
                reason: "denied".into(),
            };
        }

        match self.device.poll(&state.device_code).await {
            Ok(poll) => match poll.status.as_str() {
                "pending" => {
                    // Forseti owns the backoff; widen our stored interval on slow_down.
                    if let Some(i) = poll.interval {
                        self.sessions.set_interval(session_id, i);
                    }
                    PamResponse::Pending
                }
                "approved" => {
                    self.sessions.remove(session_id);
                    // Stamp the offline ceiling to this genuine ONLINE auth so
                    // offline_max_lifetime tracks the last real login. Best-effort
                    // and a no-op if the user has no provisioned cred yet.
                    if let Some(u) = &state.username
                        && let Err(e) = self.keystore.set_last_online_auth(u, now_secs())
                    {
                        tracing::warn!(error = %e, "stamping last_online_auth failed");
                    }
                    PamResponse::Success
                }
                "denied" | "expired" => {
                    self.sessions.remove(session_id);
                    PamResponse::Denied {
                        reason: poll.reason.unwrap_or_else(|| poll.status.clone()),
                    }
                }
                other => {
                    tracing::warn!(status = %other, "unexpected device/poll status");
                    PamResponse::Pending
                }
            },
            Err(e) => {
                // Transient: keep the session, let PAM retry on the next poll.
                tracing::warn!(error = %e, "device/poll failed; staying pending");
                PamResponse::Pending
            }
        }
    }

    /// `account` hook. 200 → allowed (Success); 404 (clean) → Unknown (PAM_IGNORE
    /// → falls through to pam_unix, which denies the shadow-less NSS-only user).
    ///
    /// On a transport/server-unreachable failure (`Err`, NOT a clean 404) we
    /// answer from the M1 cache's last-known passwd entry: a user present there
    /// was last-seen visible+enabled (the resolver only caches visible accounts),
    /// so the account phase clears for an offline-authed user. Absent from the
    /// cache → Unknown (fail-safe: a Forseti-only user is still denied downstream
    /// by pam_unix). A 429 reads the cache only up to `offline_max_lifetime_secs`;
    /// a 401/403 refusal never reads it. A passwd lookup is cheap enough to run on
    /// the NSS upstream.
    async fn account_allowed(&self, username: &str) -> PamResponse {
        if self.refuse_name(username) {
            return PamResponse::Unknown;
        }
        match self.upstream.passwd_by_name(username).await {
            Ok(ClientResponse::Passwd(Some(_))) => PamResponse::Success,
            // Clean 404: the server is reachable and says no — never fall back.
            Ok(ClientResponse::Passwd(None)) => PamResponse::Unknown,
            Ok(other) => {
                tracing::warn!(?other, "unexpected passwd response in account_allowed");
                PamResponse::Unknown
            }
            Err(e) => {
                tracing::warn!(error = %e, "account_allowed lookup failed");
                let key = format!("passwd_name:{username}");
                let cached = match e.downcast_ref::<UpstreamStatus>().map(|s| s.0) {
                    Some(StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) => None,
                    Some(StatusCode::TOO_MANY_REQUESTS) => {
                        self.cache.get(&key, self.offline_max_lifetime_secs)
                    }
                    // Server unreachable: answer from the last-known cache entry.
                    _ => self.cache.get_any(&key),
                };
                match cached {
                    Some(ClientResponse::Passwd(Some(_))) => PamResponse::Success,
                    _ => PamResponse::Unknown,
                }
            }
        }
    }
}

/// Read one frame and classify it. The NSS `.so` keeps sending `ClientRequest`;
/// a `PamRequest` frame is detected by falling through to the second decode.
async fn read_frame(stream: &mut UnixStream) -> Result<Option<Frame>> {
    let mut len_buf = [0u8; 4];
    match stream.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("reading frame length"),
    }
    let len = u32::from_be_bytes(len_buf);
    // Requests are tiny; reject oversize before allocating.
    if len > MAX_REQUEST_FRAME {
        anyhow::bail!("request frame exceeds MAX_REQUEST_FRAME");
    }
    let mut body = vec![0u8; len as usize];
    stream
        .read_exact(&mut body)
        .await
        .context("reading frame body")?;
    if let Ok(req) = serde_json::from_slice::<ClientRequest>(&body) {
        return Ok(Some(Frame::Nss(req)));
    }
    let req: PamRequest = serde_json::from_slice(&body).context("decoding request frame")?;
    Ok(Some(Frame::Pam(req)))
}

async fn write_response<T: serde::Serialize>(stream: &mut UnixStream, resp: &T) -> Result<()> {
    write_response_within(stream, resp, WRITE_TIMEOUT).await
}

/// On error the caller must close the stream: a partial frame may be on the wire.
async fn write_response_within<T: serde::Serialize>(
    stream: &mut UnixStream,
    resp: &T,
    timeout: Duration,
) -> Result<()> {
    let body = serde_json::to_vec(resp).context("encoding response")?;
    let len = u32::try_from(body.len()).context("response too large")?;
    tokio::time::timeout(timeout, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await
    })
    .await
    .context("response write timed out")??;
    Ok(())
}

/// PAM responses for a peer that failed the root gate (R2). `AuthBegin`/
/// `AccountAllowed` → `Unknown`; `AuthPoll` → `Denied{forbidden}`.
fn pam_forbidden(req: &PamRequest) -> PamResponse {
    match req {
        PamRequest::AuthBegin { .. } | PamRequest::AccountAllowed { .. } => PamResponse::Unknown,
        PamRequest::AuthPoll { .. } => PamResponse::Denied {
            reason: "forbidden".into(),
        },
        PamRequest::OfflineAuthStep { .. } => PamResponse::OfflineDenied {
            reason: "forbidden".into(),
        },
    }
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `peer_uid` is `None` when `peer_cred()` failed; every gate treats that as unprivileged.
async fn handle_conn(handler: Arc<Handler>, mut stream: UnixStream, peer_uid: Option<u32>) {
    loop {
        let framed =
            match tokio::time::timeout(handler.frame_read_timeout, read_frame(&mut stream)).await {
                Ok(r) => r,
                Err(_) => {
                    tracing::debug!("frame read timed out; closing conn");
                    return;
                }
            };
        match framed {
            Ok(Some(Frame::Nss(req))) => {
                let resp = handler.dispatch_from(req, peer_uid).await;
                if let Err(e) = write_response(&mut stream, &resp).await {
                    tracing::debug!(error = %e, "write response failed; closing conn");
                    return;
                }
            }
            Ok(Some(Frame::Pam(req))) => {
                let resp = if pam_peer_allowed(peer_uid) {
                    handler.dispatch_pam(req).await
                } else {
                    tracing::warn!(?peer_uid, "rejecting PamRequest from non-root peer");
                    pam_forbidden(&req)
                };
                if let Err(e) = write_response(&mut stream, &resp).await {
                    tracing::debug!(error = %e, "write pam response failed; closing conn");
                    return;
                }
            }
            Ok(None) => return, // clean EOF
            Err(e) => {
                tracing::debug!(error = %e, "read request failed; closing conn");
                return;
            }
        }
    }
}

/// Accepts until `stop` resolves. A refused connection costs one accept, one
/// `SO_PEERCRED` read and one map lookup.
async fn accept_loop(
    listener: &UnixListener,
    handler: Arc<Handler>,
    limits: Arc<Limits>,
    stop: impl Future<Output = ()>,
) {
    let mut stop = std::pin::pin!(stop);
    loop {
        let stream = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => stream,
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    continue;
                }
            },
            () = &mut stop => return,
        };
        // Captured by the kernel at connect, so TOCTOU-free.
        let peer_uid = stream.peer_cred().ok().map(|c| c.uid());
        let Some(guard) = limits.try_admit(peer_uid) else {
            tracing::debug!(?peer_uid, "connection limit reached; dropping conn");
            continue;
        };
        let h = Arc::clone(&handler);
        tokio::spawn(async move {
            let _guard = guard;
            handle_conn(h, stream, peer_uid).await;
        });
    }
}

/// The parent dir of the socket must exist, be owned by root or the current
/// euid, and not be group/world-writable — otherwise an attacker could swap in
/// a rogue socket and harvest lookups.
fn check_socket_dir(socket_path: &Path) -> Result<()> {
    check_parent_dir(socket_path, "socket")
}

/// The parent dir of the credentials DB must satisfy the same constraints as
/// the socket dir: an attacker who can write there could swap in a keystore
/// holding a chosen verifier or read the host pepper.
fn check_credentials_dir(creds_path: &Path) -> Result<()> {
    check_parent_dir(creds_path, "credentials")
}

/// Shared predicate: `path`'s parent must exist, not be group/world-writable,
/// and be owned by root or the current euid.
fn check_parent_dir(path: &Path, label: &str) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .with_context(|| format!("{label} path has no parent directory"))?;
    let meta = std::fs::metadata(parent)
        .with_context(|| format!("{label} dir {} does not exist", parent.display()))?;
    let mode = meta.permissions().mode();
    if mode & 0o022 != 0 {
        anyhow::bail!(
            "{label} dir {} is group/world-writable (mode {:o}); refusing to start",
            parent.display(),
            mode & 0o7777
        );
    }
    use std::os::unix::fs::MetadataExt;
    let owner = meta.uid();
    let euid = unsafe { libc::geteuid() };
    if owner != 0 && owner != euid {
        anyhow::bail!(
            "{label} dir {} is owned by uid {} (not root or {}); refusing to start",
            parent.display(),
            owner,
            euid
        );
    }
    Ok(())
}

/// Bind the Unix socket and serve until a shutdown signal arrives.
pub async fn run(config: Config) -> Result<()> {
    // SAFETY: umask(2) only swaps the process file-mode mask and cannot fail.
    unsafe { libc::umask(0o077) };

    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    let own_uid = unsafe { libc::geteuid() };
    // The network-facing, secret-holding process must never be root.
    if own_uid == 0 {
        anyhow::bail!("forseti-unixd refuses to run as root");
    }

    let socket_path = std::path::PathBuf::from(&config.socket_path);
    check_socket_dir(&socket_path)?;

    let upstream = Arc::new(Upstream::new(
        &config.server_url,
        &config.host_id,
        &config.host_secret,
        config.request_timeout_secs,
        config.min_id,
        config.max_id,
    )?);
    let cache = Cache::open(Path::new(&config.cache_db))?;
    // Own client/timeout for the device path; never reuses the NSS Upstream.
    let device = DeviceClient::new(
        &config.server_url,
        &config.host_id,
        &config.host_secret,
        config.device_timeout_secs,
    )?;

    // Offline-auth keystore + provisioning poller.
    let creds_path = std::path::PathBuf::from(&config.credentials_db);
    check_credentials_dir(&creds_path)?;
    let keystore = crate::offline::Keystore::open(
        &creds_path,
        config.offline_lockout_max,
        config.offline_max_lifetime_secs,
    )?;
    let poller = crate::provision::Poller::new(
        &config.server_url,
        &config.host_id,
        &config.host_secret,
        config.request_timeout_secs,
        keystore.clone(),
        config.offline_poll_secs,
    )?;
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let poller_handle = {
        let shutdown = shutdown.clone();
        tokio::spawn(async move { poller.run(shutdown).await })
    };
    let pruner_handle = {
        let cache = cache.clone();
        let ttl_secs = config.cache_ttl_secs;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(CACHE_PRUNE_INTERVAL);
            loop {
                tick.tick().await;
                if let Err(e) = cache.prune_negative(ttl_secs) {
                    tracing::warn!(error = %e, "cache prune failed");
                }
            }
        })
    };

    let handler = Arc::new(Handler {
        upstream,
        cache,
        ttl_secs: config.cache_ttl_secs,
        offline_max_lifetime_secs: config.offline_max_lifetime_secs,
        device,
        sessions: SessionStore::new(),
        session_cap_secs: config.device_session_cap_secs,
        keystore: keystore.clone(),
        local: LocalAccounts::new(DEFAULT_PASSWD_PATH),
        local_groups: LocalGroups::new(DEFAULT_GROUP_PATH),
        own_uid,
        misses: MissLimiter::default(),
        frame_read_timeout: FRAME_READ_TIMEOUT,
    });

    // Remove a stale socket from a previous run before binding.
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)
            .with_context(|| format!("removing stale socket {}", socket_path.display()))?;
    }
    let listener = UnixListener::bind(&socket_path)
        .with_context(|| format!("binding socket {}", socket_path.display()))?;
    // NSS must be able to connect from any uid; only public data crosses this socket.
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))
        .context("setting socket permissions")?;

    tracing::info!(socket = %socket_path.display(), "forseti-unixd listening");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing SIGTERM handler")?;

    let stop = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received; shutting down"),
            _ = sigterm.recv() => tracing::info!("SIGTERM received; shutting down"),
        }
    };
    accept_loop(&listener, handler, Arc::new(Limits::new(own_uid)), stop).await;

    drop(listener);
    let _ = std::fs::remove_file(&socket_path);
    pruner_handle.abort();

    // Stop the poller cleanly so an in-flight pull/flush isn't aborted mid-write.
    shutdown.notify_one();
    if let Err(e) = poller_handle.await {
        tracing::warn!(error = %e, "provisioning poller join failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_skips_ssh_keys() {
        assert_eq!(cache_key(&ClientRequest::SshKeys("alice".into())), None);
        assert_eq!(
            cache_key(&ClientRequest::PasswdByName("alice".into())),
            Some("passwd_name:alice".to_string())
        );
        assert_eq!(
            cache_key(&ClientRequest::PasswdAll),
            Some("passwd_all".to_string())
        );
    }

    #[test]
    fn empty_response_matches_kind() {
        assert_eq!(
            empty_response(&ClientRequest::PasswdByName("x".into())),
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            empty_response(&ClientRequest::GroupAll),
            ClientResponse::GroupList(Vec::new())
        );
        assert_eq!(
            empty_response(&ClientRequest::SshKeys("x".into())),
            ClientResponse::SshKeys(Vec::new())
        );
    }

    #[test]
    fn pam_gate_allows_only_root() {
        assert!(pam_peer_allowed(Some(0)));
        assert!(!pam_peer_allowed(Some(1000)));
        assert!(!pam_peer_allowed(Some(1)));
        // peer_cred() error → fail closed.
        assert!(!pam_peer_allowed(None));
    }

    #[test]
    fn check_credentials_dir_accepts_owned_unwritable_dir() {
        let dir = tempfile::tempdir().unwrap();
        // A tempdir is owned by the current euid and not group/world-writable.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = dir.path().join("credentials.db");
        assert!(check_credentials_dir(&db).is_ok());
    }

    #[test]
    fn check_credentials_dir_rejects_group_writable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let db = dir.path().join("credentials.db");
        assert!(check_credentials_dir(&db).is_err());
    }

    #[test]
    fn check_credentials_dir_rejects_missing_parent() {
        let db = Path::new("/nonexistent-forseti-test-dir-xyz/credentials.db");
        assert!(check_credentials_dir(db).is_err());
    }

    #[test]
    fn pam_forbidden_maps_by_opcode() {
        assert_eq!(
            pam_forbidden(&PamRequest::AuthBegin {
                username: "x".into()
            }),
            PamResponse::Unknown
        );
        assert_eq!(
            pam_forbidden(&PamRequest::AccountAllowed {
                username: "x".into()
            }),
            PamResponse::Unknown
        );
        assert_eq!(
            pam_forbidden(&PamRequest::AuthPoll {
                session_id: "s".into()
            }),
            PamResponse::Denied {
                reason: "forbidden".into()
            }
        );
    }

    // Dual-format dispatch: feed a framed payload through the real read_frame
    // over a UnixStream pair and assert it classifies correctly.
    async fn classify(bytes: &[u8]) -> Frame {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let len = (bytes.len() as u32).to_be_bytes();
        writer.write_all(&len).await.unwrap();
        writer.write_all(bytes).await.unwrap();
        writer.flush().await.unwrap();
        drop(writer);
        read_frame(&mut reader).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn frame_classifies_nss_and_pam() {
        let nss = serde_json::to_vec(&ClientRequest::PasswdByName("alice".into())).unwrap();
        let pam = serde_json::to_vec(&PamRequest::AuthBegin {
            username: "alice".into(),
        })
        .unwrap();
        assert!(matches!(classify(&nss).await, Frame::Nss(_)));
        assert!(matches!(classify(&pam).await, Frame::Pam(_)));
    }

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // carol exists locally; alice and ghost are central only.
    const LOCAL_PASSWD: &str =
        "root:x:0:0:root:/root:/bin/sh\ncarol:x:1000:1000::/home/carol:/bin/sh\n";

    // wheel and sudo exist locally; staff is central only.
    const LOCAL_GROUP: &str = "root:x:0:\nwheel:x:10:root\nsudo:x:27:\ncarol:x:1000:\n";

    fn handler_for(url: &str) -> Handler {
        let dir = tempfile::tempdir().unwrap();
        let passwd = dir.path().join("passwd");
        std::fs::write(&passwd, LOCAL_PASSWD).unwrap();
        let h = handler_with_passwd(url, &passwd);
        std::mem::forget(dir);
        h
    }

    fn handler_with_passwd(url: &str, passwd: &Path) -> Handler {
        let dir = tempfile::tempdir().unwrap();
        let cache = Cache::open(&dir.path().join("c.db")).unwrap();
        // Keep the tempdir alive for the duration of the test process; leaking
        // is acceptable in a unit test.
        std::mem::forget(dir);
        let ks_dir = tempfile::tempdir().unwrap();
        let keystore =
            crate::offline::Keystore::open(&ks_dir.path().join("creds.db"), 5, 604_800).unwrap();
        std::mem::forget(ks_dir);
        let group_dir = tempfile::tempdir().unwrap();
        let group = group_dir.path().join("group");
        std::fs::write(&group, LOCAL_GROUP).unwrap();
        std::mem::forget(group_dir);
        Handler {
            upstream: Arc::new(Upstream::new(url, "host", "secret", 3, 1, 0).unwrap()),
            cache,
            ttl_secs: 3600,
            offline_max_lifetime_secs: 604_800,
            device: DeviceClient::new(url, "host", "secret", 5).unwrap(),
            sessions: SessionStore::new(),
            session_cap_secs: 90,
            keystore,
            local: LocalAccounts::new(passwd),
            local_groups: LocalGroups::new(group),
            own_uid: u32::MAX,
            misses: MissLimiter::default(),
            frame_read_timeout: FRAME_READ_TIMEOUT,
        }
    }

    #[tokio::test]
    async fn invalid_names_leave_no_cache_rows() {
        let server = MockServer::start().await;
        let h = handler_for(&server.uri());
        let long = "a".repeat(40_000);
        for req in [
            ClientRequest::PasswdByName("../passwd".into()),
            ClientRequest::PasswdByName(long.clone()),
            ClientRequest::GroupByName("Staff".into()),
            ClientRequest::GroupByName(long),
            ClientRequest::SshKeys("a b".into()),
        ] {
            let resp = h.dispatch(req.clone()).await;
            assert_eq!(resp, empty_response(&req));
        }
        assert_eq!(h.cache.row_count(), 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn auth_begin_started_returns_show_device_code() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "dc-1", "user_code": "WDJB-MJHT",
                "verification_uri": "https://idp.example/device",
                "interval": 5, "expires_in": 600
            })))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        match h.auth_begin("alice").await {
            PamResponse::ShowDeviceCode {
                user_code,
                verification_uri,
                ..
            } => {
                assert_eq!(user_code, "WDJB-MJHT");
                assert_eq!(verification_uri, "https://idp.example/device");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn auth_begin_404_is_unknown() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        assert_eq!(h.auth_begin("ghost").await, PamResponse::Unknown);
    }

    #[tokio::test]
    async fn auth_begin_error_is_unavailable() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        assert_eq!(
            h.auth_begin("alice").await,
            PamResponse::Denied {
                reason: "unavailable".into()
            }
        );
    }

    #[tokio::test]
    async fn auth_begin_then_poll_pending_then_success() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "dc-1", "user_code": "WDJB-MJHT",
                "verification_uri": "https://idp.example/device",
                "interval": 5, "expires_in": 600
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/poll"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "pending" })),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/poll"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "approved" })),
            )
            .mount(&server)
            .await;

        let h = handler_for(&server.uri());
        let session_id = match h.auth_begin("alice").await {
            PamResponse::ShowDeviceCode { session_id, .. } => session_id,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(h.auth_poll(&session_id).await, PamResponse::Pending);
        assert_eq!(h.auth_poll(&session_id).await, PamResponse::Success);
        // Session dropped after success → next poll is expired.
        assert_eq!(
            h.auth_poll(&session_id).await,
            PamResponse::Denied {
                reason: "expired".into()
            }
        );
    }

    #[tokio::test]
    async fn auth_poll_unknown_session_is_expired() {
        let server = MockServer::start().await;
        let h = handler_for(&server.uri());
        assert_eq!(
            h.auth_poll("no-such-session").await,
            PamResponse::Denied {
                reason: "expired".into()
            }
        );
    }

    #[tokio::test]
    async fn account_allowed_200_is_success() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": "alice", "uid": 2000000, "gid": 2000000,
                "gecos": "", "dir": "/home/alice", "shell": "/bin/sh"
            })))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
    }

    #[tokio::test]
    async fn account_allowed_404_is_unknown() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/ghost"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        assert_eq!(h.account_allowed("ghost").await, PamResponse::Unknown);
    }

    #[tokio::test]
    async fn account_allowed_error_without_cache_is_unknown() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        // No cached passwd entry → fail-safe Unknown even on transport failure.
        assert_eq!(h.account_allowed("alice").await, PamResponse::Unknown);
    }

    // --- offline-auth trigger correctness ---

    fn mint_phc(passphrase: &str) -> String {
        use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
        let params = Params::new(65536, 3, 1, None).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        argon
            .hash_password(passphrase.as_bytes())
            .unwrap()
            .to_string()
    }

    fn cached_passwd(name: &str) -> ClientResponse {
        ClientResponse::Passwd(Some(forseti_unix_proto::PasswdEntry {
            name: name.into(),
            uid: 2_000_000,
            gid: 2_000_000,
            gecos: String::new(),
            dir: format!("/home/{name}"),
            shell: "/bin/sh".into(),
        }))
    }

    #[tokio::test]
    async fn auth_begin_unavailable_with_cred_offers_offline() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        assert_eq!(h.auth_begin("alice").await, PamResponse::OfflineAvailable);
    }

    #[tokio::test]
    async fn auth_begin_unavailable_without_cred_is_denied() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        // No provisioned cred → preserve the unavailable denial, no offline.
        assert_eq!(
            h.auth_begin("alice").await,
            PamResponse::Denied {
                reason: "unavailable".into()
            }
        );
    }

    #[tokio::test]
    async fn auth_begin_denied_404_never_offers_offline() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        // Even with a usable cred, a server-reached 404 (Unknown) must NOT fall
        // back to offline — the server explicitly denied this user here.
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        assert_eq!(h.auth_begin("alice").await, PamResponse::Unknown);
    }

    async fn auth_begin_with_cred(status: u16) -> PamResponse {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        h.auth_begin("alice").await
    }

    #[tokio::test]
    async fn auth_begin_503_keeps_offline_path() {
        assert_eq!(
            auth_begin_with_cred(503).await,
            PamResponse::OfflineAvailable
        );
    }

    fn refused() -> PamResponse {
        PamResponse::Denied {
            reason: "refused".into(),
        }
    }

    #[tokio::test]
    async fn auth_begin_401_is_denied_without_offline_fallback() {
        assert_eq!(auth_begin_with_cred(401).await, refused());
    }

    #[tokio::test]
    async fn auth_begin_403_is_denied_without_offline_fallback() {
        assert_eq!(auth_begin_with_cred(403).await, refused());
    }

    #[tokio::test]
    async fn account_allowed_401_403_ignore_the_cache() {
        for status in [401, 403] {
            let server = failing_upstream(status).await;
            let h = handler_for(&server.uri());
            h.cache
                .put("passwd_name:alice", &cached_passwd("alice"))
                .unwrap();
            assert_eq!(
                h.account_allowed("alice").await,
                PamResponse::Unknown,
                "status {status}"
            );
        }
    }

    #[tokio::test]
    async fn account_allowed_429_uses_the_bounded_cache() {
        let server = failing_upstream(429).await;
        let h = handler_for(&server.uri());
        let stale = i64::try_from(h.ttl_secs).unwrap() + 60;
        let expired = i64::try_from(h.offline_max_lifetime_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), stale)
            .unwrap();
        h.cache
            .put_aged("passwd_name:bob", &cached_passwd("bob"), expired)
            .unwrap();
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
        assert_eq!(h.account_allowed("bob").await, PamResponse::Unknown);
    }

    #[tokio::test]
    async fn account_allowed_outage_answers_from_an_entry_past_the_offline_lifetime() {
        let server = failing_upstream(503).await;
        let h = handler_for(&server.uri());
        let expired = i64::try_from(h.offline_max_lifetime_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), expired)
            .unwrap();
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
        drop(server);
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
    }

    #[tokio::test]
    async fn auth_begin_other_4xx_keeps_offline_path() {
        assert_eq!(
            auth_begin_with_cred(409).await,
            PamResponse::OfflineAvailable
        );
    }

    #[tokio::test]
    async fn account_allowed_other_4xx_answers_from_the_unbounded_cache() {
        let server = failing_upstream(409).await;
        let h = handler_for(&server.uri());
        let expired = i64::try_from(h.offline_max_lifetime_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), expired)
            .unwrap();
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
    }

    #[tokio::test]
    async fn a_refusal_leaves_the_keystore_intact() {
        let server = MockServer::start().await;
        let h = handler_for(&server.uri());
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        let pepper = h.keystore.get_or_create_pepper().unwrap();

        for status in [401, 403] {
            server.reset().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            assert_eq!(h.auth_begin("alice").await, refused(), "status {status}");
            assert_eq!(
                h.account_allowed("alice").await,
                PamResponse::Unknown,
                "status {status}"
            );
            assert!(h.keystore.has_usable_cred("alice", now_secs()));
        }
        assert_eq!(h.keystore.get_or_create_pepper().unwrap(), pepper);

        server.reset().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        assert_eq!(h.auth_begin("alice").await, PamResponse::OfflineAvailable);

        drop(server);
        assert_eq!(h.auth_begin("alice").await, PamResponse::OfflineAvailable);
        assert_eq!(
            h.offline_auth_step("alice", "correct horse battery").await,
            PamResponse::OfflineSuccess
        );
    }

    #[tokio::test]
    async fn auth_begin_429_is_denied_despite_offline_cred() {
        assert_eq!(
            auth_begin_with_cred(429).await,
            PamResponse::Denied {
                reason: "rate_limited".into()
            }
        );
    }

    async fn failing_upstream(status: u16) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn upstream_failure_serves_stale_positive_within_offline_lifetime() {
        let server = failing_upstream(500).await;
        let h = handler_for(&server.uri());
        let age = i64::try_from(h.ttl_secs).unwrap() + 60;
        let ClientResponse::Passwd(Some(alice)) = cached_passwd("alice") else {
            unreachable!()
        };
        let list = ClientResponse::PasswdList(vec![alice]);
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), age)
            .unwrap();
        h.cache.put_aged("passwd_all", &list, age).unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            cached_passwd("alice")
        );
        assert_eq!(h.dispatch(ClientRequest::PasswdAll).await, list);
    }

    fn staff_group() -> ClientResponse {
        ClientResponse::Group(Some(forseti_unix_proto::GroupEntry {
            name: "staff".into(),
            gid: 2_000_000,
            members: vec!["alice".into()],
        }))
    }

    #[tokio::test]
    async fn upstream_429_serves_stale_within_the_offline_lifetime_and_not_past_it() {
        let server = failing_upstream(429).await;
        let h = handler_for(&server.uri());
        let stale = i64::try_from(h.ttl_secs).unwrap() + 60;
        let expired = i64::try_from(h.offline_max_lifetime_secs).unwrap() + 60;
        h.cache
            .put_aged("group_name:staff", &staff_group(), stale)
            .unwrap();
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), expired)
            .unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::GroupByName("staff".into())).await,
            staff_group()
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("ghost".into()))
                .await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(h.cache.get_any("passwd_name:ghost"), None);
    }

    #[tokio::test]
    async fn upstream_401_403_skip_stale() {
        for status in [401, 403] {
            let server = failing_upstream(status).await;
            let h = handler_for(&server.uri());
            let age = i64::try_from(h.ttl_secs).unwrap() + 60;
            h.cache
                .put_aged("group_name:staff", &staff_group(), age)
                .unwrap();
            assert_eq!(
                h.dispatch(ClientRequest::GroupByName("staff".into())).await,
                ClientResponse::Group(None),
                "status {status}"
            );
        }
    }

    // --- peer-uid limits ---

    #[tokio::test]
    async fn ssh_keys_are_refused_for_an_unprivileged_peer() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        for peer in [Some(1000), Some(1), None] {
            assert_eq!(
                h.dispatch_from(ClientRequest::SshKeys("alice".into()), peer)
                    .await,
                ClientResponse::SshKeys(Vec::new()),
                "peer {peer:?}"
            );
        }
        assert!(no_requests(&server).await);
    }

    #[tokio::test]
    async fn ssh_keys_are_served_for_root_and_the_daemons_own_uid() {
        let server = central_directory().await;
        let mut h = handler_for(&server.uri());
        h.own_uid = 4242;
        let keys = ClientResponse::SshKeys(vec!["ssh-ed25519 AAAA key".into()]);
        for peer in [Some(0), Some(4242)] {
            assert_eq!(
                h.dispatch_from(ClientRequest::SshKeys("alice".into()), peer)
                    .await,
                keys,
                "peer {peer:?}"
            );
        }
        assert_eq!(
            h.dispatch_from(ClientRequest::SshKeys("alice".into()), Some(4243))
                .await,
            ClientResponse::SshKeys(Vec::new())
        );
    }

    #[test]
    fn miss_limiter_blocks_the_121st_miss_per_uid_and_not_another_uid() {
        let limiter = MissLimiter::default();
        let t0 = Instant::now();
        for _ in 0..MISS_LIMIT_PER_MIN {
            assert!(limiter.admit_at(1000, t0));
        }
        assert!(!limiter.admit_at(1000, t0 + Duration::from_secs(59)));
        assert!(limiter.admit_at(1001, t0));
        assert!(limiter.admit_at(1000, t0 + MISS_WINDOW));
    }

    #[tokio::test]
    async fn a_limited_lookup_serves_stale_or_empty_without_calling_upstream() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        let now = Instant::now();
        for uid in [0, 1000, UNKNOWN_PEER] {
            for _ in 0..MISS_LIMIT_PER_MIN {
                h.misses.admit_at(uid, now);
            }
        }
        let stale = i64::try_from(h.ttl_secs).unwrap() + 60;
        let stale_alice = ClientResponse::Passwd(Some(entry("alice", 2_000_002)));
        h.cache
            .put_aged("passwd_name:alice", &stale_alice, stale)
            .unwrap();
        let rows = h.cache.row_count();
        for peer in [Some(1000), None] {
            assert_eq!(
                h.dispatch_from(ClientRequest::PasswdByName("alice".into()), peer)
                    .await,
                stale_alice
            );
            assert_eq!(
                h.dispatch_from(ClientRequest::GroupByGid(3_000_000), peer)
                    .await,
                ClientResponse::Group(None)
            );
        }
        assert!(no_requests(&server).await);
        assert_eq!(h.cache.row_count(), rows);

        assert_eq!(
            h.dispatch_from(ClientRequest::GroupByGid(3_000_000), Some(1001))
                .await,
            ClientResponse::Group(Some(staff(&["alice"])))
        );
        assert!(requested(&server, "/posix/v1/group/gid/3000000").await);
        assert_eq!(
            h.dispatch_from(ClientRequest::PasswdByUid(2_000_000), Some(0))
                .await,
            ClientResponse::Passwd(Some(entry("alice", 2_000_000)))
        );
    }

    #[tokio::test]
    async fn the_daemons_own_uid_is_not_miss_limited() {
        let server = central_directory().await;
        let mut h = handler_for(&server.uri());
        h.own_uid = 4242;
        let now = Instant::now();
        for uid in [4242, 1000] {
            for _ in 0..MISS_LIMIT_PER_MIN {
                h.misses.admit_at(uid, now);
            }
        }
        assert_eq!(
            h.dispatch_from(ClientRequest::PasswdByUid(2_000_000), Some(1000))
                .await,
            ClientResponse::Passwd(None)
        );
        assert!(no_requests(&server).await);
        assert_eq!(
            h.dispatch_from(ClientRequest::PasswdByUid(2_000_000), Some(4242))
                .await,
            ClientResponse::Passwd(Some(entry("alice", 2_000_000)))
        );
        assert!(requested(&server, "/posix/v1/passwd/uid/2000000").await);
    }

    #[test]
    fn limits_cap_an_unprivileged_uid_at_16_and_all_of_them_at_96() {
        let limits = Arc::new(Limits::new(u32::MAX));
        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_UID {
            held.push(limits.try_admit(Some(1000)).unwrap());
        }
        assert!(limits.try_admit(Some(1000)).is_none());
        // An unknown peer is unprivileged even when it collides with own_uid.
        for _ in 0..MAX_CONNECTIONS_PER_UID {
            held.push(limits.try_admit(None).unwrap());
        }
        assert!(limits.try_admit(None).is_none());
        for uid in 1001..1005 {
            for _ in 0..MAX_CONNECTIONS_PER_UID {
                held.push(limits.try_admit(Some(uid)).unwrap());
            }
        }
        assert_eq!(held.len(), MAX_CONNECTIONS - ROOT_RESERVED);
        assert!(limits.try_admit(Some(1005)).is_none());

        held.swap_remove(0);
        assert!(limits.try_admit(Some(1005)).is_some());
        held.clear();
        let counts = limits.counts();
        assert_eq!(counts.total, 0);
        assert_eq!(counts.unprivileged, 0);
        assert!(counts.per_uid.is_empty());
    }

    #[test]
    fn root_and_the_daemon_uid_get_a_17th_connection_and_the_reserve() {
        let limits = Arc::new(Limits::new(4242));
        let mut held = Vec::new();
        for uid in 1000..1006 {
            for _ in 0..MAX_CONNECTIONS_PER_UID {
                held.push(limits.try_admit(Some(uid)).unwrap());
            }
        }
        assert!(limits.try_admit(Some(1006)).is_none());
        for _ in 0..=MAX_CONNECTIONS_PER_UID {
            held.push(limits.try_admit(Some(0)).unwrap());
        }
        while held.len() < MAX_CONNECTIONS {
            held.push(limits.try_admit(Some(4242)).unwrap());
        }
        assert!(limits.try_admit(Some(0)).is_none());
        assert!(limits.try_admit(Some(4242)).is_none());

        held.clear();
        for _ in 0..MAX_CONNECTIONS {
            held.push(limits.try_admit(Some(0)).unwrap());
        }
        assert!(limits.try_admit(Some(1000)).is_none());
    }

    async fn roundtrip(stream: &mut UnixStream) -> Option<ClientResponse> {
        let body = serde_json::to_vec(&ClientRequest::PasswdByName("Bad".into())).unwrap();
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let io = async {
            stream.write_all(&len).await?;
            stream.write_all(&body).await?;
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let mut resp = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            stream.read_exact(&mut resp).await?;
            std::io::Result::Ok(resp)
        };
        let resp = tokio::time::timeout(Duration::from_secs(30), io)
            .await
            .expect("daemon neither answered nor closed");
        resp.ok().map(|r| serde_json::from_slice(&r).unwrap())
    }

    #[tokio::test]
    async fn accept_loop_rejects_the_17th_connection_of_one_uid() {
        // SAFETY: geteuid(2) has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root is exempt from the per-uid cap");
            return;
        }
        // SAFETY: as above.
        let uid = unsafe { libc::geteuid() };
        let server = MockServer::start().await;
        let mut handler = handler_for(&server.uri());
        // Idle held connections must keep their slots however slow the machine is.
        handler.frame_read_timeout = Duration::from_secs(3600);
        let handler = Arc::new(handler);
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("unixd.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let limits = Arc::new(Limits::new(handler.own_uid));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn({
            let limits = Arc::clone(&limits);
            async move {
                accept_loop(&listener, handler, limits, async {
                    let _ = stop_rx.await;
                })
                .await;
            }
        });

        let mut held = Vec::new();
        for _ in 0..MAX_CONNECTIONS_PER_UID {
            let mut s = UnixStream::connect(&sock).await.unwrap();
            assert_eq!(roundtrip(&mut s).await, Some(ClientResponse::Passwd(None)));
            held.push(s);
        }
        let held_by = |limits: &Limits| limits.counts().per_uid.get(&uid).copied();
        assert_eq!(held_by(&limits), Some(MAX_CONNECTIONS_PER_UID));
        let mut refused = UnixStream::connect(&sock).await.unwrap();
        assert_eq!(roundtrip(&mut refused).await, None);
        assert_eq!(held_by(&limits), Some(MAX_CONNECTIONS_PER_UID));

        drop(held.pop());
        tokio::time::timeout(Duration::from_secs(30), async {
            while held_by(&limits) != Some(MAX_CONNECTIONS_PER_UID - 1) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("closing a connection never released its slot");
        let mut reused = UnixStream::connect(&sock).await.unwrap();
        assert_eq!(
            roundtrip(&mut reused).await,
            Some(ClientResponse::Passwd(None))
        );

        stop_tx.send(()).unwrap();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn write_response_times_out_on_a_stalled_peer() {
        let (mut daemon, _stalled) = UnixStream::pair().unwrap();
        let big = ClientResponse::SshKeys(vec!["k".repeat(8 << 20)]);
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            write_response_within(&mut daemon, &big, Duration::from_millis(50)),
        )
        .await
        .expect("write to a stalled peer never gave up");
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn upstream_failure_skips_entry_past_offline_lifetime() {
        let server = failing_upstream(500).await;
        let h = handler_for(&server.uri());
        let age = i64::try_from(h.offline_max_lifetime_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), age)
            .unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(None)
        );
    }

    #[tokio::test]
    async fn account_allowed_transport_failure_answers_from_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        // Seed the last-known passwd entry; transport failure → answer Success.
        h.cache
            .put("passwd_name:alice", &cached_passwd("alice"))
            .unwrap();
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
    }

    #[tokio::test]
    async fn account_allowed_clean_404_ignores_cache() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        // A stale cache entry must NOT override a clean, server-reached 404.
        h.cache
            .put("passwd_name:alice", &cached_passwd("alice"))
            .unwrap();
        assert_eq!(h.account_allowed("alice").await, PamResponse::Unknown);
    }

    // --- local account guard ---

    fn entry(name: &str, uid: u32) -> PasswdEntry {
        PasswdEntry {
            name: name.into(),
            uid,
            gid: uid,
            gecos: String::new(),
            dir: format!("/home/{name}"),
            shell: "/bin/sh".into(),
        }
    }

    fn staff(members: &[&str]) -> GroupEntry {
        GroupEntry {
            name: "staff".into(),
            gid: 3_000_000,
            members: members.iter().map(|m| (*m).to_string()).collect(),
        }
    }

    /// Central directory where both alice and carol exist and share a group.
    async fn central_directory() -> MockServer {
        let server = MockServer::start().await;
        let alice = serde_json::to_value(entry("alice", 2_000_000)).unwrap();
        let carol = serde_json::to_value(entry("carol", 2_000_001)).unwrap();
        let group = serde_json::to_value(staff(&["alice", "carol"])).unwrap();
        for (p, body) in [
            ("/posix/v1/passwd/name/alice", alice.clone()),
            ("/posix/v1/passwd/name/carol", carol.clone()),
            ("/posix/v1/passwd/uid/2000000", alice.clone()),
            ("/posix/v1/passwd/uid/2000001", carol.clone()),
            ("/posix/v1/passwd", serde_json::json!([alice, carol])),
            ("/posix/v1/group/name/staff", group.clone()),
            ("/posix/v1/group/gid/3000000", group.clone()),
            ("/posix/v1/group", serde_json::json!([group])),
        ] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        for name in ["alice", "carol"] {
            Mock::given(method("GET"))
                .and(path(format!("/posix/v1/authorized_keys/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_string("ssh-ed25519 AAAA key\n"))
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/posix/v1/device/init"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "device_code": "dc-1", "user_code": "WDJB-MJHT",
                "verification_uri": "https://idp.example/device",
                "interval": 5, "expires_in": 600
            })))
            .mount(&server)
            .await;
        server
    }

    async fn requested(server: &MockServer, p: &str) -> bool {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.url.path() == p)
    }

    async fn no_requests(server: &MockServer) -> bool {
        server.received_requests().await.unwrap().is_empty()
    }

    #[tokio::test]
    async fn nss_answers_drop_local_names() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        let alice = entry("alice", 2_000_000);
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("carol".into()))
                .await,
            ClientResponse::Passwd(None)
        );
        assert!(!requested(&server, "/posix/v1/passwd/name/carol").await);
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(Some(alice.clone()))
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByUid(2_000_001)).await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByUid(2_000_000)).await,
            ClientResponse::Passwd(Some(alice.clone()))
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdAll).await,
            ClientResponse::PasswdList(vec![alice])
        );
        let stripped = staff(&["alice"]);
        assert_eq!(
            h.dispatch(ClientRequest::GroupByName("staff".into())).await,
            ClientResponse::Group(Some(stripped.clone()))
        );
        assert_eq!(
            h.dispatch(ClientRequest::GroupByGid(3_000_000)).await,
            ClientResponse::Group(Some(stripped.clone()))
        );
        assert_eq!(
            h.dispatch(ClientRequest::GroupAll).await,
            ClientResponse::GroupList(vec![stripped])
        );
    }

    #[tokio::test]
    async fn ssh_keys_for_local_name_never_reach_upstream() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        assert_eq!(
            h.dispatch(ClientRequest::SshKeys("carol".into())).await,
            ClientResponse::SshKeys(Vec::new())
        );
        assert!(no_requests(&server).await);
        assert_eq!(
            h.dispatch(ClientRequest::SshKeys("alice".into())).await,
            ClientResponse::SshKeys(vec!["ssh-ed25519 AAAA key".into()])
        );
    }

    #[tokio::test]
    async fn auth_and_account_for_local_name_never_reach_upstream() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        assert_eq!(h.auth_begin("carol").await, PamResponse::Unknown);
        assert_eq!(h.account_allowed("carol").await, PamResponse::Unknown);
        assert!(no_requests(&server).await);
        assert!(matches!(
            h.auth_begin("alice").await,
            PamResponse::ShowDeviceCode { .. }
        ));
        assert_eq!(h.account_allowed("alice").await, PamResponse::Success);
    }

    #[tokio::test]
    async fn auth_poll_for_local_name_is_denied_without_upstream() {
        let server = central_directory().await;
        let h = handler_for(&server.uri());
        let session_id = h
            .sessions
            .insert(DeviceFlowState {
                device_code: "dc-1".into(),
                interval: 5,
                expires_at: Instant::now() + Duration::from_secs(60),
                username: Some("carol".into()),
            })
            .unwrap();
        assert_eq!(
            h.auth_poll(&session_id).await,
            PamResponse::Denied {
                reason: "denied".into()
            }
        );
        assert!(no_requests(&server).await);
        assert_eq!(
            h.auth_poll(&session_id).await,
            PamResponse::Denied {
                reason: "expired".into()
            }
        );
    }

    #[tokio::test]
    async fn offline_step_for_local_name_is_no_cred() {
        let server = MockServer::start().await;
        let h = handler_for(&server.uri());
        let phc = mint_phc("correct horse battery");
        for user in ["alice", "carol"] {
            h.keystore
                .upsert_cred(user, &phc, 100_000, now_secs(), 1, now_secs())
                .unwrap();
        }
        assert_eq!(
            h.offline_auth_step("carol", "correct horse battery").await,
            PamResponse::OfflineDenied {
                reason: "no_cred".into()
            }
        );
        assert_eq!(
            h.offline_auth_step("alice", "correct horse battery").await,
            PamResponse::OfflineSuccess
        );
    }

    #[tokio::test]
    async fn offline_audit_event_is_what_the_server_parses() {
        let server = MockServer::start().await;
        let h = handler_for(&server.uri());
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        h.offline_auth_step("alice", "correct horse battery").await;
        h.offline_auth_step("bob", "anything").await;

        let queued = h.keystore.drain_audit(10);
        assert_eq!(queued.len(), 2);
        let mut seen = Vec::new();
        for (_, row) in &queued {
            let ev: OfflineAuditEvent = serde_json::from_str(row).unwrap();
            // The stored row is the canonical encoding, not a legacy alias.
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(row).unwrap(),
                serde_json::to_value(&ev).unwrap()
            );
            assert!(ev.occurred_at > 0);
            seen.push((ev.username, ev.result, ev.reason));
        }
        assert_eq!(
            seen,
            [
                ("alice".into(), OfflineAuditResult::Success, "ok".into()),
                ("bob".into(), OfflineAuditResult::Denied, "no_cred".into()),
            ]
        );
    }

    #[tokio::test]
    async fn cached_and_stale_rows_for_local_name_are_not_served() {
        let server = failing_upstream(500).await;
        let h = handler_for(&server.uri());
        let carol = entry("carol", 2_000_001);
        let alice = entry("alice", 2_000_000);
        h.cache
            .put(
                "passwd_uid:2000001",
                &ClientResponse::Passwd(Some(carol.clone())),
            )
            .unwrap();
        let age = i64::try_from(h.ttl_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:carol", &cached_passwd("carol"), age)
            .unwrap();
        h.cache
            .put_aged(
                "passwd_all",
                &ClientResponse::PasswdList(vec![carol, alice.clone()]),
                age,
            )
            .unwrap();
        h.cache
            .put_aged(
                "group_gid:3000000",
                &ClientResponse::Group(Some(staff(&["alice", "carol"]))),
                age,
            )
            .unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByUid(2_000_001)).await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("carol".into()))
                .await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdAll).await,
            ClientResponse::PasswdList(vec![alice])
        );
        assert_eq!(
            h.dispatch(ClientRequest::GroupByGid(3_000_000)).await,
            ClientResponse::Group(Some(staff(&["alice"])))
        );
    }

    #[tokio::test]
    async fn unreadable_passwd_fails_closed_for_keys_and_login_only() {
        let server = central_directory().await;
        let dir = tempfile::tempdir().unwrap();
        let h = handler_with_passwd(&server.uri(), &dir.path().join("missing"));
        h.keystore
            .upsert_cred(
                "alice",
                &mint_phc("correct horse battery"),
                100_000,
                now_secs(),
                1,
                now_secs(),
            )
            .unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::SshKeys("alice".into())).await,
            ClientResponse::SshKeys(Vec::new())
        );
        assert_eq!(h.auth_begin("alice").await, PamResponse::Unknown);
        assert_eq!(h.account_allowed("alice").await, PamResponse::Unknown);
        assert_eq!(
            h.offline_auth_step("alice", "correct horse battery").await,
            PamResponse::OfflineDenied {
                reason: "no_cred".into()
            }
        );
        assert!(no_requests(&server).await);
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("carol".into()))
                .await,
            ClientResponse::Passwd(Some(entry("carol", 2_000_001)))
        );
        assert_eq!(
            h.dispatch(ClientRequest::GroupByGid(3_000_000)).await,
            ClientResponse::Group(Some(staff(&["alice", "carol"])))
        );
    }

    #[tokio::test]
    async fn passwd_change_applies_without_restart() {
        let server = central_directory().await;
        let dir = tempfile::tempdir().unwrap();
        let passwd = dir.path().join("passwd");
        std::fs::write(&passwd, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
        let h = handler_with_passwd(&server.uri(), &passwd);
        assert_eq!(
            h.dispatch(ClientRequest::SshKeys("carol".into())).await,
            ClientResponse::SshKeys(vec!["ssh-ed25519 AAAA key".into()])
        );
        let tmp = dir.path().join("passwd.new");
        std::fs::write(&tmp, LOCAL_PASSWD).unwrap();
        std::fs::rename(&tmp, &passwd).unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::SshKeys("carol".into())).await,
            ClientResponse::SshKeys(Vec::new())
        );
    }

    fn group(name: &str, gid: u32) -> GroupEntry {
        GroupEntry {
            name: name.into(),
            gid,
            members: vec!["alice".into()],
        }
    }

    #[tokio::test]
    async fn a_local_group_name_or_gid_is_dropped_also_from_cache() {
        let server = MockServer::start().await;
        let fresh_wheel = serde_json::to_value(group("wheel", 3_000_001)).unwrap();
        Mock::given(method("GET"))
            .and(path("/posix/v1/group/name/wheel"))
            .respond_with(ResponseTemplate::new(200).set_body_json(fresh_wheel))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        let h = handler_for(&server.uri());
        let stale = i64::try_from(h.ttl_secs).unwrap() + 60;
        h.cache
            .put(
                "group_gid:27",
                &ClientResponse::Group(Some(group("ops", 27))),
            )
            .unwrap();
        h.cache
            .put_aged(
                "group_name:sudo",
                &ClientResponse::Group(Some(group("sudo", 3_000_002))),
                stale,
            )
            .unwrap();
        h.cache
            .put_aged(
                "group_all",
                &ClientResponse::GroupList(vec![
                    group("wheel", 3_000_001),
                    group("ops", 27),
                    staff(&["alice"]),
                ]),
                stale,
            )
            .unwrap();

        for req in [
            ClientRequest::GroupByName("wheel".into()),
            ClientRequest::GroupByGid(27),
            ClientRequest::GroupByName("sudo".into()),
        ] {
            assert_eq!(
                h.dispatch(req.clone()).await,
                ClientResponse::Group(None),
                "{req:?}"
            );
        }
        assert_eq!(
            h.dispatch(ClientRequest::GroupAll).await,
            ClientResponse::GroupList(vec![staff(&["alice"])])
        );
        assert!(requested(&server, "/posix/v1/group/name/wheel").await);
    }

    #[tokio::test]
    async fn a_passwd_entry_with_a_local_primary_gid_is_dropped() {
        let server = failing_upstream(500).await;
        let h = handler_for(&server.uri());
        let mut alice = entry("alice", 2_000_000);
        alice.gid = 27;
        let bob = entry("bob", 2_000_003);
        h.cache
            .put(
                "passwd_name:alice",
                &ClientResponse::Passwd(Some(alice.clone())),
            )
            .unwrap();
        h.cache
            .put(
                "passwd_all",
                &ClientResponse::PasswdList(vec![alice, bob.clone()]),
            )
            .unwrap();
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdAll).await,
            ClientResponse::PasswdList(vec![bob])
        );
    }

    #[tokio::test]
    async fn unreadable_group_file_serves_no_groups() {
        let server = central_directory().await;
        let mut h = handler_for(&server.uri());
        let dir = tempfile::tempdir().unwrap();
        h.local_groups = LocalGroups::new(dir.path().join("missing"));
        assert_eq!(
            h.dispatch(ClientRequest::GroupByGid(3_000_000)).await,
            ClientResponse::Group(None)
        );
        assert_eq!(
            h.dispatch(ClientRequest::GroupAll).await,
            ClientResponse::GroupList(Vec::new())
        );
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(Some(entry("alice", 2_000_000)))
        );
    }

    #[tokio::test]
    async fn a_central_account_with_a_local_uid_is_dropped() {
        let server = failing_upstream(500).await;
        let h = handler_for(&server.uri());
        let mut dave = entry("dave", 1000);
        dave.gid = 2_000_004;
        let bob = entry("bob", 2_000_003);
        for key in ["passwd_name:dave", "passwd_uid:1000"] {
            h.cache
                .put(key, &ClientResponse::Passwd(Some(dave.clone())))
                .unwrap();
        }
        h.cache
            .put(
                "passwd_all",
                &ClientResponse::PasswdList(vec![dave, bob.clone()]),
            )
            .unwrap();
        for req in [
            ClientRequest::PasswdByName("dave".into()),
            ClientRequest::PasswdByUid(1000),
        ] {
            assert_eq!(
                h.dispatch(req.clone()).await,
                ClientResponse::Passwd(None),
                "{req:?}"
            );
        }
        assert_eq!(
            h.dispatch(ClientRequest::PasswdAll).await,
            ClientResponse::PasswdList(vec![bob])
        );
    }

    fn moved_alice() -> PasswdEntry {
        PasswdEntry {
            shell: "/bin/zsh".into(),
            ..entry("alice", 2_000_000)
        }
    }

    /// Answers `/passwd/name/alice` after 2 s, inside the client's 3 s timeout.
    async fn slow_upstream() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/posix/v1/passwd/name/alice"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(moved_alice())
                    .set_delay(Duration::from_secs(2)),
            )
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_slow_server_answers_from_the_stale_entry_and_still_refreshes_it() {
        let server = slow_upstream().await;
        let h = handler_for(&server.uri());
        let age = i64::try_from(h.ttl_secs).unwrap() + 60;
        h.cache
            .put_aged("passwd_name:alice", &cached_passwd("alice"), age)
            .unwrap();
        let fresh = ClientResponse::Passwd(Some(moved_alice()));

        let started = Instant::now();
        let resp = h
            .dispatch(ClientRequest::PasswdByName("alice".into()))
            .await;
        assert_eq!(resp, cached_passwd("alice"));
        assert!(started.elapsed() < Duration::from_secs(2));

        tokio::time::timeout(Duration::from_secs(10), async {
            while h.cache.get("passwd_name:alice", h.ttl_secs) != Some(fresh.clone()) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the slow answer never reached the cache");
    }

    #[tokio::test]
    async fn a_slow_server_is_waited_for_without_a_stale_entry() {
        let server = slow_upstream().await;
        let h = handler_for(&server.uri());
        let started = Instant::now();
        assert_eq!(
            h.dispatch(ClientRequest::PasswdByName("alice".into()))
                .await,
            ClientResponse::Passwd(Some(moved_alice()))
        );
        assert!(started.elapsed() >= Duration::from_secs(2));
    }
}
