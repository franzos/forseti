//! The `/posix/v1/*` resolver HTTP API consumed by enrolled hosts' NSS/SSH
//! integration. Every handler is gated by the [`RequirePosixHost`] Basic-auth
//! extractor.
//!
//! Access control hinges on the host's org/team scope (see [`scope`]):
//! - whole-org (no allowed teams): resolves provisioned members of the host's
//!   org; `group` enumeration emits each org team that has a gid.
//! - team-scoped (one or more allowed teams): restricted to provisioned members
//!   of those teams (any-of-N); `group` enumeration emits only those teams. Each
//!   team's org is asserted == the host's org in the db layer, so a cross-org
//!   team can never widen visibility.
//!
//! Group lookups also resolve user-private groups (UPG): a gid/name mapping to a
//! `kind = "user"` group is served single-member, but only when its owning
//! account is visible on the host. UPGs are never enumerated.

use axum::extract::{DefaultBodyLimit, Json as JsonBody, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use forseti_unix_proto::offline_audit::{OfflineAuditEvent, OfflineAuditResult};
use serde::Deserialize as _;

use crate::audit::{self, AuditEvent, SafeMetadata, action, target_kind};
use crate::posix::db;
use crate::posix::host_auth::RequirePosixHost;
use crate::posix::offline::{OfflineVerifier, OfflineVerifiersResponse};
use crate::posix::scope;
use crate::rate_limit;
use crate::state::AppState;

#[derive(serde::Serialize)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub dir: String,
    pub shell: String,
}

#[derive(serde::Serialize)]
pub struct GroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

impl From<db::PosixAccount> for PasswdEntry {
    fn from(a: db::PosixAccount) -> Self {
        PasswdEntry {
            name: a.username,
            uid: a.uid as u32,
            gid: a.gid as u32,
            gecos: a.gecos,
            dir: a.home_dir,
            shell: a.shell,
        }
    }
}

fn rate_limit_error(_err: tower_governor::GovernorError) -> Response {
    StatusCode::TOO_MANY_REQUESTS.into_response()
}

pub fn router(state: AppState) -> Router<AppState> {
    let r = Router::new()
        .route("/posix/v1/passwd", get(passwd_all))
        .route("/posix/v1/passwd/name/{name}", get(passwd_by_name))
        .route("/posix/v1/passwd/uid/{uid}", get(passwd_by_uid))
        .route("/posix/v1/group", get(group_all))
        .route("/posix/v1/group/name/{name}", get(group_by_name))
        .route("/posix/v1/group/gid/{gid}", get(group_by_gid))
        .route("/posix/v1/authorized_keys/{name}", get(authorized_keys))
        .route("/posix/v1/offline_verifiers", get(offline_verifiers))
        .merge(
            Router::new()
                .route("/posix/v1/offline_audit", post(offline_audit))
                .layer(DefaultBodyLimit::max(OFFLINE_AUDIT_BODY_LIMIT_BYTES)),
        );

    // Resolution is never license-gated: the free tier resolves up to
    // `free_seats` accounts, and an already-provisioned account keeps resolving
    // whatever the license state. `Feature::LinuxAuth` only caps *provisioning*
    // (src/admin/posix.rs), never reads.
    rate_limit::single_window(
        r,
        &state.cfg.internal_proxy(),
        60_000,
        state.cfg.posix.resolver_rate_per_minute,
        rate_limit_error,
    )
}

/// 500, not 404: a db error must not look like a miss to the daemon.
fn db_error(e: anyhow::Error, ctx: &str) -> Response {
    tracing::error!(error = ?e, "posix resolver: {ctx}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// A host's resolved scope. Always carries the host's org.
enum HostScope {
    /// Empty allowed-team set: any provisioned member of the org may log in;
    /// no org-level group is emitted.
    WholeOrg(String),
    /// Restricted to these team uuids (any-of-N), all within the org.
    Teams(String, Vec<String>),
}

async fn resolve_scope(state: &AppState, host: &RequirePosixHost) -> Result<HostScope, Response> {
    let team_ids = match db::host_allowed_team_ids(&state.db, &host.host_id).await {
        Ok(t) => t,
        Err(e) => return Err(db_error(e, "scope load failed")),
    };
    if team_ids.is_empty() {
        Ok(HostScope::WholeOrg(host.org_id.clone()))
    } else {
        Ok(HostScope::Teams(host.org_id.clone(), team_ids))
    }
}

/// Whether a team of the host's org may be served as a group on this host.
fn team_in_scope(scope: &HostScope, team_id: &str) -> bool {
    match scope {
        HostScope::WholeOrg(_) => true,
        HostScope::Teams(_, ids) => ids.iter().any(|t| t == team_id),
    }
}

async fn passwd_all(State(state): State<AppState>, host: RequirePosixHost) -> Response {
    let accounts = match resolve_scope(&state, &host).await {
        Ok(HostScope::WholeOrg(org)) => db::accounts_in_org(&state.db, &org).await,
        Ok(HostScope::Teams(org, teams)) => {
            db::accounts_in_teams(&state.db, &org, &teams, true).await
        }
        Err(r) => return r,
    };
    match accounts {
        Ok(a) => Json(a.into_iter().map(PasswdEntry::from).collect::<Vec<_>>()).into_response(),
        Err(e) => db_error(e, "passwd_all failed"),
    }
}

async fn passwd_by_name(
    State(state): State<AppState>,
    host: RequirePosixHost,
    Path(name): Path<String>,
) -> Response {
    let account = match db::account_by_username(&state.db, &name).await {
        Ok(Some(a)) if a.enabled == 1 => a,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return db_error(e, "passwd_by_name lookup failed"),
    };
    serve_account_scoped(&state, &host, account).await
}

async fn passwd_by_uid(
    State(state): State<AppState>,
    host: RequirePosixHost,
    Path(uid): Path<u32>,
) -> Response {
    let account = match db::account_by_uid(&state.db, uid).await {
        Ok(Some(a)) if a.enabled == 1 => a,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return db_error(e, "passwd_by_uid lookup failed"),
    };
    serve_account_scoped(&state, &host, account).await
}

/// Return the account as a passwd entry only if visible under
/// [`scope::account_visible_on_host`].
async fn serve_account_scoped(
    state: &AppState,
    host: &RequirePosixHost,
    account: db::PosixAccount,
) -> Response {
    match scope::account_visible_on_host(&state.db, host, &account).await {
        Ok(true) => Json(PasswdEntry::from(account)).into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => db_error(e, "account scope check failed"),
    }
}

/// Every gid-bearing team the host may see, each with its members. One
/// team-list query, one username query and one member query for the whole
/// set; UPG groups are NOT enumerated here, only single-lookup.
async fn group_all(State(state): State<AppState>, host: RequirePosixHost) -> Response {
    use crate::posix::allocate::group_name;
    let (org, allowed) = match resolve_scope(&state, &host).await {
        Ok(HostScope::WholeOrg(org)) => (org, None),
        Ok(HostScope::Teams(org, teams)) => (org, Some(teams)),
        Err(r) => return r,
    };
    let teams: Vec<_> = match db::teams_with_gid_in_org(&state.db, &org).await {
        Ok(ts) => ts
            .into_iter()
            .filter(|t| allowed.as_ref().is_none_or(|ids| ids.contains(&t.id)))
            .collect(),
        Err(e) => return db_error(e, "group_all team list failed"),
    };
    let slugs: Vec<String> = teams.iter().map(|t| t.slug.clone()).collect();
    let usernames = match db::usernames_among(&state.db, &slugs).await {
        Ok(u) => u,
        Err(e) => return db_error(e, "group_all username lookup failed"),
    };
    let team_ids: Vec<String> = teams.iter().map(|t| t.id.clone()).collect();
    let mut members = match db::usernames_by_team(&state.db, &org, &team_ids).await {
        Ok(m) => m,
        Err(e) => return db_error(e, "group_all members failed"),
    };
    let out: Vec<GroupEntry> = teams
        .iter()
        .map(|t| GroupEntry {
            name: group_name(t, &usernames),
            gid: t.gid.unwrap_or_default() as u32,
            members: members.remove(&t.id).unwrap_or_default(),
        })
        .collect();
    Json(out).into_response()
}

async fn group_by_gid(
    State(state): State<AppState>,
    host: RequirePosixHost,
    Path(gid): Path<u32>,
) -> Response {
    match db::team_by_gid_in_org(&state.db, &host.org_id, gid).await {
        Ok(Some(team)) => match resolve_scope(&state, &host).await {
            Ok(s) if team_in_scope(&s, &team.id) => {
                return serve_team_group(&state, &host.org_id, &team).await;
            }
            Ok(_) => {}
            Err(r) => return r,
        },
        Ok(None) => {}
        Err(e) => return db_error(e, "group_by_gid team lookup failed"),
    }
    serve_user_private_group_by_gid(&state, &host, gid).await
}

async fn serve_team_group(
    state: &AppState,
    org: &str,
    team: &crate::orgs::teams::Team,
) -> Response {
    use crate::posix::allocate::group_name;
    let Some(gid) = team.gid else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let usernames = match db::usernames_among(&state.db, std::slice::from_ref(&team.slug)).await {
        Ok(u) => u,
        Err(e) => return db_error(e, "team group username lookup failed"),
    };
    match db::accounts_in_team(&state.db, org, &team.id).await {
        Ok(accts) => Json(GroupEntry {
            name: group_name(team, &usernames),
            gid: gid as u32,
            members: accts.into_iter().map(|a| a.username).collect(),
        })
        .into_response(),
        Err(e) => db_error(e, "team group members failed"),
    }
}

/// UPG by gid: served only if the owning account is visible on the host. uid !=
/// primary gid (separate sequence bands), so resolve via account_by_primary_gid,
/// not account_by_uid.
async fn serve_user_private_group_by_gid(
    state: &AppState,
    host: &RequirePosixHost,
    gid: u32,
) -> Response {
    let account = match db::group_by_gid(&state.db, gid).await {
        Ok(Some(g)) if g.kind == "user" => match db::account_by_primary_gid(&state.db, gid).await {
            Ok(Some(a)) => a,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => return db_error(e, "upg owner lookup failed"),
        },
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return db_error(e, "upg group lookup failed"),
    };
    match scope::account_visible_on_host(&state.db, host, &account).await {
        Ok(true) => Json(GroupEntry {
            name: account.username.clone(),
            gid,
            members: vec![account.username],
        })
        .into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => db_error(e, "upg scope check failed"),
    }
}

async fn group_by_name(
    State(state): State<AppState>,
    host: RequirePosixHost,
    Path(name): Path<String>,
) -> Response {
    match db::team_by_posix_name_in_org(&state.db, &host.org_id, &name).await {
        Ok(Some(team)) => match resolve_scope(&state, &host).await {
            Ok(s) if team_in_scope(&s, &team.id) => {
                return serve_team_group(&state, &host.org_id, &team).await;
            }
            Ok(_) => {}
            Err(r) => return r,
        },
        Ok(None) => {}
        Err(e) => return db_error(e, "group_by_name team lookup failed"),
    }
    let account = match db::account_by_username(&state.db, &name).await {
        Ok(Some(a)) if a.enabled == 1 => a,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return db_error(e, "group_by_name upg lookup failed"),
    };
    match scope::account_visible_on_host(&state.db, &host, &account).await {
        Ok(true) => Json(GroupEntry {
            name: account.username.clone(),
            gid: account.gid as u32,
            members: vec![account.username],
        })
        .into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => db_error(e, "group_by_name scope failed"),
    }
}

async fn authorized_keys(
    State(state): State<AppState>,
    host: RequirePosixHost,
    Path(name): Path<String>,
) -> Response {
    // Empty body is sshd's "no keys"; reuse it for every miss so a probe can't
    // distinguish unknown/disabled/out-of-scope.
    let account = match db::account_by_username(&state.db, &name).await {
        Ok(Some(a)) if a.enabled == 1 => a,
        Ok(_) => return text_plain(String::new()),
        Err(e) => return db_error(e, "authorized_keys account lookup failed"),
    };
    match scope::account_visible_on_host(&state.db, &host, &account).await {
        Ok(true) => {}
        Ok(false) => return text_plain(String::new()),
        Err(e) => return db_error(e, "authorized_keys scope check failed"),
    }
    let keys = match db::authorized_keys_for(&state.db, &account.identity_id).await {
        Ok(k) => k,
        Err(e) => return db_error(e, "authorized_keys query failed"),
    };
    let now = chrono::Utc::now();
    let body = keys
        .into_iter()
        // Serve-time expiry.
        .filter(|k| {
            k.expires_at
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .is_none_or(|exp| exp.with_timezone(&chrono::Utc) > now)
        })
        .map(|k| k.public_key)
        .collect::<Vec<_>>()
        .join("\n");
    text_plain(body)
}

fn text_plain(body: String) -> Response {
    ([(axum::http::header::CONTENT_TYPE, "text/plain")], body).into_response()
}

// --- offline auth (M3a) --------------------------------------------------

/// Whether this host gets an empty offline-verifier set no matter what.
/// force_mfa closes the AAL2-downgrade where going offline would skip the
/// second factor; the config switch is the deployment-wide master off.
fn offline_pull_suppressed(offline_auth_enabled: bool, force_mfa: bool) -> bool {
    !offline_auth_enabled || force_mfa
}

/// Build the verifier rows for a host: an account is served only if it has an
/// offline verifier AND has already authenticated online on THIS host.
///
/// Restricting the pull to accounts the host has actually seen keeps a
/// compromised or decommissioned-but-unrevoked host from walking off with an
/// offline-crackable corpus for the whole org. The cost is that a user's FIRST
/// login on a given host must happen online; every later one can be offline.
/// Login records never age out on the server; revoking the host (or the
/// account, or the scope) is the intended withdrawal. The host itself refuses
/// an offline login once `offline_max_lifetime_secs` has passed since the
/// user's last online login there.
fn project_verifiers(
    candidates: Vec<db::PosixAccount>,
    secrets: &std::collections::HashMap<String, (String, i32)>,
    logged_in_here: &std::collections::HashSet<String>,
    ttl_secs: i64,
) -> Vec<OfflineVerifier> {
    candidates
        .into_iter()
        .filter(|a| logged_in_here.contains(&a.identity_id))
        .filter_map(|a| {
            let (verifier, algo_version) = secrets.get(&a.identity_id).cloned()?;
            Some(OfflineVerifier {
                username: a.username,
                verifier,
                ttl_secs,
                algo_version,
            })
        })
        .collect()
}

/// The complete current set of offline verifiers this host may verify against
/// while partitioned. The host wholesale-replaces its keystore, so withdrawal
/// (disable / de-scope / clear / force_mfa-flip) is just absence from the next pull.
///
/// force_mfa hosts get an empty set unconditionally, checked before any DB work.
async fn offline_verifiers(State(state): State<AppState>, host: RequirePosixHost) -> Response {
    if offline_pull_suppressed(state.cfg.posix.offline_auth_enabled, host.force_mfa) {
        return Json(OfflineVerifiersResponse { verifiers: vec![] }).into_response();
    }

    // Candidates: accounts visible under the host's scope (both queries filter
    // enabled=1), later narrowed to those seen on this host by
    // `project_verifiers`. Uncapped: this is an auth-decision surface, so it
    // must be complete for the accounts it covers (the NSS enumeration queries
    // stay capped).
    let candidates = match resolve_scope(&state, &host).await {
        Ok(HostScope::WholeOrg(org)) => match db::all_accounts_in_org(&state.db, &org).await {
            Ok(rows) => rows,
            Err(e) => return db_error(e, "offline_verifiers org query failed"),
        },
        Ok(HostScope::Teams(org, teams)) => {
            match db::accounts_in_teams(&state.db, &org, &teams, false).await {
                Ok(rows) => rows,
                Err(e) => return db_error(e, "offline_verifiers team query failed"),
            }
        }
        Err(r) => return r,
    };

    let logged_in_here: std::collections::HashSet<String> =
        match db::host_login_identity_ids(&state.db, &host.host_id).await {
            Ok(ids) => ids.into_iter().collect(),
            Err(e) => return db_error(e, "offline_verifiers host login lookup failed"),
        };

    let ids: Vec<String> = candidates.iter().map(|a| a.identity_id.clone()).collect();
    let secrets = match db::offline_secrets_for_identities(&state.db, ids).await {
        Ok(rows) => rows,
        Err(e) => return db_error(e, "offline_verifiers secret lookup failed"),
    };
    let by_id: std::collections::HashMap<String, (String, i32)> = secrets
        .into_iter()
        .map(|(id, verifier, algo)| (id, (verifier, algo)))
        .collect();

    let ttl_secs = state.cfg.posix.offline_ttl_hours.saturating_mul(3600) as i64;
    let verifiers = project_verifiers(candidates, &by_id, &logged_in_here, ttl_secs);

    Json(OfflineVerifiersResponse { verifiers }).into_response()
}

/// Cap on a single offline-audit batch so a compromised/buggy host can't flood
/// the audit table in one request.
const OFFLINE_AUDIT_MAX_BATCH: usize = 256;

/// Request-body cap for `offline_audit`; a full batch of ordinary events fits well inside it.
const OFFLINE_AUDIT_BODY_LIMIT_BYTES: usize = 256 * 1024;

/// The `utmp` `ut_user` width, which `useradd` also enforces.
const OFFLINE_AUDIT_USERNAME_MAX: usize = 32;

fn clip(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[derive(serde::Deserialize)]
struct OfflineAuditBatch {
    /// Decoded one by one, so a bad event costs only itself.
    events: Vec<serde_json::Value>,
}

/// Ingest a host's queued offline-auth events into the server audit log as
/// `posix.offline.auth_{succeeded,failed}` rows (host_id + username + coarse
/// reason; SafeMetadata blocks the passphrase/verifier regardless). Malformed
/// entries are skipped; an oversized batch is rejected. The daemon drops its
/// batch on any 2xx, so a failed insert answers 503.
async fn offline_audit(
    State(state): State<AppState>,
    host: RequirePosixHost,
    JsonBody(batch): JsonBody<OfflineAuditBatch>,
) -> Response {
    if batch.events.len() > OFFLINE_AUDIT_MAX_BATCH {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }

    let mut events = Vec::new();
    let mut malformed = 0usize;
    for raw in &batch.events {
        let Ok(ev) = OfflineAuditEvent::deserialize(raw) else {
            malformed += 1;
            continue;
        };
        // No username means nothing auditable.
        if ev.username.trim().is_empty() {
            continue;
        }
        let success = ev.result == OfflineAuditResult::Success;
        let action = if success {
            action::POSIX_OFFLINE_AUTH_SUCCEEDED
        } else {
            action::POSIX_OFFLINE_AUTH_FAILED
        };
        // Clip so a hostile host can't bloat the row.
        let username = clip(&ev.username, OFFLINE_AUDIT_USERNAME_MAX);
        let reason = clip(&ev.reason, 128);
        let occurred = match ev.occurred_at {
            0 => String::new(),
            secs => chrono::DateTime::from_timestamp(secs, 0)
                .map(crate::db::rfc3339)
                .unwrap_or_default(),
        };
        let meta = SafeMetadata::from_pairs(&[
            ("host_id", serde_json::Value::String(host.host_id.clone())),
            ("username", serde_json::Value::String(username)),
            ("reason", serde_json::Value::String(reason)),
            ("occurred_at", serde_json::Value::String(occurred)),
        ]);
        let mut event = AuditEvent::new(action)
            .target(target_kind::HOST, host.host_id.clone())
            .metadata(meta);
        if !success {
            event = event.failed("offline auth failed");
        }
        events.push(event);
    }
    if malformed > 0 {
        tracing::warn!(host_id = %host.host_id, malformed, "offline_audit: skipped malformed events");
    }

    // One insert: on failure zero rows landed, so a retry can't duplicate any.
    match audit::log_batch(&state.db, events).await {
        Ok(written) => Json(serde_json::json!({ "accepted": written })).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g";

    fn account(identity_id: &str, username: &str) -> db::PosixAccount {
        db::PosixAccount {
            identity_id: identity_id.into(),
            username: username.into(),
            uid: 10_000,
            gid: 20_000,
            gecos: String::new(),
            shell: "/bin/bash".into(),
            home_dir: "/home".into(),
            enabled: 1,
            created_at: "2026-08-01T00:00:00+00:00".into(),
            updated_at: "2026-08-01T00:00:00+00:00".into(),
        }
    }

    fn secrets(ids: &[&str]) -> HashMap<String, (String, i32)> {
        ids.iter()
            .map(|id| ((*id).to_string(), (PHC.to_string(), 1)))
            .collect()
    }

    fn logins(ids: &[&str]) -> HashSet<String> {
        ids.iter().map(|id| (*id).to_string()).collect()
    }

    #[test]
    fn account_never_seen_on_this_host_is_excluded() {
        // In scope and has an offline secret, but has never authenticated
        // online here: the host must not receive a crackable verifier for it.
        let out = project_verifiers(
            vec![account("alice", "alice")],
            &secrets(&["alice"]),
            &logins(&[]),
            3600,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn account_seen_on_this_host_is_included() {
        let out = project_verifiers(
            vec![account("alice", "alice")],
            &secrets(&["alice"]),
            &logins(&["alice"]),
            3600,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].username, "alice");
        assert_eq!(out[0].verifier, PHC);
        assert_eq!(out[0].ttl_secs, 3600);
        assert_eq!(out[0].algo_version, 1);
    }

    #[test]
    fn a_login_on_another_host_does_not_carry_over() {
        // bob logged in here, alice only elsewhere (so she's absent from this
        // host's login set).
        let out = project_verifiers(
            vec![account("alice", "alice"), account("bob", "bob")],
            &secrets(&["alice", "bob"]),
            &logins(&["bob"]),
            3600,
        );
        let names: Vec<&str> = out.iter().map(|v| v.username.as_str()).collect();
        assert_eq!(names, vec!["bob"]);
    }

    #[test]
    fn seen_account_without_a_secret_is_still_excluded() {
        let out = project_verifiers(
            vec![account("alice", "alice")],
            &secrets(&[]),
            &logins(&["alice"]),
            3600,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn force_mfa_host_is_suppressed_even_when_enabled() {
        assert!(offline_pull_suppressed(true, true));
        assert!(offline_pull_suppressed(false, false));
        assert!(offline_pull_suppressed(false, true));
        assert!(!offline_pull_suppressed(true, false));
    }

    #[test]
    fn team_scope_admits_only_allowed_teams() {
        let whole = HostScope::WholeOrg("org".into());
        assert!(team_in_scope(&whole, "t1"));
        let scoped = HostScope::Teams("org".into(), vec!["t1".into(), "t2".into()]);
        assert!(team_in_scope(&scoped, "t1"));
        assert!(team_in_scope(&scoped, "t2"));
        assert!(!team_in_scope(&scoped, "t3"));
    }

    #[test]
    fn clip_counts_chars_not_bytes() {
        assert_eq!(clip("äöüß€", 3), "äöü");
        assert_eq!(clip("ab", 32), "ab");
        assert_eq!(clip("", 4), "");
    }

    #[test]
    fn clip_caps_username() {
        let long = "u".repeat(100);
        assert_eq!(
            clip(&long, OFFLINE_AUDIT_USERNAME_MAX).chars().count(),
            OFFLINE_AUDIT_USERNAME_MAX
        );
    }

    #[tokio::test]
    async fn resolver_rate_limit_follows_config() {
        use crate::config::AppConfig;
        use crate::posix::test_harness::ResolverHarness;
        const N: u32 = 3;
        let mut cfg = AppConfig::test_fixture();
        cfg.posix.resolver_rate_per_minute = N;
        let h = ResolverHarness::with_config(cfg).await;
        // The bucket refills while the test runs, so a slow run gets a few more through.
        let mut passed = 0;
        loop {
            let resp = h.get("/posix/v1/passwd").await;
            if resp.status == StatusCode::TOO_MANY_REQUESTS {
                break;
            }
            assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
            passed += 1;
            assert!(passed < 10 * N, "never limited");
        }
        assert!(passed >= N, "limited after {passed}");
        let elsewhere = h
            .get_from("198.51.100.4".parse().unwrap(), "/posix/v1/passwd")
            .await;
        assert_eq!(elsewhere.status, StatusCode::OK);

        let mut cfg = AppConfig::test_fixture();
        cfg.posix.resolver_rate_per_minute = 0;
        let h = ResolverHarness::with_config(cfg).await;
        let past_default = crate::config::PosixConfig::default().resolver_rate_per_minute + 50;
        for _ in 0..past_default {
            assert_eq!(h.get("/posix/v1/passwd").await.status, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn resolver_group_by_name_serves_team_id_for_wheel() {
        use crate::posix::test_harness::{ORG_ID, ResolverHarness};
        let h = ResolverHarness::new().await;
        let team = crate::orgs::teams::create_team(h.db(), ORG_ID, "Wheel", None)
            .await
            .unwrap();
        assert_eq!(team.slug, "wheel");
        let gid = db::find_or_create_team_gid(h.db(), &team.id, 3_000_000)
            .await
            .unwrap();
        let name = format!("team-{}", team.id);

        let wheel = h.get("/posix/v1/group/name/wheel").await;
        assert_eq!(wheel.status, StatusCode::NOT_FOUND, "{}", wheel.body);

        let by_name = h.get(&format!("/posix/v1/group/name/{name}")).await;
        assert_eq!(by_name.status, StatusCode::OK, "{}", by_name.body);
        assert_eq!(by_name.json()["name"], name.as_str());
        assert_eq!(by_name.json()["gid"], gid);

        let by_gid = h.get(&format!("/posix/v1/group/gid/{gid}")).await;
        assert_eq!(by_gid.json()["name"], name.as_str());

        let all = h.get("/posix/v1/group").await.json();
        let names: Vec<&str> = all
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|g| g["name"].as_str())
            .collect();
        assert_eq!(names, [name.as_str()]);
    }

    #[tokio::test]
    async fn a_team_slug_equal_to_a_username_is_served_as_team_id() {
        use crate::orgs::{self, Role, teams};
        use crate::posix::test_harness::{ORG_ID, ResolverHarness};
        let h = ResolverHarness::new().await;
        let alice = db::provision_account(
            h.db(),
            "alice-id",
            "alice",
            10_000,
            20_000,
            "/bin/bash",
            "/home",
        )
        .await
        .unwrap();
        orgs::db::add_member_race_safe(h.db(), "alice-id", ORG_ID, Role::Member)
            .await
            .unwrap();
        let team = teams::create_team(h.db(), ORG_ID, "Alice", None)
            .await
            .unwrap();
        assert_eq!(team.slug, "alice");
        teams::add_member(h.db(), ORG_ID, &team.id, "alice-id")
            .await
            .unwrap();
        let gid = db::find_or_create_team_gid(h.db(), &team.id, 3_000_000)
            .await
            .unwrap();
        let platform = teams::create_team(h.db(), ORG_ID, "Platform", None)
            .await
            .unwrap();
        db::find_or_create_team_gid(h.db(), &platform.id, 3_000_000)
            .await
            .unwrap();
        let name = format!("team-{}", team.id);

        let by_gid = h.get(&format!("/posix/v1/group/gid/{gid}")).await;
        assert_eq!(by_gid.status, StatusCode::OK, "{}", by_gid.body);
        assert_eq!(by_gid.json()["name"], name.as_str());
        assert_eq!(by_gid.json()["members"], serde_json::json!(["alice"]));

        let all = h.get("/posix/v1/group").await.json();
        let listed: Vec<(&str, u64)> = all
            .as_array()
            .unwrap()
            .iter()
            .map(|g| (g["name"].as_str().unwrap(), g["gid"].as_u64().unwrap()))
            .collect();
        assert!(
            listed.contains(&(name.as_str(), u64::from(gid as u32))),
            "{listed:?}"
        );
        assert!(listed.iter().any(|(n, _)| *n == "platform"), "{listed:?}");
        assert!(!listed.iter().any(|(n, _)| *n == "alice"), "{listed:?}");

        let by_name = h.get(&format!("/posix/v1/group/name/{name}")).await;
        assert_eq!(by_name.status, StatusCode::OK, "{}", by_name.body);
        assert_eq!(by_name.json()["gid"], gid);
        assert_eq!(by_name.json()["name"], by_gid.json()["name"]);

        let upg = h.get("/posix/v1/group/name/alice").await;
        assert_eq!(upg.status, StatusCode::OK, "{}", upg.body);
        assert_eq!(upg.json()["gid"], alice.gid);
        assert_eq!(upg.json()["members"], serde_json::json!(["alice"]));

        let normal = h.get("/posix/v1/group/name/platform").await;
        assert_eq!(normal.status, StatusCode::OK, "{}", normal.body);
        assert_eq!(normal.json()["name"], "platform");
        let normal_by_id = h
            .get(&format!("/posix/v1/group/name/team-{}", platform.id))
            .await;
        assert_eq!(normal_by_id.status, StatusCode::NOT_FOUND);

        db::set_account_enabled(h.db(), "alice-id", false)
            .await
            .unwrap();
        let disabled = h.get("/posix/v1/group/name/alice").await;
        assert_eq!(disabled.status, StatusCode::NOT_FOUND, "{}", disabled.body);
        let by_gid = h.get(&format!("/posix/v1/group/gid/{gid}")).await;
        assert_eq!(by_gid.json()["name"], name.as_str());
    }

    async fn offline_audit_rows(db: &crate::db::DbPool) -> Vec<(String, bool, serde_json::Value)> {
        use crate::schema::audit_events;
        use diesel::prelude::*;
        let load = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                audit_events::table
                    .filter(audit_events::action.like("posix.offline.%"))
                    .select(crate::audit::AuditRow::as_select())
                    .order(audit_events::created_at)
                    .load(c)
            })?)
        };
        let rows: Vec<crate::audit::AuditRow> = load.await.unwrap();
        rows.into_iter()
            .map(|r| {
                let ok = r.succeeded();
                (r.action, ok, serde_json::from_str(&r.metadata).unwrap())
            })
            .collect()
    }

    async fn post_offline_audit(
        h: &crate::posix::test_harness::ResolverHarness,
        events: serde_json::Value,
    ) -> serde_json::Value {
        let resp = h
            .post_json(
                "/posix/v1/offline_audit",
                &serde_json::json!({ "events": events }),
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
        resp.json()
    }

    #[tokio::test]
    async fn offline_audit_accepts_legacy_and_new_rows() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let body = post_offline_audit(
            &h,
            serde_json::json!([
                { "username": "alice", "result": "ok", "reason": "ok", "occurred_at": 1_767_225_600 },
                { "username": "bob", "result": "denied", "reason": "no_cred", "occurred_at": 1_767_225_601 },
            ]),
        )
        .await;
        assert_eq!(body["accepted"], 2);

        let rows = offline_audit_rows(h.db()).await;
        let alice = rows
            .iter()
            .find(|(_, _, m)| m["username"] == "alice")
            .expect("alice row");
        assert_eq!(alice.0, action::POSIX_OFFLINE_AUTH_SUCCEEDED);
        assert!(alice.1);
        assert_eq!(alice.2["occurred_at"], "2026-01-01T00:00:00.000000+00:00");
        let bob = rows
            .iter()
            .find(|(_, _, m)| m["username"] == "bob")
            .expect("bob row");
        assert_eq!(bob.0, action::POSIX_OFFLINE_AUTH_FAILED);
        assert!(!bob.1);
        assert_eq!(bob.2["reason"], "no_cred");
    }

    #[tokio::test]
    async fn offline_audit_skips_a_malformed_event_not_the_batch() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let body = post_offline_audit(
            &h,
            serde_json::json!([
                { "username": "alice", "result": "success", "occurred_at": 1_767_225_600 },
                { "username": 7, "result": "ok" },
                { "result": "ok" },
                "not an event",
                { "username": "carol", "result": ["ok"] },
                { "username": "bob", "result": "deny" },
            ]),
        )
        .await;
        assert_eq!(body["accepted"], 2);
        let mut names: Vec<String> = offline_audit_rows(h.db())
            .await
            .into_iter()
            .map(|(_, _, m)| m["username"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        assert_eq!(names, ["alice", "bob"]);
    }

    #[tokio::test]
    async fn a_text_timestamp_is_accepted_and_stored_empty() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let body = post_offline_audit(
            &h,
            serde_json::json!([
                { "username": "alice", "result": "success", "occurred_at": "2026-01-01T00:00:00Z" },
            ]),
        )
        .await;
        assert_eq!(body["accepted"], 1);
        let rows = offline_audit_rows(h.db()).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].2["occurred_at"], "");
    }

    #[tokio::test]
    async fn an_oversized_batch_is_rejected_before_decoding_events() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let events: Vec<serde_json::Value> = (0..=OFFLINE_AUDIT_MAX_BATCH)
            .map(|i| serde_json::json!({ "username": format!("u{i}"), "result": "ok" }))
            .collect();
        let resp = h
            .post_json(
                "/posix/v1/offline_audit",
                &serde_json::json!({ "events": events }),
            )
            .await;
        assert_eq!(resp.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(offline_audit_rows(h.db()).await.is_empty());
    }

    async fn team_member(db: &crate::db::DbPool, team_id: &str, id: &str) {
        use crate::orgs::{self, Role, teams};
        use crate::posix::test_harness::ORG_ID;
        db::provision_account(db, id, id, 10_000, 20_000, "/bin/sh", "/home")
            .await
            .unwrap();
        orgs::db::add_member_race_safe(db, id, ORG_ID, Role::Member)
            .await
            .unwrap();
        teams::add_member(db, ORG_ID, team_id, id).await.unwrap();
    }

    #[tokio::test]
    async fn group_enumeration_lists_member_501() {
        use crate::posix::test_harness::{ORG_ID, ResolverHarness};
        let h = ResolverHarness::new().await;
        let team = crate::orgs::teams::create_team(h.db(), ORG_ID, "Platform", None)
            .await
            .unwrap();
        db::find_or_create_team_gid(h.db(), &team.id, 3_000_000)
            .await
            .unwrap();
        for i in 0..=500 {
            team_member(h.db(), &team.id, &format!("u{i:04}")).await;
        }
        let all = h.get("/posix/v1/group").await.json();
        let members = all[0]["members"].as_array().unwrap();
        assert_eq!(members.len(), 501);
        assert_eq!(members[500], "u0500");
    }

    #[tokio::test]
    async fn group_enumeration_serves_a_team_past_500_by_name() {
        use crate::orgs::teams::create_team;
        use crate::posix::test_harness::{ORG_ID, ResolverHarness};
        let h = ResolverHarness::new().await;
        for i in 0..500 {
            create_team(h.db(), ORG_ID, &format!("Team {i:04}"), None)
                .await
                .unwrap();
        }
        let last = create_team(h.db(), ORG_ID, "Zulu", None).await.unwrap();
        db::find_or_create_team_gid(h.db(), &last.id, 3_000_000)
            .await
            .unwrap();
        team_member(h.db(), &last.id, "alice").await;
        let all = h.get("/posix/v1/group").await.json();
        assert_eq!(all.as_array().unwrap().len(), 1, "{all}");
        assert_eq!(all[0]["name"], "zulu");
        assert_eq!(all[0]["members"], serde_json::json!(["alice"]));
    }

    async fn sql(db: &crate::db::DbPool, statement: &'static str) {
        let run = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                use diesel::RunQueryDsl;
                diesel::sql_query(statement).execute(c)
            })?)
        };
        run.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_offline_audit_insert_answers_503_and_a_retry_lands() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let batch = serde_json::json!({ "events": [
            { "username": "alice", "result": "success", "occurred_at": 1_767_225_600 },
        ] });
        sql(
            h.db(),
            "CREATE TRIGGER no_audit BEFORE INSERT ON audit_events \
             BEGIN SELECT RAISE(ABORT, 'blocked'); END",
        )
        .await;
        let refused = h.post_json("/posix/v1/offline_audit", &batch).await;
        assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(offline_audit_rows(h.db()).await.is_empty());

        sql(h.db(), "DROP TRIGGER no_audit").await;
        assert_eq!(
            post_offline_audit(&h, batch["events"].clone()).await["accepted"],
            1
        );
        assert_eq!(offline_audit_rows(h.db()).await.len(), 1);
    }
}
