//! Hourly cleanup of authorization requests, login sessions, codes, refresh tokens, grants,
//! revoked access tokens, device authorizations, logout requests, retired signing keys and
//! consumed assertion `jti`s, promotion of due pending signing keys, and a reload of the signing
//! keys. The active signing key is never deleted here.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use tokio_util::sync::CancellationToken;

use super::{CODE_TTL_SECS, NativeOAuth, keys, lifetimes};
use crate::db::{DbPool, rfc3339};
use crate::db_interact;
use crate::schema::{
    oauth_assertion_jtis, oauth_authorization_codes, oauth_authorize_requests,
    oauth_consent_grants, oauth_device_codes, oauth_login_sessions, oauth_logout_requests,
    oauth_refresh_tokens, oauth_revoked_tokens, oauth_signing_keys,
};

const FIRST_RUN_DELAY: Duration = Duration::from_secs(60);
/// How often maintenance runs; each run reloads the signing keys.
pub(crate) const INTERVAL: Duration = Duration::from_secs(60 * 60);
/// How often the stored `kid`s are compared with the loaded ones, so a rotated key is loaded well
/// before it starts signing.
const KEY_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// Authorization requests, login sessions, device authorizations, logout requests and one-off
/// grants stay this long past expiry or handling.
const GRACE: chrono::Duration = chrono::Duration::days(1);
/// Expired codes stay this long, used ones too, so a replay is still recognised.
const CODE_GRACE: chrono::Duration = chrono::Duration::hours(1);
/// Denylisted access tokens stay this long past the expiry stored with them.
const REVOKED_TOKEN_GRACE: chrono::Duration = chrono::Duration::hours(1);
/// A superseded remembered grant stays until every access token naming it has expired; a code
/// can be redeemed [`CODE_TTL_SECS`] after the grant was given.
const SUPERSEDED_GRANT_GRACE: chrono::Duration =
    chrono::Duration::seconds(lifetimes::MAX_TOKEN_TTL_SECS + CODE_TTL_SECS);
const GRANT_DELETE_CHUNK: usize = 500;

/// Rows deleted by one [`prune`], per table.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Pruned {
    pub flows: usize,
    pub sessions: usize,
    pub codes: usize,
    pub refresh_tokens: usize,
    pub grants: usize,
    pub revoked_tokens: usize,
    pub device_codes: usize,
    pub logout_requests: usize,
    pub signing_keys: usize,
    pub assertion_jtis: usize,
}

/// Run [`prune`], promote due pending keys and reload the signing keys a minute after boot, then
/// hourly, and check the stored `kid`s every [`KEY_CHECK_INTERVAL`], until `shutdown`.
pub(crate) fn spawn(
    oauth: Arc<NativeOAuth>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval_at(tokio::time::Instant::now() + FIRST_RUN_DELAY, INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut key_check = tokio::time::interval_at(
            tokio::time::Instant::now() + KEY_CHECK_INTERVAL,
            KEY_CHECK_INTERVAL,
        );
        key_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                _ = key_check.tick() => {
                    if let Err(e) = oauth.published_jwks().await {
                        tracing::warn!(error = %e, "oauth maintenance: signing key check failed");
                    }
                }
                _ = ticker.tick() => {
                    match keys::promote(&oauth.db, Utc::now()).await {
                        Ok(0) => {}
                        Ok(n) => tracing::info!(promoted = n, "oauth maintenance: pending signing keys made active"),
                        Err(e) => tracing::warn!(error = %e, "oauth maintenance: signing key promotion failed"),
                    }
                    let retired_key_grace = oauth.lifetimes.retired_key_grace();
                    match prune(&oauth.db, Utc::now(), retired_key_grace).await {
                        Ok(p) => tracing::debug!(
                            flows = p.flows,
                            sessions = p.sessions,
                            codes = p.codes,
                            refresh_tokens = p.refresh_tokens,
                            grants = p.grants,
                            revoked_tokens = p.revoked_tokens,
                            device_codes = p.device_codes,
                            logout_requests = p.logout_requests,
                            signing_keys = p.signing_keys,
                            assertion_jtis = p.assertion_jtis,
                            "oauth maintenance: rows deleted"
                        ),
                        Err(e) => tracing::warn!(error = %e, "oauth maintenance: prune failed"),
                    }
                    if let Err(e) = oauth.reload_keys().await {
                        tracing::warn!(error = %e, "oauth maintenance: signing key reload failed");
                    }
                }
            }
        }
        tracing::info!("oauth maintenance: shutdown received, exiting");
    })
}

/// Deletes what the retention rules no longer need as of `now`. A one-off or skipped grant stays
/// while a refresh token or its login session row exists. A remembered grant older than the longest
/// access token lifetime goes once a newer remembered grant of the same subject, client and kind
/// (confirmed or auto-granted) exists and no refresh token, code or login session row refers to
/// it. Grants go last so one whose refresh tokens, codes or login session were pruned in this pass
/// goes in the same pass. Retired signing keys
/// stay `retired_key_grace` after their retirement. A consumed `jti` goes once its `expires_at`,
/// which already covers the assertion's skew, has passed.
pub(crate) async fn prune(
    db: &DbPool,
    now: DateTime<Utc>,
    retired_key_grace: chrono::Duration,
) -> Result<Pruned> {
    let now_s = rfc3339(now);
    let grace = rfc3339(now - GRACE);
    let code_grace = rfc3339(now - CODE_GRACE);
    let revoked_grace = rfc3339(now - REVOKED_TOKEN_GRACE);
    let retired_key_grace = rfc3339(now - retired_key_grace);
    let superseded_grace = rfc3339(now - SUPERSEDED_GRANT_GRACE);
    Ok(db_interact!(db, |c| {
        let flows = diesel::delete(
            oauth_authorize_requests::table.filter(oauth_authorize_requests::expires_at.lt(&grace)),
        )
        .execute(c)?;
        let sessions = diesel::delete(
            oauth_login_sessions::table.filter(oauth_login_sessions::expires_at.lt(&grace)),
        )
        .execute(c)?;
        let codes = diesel::delete(
            oauth_authorization_codes::table
                .filter(oauth_authorization_codes::expires_at.lt(&code_grace)),
        )
        .execute(c)?;
        let refresh_tokens = diesel::delete(
            oauth_refresh_tokens::table.filter(oauth_refresh_tokens::expires_at.le(&now_s)),
        )
        .execute(c)?;
        let refreshable = diesel::dsl::exists(
            oauth_refresh_tokens::table
                .filter(oauth_refresh_tokens::grant_id.eq(oauth_consent_grants::id)),
        );
        // Back-channel logout finds a session's clients through its grants.
        let in_session = diesel::dsl::exists(
            oauth_login_sessions::table
                .filter(oauth_login_sessions::sid.eq(oauth_consent_grants::session_id)),
        );
        let mut doomed: Vec<String> = oauth_consent_grants::table
            .filter(
                oauth_consent_grants::remember
                    .eq(0)
                    .or(oauth_consent_grants::skipped.ne(0)),
            )
            .filter(oauth_consent_grants::handled_at.lt(&grace))
            .filter(diesel::dsl::not(refreshable))
            .filter(diesel::dsl::not(in_session))
            .select(oauth_consent_grants::id)
            .load(c)?;
        let remembered = oauth_consent_grants::remember
            .eq(1)
            .and(oauth_consent_grants::skipped.eq(0));
        let newest: HashMap<(String, String, i32), String> = oauth_consent_grants::table
            .filter(remembered)
            .group_by((
                oauth_consent_grants::subject,
                oauth_consent_grants::client_id,
                oauth_consent_grants::auto_granted,
            ))
            .select((
                oauth_consent_grants::subject,
                oauth_consent_grants::client_id,
                oauth_consent_grants::auto_granted,
                diesel::dsl::max(oauth_consent_grants::handled_at),
            ))
            .load::<(String, String, i32, Option<String>)>(c)?
            .into_iter()
            .filter_map(|(subject, client, auto, newest)| Some(((subject, client, auto), newest?)))
            .collect();
        let superseded = oauth_consent_grants::table
            .filter(remembered)
            .filter(oauth_consent_grants::handled_at.lt(&superseded_grace))
            .filter(diesel::dsl::not(refreshable))
            .filter(diesel::dsl::not(diesel::dsl::exists(
                oauth_authorization_codes::table
                    .filter(oauth_authorization_codes::grant_id.eq(oauth_consent_grants::id)),
            )))
            .filter(diesel::dsl::not(in_session))
            .select((
                oauth_consent_grants::id,
                oauth_consent_grants::subject,
                oauth_consent_grants::client_id,
                oauth_consent_grants::auto_granted,
                oauth_consent_grants::handled_at,
            ))
            .load::<(String, String, String, i32, String)>(c)?
            .into_iter()
            .filter_map(|(id, subject, client, auto, handled_at)| {
                newest
                    .get(&(subject, client, auto))
                    .is_some_and(|newest| handled_at < *newest)
                    .then_some(id)
            });
        doomed.extend(superseded);
        let mut grants = 0;
        for chunk in doomed.chunks(GRANT_DELETE_CHUNK) {
            grants += diesel::delete(
                oauth_consent_grants::table.filter(oauth_consent_grants::id.eq_any(chunk)),
            )
            .execute(c)?;
        }
        let revoked_tokens = diesel::delete(
            oauth_revoked_tokens::table.filter(oauth_revoked_tokens::expires_at.lt(&revoked_grace)),
        )
        .execute(c)?;
        let device_codes = diesel::delete(
            oauth_device_codes::table.filter(oauth_device_codes::expires_at.lt(&grace)),
        )
        .execute(c)?;
        let logout_requests = diesel::delete(
            oauth_logout_requests::table.filter(oauth_logout_requests::expires_at.lt(&grace)),
        )
        .execute(c)?;
        let signing_keys = diesel::delete(
            oauth_signing_keys::table
                .filter(oauth_signing_keys::status.eq(keys::RETIRED))
                .filter(oauth_signing_keys::retired_at.lt(&retired_key_grace)),
        )
        .execute(c)?;
        let assertion_jtis = diesel::delete(
            oauth_assertion_jtis::table.filter(oauth_assertion_jtis::expires_at.lt(&now_s)),
        )
        .execute(c)?;
        Ok::<_, diesel::result::Error>(Pruned {
            flows,
            sessions,
            codes,
            refresh_tokens,
            grants,
            revoked_tokens,
            device_codes,
            logout_requests,
            signing_keys,
            assertion_jtis,
        })
    })?)
}

#[cfg(test)]
mod tests {
    use diesel::sql_types::Text;

    use super::*;
    use crate::oauth_native::CODE_TTL_SECS;

    fn at(now: DateTime<Utc>, offset: chrono::Duration) -> String {
        rfc3339(now + offset)
    }

    fn mins(m: i64) -> chrono::Duration {
        chrono::Duration::minutes(m)
    }

    fn hours(h: i64) -> chrono::Duration {
        chrono::Duration::hours(h)
    }

    fn days(d: i64) -> chrono::Duration {
        chrono::Duration::days(d)
    }

    fn sql_opt(v: Option<&str>) -> String {
        v.map_or_else(|| "NULL".to_string(), |v| format!("'{v}'"))
    }

    async fn exec(db: &DbPool, sql: String) {
        let run = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| { diesel::sql_query(sql).execute(c) })?)
        };
        run.await.unwrap();
    }

    async fn ids(db: &DbPool, table: &str, column: &str) -> Vec<String> {
        let sql = format!("{column} FROM {table} ORDER BY {column}");
        let load = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                diesel::select(diesel::dsl::sql::<Text>(&sql)).load::<String>(c)
            })?)
        };
        load.await.unwrap()
    }

    async fn flow(db: &DbPool, id: &str, expires_at: &str) {
        exec(
            db,
            format!(
                "INSERT INTO oauth_authorize_requests (id, client_id, login_challenge_hash, state, \
                 request_url, redirect_uri, response_mode, requested_scope, requested_audience, \
                 requested_resource, oidc_context, session_id, skip_login, created_at, expires_at) \
                 VALUES ('{id}', 'c', '{id}-h', 'login', 'u', 'r', 'query', '[]', '[]', '[]', \
                 '{{}}', 's', 0, '{expires_at}', '{expires_at}')"
            ),
        )
        .await;
    }

    async fn session(db: &DbPool, sid: &str, expires_at: &str) {
        exec(
            db,
            format!(
                "INSERT INTO oauth_login_sessions (sid, subject, auth_time, amr, remember, \
                 created_at, expires_at) \
                 VALUES ('{sid}', 'sub', '{expires_at}', '[]', 1, '{expires_at}', '{expires_at}')"
            ),
        )
        .await;
    }

    async fn grant(db: &DbPool, id: &str, remember: bool, skipped: bool, handled_at: &str) {
        grant_in(db, id, "s", remember, skipped, handled_at).await;
    }

    async fn grant_in(
        db: &DbPool,
        id: &str,
        sid: &str,
        remember: bool,
        skipped: bool,
        handled_at: &str,
    ) {
        let (remember, skipped) = (i32::from(remember), i32::from(skipped));
        exec(
            db,
            format!(
                "INSERT INTO oauth_consent_grants (id, client_id, subject, session_id, scope, \
                 audience, id_token_claims, access_token_claims, remember, skipped, handled_at) \
                 VALUES ('{id}', 'c', 'sub', '{sid}', '[]', '[]', '{{}}', '{{}}', {remember}, \
                 {skipped}, '{handled_at}')"
            ),
        )
        .await;
    }

    async fn code(db: &DbPool, id: &str, grant: &str, expires_at: &str, used_at: Option<&str>) {
        let used_at = sql_opt(used_at);
        exec(
            db,
            format!(
                "INSERT INTO oauth_authorization_codes (code_hash, grant_id, client_id, subject, \
                 session_id, redirect_uri, scope, audience, auth_time, amr, family_id, created_at, \
                 expires_at, used_at) \
                 VALUES ('{id}', '{grant}', 'c', 'sub', 's', 'r', '[]', '[]', '{expires_at}', '[]', \
                 'f', '{expires_at}', '{expires_at}', {used_at})"
            ),
        )
        .await;
    }

    async fn refresh(db: &DbPool, id: &str, grant: &str, expires_at: &str, used_at: Option<&str>) {
        let used_at = sql_opt(used_at);
        exec(
            db,
            format!(
                "INSERT INTO oauth_refresh_tokens (id, token_hash, family_id, grant_id, client_id, \
                 subject, session_id, scope, audience, auth_time, amr, created_at, expires_at, \
                 used_at) \
                 VALUES ('{id}', '{id}-h', 'f', '{grant}', 'c', 'sub', 's', '[]', '[]', \
                 '{expires_at}', '[]', '{expires_at}', '{expires_at}', {used_at})"
            ),
        )
        .await;
    }

    async fn signing_key(db: &DbPool, kid: &str, status: &str, at: &str, retired: Option<&str>) {
        let retired = sql_opt(retired);
        exec(
            db,
            format!(
                "INSERT INTO oauth_signing_keys (kid, alg, public_jwk, private_sealed, status, \
                 created_at, retired_at) \
                 VALUES ('{kid}', 'RS256', '{{}}', 'x', '{status}', '{at}', {retired})"
            ),
        )
        .await;
    }

    #[tokio::test]
    async fn prune_keeps_each_row_its_retention_window_needs() {
        // An unredeemed, unexpired code can only sit under a grant handled within CODE_TTL_SECS,
        // so pruning grants older than a day never cascades onto one.
        assert!(CODE_TTL_SECS < GRACE.num_seconds());

        let db = crate::db::test_pool().await;
        let now = Utc::now();
        let t = |offset| at(now, offset);
        exec(
            &db,
            format!(
                "INSERT INTO oauth_clients (client_id, token_endpoint_auth_method, extra, \
                 created_at, updated_at) VALUES ('c', 'none', '{{}}', '{0}', '{0}')",
                t(-days(400))
            ),
        )
        .await;

        flow(&db, "f-expired-25h", &t(-hours(25))).await;
        flow(&db, "f-expired-23h", &t(-hours(23))).await;
        flow(&db, "f-live", &t(mins(30))).await;

        session(&db, "s-expired-25h", &t(-hours(25))).await;
        session(&db, "s-expired-23h", &t(-hours(23))).await;
        session(&db, "s-live", &t(days(30))).await;

        grant(&db, "g-remembered-old", true, false, &t(-days(30))).await;
        grant(&db, "g-skipped-old", true, true, &t(-hours(25))).await;
        grant(&db, "g-once-old", false, false, &t(-hours(25))).await;
        grant(&db, "g-once-young", false, false, &t(-hours(23))).await;
        grant(&db, "g-skipped-young", true, true, &t(-hours(23))).await;
        grant(&db, "g-once-live-refresh", false, false, &t(-days(10))).await;
        grant(&db, "g-skipped-used-refresh", true, true, &t(-days(10))).await;
        grant(&db, "g-once-expired-refresh", false, false, &t(-days(40))).await;
        let old = t(-days(10));
        grant_in(&db, "g-skipped-live-session", "s-live", true, true, &old).await;
        grant_in(&db, "g-once-live-session", "s-live", false, false, &old).await;
        grant_in(
            &db,
            "g-skipped-unpruned-session",
            "s-expired-23h",
            true,
            true,
            &old,
        )
        .await;
        grant_in(
            &db,
            "g-skipped-pruned-session",
            "s-expired-25h",
            true,
            true,
            &old,
        )
        .await;

        let holder = "g-remembered-old";
        code(&db, "c-unused-expired-61m", holder, &t(-mins(61)), None).await;
        code(&db, "c-unused-expired-59m", holder, &t(-mins(59)), None).await;
        let used = t(-mins(65));
        code(
            &db,
            "c-used-expired-61m",
            holder,
            &t(-mins(61)),
            Some(&used),
        )
        .await;
        code(
            &db,
            "c-used-expired-59m",
            holder,
            &t(-mins(59)),
            Some(&used),
        )
        .await;
        code(&db, "c-unused-live", holder, &t(mins(5)), None).await;

        refresh(&db, "r-unused-expired", holder, &t(-mins(1)), None).await;
        refresh(&db, "r-unused-live", holder, &t(days(20)), None).await;
        let (six, eight) = (t(-days(6)), t(-days(8)));
        refresh(&db, "r-used-6d", holder, &t(days(20)), Some(&six)).await;
        refresh(&db, "r-used-8d", holder, &t(days(20)), Some(&eight)).await;
        refresh(&db, "r-used-6d-expired", holder, &t(-days(1)), Some(&six)).await;
        refresh(&db, "r-live", "g-once-live-refresh", &t(days(20)), None).await;
        refresh(
            &db,
            "r-grant-used-6d",
            "g-skipped-used-refresh",
            &t(days(20)),
            Some(&six),
        )
        .await;
        refresh(
            &db,
            "r-grant-expired",
            "g-once-expired-refresh",
            &t(-days(10)),
            None,
        )
        .await;

        for (jti, expires_at) in [
            ("j-expired-61m", t(-mins(61))),
            ("j-expired-59m", t(-mins(59))),
            ("j-live", t(mins(5))),
        ] {
            exec(
                &db,
                format!(
                    "INSERT INTO oauth_revoked_tokens (jti, expires_at) \
                     VALUES ('{jti}', '{expires_at}')"
                ),
            )
            .await;
        }

        for (hash, status, expires_at) in [
            ("d-expired-25h", "approved", t(-hours(25))),
            ("d-expired-23h", "pending", t(-hours(23))),
            ("d-live", "pending", t(mins(5))),
        ] {
            exec(
                &db,
                format!(
                    "INSERT INTO oauth_device_codes (device_code_hash, user_code, client_id, \
                     scope, status, interval_secs, created_at, expires_at) \
                     VALUES ('{hash}', '{hash}-u', 'c', '[]', '{status}', 5, '{expires_at}', \
                     '{expires_at}')"
                ),
            )
            .await;
        }

        for (id, accepted_at, expires_at) in [
            ("l-expired-25h", None, t(-hours(25))),
            ("l-accepted-expired-25h", Some(t(-hours(26))), t(-hours(25))),
            ("l-expired-23h", None, t(-hours(23))),
            ("l-live", None, t(mins(30))),
        ] {
            exec(
                &db,
                format!(
                    "INSERT INTO oauth_logout_requests (id, challenge_hash, sid, subject, \
                     accepted_at, created_at, expires_at) \
                     VALUES ('{id}', '{id}-h', 's', 'sub', {}, '{expires_at}', '{expires_at}')",
                    sql_opt(accepted_at.as_deref())
                ),
            )
            .await;
        }

        signing_key(&db, "k-active", "active", &t(-days(400)), None).await;
        signing_key(
            &db,
            "k-retired",
            "retired",
            &t(-days(800)),
            Some(&t(-days(400))),
        )
        .await;
        for (kid, retired_at) in [
            ("k-retired-30d-ago-plus-1m", t(-days(30) - mins(1))),
            ("k-retired-30d-ago-minus-1m", t(-days(30) + mins(1))),
        ] {
            signing_key(&db, kid, "retired", &t(-days(60)), Some(&retired_at)).await;
        }

        assert_eq!(
            prune(&db, now, days(30)).await.unwrap(),
            Pruned {
                flows: 1,
                sessions: 1,
                codes: 2,
                refresh_tokens: 3,
                grants: 4,
                revoked_tokens: 1,
                device_codes: 1,
                logout_requests: 2,
                signing_keys: 2,
                assertion_jtis: 0,
            }
        );
        assert_eq!(
            ids(&db, "oauth_logout_requests", "id").await,
            ["l-expired-23h", "l-live"]
        );
        assert_eq!(
            ids(&db, "oauth_revoked_tokens", "jti").await,
            ["j-expired-59m", "j-live"]
        );
        assert_eq!(
            ids(&db, "oauth_device_codes", "device_code_hash").await,
            ["d-expired-23h", "d-live"]
        );

        assert_eq!(
            ids(&db, "oauth_authorize_requests", "id").await,
            ["f-expired-23h", "f-live"]
        );
        assert_eq!(
            ids(&db, "oauth_login_sessions", "sid").await,
            ["s-expired-23h", "s-live"]
        );
        assert_eq!(
            ids(&db, "oauth_authorization_codes", "code_hash").await,
            [
                "c-unused-expired-59m",
                "c-unused-live",
                "c-used-expired-59m"
            ]
        );
        assert_eq!(
            ids(&db, "oauth_refresh_tokens", "id").await,
            [
                "r-grant-used-6d",
                "r-live",
                "r-unused-live",
                "r-used-6d",
                "r-used-8d"
            ]
        );
        assert_eq!(
            ids(&db, "oauth_consent_grants", "id").await,
            [
                "g-once-live-refresh",
                "g-once-live-session",
                "g-once-young",
                "g-remembered-old",
                "g-skipped-live-session",
                "g-skipped-unpruned-session",
                "g-skipped-used-refresh",
                "g-skipped-young"
            ]
        );
        assert_eq!(
            ids(&db, "oauth_signing_keys", "kid").await,
            ["k-active", "k-retired-30d-ago-minus-1m"]
        );

        assert_eq!(prune(&db, now, days(30)).await.unwrap(), Pruned::default());
    }

    async fn remembered_grant(
        db: &DbPool,
        id: &str,
        client: &str,
        auto: bool,
        sid: &str,
        handled_at: &str,
    ) {
        let auto = i32::from(auto);
        exec(
            db,
            format!(
                "INSERT INTO oauth_consent_grants (id, client_id, subject, session_id, scope, \
                 audience, id_token_claims, access_token_claims, remember, skipped, handled_at, \
                 auto_granted) \
                 VALUES ('{id}', '{client}', 'sub', '{sid}', '[\"openid\"]', '[]', '{{}}', '{{}}', \
                 1, 0, '{handled_at}', {auto})"
            ),
        )
        .await;
    }

    async fn grant_ids_of(db: &DbPool, clients: Vec<String>) -> Vec<String> {
        let load = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                oauth_consent_grants::table
                    .filter(oauth_consent_grants::client_id.eq_any(clients))
                    .order(oauth_consent_grants::id)
                    .select(oauth_consent_grants::id)
                    .load::<String>(c)
            })?)
        };
        load.await.unwrap()
    }

    /// Seeds remembered grants of clients `cid` and `{cid}-d`, prunes, and checks which survive.
    async fn prunes_superseded_grants_of(db: &DbPool, cid: &str) -> Pruned {
        let now = Utc::now();
        let t = |offset| at(now, offset);
        let other = format!("{cid}-d");
        for client in [cid, other.as_str()] {
            exec(
                db,
                format!(
                    "INSERT INTO oauth_clients (client_id, token_endpoint_auth_method, extra, \
                     created_at, updated_at) VALUES ('{client}', 'none', '{{}}', '{0}', '{0}')",
                    t(-days(400))
                ),
            )
            .await;
        }
        let g = |name: &str| format!("{cid}-{name}");
        let (gone, live) = (g("s-gone"), g("s-live"));
        session(db, &live, &t(days(30))).await;

        remembered_grant(db, &g("old"), cid, false, &gone, &t(-days(30))).await;
        remembered_grant(db, &g("25h"), cid, false, &gone, &t(-hours(25))).await;
        remembered_grant(db, &g("refresh"), cid, false, &gone, &t(-days(10))).await;
        remembered_grant(db, &g("code"), cid, false, &gone, &t(-days(10))).await;
        remembered_grant(db, &g("session"), cid, false, &live, &t(-days(10))).await;
        remembered_grant(db, &g("young"), cid, false, &gone, &t(-hours(23))).await;
        remembered_grant(db, &g("newest"), cid, false, &gone, &t(-hours(1))).await;
        remembered_grant(db, &g("auto-old"), cid, true, &gone, &t(-days(5))).await;
        remembered_grant(db, &g("auto-newest"), cid, true, &gone, &t(-days(3))).await;
        let tie = t(-days(10));
        remembered_grant(db, &g("d-confirmed"), &other, false, &gone, &tie).await;
        remembered_grant(db, &g("d-tie"), &other, false, &gone, &tie).await;
        remembered_grant(db, &g("d-auto"), &other, true, &gone, &t(-days(2))).await;
        refresh(db, &g("r"), &g("refresh"), &t(days(20)), None).await;
        code(db, &g("c"), &g("code"), &t(mins(5)), None).await;

        let pruned = prune(db, now, days(30)).await.unwrap();
        let mut kept: Vec<String> = [
            "auto-newest",
            "code",
            "d-auto",
            "d-confirmed",
            "d-tie",
            "newest",
            "refresh",
            "session",
            "young",
        ]
        .iter()
        .map(|n| g(n))
        .collect();
        kept.sort();
        assert_eq!(grant_ids_of(db, vec![cid.to_string(), other]).await, kept);

        let client = crate::backend::oauth::OAuthClient {
            client_id: Some(cid.to_string()),
            token_endpoint_auth_method: Some("none".to_string()),
            ..Default::default()
        };
        let openid = ["openid".to_string()];
        let claims = crate::oauth::claims_request::ClaimsRequest::default();
        let skip = super::super::grants::consent_skip(
            db,
            "sub",
            &client,
            "https://app.example/cb",
            &openid,
            &[],
            &claims,
            false,
        );
        assert!(skip.await.unwrap());
        pruned
    }

    #[tokio::test]
    async fn prunes_superseded_remembered_grants() {
        let db = crate::db::test_pool().await;
        let pruned = prunes_superseded_grants_of(&db, "c").await;
        assert_eq!(pruned.grants, 3);
        assert_eq!(
            prune(&db, Utc::now(), days(30)).await.unwrap(),
            Pruned::default()
        );
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn prunes_superseded_remembered_grants_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let cid = format!("test-{}", uuid::Uuid::new_v4());
        prunes_superseded_grants_of(&db, &cid).await;
        let clients = format!("DELETE FROM oauth_clients WHERE client_id IN ('{cid}', '{cid}-d')");
        exec(&db, clients).await;
        let session = format!("DELETE FROM oauth_login_sessions WHERE sid = '{cid}-s-live'");
        exec(&db, session).await;
    }

    /// Seeds one-off and skipped grants of client `cid`, more than one delete chunk of them
    /// prunable, and checks that exactly those `NOT IN` names go.
    async fn prunes_one_off_grants_of(db: &DbPool, cid: &str) {
        let now = Utc::now();
        let t = |offset| at(now, offset);
        let (old, young) = (t(-hours(25)), t(-hours(23)));
        exec(
            db,
            format!(
                "INSERT INTO oauth_clients (client_id, token_endpoint_auth_method, extra, \
                 created_at, updated_at) VALUES ('{cid}', 'none', '{{}}', '{old}', '{old}')"
            ),
        )
        .await;
        let (gone, live) = (format!("{cid}-s-gone"), format!("{cid}-s-live"));
        session(db, &live, &t(days(30))).await;
        // By `i`: every kind of grant, under either session, old or young.
        exec(
            db,
            format!(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 3999) \
                 INSERT INTO oauth_consent_grants (id, client_id, subject, session_id, scope, \
                 audience, id_token_claims, access_token_claims, remember, skipped, handled_at) \
                 SELECT '{cid}-' || i, '{cid}', 'sub-' || i, \
                 CASE WHEN i % 5 = 0 THEN '{live}' ELSE '{gone}' END, '[]', '[]', '{{}}', '{{}}', \
                 i % 2, CASE WHEN i % 4 = 3 THEN 1 ELSE 0 END, \
                 CASE WHEN i % 7 = 0 THEN '{young}' ELSE '{old}' END FROM n"
            ),
        )
        .await;
        let expiry = t(days(20));
        exec(
            db,
            format!(
                "INSERT INTO oauth_refresh_tokens (id, token_hash, family_id, grant_id, client_id, \
                 subject, session_id, scope, audience, auth_time, amr, created_at, expires_at) \
                 SELECT id || '-r', id || '-h', 'f', id, client_id, subject, session_id, '[]', \
                 '[]', '{old}', '[]', '{old}', '{expiry}' FROM oauth_consent_grants \
                 WHERE client_id = '{cid}' AND (id LIKE '%3' OR id LIKE '%6')"
            ),
        )
        .await;
        let ids_where = async |filter: &str| {
            let sql = format!(
                "id FROM oauth_consent_grants WHERE client_id = '{cid}' AND {filter} ORDER BY id"
            );
            let load = async {
                Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                    diesel::select(diesel::dsl::sql::<Text>(&sql)).load::<String>(c)
                })?)
            };
            load.await.unwrap()
        };
        let prunable = format!(
            "(remember = 0 OR skipped <> 0) AND handled_at < '{}' \
             AND id NOT IN (SELECT grant_id FROM oauth_refresh_tokens) \
             AND session_id NOT IN (SELECT sid FROM oauth_login_sessions)",
            t(-days(1))
        );
        let gone = ids_where(&prunable).await.len();
        assert!(gone > 2 * GRANT_DELETE_CHUNK, "{gone}");
        let kept = ids_where(&format!("NOT ({prunable})")).await;
        assert_eq!(kept.len() + gone, 4000);
        prune(db, now, days(30)).await.unwrap();
        assert_eq!(ids_where("1 = 1").await, kept);
    }

    #[tokio::test]
    async fn prunes_one_off_grants_in_chunks() {
        let db = crate::db::test_pool().await;
        prunes_one_off_grants_of(&db, "c").await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn prunes_one_off_grants_in_chunks_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let cid = format!("test-{}", uuid::Uuid::new_v4());
        prunes_one_off_grants_of(&db, &cid).await;
        let client = format!("DELETE FROM oauth_clients WHERE client_id = '{cid}'");
        exec(&db, client).await;
        let session = format!("DELETE FROM oauth_login_sessions WHERE sid = '{cid}-s-live'");
        exec(&db, session).await;
    }

    #[tokio::test]
    async fn prunes_expired_jtis() {
        let db = crate::db::test_pool().await;
        let now = Utc::now();
        for (jti, expires_at) in [
            ("j-expired-1m", at(now, -mins(1))),
            ("j-expired-2d", at(now, -days(2))),
            ("j-live", at(now, mins(1))),
            ("j-now", at(now, chrono::Duration::zero())),
        ] {
            exec(
                &db,
                format!(
                    "INSERT INTO oauth_assertion_jtis (issuer, jti, expires_at) \
                     VALUES ('c', '{jti}', '{expires_at}')"
                ),
            )
            .await;
        }
        let pruned = prune(&db, now, days(30)).await.unwrap();
        assert_eq!(pruned.assertion_jtis, 2);
        assert_eq!(
            ids(&db, "oauth_assertion_jtis", "jti").await,
            ["j-live", "j-now"]
        );
    }

    #[tokio::test]
    async fn retired_key_grace_follows_the_refresh_max_age() {
        use crate::config::OAuthConfig;
        use crate::oauth_native::lifetimes::Lifetimes;

        let defaults = Lifetimes::from_config(&OAuthConfig::default());
        assert_eq!(defaults.retired_key_grace(), days(91));
        let ten_days = Lifetimes::from_config(&OAuthConfig {
            refresh_token_ttl_secs: Some(7200),
            refresh_token_max_age_secs: Some(10 * 24 * 60 * 60),
            ..OAuthConfig::default()
        });
        assert_eq!(ten_days.retired_key_grace(), days(11));

        let db = crate::db::test_pool().await;
        let now = Utc::now();
        signing_key(&db, "k-active", "active", &at(now, -days(400)), None).await;
        for (kid, retired) in [
            ("k-past-11d", -days(11) - mins(1)),
            ("k-within-11d", -days(11) + mins(1)),
            ("k-within-91d", -days(91) + mins(1)),
        ] {
            let retired_at = at(now, retired);
            signing_key(&db, kid, "retired", &at(now, -days(200)), Some(&retired_at)).await;
        }
        let pruned = prune(&db, now, defaults.retired_key_grace()).await.unwrap();
        assert_eq!(pruned.signing_keys, 0);
        let pruned = prune(&db, now, ten_days.retired_key_grace()).await.unwrap();
        assert_eq!(pruned.signing_keys, 2);
        assert_eq!(
            ids(&db, "oauth_signing_keys", "kid").await,
            ["k-active", "k-within-11d"]
        );
    }
}
