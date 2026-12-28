//! RP-initiated logout (`/oauth2/sessions/logout`) with its challenge in `oauth_logout_requests`,
//! and back-channel logout when a login session ends by `sid`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use diesel::prelude::*;

use super::challenge::ChallengeError;
use super::keys::{Alg, KeySet};
use super::{NativeOAuth, clients, from_json, jwt, random_token, response, sessions, token_hash};
use crate::audit::{self, AuditEvent, action, severity, target_kind};
use crate::backend::oauth::{LogoutAccepted, LogoutRequest};
use crate::db::{DbPool, rfc3339};
use crate::schema::{oauth_clients, oauth_consent_grants, oauth_logout_requests};
use crate::state::AppState;
use crate::{audit_metadata, db_interact};

pub(super) const LOGOUT_PATH: &str = "/oauth2/sessions/logout";

/// Time the user has to confirm on `/oauth/logout`.
const REQUEST_TTL_SECS: i64 = 30 * 60;
/// One back-channel POST, connect included.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(3);
/// A query or form body larger than any ID token this server issues.
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// `state` is stored with the request until the prune.
const MAX_STATE_BYTES: usize = 2048;

/// Why a logout request was refused: the error page, or `/signed-out` for [`Self::NoSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refused {
    /// The query or form body is over [`MAX_REQUEST_BYTES`].
    TooLarge,
    /// `state` is over [`MAX_STATE_BYTES`].
    StateTooLong,
    RepeatedParameter,
    InvalidHint,
    ClientMismatch,
    /// A `post_logout_redirect_uri` without an `id_token_hint` or a `client_id`.
    RedirectWithoutHint,
    UnregisteredRedirect,
    /// A `post_logout_redirect_uri` that is not http or https, which `/oauth/logout` cannot
    /// continue to.
    RedirectScheme,
    /// No hint, and no `forseti_op` cookie naming a stored session.
    NoSession,
}

impl Refused {
    /// The `error_description` of the error page; never echoes request input.
    fn description(self) -> &'static str {
        match self {
            Self::TooLarge => "Sign-out failed: the request is too large.",
            Self::StateTooLong => "Sign-out failed: the state is too long.",
            Self::RepeatedParameter => "Sign-out failed: a parameter was sent more than once.",
            Self::InvalidHint => {
                "Sign-out failed: the id_token_hint is not an ID token of this server."
            }
            Self::ClientMismatch => {
                "Sign-out failed: the client_id is not the client of the id_token_hint."
            }
            Self::RedirectWithoutHint => {
                "Sign-out failed: a post_logout_redirect_uri needs an id_token_hint or a client_id."
            }
            Self::UnregisteredRedirect => {
                "Sign-out failed: the post_logout_redirect_uri is not registered for the client."
            }
            Self::RedirectScheme => {
                "Sign-out failed: the post_logout_redirect_uri is not http or https."
            }
            Self::NoSession => "Sign-out failed: there is no session to end.",
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Params {
    id_token_hint: Option<String>,
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

impl Params {
    /// The RP-Initiated Logout 1.0 parameters of a query or form body; `logout_hint` and
    /// `ui_locales` are ignored. An empty value counts as absent (RFC 6749 section 3.1).
    pub(super) fn parse(raw: &[u8]) -> Result<Self, Refused> {
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(Refused::TooLarge);
        }
        let mut seen = HashSet::new();
        let mut p = Self::default();
        for (k, v) in url::form_urlencoded::parse(raw) {
            if !seen.insert(k.clone()) {
                return Err(Refused::RepeatedParameter);
            }
            if v.is_empty() {
                continue;
            }
            let slot = match &*k {
                "id_token_hint" => &mut p.id_token_hint,
                "client_id" => &mut p.client_id,
                "post_logout_redirect_uri" => &mut p.post_logout_redirect_uri,
                "state" => &mut p.state,
                _ => continue,
            };
            *slot = Some(v.into_owned());
        }
        if p.state.as_ref().is_some_and(|s| s.len() > MAX_STATE_BYTES) {
            return Err(Refused::StateTooLong);
        }
        Ok(p)
    }
}

/// The only schemes the shared `/oauth/logout` handler continues to.
fn is_web_uri(uri: &str) -> bool {
    url::Url::parse(uri).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
}

pub(super) async fn get(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    respond(
        &state,
        raw.as_deref().unwrap_or_default().as_bytes(),
        &headers,
    )
    .await
}

pub(super) async fn post(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    respond(&state, &body, &headers).await
}

/// A 303 to the confirmation page, to `/signed-out` when there is no session to end, or to the
/// error page; never a redirect to the client.
async fn respond(state: &AppState, raw: &[u8], headers: &HeaderMap) -> Response {
    let oauth = &state.oauth;
    let cookie_sid =
        sessions::read_op_cookie(&oauth.cookie_secret, headers, state.cfg.self_.is_https());
    let opened = match Params::parse(raw) {
        Ok(params) => open(oauth, &params, cookie_sid.as_deref()).await,
        Err(refused) => Ok(Err(refused)),
    };
    match opened {
        Ok(Ok(challenge)) => Redirect::to(&format!(
            "{}/oauth/logout?logout_challenge={}",
            oauth.issuer,
            crate::web::urlencode(&challenge)
        ))
        .into_response(),
        Ok(Err(Refused::NoSession)) => {
            Redirect::to(&format!("{}/signed-out", oauth.issuer)).into_response()
        }
        Ok(Err(reason)) => {
            tracing::info!(?reason, "logout request refused");
            response::refusal_page("invalid_request", reason.description())
        }
        Err(e) => {
            tracing::error!(error = ?e, "opening the logout request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// The client a verified hint was issued to: its single audience.
pub(super) fn hint_audience(claims: &serde_json::Value) -> Option<&str> {
    match &claims["aud"] {
        serde_json::Value::String(aud) => Some(aud),
        serde_json::Value::Array(auds) if auds.len() == 1 => auds[0].as_str(),
        _ => None,
    }
}

/// Stores a logout request and returns its challenge. With a hint, the hint names the session and
/// the client, and a `forseti_op` cookie naming another session of the hint's subject is stored
/// as the browser's session. Without one, the cookie's `sid` names the session, and `client_id`
/// the client a `post_logout_redirect_uri` is checked against; without that URI it is ignored.
pub(super) async fn open(
    oauth: &NativeOAuth,
    params: &Params,
    cookie_sid: Option<&str>,
) -> Result<Result<String, Refused>> {
    let (client_id, sid, browser_sid, subject) = match &params.id_token_hint {
        Some(hint) => {
            let Ok(claims) = oauth.verify_hint(hint).await else {
                return Ok(Err(Refused::InvalidHint));
            };
            let (Some(aud), Some(sid), Some(sub)) = (
                hint_audience(&claims),
                claims["sid"].as_str().filter(|s| !s.is_empty()),
                claims["sub"].as_str().filter(|s| !s.is_empty()),
            ) else {
                return Ok(Err(Refused::InvalidHint));
            };
            if params.client_id.as_deref().is_some_and(|c| c != aud) {
                return Ok(Err(Refused::ClientMismatch));
            }
            if let Some(uri) = &params.post_logout_redirect_uri
                && let Err(refused) = check_redirect(&oauth.db, aud, uri).await?
            {
                return Ok(Err(refused));
            }
            let browser_sid = match cookie_sid.filter(|c| *c != sid) {
                Some(c) => sessions::find(&oauth.db, c)
                    .await?
                    .filter(|s| s.subject == sub)
                    .map(|s| s.sid),
                None => None,
            };
            (
                Some(aud.to_string()),
                sid.to_string(),
                browser_sid,
                sub.to_string(),
            )
        }
        None => {
            let client_id = match (&params.post_logout_redirect_uri, &params.client_id) {
                (Some(uri), Some(client_id)) => {
                    if let Err(refused) = check_redirect(&oauth.db, client_id, uri).await? {
                        return Ok(Err(refused));
                    }
                    Some(client_id.clone())
                }
                (Some(_), None) => return Ok(Err(Refused::RedirectWithoutHint)),
                (None, _) => None,
            };
            let session = match cookie_sid {
                Some(sid) => sessions::find(&oauth.db, sid).await?,
                None => None,
            };
            let Some(session) = session else {
                return Ok(Err(Refused::NoSession));
            };
            (client_id, session.sid, None, session.subject)
        }
    };
    let challenge = random_token();
    let now = Utc::now();
    let post_logout_redirect_uri = params.post_logout_redirect_uri.clone();
    let oauth_state = post_logout_redirect_uri.as_ref().and(params.state.clone());
    let row = LogoutRow {
        id: uuid::Uuid::new_v4().to_string(),
        challenge_hash: token_hash(&challenge),
        client_id,
        sid,
        browser_sid,
        subject,
        post_logout_redirect_uri,
        oauth_state,
        accepted_at: None,
        created_at: rfc3339(now),
        expires_at: rfc3339(now + chrono::Duration::seconds(REQUEST_TTL_SECS)),
        hinted: i32::from(params.id_token_hint.is_some()),
    };
    db_interact!(oauth.db, |c| {
        diesel::insert_into(oauth_logout_requests::table)
            .values(&row)
            .execute(c)
    })?;
    Ok(Ok(challenge))
}

/// Whether `uri` is http(s) and registered by `client_id`, byte for byte.
async fn check_redirect(db: &DbPool, client_id: &str, uri: &str) -> Result<Result<(), Refused>> {
    if !is_web_uri(uri) {
        return Ok(Err(Refused::RedirectScheme));
    }
    let registered = clients::get(db, client_id).await?.is_some_and(|c| {
        c.post_logout_redirect_uris
            .iter()
            .flatten()
            .any(|registered| registered == uri)
    });
    Ok(if registered {
        Ok(())
    } else {
        Err(Refused::UnregisteredRedirect)
    })
}

#[derive(Queryable, Selectable, Insertable, Debug, Clone)]
#[diesel(table_name = oauth_logout_requests)]
struct LogoutRow {
    id: String,
    challenge_hash: String,
    client_id: Option<String>,
    sid: String,
    browser_sid: Option<String>,
    subject: String,
    post_logout_redirect_uri: Option<String>,
    oauth_state: Option<String>,
    accepted_at: Option<String>,
    created_at: String,
    expires_at: String,
    hinted: i32,
}

/// The unexpired, unaccepted request of `challenge`.
async fn pending(db: &DbPool, challenge: &str) -> Result<LogoutRow> {
    let hash = token_hash(challenge);
    let row = db_interact!(db, |c| {
        oauth_logout_requests::table
            .filter(oauth_logout_requests::challenge_hash.eq(hash))
            .select(LogoutRow::as_select())
            .first(c)
            .optional()
    })?
    .ok_or(ChallengeError::Unknown)?;
    if row.accepted_at.is_some() {
        return Err(ChallengeError::Used.into());
    }
    if super::parse_time(&row.expires_at)? <= Utc::now() {
        return Err(ChallengeError::Unknown.into());
    }
    Ok(row)
}

/// What `/oauth/logout` works with: `rp_initiated` when an `id_token_hint` named the session, as
/// on Hydra, and `client` also when a `client_id` came with a `post_logout_redirect_uri`.
pub(super) async fn get_logout_request(db: &DbPool, challenge: &str) -> Result<LogoutRequest> {
    let row = pending(db, challenge).await?;
    let client = match &row.client_id {
        Some(id) => clients::get(db, id).await?,
        None => None,
    };
    Ok(LogoutRequest {
        client,
        rp_initiated: Some(row.hinted != 0),
        sid: Some(row.sid),
        subject: Some(row.subject),
        post_logout_redirect_uri: row.post_logout_redirect_uri,
        state: row.oauth_state,
    })
}

/// Consumes the request without ending a session.
pub(super) async fn reject_logout_request(db: &DbPool, challenge: &str) -> Result<()> {
    let row = pending(db, challenge).await?;
    consume(db, row.id).await
}

/// Marks request `id` accepted; of two concurrent calls one succeeds.
async fn consume(db: &DbPool, id: String) -> Result<()> {
    let now = rfc3339(Utc::now());
    let consumed = db_interact!(db, |c| {
        diesel::update(
            oauth_logout_requests::table
                .filter(oauth_logout_requests::id.eq(id))
                .filter(oauth_logout_requests::accepted_at.is_null())
                .filter(oauth_logout_requests::expires_at.gt(&now)),
        )
        .set(oauth_logout_requests::accepted_at.eq(Some(&now)))
        .execute(c)
    })?;
    if consumed == 0 {
        return Err(ChallengeError::Used.into());
    }
    Ok(())
}

/// Ends the request's login session, and the browser's session while it still belongs to the
/// request's subject, then consumes the request; of two concurrent accepts one succeeds. A failed
/// session end leaves the request usable. The redirect URI, with `state`, only while the client
/// still registers it; otherwise `/signed-out`. Grants stay. The front-channel logout URLs of
/// both sessions, without exact duplicates.
pub(super) async fn accept_logout_request(
    oauth: &NativeOAuth,
    challenge: &str,
) -> Result<LogoutAccepted> {
    let row = pending(&oauth.db, challenge).await?;
    let mut frames = end_session(oauth, &row.sid).await?;
    if let Some(browser_sid) = &row.browser_sid
        && sessions::find(&oauth.db, browser_sid)
            .await?
            .is_some_and(|s| s.subject == row.subject)
    {
        for url in end_session(oauth, browser_sid).await? {
            if !frames.contains(&url) {
                frames.push(url);
            }
        }
    }
    consume(&oauth.db, row.id.clone()).await?;
    let redirect_to = match honoured_redirect(&oauth.db, &row).await {
        Ok(Some(uri)) => uri,
        Ok(None) => format!("{}/signed-out", oauth.issuer),
        Err(e) => {
            tracing::warn!(error = ?e, "oauth client lookup at logout accept failed");
            format!("{}/signed-out", oauth.issuer)
        }
    };
    Ok(LogoutAccepted {
        redirect_to,
        frontchannel_logout_urls: frames,
    })
}

async fn honoured_redirect(db: &DbPool, row: &LogoutRow) -> Result<Option<String>> {
    let (Some(client_id), Some(uri)) = (&row.client_id, &row.post_logout_redirect_uri) else {
        return Ok(None);
    };
    if check_redirect(db, client_id, uri).await?.is_err() {
        return Ok(None);
    }
    let Some(state) = &row.oauth_state else {
        return Ok(Some(uri.clone()));
    };
    let Ok(mut url) = url::Url::parse(uri) else {
        return Ok(None);
    };
    url.query_pairs_mut().append_pair("state", state);
    Ok(Some(url.into()))
}

/// A client to notify: its id and `backchannel_logout_uri`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Recipient {
    client_id: String,
    uri: String,
    /// The client's signing algorithm.
    alg: Alg,
}

/// The clients with a grant under `sid` to notify: back-channel recipients, and front-channel
/// logout URLs.
#[derive(Debug, Default)]
struct Recipients {
    backchannel: Vec<Recipient>,
    frontchannel: Vec<String>,
}

type RecipientRow = (String, Option<String>, Option<String>, String);

/// Clients with a grant under `sid` and a `backchannel_logout_uri` or `frontchannel_logout_uri`.
async fn recipients(db: &DbPool, issuer: &str, sid: &str) -> Result<Recipients> {
    let sid_owned = sid.to_string();
    let rows = db_interact!(db, |c| {
        let granted: Vec<String> = oauth_consent_grants::table
            .filter(oauth_consent_grants::session_id.eq(&sid_owned))
            .select(oauth_consent_grants::client_id)
            .distinct()
            .load(c)?;
        oauth_clients::table
            .filter(oauth_clients::client_id.eq_any(granted))
            .select((
                oauth_clients::client_id,
                oauth_clients::backchannel_logout_uri,
                oauth_clients::frontchannel_logout_uri,
                oauth_clients::extra,
            ))
            .order(oauth_clients::client_id)
            .load::<RecipientRow>(c)
    })?;
    let mut out = Recipients::default();
    for (client_id, back, front, extra) in rows {
        if let Some(uri) = front.filter(|u| !u.is_empty())
            && let Some(url) = frontchannel_url(&uri, issuer, sid)
        {
            out.frontchannel.push(url);
        }
        let Some(uri) = back.filter(|u| !u.is_empty()) else {
            continue;
        };
        let alg = Alg::of_client(&from_json(&extra)?);
        out.backchannel.push(Recipient {
            client_id,
            uri,
            alg,
        });
    }
    Ok(out)
}

/// Front-Channel Logout 1.0 section 2: `iss` and `sid` appended to any query the URI has. `None`
/// for a URI that does not parse.
fn frontchannel_url(uri: &str, issuer: &str, sid: &str) -> Option<String> {
    let mut url = url::Url::parse(uri).ok()?;
    url.query_pairs_mut()
        .append_pair("iss", issuer)
        .append_pair("sid", sid);
    Some(url.into())
}

/// Deletes login session `sid` and its unredeemed codes. Only the call that deleted the row sends
/// back-channel logout and returns the front-channel logout URLs, so a `sid` is announced at most
/// once across retries and races. The recipients are read first, while the grants under the `sid`
/// still exist.
pub(super) async fn end_session(oauth: &NativeOAuth, sid: &str) -> Result<Vec<String>> {
    let session = sessions::find(&oauth.db, sid).await?;
    let recipients = match &session {
        Some(_) => recipients(&oauth.db, &oauth.issuer, sid).await?,
        None => Recipients::default(),
    };
    let deleted = sessions::revoke_by_sid(&oauth.db, sid).await?;
    let (true, Some(session)) = (deleted, session) else {
        return Ok(Vec::new());
    };
    spawn_deliveries(oauth, &session.subject, sid, recipients.backchannel);
    Ok(recipients.frontchannel)
}

/// Detached, so neither a dropped request nor a slow client holds up the caller.
fn spawn_deliveries(oauth: &NativeOAuth, subject: &str, sid: &str, recipients: Vec<Recipient>) {
    if recipients.is_empty() {
        return;
    }
    let keys = oauth.keys().ok();
    let mut set = oauth
        .deliveries
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while set.try_join_next().is_some() {}
    for recipient in recipients {
        let delivery = Delivery {
            db: oauth.db.clone(),
            issuer: oauth.issuer.clone(),
            keys: keys.clone(),
            allow_private: oauth.allow_private_targets,
            subject: subject.to_string(),
            sid: sid.to_string(),
            recipient,
        };
        set.spawn(delivery.run());
    }
}

struct Delivery {
    db: DbPool,
    issuer: String,
    keys: Option<Arc<KeySet>>,
    allow_private: bool,
    subject: String,
    sid: String,
    recipient: Recipient,
}

impl Delivery {
    /// One POST; a failure is logged with the client id and host and audited, never retried.
    async fn run(self) {
        let Err(reason) = self.send().await else {
            return;
        };
        let host = url::Url::parse(&self.recipient.uri)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let client_id = self.recipient.client_id.as_str();
        tracing::warn!(client_id, host = %host, "oauth back-channel logout delivery failed");
        let event = AuditEvent::new(action::OAUTH_BACKCHANNEL_LOGOUT_FAILED)
            .actor_system("oauth")
            .target(target_kind::OAUTH_CLIENT, client_id)
            .severity(severity::WARNING)
            .metadata(audit_metadata!("client_id" => client_id, "host" => host))
            .failed(reason);
        if let Err(e) = audit::log(&self.db, event).await {
            tracing::warn!(error = %e, "audit write for a failed back-channel logout failed");
        }
    }

    /// `Err` is a fixed description that never carries the token or the URI.
    async fn send(&self) -> Result<(), String> {
        let url = url::Url::parse(&self.recipient.uri)
            .map_err(|_| "backchannel_logout_uri does not parse".to_string())?;
        crate::outbound::check_target(&url, self.allow_private)
            .map_err(|e| format!("backchannel_logout_uri {e}"))?;
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| "signing keys are not loaded".to_string())?;
        let claims = jwt::logout_token_claims(
            &self.issuer,
            &self.recipient.client_id,
            &self.subject,
            &self.sid,
            Utc::now().timestamp(),
        );
        let token = jwt::sign(keys, self.recipient.alg, jwt::Typ::Logout, &claims)
            .map_err(|_| "logout token signing failed".to_string())?;
        let resp = crate::outbound::client(self.allow_private)
            .post(url)
            .timeout(DELIVERY_TIMEOUT)
            .form(&[("logout_token", token.as_str())])
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    "timed out".to_string()
                } else if e.is_connect() {
                    "connection failed".to_string()
                } else {
                    "request failed".to_string()
                }
            })?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("answered {}", status.as_u16()))
        }
    }
}

#[cfg(test)]
mod tests;
