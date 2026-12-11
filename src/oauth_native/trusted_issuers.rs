//! The JWT bearer grant (RFC 7523 section 2.1) and the trusted issuers it accepts: rows that
//! trust one public key of an issuer for one subject or any subject, within a scope, until an
//! expiry. A token minted on a row names it in the `tiid` claim and is live while the
//! row exists and is unexpired.

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use serde_json::Value;

use super::assertion::{self, Audience, JtiOf, MAX_ASSERTION_BYTES};
use super::authorize::space_list;
use super::grantless::{Grantless, TrustedRow};
use super::token_endpoint::TOKEN_PATH;
use super::tokens::{Invalid, OFFLINE_SCOPES, requested_audience};
use super::{NativeOAuth, parse_time};
use crate::backend::oauth::OAuthClient;
use crate::db::{DbPool, rfc3339};
use crate::db_interact;
use crate::oidc_rp::discovery::Jwks;
use crate::schema::oauth_trusted_issuers;

/// Longest an issuer or subject may be.
const MAX_NAME_CHARS: usize = 1024;
const MAX_KID_BYTES: usize = 256;
/// Longest a row may trust its key for.
pub(crate) const MAX_TRUST_DAYS: i64 = 365;

/// A stored row; `created_by`, the adding admin's identity id (empty once that identity is
/// deleted), is written and never read back.
#[derive(Queryable, Selectable, Debug, Clone)]
#[diesel(table_name = oauth_trusted_issuers)]
pub(crate) struct TrustedIssuer {
    pub(crate) id: String,
    pub(crate) issuer: String,
    /// Empty when `any_subject` is set.
    pub(crate) subject: String,
    pub(crate) any_subject: i32,
    pub(crate) kid: String,
    /// The public JWK as JSON.
    pub(crate) jwk: String,
    /// Space-separated.
    pub(crate) scope: String,
    pub(crate) expires_at: String,
    pub(crate) created_at: String,
}

impl TrustedIssuer {
    pub(crate) fn any_subject(&self) -> bool {
        self.any_subject != 0
    }
}

/// A row as an admin enters it.
pub(crate) struct NewTrustedIssuer<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) any_subject: bool,
    /// One public JWK as JSON text.
    pub(crate) jwk: &'a str,
    /// Space-separated.
    pub(crate) scope: &'a str,
    pub(crate) expires_at: DateTime<Utc>,
}

/// Why a row was not added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Issuer,
    /// The issuer is this server's own.
    OwnIssuer,
    /// Neither a subject nor any subject, or both.
    Subject,
    Key,
    Scope,
    Expiry,
    /// A row for the issuer, subject and `kid` exists.
    Duplicate,
}

fn plain_name(raw: &str) -> bool {
    !raw.is_empty()
        && raw.chars().count() <= MAX_NAME_CHARS
        && !raw.chars().any(char::is_control)
        && raw.trim() == raw
}

fn plain_kid(kid: &str) -> bool {
    !kid.is_empty() && kid.len() <= MAX_KID_BYTES && !kid.chars().any(char::is_control)
}

/// Whether `issuer` names this server, whose own access tokens would otherwise pass as grant
/// assertions once its key were trusted.
fn is_own(issuer: &str, own_issuer: &str) -> bool {
    issuer.trim_end_matches('/') == own_issuer.trim_end_matches('/')
}

fn user_bound(scope: &str) -> bool {
    scope == "openid" || OFFLINE_SCOPES.contains(&scope)
}

/// Checks `new` and stores it, created by `created_by` at `now`. The issuer and subject are
/// plain strings without control characters or surrounding whitespace, the issuer not
/// `own_issuer`, exactly one of a subject and `any_subject`; the key passes
/// [`assertion::check_single_key`] with a `kid` of at most [`MAX_KID_BYTES`] and no control
/// characters; the scope is one or more scope-tokens other than `openid` and the offline scopes;
/// the expiry lies within [`MAX_TRUST_DAYS`] ahead.
pub(crate) async fn add(
    db: &DbPool,
    new: &NewTrustedIssuer<'_>,
    own_issuer: &str,
    created_by: &str,
    now: DateTime<Utc>,
) -> Result<Result<TrustedIssuer, Refusal>> {
    if !plain_name(new.issuer) {
        return Ok(Err(Refusal::Issuer));
    }
    if is_own(new.issuer, own_issuer) {
        return Ok(Err(Refusal::OwnIssuer));
    }
    let subject_ok = if new.any_subject {
        new.subject.is_empty()
    } else {
        plain_name(new.subject)
    };
    if !subject_ok {
        return Ok(Err(Refusal::Subject));
    }
    let Ok(jwk) = serde_json::from_str::<Value>(new.jwk) else {
        return Ok(Err(Refusal::Key));
    };
    let kid = match assertion::check_single_key(&jwk) {
        Ok(kid) if plain_kid(&kid) => kid,
        Ok(_) => return Ok(Err(Refusal::Key)),
        Err(why) => {
            tracing::info!(reason = why, "trusted issuer key refused");
            return Ok(Err(Refusal::Key));
        }
    };
    let scope = space_list(Some(new.scope.trim()));
    if scope.is_empty()
        || scope
            .iter()
            .any(|s| !crate::oauth::is_scope_token(s) || user_bound(s))
    {
        return Ok(Err(Refusal::Scope));
    }
    if new.expires_at <= now || new.expires_at > now + chrono::Duration::days(MAX_TRUST_DAYS) {
        return Ok(Err(Refusal::Expiry));
    }
    let row = TrustedIssuer {
        id: uuid::Uuid::new_v4().to_string(),
        issuer: new.issuer.to_string(),
        subject: new.subject.to_string(),
        any_subject: i32::from(new.any_subject),
        kid,
        jwk: jwk.to_string(),
        scope: scope.join(" "),
        expires_at: rfc3339(new.expires_at),
        created_at: rfc3339(now),
    };
    let values = (
        oauth_trusted_issuers::id.eq(row.id.clone()),
        oauth_trusted_issuers::issuer.eq(row.issuer.clone()),
        oauth_trusted_issuers::subject.eq(row.subject.clone()),
        oauth_trusted_issuers::any_subject.eq(row.any_subject),
        oauth_trusted_issuers::kid.eq(row.kid.clone()),
        oauth_trusted_issuers::jwk.eq(row.jwk.clone()),
        oauth_trusted_issuers::scope.eq(row.scope.clone()),
        oauth_trusted_issuers::expires_at.eq(row.expires_at.clone()),
        oauth_trusted_issuers::created_at.eq(row.created_at.clone()),
        oauth_trusted_issuers::created_by.eq(created_by.to_string()),
    );
    let inserted = db_interact!(db, |c| {
        diesel::insert_into(oauth_trusted_issuers::table)
            .values(values)
            .execute(c)
    });
    match inserted {
        Ok(_) => Ok(Ok(row)),
        Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => {
            Ok(Err(Refusal::Duplicate))
        }
        Err(e) => Err(e).context("insert a trusted issuer"),
    }
}

pub(crate) async fn list(db: &DbPool) -> Result<Vec<TrustedIssuer>> {
    Ok(db_interact!(db, |c| {
        oauth_trusted_issuers::table
            .order((
                oauth_trusted_issuers::issuer,
                oauth_trusted_issuers::subject,
                oauth_trusted_issuers::kid,
            ))
            .select(TrustedIssuer::as_select())
            .load(c)
    })?)
}

pub(crate) async fn get(db: &DbPool, id: &str) -> Result<Option<TrustedIssuer>> {
    let id = id.to_string();
    Ok(db_interact!(db, |c| {
        oauth_trusted_issuers::table
            .find(id)
            .select(TrustedIssuer::as_select())
            .first(c)
            .optional()
    })?)
}

/// Deletes row `id`; the tokens minted on it introspect inactive from then on. `false` when
/// there was no such row.
pub(crate) async fn delete(db: &DbPool, id: &str) -> Result<bool> {
    let id = id.to_string();
    let n = db_interact!(db, |c| {
        diesel::delete(oauth_trusted_issuers::table.find(id)).execute(c)
    })?;
    Ok(n > 0)
}

/// Whether row `id` exists and is unexpired at `now`.
pub(super) async fn live(db: &DbPool, id: &str, now: DateTime<Utc>) -> Result<bool> {
    let (id, now) = (id.to_string(), rfc3339(now));
    let found = db_interact!(db, |c| {
        oauth_trusted_issuers::table
            .find(id)
            .filter(oauth_trusted_issuers::expires_at.gt(now))
            .select(oauth_trusted_issuers::id)
            .first::<String>(c)
            .optional()
    })?;
    Ok(found.is_some())
}

/// The unexpired rows of `issuer` and `kid` for `subject` or any subject, the exact one first:
/// at most two, by the `(issuer, subject, kid)` key.
async fn candidates(
    db: &DbPool,
    issuer: &str,
    kid: &str,
    subject: &str,
    now: DateTime<Utc>,
) -> Result<Vec<TrustedIssuer>> {
    let (issuer, kid, subject, now) = (
        issuer.to_string(),
        kid.to_string(),
        subject.to_string(),
        rfc3339(now),
    );
    Ok(db_interact!(db, |c| {
        oauth_trusted_issuers::table
            .filter(oauth_trusted_issuers::issuer.eq(issuer))
            .filter(oauth_trusted_issuers::kid.eq(kid))
            .filter(
                oauth_trusted_issuers::subject
                    .eq(subject)
                    .or(oauth_trusted_issuers::any_subject.ne(0)),
            )
            .filter(oauth_trusted_issuers::expires_at.gt(now))
            .order(oauth_trusted_issuers::any_subject)
            .select(TrustedIssuer::as_select())
            .load(c)
    })?)
}

/// Why a JWT bearer grant request was refused.
#[derive(Debug)]
pub(super) enum GrantError {
    /// The error code to send and the reason to log; the reason never reaches the caller.
    Refused(Invalid, &'static str),
    Failed(anyhow::Error),
}

/// RFC 7523 sections 2.1 and 3 for `client`, already authenticated and holding the grant. The
/// header's `kid` and the unverified `iss` and `sub` select the unexpired rows for that subject
/// or any subject; the first whose key verifies the signature is used, the exact subject before
/// any. Then `aud` (the issuer or the token endpoint), `exp` (at most
/// `[oauth].jwt_bearer_assertion_max_age_secs` ahead), `nbf`, `iat` and `jti` are checked, the
/// scope and the requested audience narrowed, and the `jti` consumed last.
pub(super) async fn redeem(
    oauth: &NativeOAuth,
    client_id: &str,
    client: &OAuthClient,
    assertion: &str,
    requested: &[String],
    audience: &[String],
    now: DateTime<Utc>,
) -> Result<Grantless, GrantError> {
    use GrantError::{Failed, Refused};
    let bad = |why| Refused(Invalid::Grant, why);
    if assertion.len() > MAX_ASSERTION_BYTES {
        return Err(bad("assertion too large"));
    }
    let header = jsonwebtoken::decode_header(assertion).map_err(|_| bad("malformed header"))?;
    // With several rows per issuer, a header without `kid` cannot name one key.
    let kid = header
        .kid
        .filter(|k| plain_kid(k))
        .ok_or(bad("header kid is missing or malformed"))?;
    let unverified = assertion::unverified_claims(assertion).unwrap_or_default();
    let text = |name: &str| {
        unverified
            .get(name)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    };
    // Checked as `add` checks them, before they reach SQL or the token.
    let (Some(iss), Some(sub)) = (text("iss"), text("sub")) else {
        return Err(bad("iss or sub is missing"));
    };
    if !plain_name(iss) || !plain_name(sub) {
        return Err(bad("iss or sub is malformed"));
    }
    let rows = candidates(&oauth.db, iss, &kid, sub, now)
        .await
        .map_err(Failed)?;
    if rows.is_empty() {
        return Err(bad("no unexpired trusted issuer row for iss, kid and sub"));
    }
    let mut chosen = None;
    for row in rows {
        let Ok(key) = serde_json::from_str(&row.jwk) else {
            continue;
        };
        let keys = Jwks { keys: vec![key] };
        if let Ok(claims) = assertion::verify_signature(assertion, &keys) {
            chosen = Some((row, claims));
            break;
        }
    }
    let (row, claims) = chosen.ok_or(bad("signature does not verify"))?;
    let sub = sub.to_string();
    let token_endpoint = format!("{}{TOKEN_PATH}", oauth.issuer);
    let audiences = [oauth.issuer.as_str(), token_endpoint.as_str()];
    let checked = assertion::validate(
        &claims,
        &row.issuer,
        &sub,
        Audience::AnyOf(&audiences),
        oauth.lifetimes.jwt_bearer_assertion_max_age(),
        now.timestamp(),
    )
    .map_err(bad)?;
    let scope = granted_scope(&space_list(Some(&row.scope)), client, requested)
        .map_err(|t| Refused(t, "scope"))?;
    let audience = requested_audience(client.audience.as_deref().unwrap_or_default(), audience)
        .map_err(|t| Refused(t, "audience"))?;
    let expires_at = parse_time(&row.expires_at).map_err(Failed)?;
    if !assertion::consume_jti(
        &oauth.db,
        JtiOf::Issuer(&row.issuer),
        &checked.jti,
        checked.expires_at,
    )
    .await
    .map_err(Failed)?
    {
        return Err(bad("replayed jti"));
    }
    Ok(Grantless {
        subject: sub,
        client_id: client_id.to_string(),
        scope,
        audience,
        trusted_issuer: Some(TrustedRow {
            id: row.id,
            expires_at,
        }),
    })
}

/// The requested scope within the row's and the client's, or all of both when nothing is
/// requested. `openid` and the offline scopes are `invalid_scope`, and so is an empty row and
/// client intersection or a request none of which is allowed.
fn granted_scope(
    row: &[String],
    client: &OAuthClient,
    requested: &[String],
) -> Result<Vec<String>, Invalid> {
    if requested.iter().any(|s| user_bound(s)) {
        return Err(Invalid::Scope);
    }
    let client_scope = space_list(client.scope.as_deref());
    let allowed: Vec<&String> = row
        .iter()
        .filter(|s| client_scope.contains(s) && !user_bound(s))
        .collect();
    if allowed.is_empty() {
        return Err(Invalid::Scope);
    }
    if requested.is_empty() {
        return Ok(allowed.into_iter().cloned().collect());
    }
    let mut out: Vec<String> = Vec::new();
    for r in requested {
        if allowed.contains(&r) && !out.contains(r) {
            out.push(r.clone());
        }
    }
    if out.is_empty() {
        return Err(Invalid::Scope);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
