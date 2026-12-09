//! Access tokens that belong to no consent grant, as the `client_credentials` grant (RFC 6749
//! section 4.4) and the JWT bearer grant (RFC 7523 section 2.1) issue them: no refresh token, no
//! ID token and no `gid`.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};

use super::NativeOAuth;
use super::authorize::space_list;
use super::jwt::{self, AccessTokenFor, Typ};
use super::keys::Alg;
use super::lifetimes::GrantKind;
use super::tokens::{Invalid, OFFLINE_SCOPES, narrowed_audience, narrowed_scope};
use crate::backend::oauth::OAuthClient;

/// The access token claim naming the trusted-issuer row a JWT bearer grant token was minted on.
pub(super) const TRUSTED_ISSUER_CLAIM: &str = "tiid";

/// What a grantless access token says.
pub(super) struct Grantless {
    pub(super) subject: String,
    pub(super) client_id: String,
    pub(super) scope: Vec<String>,
    pub(super) audience: Vec<String>,
    /// The trusted-issuer row of a JWT bearer grant; `None` for `client_credentials`.
    pub(super) trusted_issuer: Option<TrustedRow>,
}

/// A trusted-issuer row a token is minted on: the token carries its id and ends by its expiry.
pub(super) struct TrustedRow {
    pub(super) id: String,
    pub(super) expires_at: DateTime<Utc>,
}

impl Grantless {
    /// A `client_credentials` request of `client`: the client is the subject, the scope is the
    /// requested part of the client's and the audience the client's, narrowed by `resource`.
    pub(super) fn client_credentials(
        client_id: &str,
        client: &OAuthClient,
        scope: &[String],
        resource: &[String],
    ) -> Result<Self, Invalid> {
        Ok(Self {
            subject: client_id.to_string(),
            client_id: client_id.to_string(),
            scope: client_scope(client, scope)?,
            audience: narrowed_audience(client.audience.as_deref().unwrap_or_default(), resource)?,
            trusted_issuer: None,
        })
    }
}

/// `requested` within the client's scope, none when nothing is requested. `openid` and the
/// offline scopes are `invalid_scope`: there is no user and no refresh token.
fn client_scope(client: &OAuthClient, requested: &[String]) -> Result<Vec<String>, Invalid> {
    let user_bound = |s: &String| s == "openid" || OFFLINE_SCOPES.contains(&s.as_str());
    if requested.iter().any(user_bound) {
        return Err(Invalid::Scope);
    }
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    narrowed_scope(&space_list(client.scope.as_deref()), requested)
}

/// The token response for `grantless`: an access token signed in the client's algorithm, its
/// lifetime the client's for `kind`, cut at the trusted-issuer row's expiry.
pub(super) fn mint_grantless(
    oauth: &NativeOAuth,
    client: &OAuthClient,
    grantless: &Grantless,
    kind: GrantKind,
    now: DateTime<Utc>,
) -> Result<Value> {
    let mut ttl = oauth.lifetimes.for_client(client, kind).access;
    if let Some(row) = &grantless.trusted_issuer {
        ttl = ttl.min((row.expires_at - now).num_seconds());
    }
    let mut claims = jwt::access_token_claims(&AccessTokenFor {
        issuer: &oauth.issuer,
        subject: &grantless.subject,
        client_id: &grantless.client_id,
        audience: &grantless.audience,
        scope: &grantless.scope,
        acr: None,
        grant_id: None,
        snapshot: &Map::new(),
        promoted: &[],
        now: now.timestamp(),
        ttl_secs: ttl,
    });
    if let Some(row) = &grantless.trusted_issuer {
        claims.insert(TRUSTED_ISSUER_CLAIM.into(), json!(row.id));
    }
    let alg = Alg::of_client(&client.extra);
    let keys = oauth.keys()?;
    let access_token = jwt::sign(&keys, alg, Typ::AccessToken, &claims)?;
    Ok(json!({
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ttl,
        "scope": grantless.scope.join(" "),
    }))
}
