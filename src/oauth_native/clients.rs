//! OAuth client registrations in `oauth_clients`, read and written in the shape Hydra's admin API
//! uses, and client authentication for the token endpoint.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use diesel::prelude::*;
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::sync::Semaphore;

use super::assertion;
use super::keys::{Alg, CLIENT_ALG_FIELD};
use crate::argon2_pool::{self, HashError};
use crate::backend::oauth::OAuthClient;
use crate::db::{DbPool, now_rfc3339};
use crate::db_interact;
use crate::schema::oauth_clients;

pub(crate) const AUTH_NONE: &str = "none";
pub(crate) const AUTH_BASIC: &str = "client_secret_basic";
pub(crate) const AUTH_POST: &str = "client_secret_post";
pub(crate) const AUTH_PRIVATE_KEY_JWT: &str = "private_key_jwt";

const MAX_PAGE_SIZE: i64 = 500;

/// The client's registered request object URIs (OIDC Registration section 2).
pub(super) const REQUEST_URIS_FIELD: &str = "request_uris";
/// The algorithm the client's request objects must use, when set.
pub(super) const REQUEST_OBJECT_ALG_FIELD: &str = "request_object_signing_alg";
const MAX_REQUEST_URIS: usize = 20;
/// RFC 9101 section 5.2: a request URI "SHOULD NOT exceed 512 ASCII characters".
const MAX_REQUEST_URI_BYTES: usize = 512;

/// Lowercase, as `Url::scheme` returns them.
pub(crate) const REFUSED_SCHEMES: &[&str] = &["javascript", "data", "vbscript", "file", "blob"];

/// Longer presented secrets are a mismatch; generated ones are 40 bytes.
const MAX_SECRET_BYTES: usize = 512;

/// Marks a stored generated secret: the prefix, then its SHA-256 in 64 lowercase hex digits.
const SHA256_PREFIX: &str = "sha256$";

/// Client fields that have a column, or that the store sets itself; never kept in `extra`.
const NOT_EXTRA: &[&str] = &[
    "audience",
    "backchannel_logout_session_required",
    "backchannel_logout_uri",
    "client_id",
    "client_name",
    "client_secret",
    "client_uri",
    "created_at",
    "frontchannel_logout_session_required",
    "frontchannel_logout_uri",
    "grant_types",
    "logo_uri",
    "metadata",
    "post_logout_redirect_uris",
    "redirect_uris",
    "registration_access_token",
    "registration_client_uri",
    "response_types",
    "scope",
    "skip_consent",
    "token_endpoint_auth_method",
    "updated_at",
];

#[derive(Debug)]
pub(crate) enum ClientError {
    NotFound,
    Conflict,
    Invalid(&'static str),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("OAuth client not found"),
            Self::Conflict => f.write_str("an OAuth client with this client_id already exists"),
            Self::Invalid(why) => write!(f, "invalid OAuth client: {why}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Why client authentication did not produce a client.
#[derive(Debug)]
pub(crate) enum ClientAuthError {
    /// Every refusal: unknown client, wrong method, wrong or missing secret.
    InvalidClient,
    Busy,
    Failed(anyhow::Error),
}

impl std::fmt::Display for ClientAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidClient => f.write_str("invalid_client"),
            Self::Busy => f.write_str("client secret hashing is at capacity"),
            Self::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for ClientAuthError {}

impl From<HashError> for ClientAuthError {
    fn from(e: HashError) -> Self {
        match e {
            HashError::Busy => Self::Busy,
            HashError::Failed(e) => Self::Failed(e),
        }
    }
}

/// The credentials a token request presented, by the method it used.
pub(crate) enum ClientCredentials<'a> {
    None {
        client_id: &'a str,
    },
    Basic {
        client_id: &'a str,
        client_secret: &'a str,
    },
    Post {
        client_id: &'a str,
        client_secret: &'a str,
    },
}

/// Argon2id PHC string of a client secret, on the calling thread.
pub fn hash_secret(secret: &str) -> Result<String> {
    argon2_pool::hash_blocking(secret.as_bytes())
}

async fn hash_argon2(permits: &Arc<Semaphore>, secret: &str) -> Result<String> {
    Ok(argon2_pool::hash(permits, secret.to_string()).await?)
}

/// 40 alphanumerics, about 238 bits, the shape of Hydra's own client secrets.
fn generate_secret() -> String {
    use rand::RngExt;
    use rand::distr::Alphanumeric;
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(40)
        .map(char::from)
        .collect()
}

/// Stored form of a generated secret. Its 40 random characters need no work factor, and a plain
/// digest, unlike an HMAC, outlives a `cookie_secret` rotation.
fn sha256_hash(secret: &str) -> String {
    format!(
        "{SHA256_PREFIX}{}",
        crate::seal::sha256_hex(secret.as_bytes())
    )
}

/// Whether `secret` has the digest `stored_hex`, compared in constant time. Without a readable
/// `stored_hex` the digest is compared against zeroes and the answer is `false`.
fn sha256_matches(secret: &str, stored_hex: Option<&str>) -> bool {
    let presented = Sha256::digest(secret.as_bytes());
    let mut expected = [0u8; 32];
    let readable = stored_hex.is_some_and(|h| match hex::decode_to_slice(h, &mut expected) {
        Ok(()) => true,
        Err(e) => {
            tracing::error!(error = %e, "stored client secret digest is not 64 hex digits");
            false
        }
    });
    bool::from(presented.as_slice().ct_eq(&expected[..])) && readable
}

/// Whether `secret` matches the stored value: by digest without a permit for a `sha256$` one, by
/// Argon2 for any other, by a digest compare that fails for none. An over-long `secret` is a
/// mismatch without either.
async fn secret_matches(
    permits: &Arc<Semaphore>,
    secret: &str,
    stored: Option<&str>,
) -> Result<bool, HashError> {
    if secret.len() > MAX_SECRET_BYTES {
        return Ok(false);
    }
    match stored {
        Some(phc) if !phc.starts_with(SHA256_PREFIX) => {
            argon2_pool::verify(permits, secret.to_string(), Some(phc.to_string())).await
        }
        _ => Ok(sha256_matches(
            secret,
            stored.and_then(|s| s.strip_prefix(SHA256_PREFIX)),
        )),
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = oauth_clients)]
struct Row {
    client_id: String,
    client_name: Option<String>,
    secret_hash: Option<String>,
    token_endpoint_auth_method: String,
    redirect_uris: Option<String>,
    post_logout_redirect_uris: Option<String>,
    grant_types: Option<String>,
    response_types: Option<String>,
    audience: Option<String>,
    scope: Option<String>,
    skip_consent: Option<i32>,
    logo_uri: Option<String>,
    client_uri: Option<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<i32>,
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: Option<i32>,
    metadata: Option<String>,
    extra: String,
    created_at: String,
    updated_at: String,
}

/// Every column a create or update writes, apart from the id, the secret hash and `created_at`.
#[derive(Insertable, AsChangeset)]
#[diesel(table_name = oauth_clients, treat_none_as_null = true)]
struct Fields {
    client_name: Option<String>,
    token_endpoint_auth_method: String,
    redirect_uris: Option<String>,
    post_logout_redirect_uris: Option<String>,
    grant_types: Option<String>,
    response_types: Option<String>,
    audience: Option<String>,
    scope: Option<String>,
    skip_consent: Option<i32>,
    logo_uri: Option<String>,
    client_uri: Option<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<i32>,
    frontchannel_logout_uri: Option<String>,
    frontchannel_logout_session_required: Option<i32>,
    metadata: Option<String>,
    extra: String,
    updated_at: String,
}

#[derive(Insertable)]
#[diesel(table_name = oauth_clients)]
struct NewRow {
    client_id: String,
    secret_hash: Option<String>,
    created_at: String,
    #[diesel(embed)]
    fields: Fields,
}

/// The registered method; an empty or missing one is `client_secret_basic`, as in Hydra.
fn auth_method(c: &OAuthClient) -> Result<String, ClientError> {
    match c.token_endpoint_auth_method.as_deref().unwrap_or_default() {
        "" => Ok(AUTH_BASIC.to_string()),
        m @ (AUTH_NONE | AUTH_BASIC | AUTH_POST | AUTH_PRIVATE_KEY_JWT) => Ok(m.to_string()),
        _ => Err(ClientError::Invalid(
            "token_endpoint_auth_method must be none, client_secret_basic, client_secret_post or \
             private_key_jwt",
        )),
    }
}

// `Url::parse` strips tabs and newlines, so `java\tscript:` would parse as `javascript:`.
pub(crate) fn has_whitespace_or_control(raw: &str) -> bool {
    raw.chars()
        .any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
}

/// Absolute ASCII, no fragment, no userinfo, no script or local-content scheme.
fn acceptable_uri(raw: &str) -> bool {
    // A non-ASCII `Location` header fails to serialise and the response becomes a 500.
    if !raw.is_ascii() || has_whitespace_or_control(raw) {
        return false;
    }
    let Ok(u) = url::Url::parse(raw) else {
        return false;
    };
    // `Url` reads `https:app.example/cb` as `https://app.example/cb`; exact matching would not.
    let literal_authority = !matches!(u.scheme(), "http" | "https")
        || raw
            .get(..u.scheme().len() + 3)
            .is_some_and(|p| p.eq_ignore_ascii_case(&format!("{}://", u.scheme())));
    literal_authority
        && u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && !REFUSED_SCHEMES.contains(&u.scheme())
}

/// The shape the store requires of `client_uri`, `logo_uri` and the logout URIs.
pub(crate) fn acceptable_web_uri(raw: &str) -> bool {
    acceptable_uri(raw)
        && url::Url::parse(raw).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
}

/// https, or http on a literal loopback host.
pub(super) fn is_https_or_loopback_http(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| match u.scheme() {
        "https" => true,
        "http" => matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")),
        _ => false,
    })
}

/// Front-Channel Logout 1.0 section 2: the scheme, host and port of a registered redirect URI.
fn acceptable_frontchannel_uri(raw: &str, redirect_uris: Option<&[String]>) -> bool {
    let Ok(origin) = url::Url::parse(raw).map(|u| u.origin()) else {
        return false;
    };
    acceptable_web_uri(raw)
        && is_https_or_loopback_http(raw)
        && redirect_uris
            .into_iter()
            .flatten()
            .filter_map(|r| url::Url::parse(r).ok())
            .any(|r| r.origin() == origin)
}

fn check_uris(c: &OAuthClient, method: &str, allow_private: bool) -> Result<(), ClientError> {
    if let Some(uri) = c
        .frontchannel_logout_uri
        .as_deref()
        .filter(|u| !u.is_empty())
        && !acceptable_frontchannel_uri(uri, c.redirect_uris.as_deref())
    {
        return Err(ClientError::Invalid(
            "frontchannel_logout_uri must be an https URI, or http on localhost, 127.0.0.1 or \
             [::1], without whitespace, fragment or userinfo, on the scheme, host and port of a \
             redirect URI",
        ));
    }
    // Back-Channel Logout 1.0 section 2.2: http only for confidential clients.
    let http_backchannel = c
        .backchannel_logout_uri
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .is_some_and(|u| u.scheme() == "http");
    if http_backchannel && method == AUTH_NONE {
        return Err(ClientError::Invalid(
            "an http backchannel_logout_uri needs a confidential client",
        ));
    }
    // Delivery refuses any other target, so the logout token would never arrive.
    if let Some(uri) = c
        .backchannel_logout_uri
        .as_deref()
        .filter(|u| !u.is_empty())
        && !assertion::is_fetchable_uri(uri, allow_private)
    {
        return Err(ClientError::Invalid(
            "backchannel_logout_uri must be an absolute https URI without whitespace or \
             fragment, and not a loopback or private address",
        ));
    }
    let uris = c.redirect_uris.iter().chain(&c.post_logout_redirect_uris);
    if !uris.clone().flatten().all(|uri| acceptable_uri(uri)) {
        return Err(ClientError::Invalid(
            "redirect URIs must be absolute, without whitespace, fragment or userinfo, and not \
             use the javascript, data, vbscript, file or blob scheme",
        ));
    }
    let mut redirects = uris.flatten();
    if !redirects.all(|uri| crate::oauth::redirect_scheme_allowed(uri, allow_private)) {
        return Err(ClientError::Invalid(crate::oauth::HTTP_REDIRECT_RULE));
    }
    // Hydra reports an unset one as an empty string.
    let web_uris = [&c.backchannel_logout_uri, &c.client_uri, &c.logo_uri];
    let web_ok = web_uris
        .into_iter()
        .flatten()
        .filter(|uri| !uri.is_empty())
        .all(|uri| acceptable_web_uri(uri));
    if web_ok {
        Ok(())
    } else {
        Err(ClientError::Invalid(
            "client_uri, logo_uri and backchannel_logout_uri must be absolute http or https \
             URIs, without whitespace, fragment or userinfo",
        ))
    }
}

const CLIENT_CREDENTIALS: &str = "client_credentials";
pub(crate) const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const GRANT_TYPES: &[&str] = &[
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
    CLIENT_CREDENTIALS,
    JWT_BEARER,
];
/// Grants only a confidential client may hold.
const CONFIDENTIAL_GRANTS: &[&str] = &[CLIENT_CREDENTIALS, JWT_BEARER];
/// `id_token` because the PAM client registers it; authorize still requires `code`.
const RESPONSE_TYPES: &[&str] = &["code", "id_token"];

/// An empty or missing list keeps its default.
fn check_types(c: &OAuthClient, method: &str) -> Result<(), ClientError> {
    let within = |list: &Option<Vec<String>>, allowed: &[&str]| {
        list.iter().flatten().all(|v| allowed.contains(&v.as_str()))
    };
    if !within(&c.grant_types, GRANT_TYPES) {
        return Err(ClientError::Invalid(
            "grant_types must be within authorization_code, refresh_token, client_credentials, \
             urn:ietf:params:oauth:grant-type:device_code and \
             urn:ietf:params:oauth:grant-type:jwt-bearer",
        ));
    }
    let confidential_only = c
        .grant_types
        .iter()
        .flatten()
        .any(|g| CONFIDENTIAL_GRANTS.contains(&g.as_str()));
    if confidential_only && method == AUTH_NONE {
        return Err(ClientError::Invalid(
            "the client_credentials and jwt-bearer grants need a confidential client",
        ));
    }
    if !within(&c.response_types, RESPONSE_TYPES) {
        return Err(ClientError::Invalid(
            "response_types must be within code and id_token",
        ));
    }
    Ok(())
}

/// Unset, `null` or empty is RS256, as in Hydra.
fn check_signing_alg(c: &OAuthClient) -> Result<(), ClientError> {
    match c.extra.get(CLIENT_ALG_FIELD) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(alg)) if alg.is_empty() || Alg::from_name(alg).is_some() => Ok(()),
        Some(_) => Err(ClientError::Invalid(
            "id_token_signed_response_alg must be RS256 or ES256",
        )),
    }
}

fn check_keys(c: &OAuthClient, method: &str, allow_private: bool) -> Result<(), ClientError> {
    assertion::check_registration(&c.extra, method, allow_private).map_err(ClientError::Invalid)
}

/// `request_uris`: unset, `null`, or at most [`MAX_REQUEST_URIS`] distinct URIs under the
/// `jwks_uri` rule. `request_object_signing_alg`: RS256, ES256 or unset.
fn check_request_objects(c: &OAuthClient, allow_private: bool) -> Result<(), ClientError> {
    const SHAPE: &str = "request_uris must be a list of at most 20 distinct absolute https URIs of \
                         at most 512 bytes, without whitespace or fragment, and not on a loopback \
                         or private address";
    match c.extra.get(REQUEST_OBJECT_ALG_FIELD) {
        None | Some(Value::Null) => {}
        Some(Value::String(alg)) if alg.is_empty() || Alg::from_name(alg).is_some() => {}
        Some(_) => {
            return Err(ClientError::Invalid(
                "request_object_signing_alg must be RS256 or ES256",
            ));
        }
    }
    let uris = match c.extra.get(REQUEST_URIS_FIELD) {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Array(uris)) if uris.len() <= MAX_REQUEST_URIS => uris,
        Some(_) => return Err(ClientError::Invalid(SHAPE)),
    };
    let mut seen = std::collections::HashSet::new();
    let valid = uris.iter().all(|uri| {
        uri.as_str().is_some_and(|uri| {
            uri.len() <= MAX_REQUEST_URI_BYTES
                && assertion::is_fetchable_uri(uri, allow_private)
                && seen.insert(uri)
        })
    });
    if valid {
        Ok(())
    } else {
        Err(ClientError::Invalid(SHAPE))
    }
}

fn to_json<T: Serialize>(v: Option<&T>) -> Result<Option<String>> {
    v.map(serde_json::to_string)
        .transpose()
        .context("encode an OAuth client field")
}

fn from_json<T: DeserializeOwned>(v: Option<&str>) -> Result<Option<T>> {
    v.map(serde_json::from_str)
        .transpose()
        .context("decode an OAuth client field")
}

fn to_fields(c: OAuthClient, method: String, now: String) -> Result<Fields> {
    let mut extra = c.extra;
    extra.retain(|k, _| !NOT_EXTRA.contains(&k.as_str()));
    Ok(Fields {
        client_name: c.client_name,
        token_endpoint_auth_method: method,
        redirect_uris: to_json(c.redirect_uris.as_ref())?,
        post_logout_redirect_uris: to_json(c.post_logout_redirect_uris.as_ref())?,
        grant_types: to_json(c.grant_types.as_ref())?,
        response_types: to_json(c.response_types.as_ref())?,
        audience: to_json(c.audience.as_ref())?,
        scope: c.scope,
        skip_consent: c.skip_consent.map(i32::from),
        logo_uri: c.logo_uri,
        client_uri: c.client_uri,
        backchannel_logout_uri: c.backchannel_logout_uri,
        backchannel_logout_session_required: c.backchannel_logout_session_required.map(i32::from),
        frontchannel_logout_uri: c.frontchannel_logout_uri,
        frontchannel_logout_session_required: c.frontchannel_logout_session_required.map(i32::from),
        metadata: to_json(c.metadata.as_ref())?,
        extra: serde_json::to_string(&extra).context("encode OAuth client extra fields")?,
        updated_at: now,
    })
}

/// The client as Hydra returns it: no secret, `updated_at` among the extra fields.
fn from_row(row: Row) -> Result<OAuthClient> {
    let mut extra: Map<String, Value> =
        serde_json::from_str(&row.extra).context("decode OAuth client extra fields")?;
    extra.insert("updated_at".to_string(), Value::String(row.updated_at));
    Ok(OAuthClient {
        audience: from_json(row.audience.as_deref())?,
        backchannel_logout_session_required: row
            .backchannel_logout_session_required
            .map(|b| b != 0),
        backchannel_logout_uri: row.backchannel_logout_uri,
        client_id: Some(row.client_id),
        client_name: row.client_name,
        client_secret: None,
        client_uri: row.client_uri,
        created_at: Some(row.created_at),
        frontchannel_logout_session_required: row
            .frontchannel_logout_session_required
            .map(|b| b != 0),
        frontchannel_logout_uri: row.frontchannel_logout_uri,
        grant_types: from_json(row.grant_types.as_deref())?,
        logo_uri: row.logo_uri,
        metadata: from_json(row.metadata.as_deref())?,
        post_logout_redirect_uris: from_json(row.post_logout_redirect_uris.as_deref())?,
        redirect_uris: from_json(row.redirect_uris.as_deref())?,
        registration_access_token: None,
        response_types: from_json(row.response_types.as_deref())?,
        scope: row.scope,
        skip_consent: row.skip_consent.map(|b| b != 0),
        token_endpoint_auth_method: Some(row.token_endpoint_auth_method),
        extra,
    })
}

async fn fetch_row(db: &DbPool, id: &str) -> Result<Option<Row>> {
    let id = id.to_string();
    Ok(db_interact!(db, |c| {
        oauth_clients::table
            .find(id)
            .select(Row::as_select())
            .first(c)
            .optional()
    })?)
}

pub(crate) async fn get(db: &DbPool, id: &str) -> Result<Option<OAuthClient>> {
    fetch_row(db, id).await?.map(from_row).transpose()
}

/// The clients among `ids` that exist, by id.
pub(crate) async fn get_many(db: &DbPool, ids: &[String]) -> Result<HashMap<String, OAuthClient>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids = ids.to_vec();
    let rows = db_interact!(db, |c| {
        oauth_clients::table
            .filter(oauth_clients::client_id.eq_any(ids))
            .select(Row::as_select())
            .load::<Row>(c)
    })?;
    rows.into_iter()
        .map(|row| Ok((row.client_id.clone(), from_row(row)?)))
        .collect()
}

async fn get_written(db: &DbPool, id: &str, secret: Option<String>) -> Result<OAuthClient> {
    let mut client = get(db, id).await?.ok_or(ClientError::NotFound)?;
    client.client_secret = secret;
    Ok(client)
}

/// Whether clients of `method` authenticate with a secret; `none` and `private_key_jwt` hold none.
fn uses_secret(method: &str) -> bool {
    method == AUTH_BASIC || method == AUTH_POST
}

/// Every registration rule; `allow_private` is `[oauth.cimd].allow_private_targets`.
fn check(c: &OAuthClient, method: &str, allow_private: bool) -> Result<(), ClientError> {
    check_uris(c, method, allow_private)?;
    check_types(c, method)?;
    check_signing_alg(c)?;
    check_keys(c, method, allow_private)?;
    check_request_objects(c, allow_private)
}

/// Stores a new client. The id is generated unless given; a client with a secret method gets the
/// given secret, stored as Argon2id, or a generated one, stored as SHA-256. The secret is
/// returned in plaintext here only.
pub(crate) async fn create(
    db: &DbPool,
    permits: &Arc<Semaphore>,
    client: OAuthClient,
    allow_private: bool,
) -> Result<OAuthClient> {
    let method = auth_method(&client)?;
    check(&client, &method, allow_private)?;
    let client_id = client
        .client_id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let given = client.client_secret.clone().filter(|s| !s.is_empty());
    let (secret, secret_hash) = match given {
        _ if !uses_secret(&method) => (None, None),
        Some(s) => {
            let hash = hash_argon2(permits, &s).await?;
            (Some(s), Some(hash))
        }
        None => {
            let s = generate_secret();
            let hash = sha256_hash(&s);
            (Some(s), Some(hash))
        }
    };
    let now = now_rfc3339();
    let row = NewRow {
        client_id: client_id.clone(),
        secret_hash,
        created_at: now.clone(),
        fields: to_fields(client, method, now)?,
    };
    let inserted = db_interact!(db, |c| {
        diesel::insert_into(oauth_clients::table)
            .values(&row)
            .execute(c)
    });
    match inserted {
        Ok(_) => {}
        Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => {
            return Err(ClientError::Conflict.into());
        }
        Err(e) => return Err(e).context("insert OAuth client"),
    }
    get_written(db, &client_id, secret).await
}

/// Replaces every field of client `id` but its id and `created_at`. A given secret replaces the
/// stored one, as Argon2id; switching to `none` or `private_key_jwt` removes it; otherwise it
/// stays.
pub(crate) async fn update(
    db: &DbPool,
    permits: &Arc<Semaphore>,
    id: &str,
    client: OAuthClient,
    allow_private: bool,
) -> Result<OAuthClient> {
    let method = auth_method(&client)?;
    check(&client, &method, allow_private)?;
    let secret = uses_secret(&method)
        .then(|| client.client_secret.clone().filter(|s| !s.is_empty()))
        .flatten();
    // `None` leaves the stored hash alone.
    let new_hash = match &secret {
        Some(s) => Some(Some(hash_argon2(permits, s).await?)),
        None if !uses_secret(&method) => Some(None),
        None => None,
    };
    let fields = to_fields(client, method, now_rfc3339())?;
    let target = id.to_string();
    let changed = db_interact!(db, |c| {
        let row = oauth_clients::table.find(target);
        match new_hash {
            Some(hash) => diesel::update(row)
                .set((fields, oauth_clients::secret_hash.eq(hash)))
                .execute(c),
            None => diesel::update(row).set(fields).execute(c),
        }
    })
    .context("update OAuth client")?;
    if changed == 0 {
        return Err(ClientError::NotFound.into());
    }
    get_written(db, id, secret).await
}

pub(crate) async fn delete(db: &DbPool, id: &str) -> Result<()> {
    let target = id.to_string();
    let deleted = db_interact!(db, |c| {
        diesel::delete(oauth_clients::table.find(target)).execute(c)
    })
    .context("delete OAuth client")?;
    if deleted == 0 {
        return Err(ClientError::NotFound.into());
    }
    Ok(())
}

/// Replaces the secret with a generated one, stored as SHA-256 and returned in plaintext here
/// only. Like Hydra, this also stores one on a `none` or `private_key_jwt` client, which never
/// authenticates with it.
pub(crate) async fn rotate_secret(db: &DbPool, id: &str) -> Result<OAuthClient> {
    let secret = generate_secret();
    let hash = sha256_hash(&secret);
    let target = id.to_string();
    let changed = db_interact!(db, |c| {
        diesel::update(oauth_clients::table.find(target))
            .set((
                oauth_clients::secret_hash.eq(Some(hash)),
                oauth_clients::updated_at.eq(now_rfc3339()),
            ))
            .execute(c)
    })
    .context("rotate OAuth client secret")?;
    if changed == 0 {
        return Err(ClientError::NotFound.into());
    }
    get_written(db, id, Some(secret)).await
}

/// One page ordered by `client_id`, starting after `page_token` (the last `client_id` of the
/// previous page). `client_name` matches exactly. The next token is the last `client_id` when
/// more rows follow.
pub(crate) async fn list(
    db: &DbPool,
    page_size: i64,
    page_token: Option<&str>,
    client_name: Option<&str>,
) -> Result<(Vec<OAuthClient>, Option<String>)> {
    let limit = page_size.clamp(1, MAX_PAGE_SIZE);
    let after = page_token.map(str::to_string);
    let name = client_name.map(str::to_string);
    let mut rows = db_interact!(db, |c| {
        let mut q = oauth_clients::table
            .select(Row::as_select())
            .order(oauth_clients::client_id)
            .limit(limit + 1)
            .into_boxed();
        if let Some(after) = after {
            q = q.filter(oauth_clients::client_id.gt(after));
        }
        if let Some(name) = name {
            q = q.filter(oauth_clients::client_name.eq(name));
        }
        q.load::<Row>(c)
    })
    .context("list OAuth clients")?;
    let keep = usize::try_from(limit)?;
    let next = if rows.len() > keep {
        rows.truncate(keep);
        rows.last().map(|r| r.client_id.clone())
    } else {
        None
    };
    let clients = rows.into_iter().map(from_row).collect::<Result<_>>()?;
    Ok((clients, next))
}

/// The client the credentials authenticate, by exactly its registered method. A presented secret
/// is checked as [`secret_matches`] says; an unknown client or one without a secret costs one
/// digest compare.
pub(crate) async fn authenticate(
    db: &DbPool,
    permits: &Arc<Semaphore>,
    credentials: ClientCredentials<'_>,
) -> Result<OAuthClient, ClientAuthError> {
    let (client_id, method, secret) = match credentials {
        ClientCredentials::None { client_id } => (client_id, AUTH_NONE, None),
        ClientCredentials::Basic {
            client_id,
            client_secret,
        } => (client_id, AUTH_BASIC, Some(client_secret)),
        ClientCredentials::Post {
            client_id,
            client_secret,
        } => (client_id, AUTH_POST, Some(client_secret)),
    };
    let registered = fetch_row(db, client_id)
        .await
        .map_err(ClientAuthError::Failed)?
        .filter(|r| r.token_endpoint_auth_method == method);
    let matched = match secret {
        None => registered.is_some(),
        Some(secret) => {
            let stored = registered.as_ref().and_then(|r| r.secret_hash.as_deref());
            secret_matches(permits, secret, stored).await?
        }
    };
    match registered {
        Some(row) if matched => from_row(row).map_err(ClientAuthError::Failed),
        _ => Err(ClientAuthError::InvalidClient),
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    use super::*;
    use crate::db::test_pool;

    const FIXTURE: &str = include_str!("../ory/fixtures/hydra/client.json");

    async fn create(db: &DbPool, p: &Arc<Semaphore>, c: OAuthClient) -> Result<OAuthClient> {
        super::create(db, p, c, false).await
    }

    async fn update(
        db: &DbPool,
        p: &Arc<Semaphore>,
        id: &str,
        c: OAuthClient,
    ) -> Result<OAuthClient> {
        super::update(db, p, id, c, false).await
    }
    const FIXTURE_ID: &str = "forseti-fixture-client";

    fn permits() -> Arc<Semaphore> {
        Arc::new(Semaphore::new(2))
    }

    fn fixture() -> OAuthClient {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn client(id: &str, method: &str) -> OAuthClient {
        OAuthClient {
            client_id: Some(id.to_string()),
            client_name: Some(id.to_string()),
            redirect_uris: Some(vec!["https://app.example/cb".to_string()]),
            token_endpoint_auth_method: Some(method.to_string()),
            ..OAuthClient::default()
        }
    }

    fn client_error(e: &anyhow::Error) -> Option<&ClientError> {
        e.downcast_ref::<ClientError>()
    }

    fn is_not_found(e: &anyhow::Error) -> bool {
        matches!(client_error(e), Some(ClientError::NotFound))
    }

    async fn stored_hash(db: &DbPool, id: &str) -> Option<String> {
        fetch_row(db, id).await.unwrap().unwrap().secret_hash
    }

    /// `c` without what the store sets itself: the secret, `created_at` and `updated_at`.
    fn without_server_set(mut c: OAuthClient) -> OAuthClient {
        c.client_secret = None;
        c.created_at = None;
        c.extra.remove("updated_at");
        c
    }

    async fn basic(db: &DbPool, id: &str, secret: &str) -> Result<OAuthClient, ClientAuthError> {
        let credentials = ClientCredentials::Basic {
            client_id: id,
            client_secret: secret,
        };
        authenticate(db, &permits(), credentials).await
    }

    #[tokio::test]
    async fn hydra_fixture_round_trips_through_create_get_and_put() {
        let db = test_pool().await;
        let p = permits();
        let input = fixture();
        assert_eq!(input.extra["skip_logout_consent"], Value::Null);
        assert_eq!(
            input.extra["authorization_code_grant_access_token_lifespan"],
            Value::Null
        );

        // The fixture's backchannel_logout_uri is on 127.0.0.1.
        let created = super::create(&db, &p, input.clone(), true).await.unwrap();
        assert_eq!(created.client_secret.as_deref().map(str::len), Some(40));
        let fetched = get(&db, FIXTURE_ID).await.unwrap().unwrap();
        assert_eq!(fetched.client_secret, None);
        assert_ne!(fetched.created_at, input.created_at);
        assert_ne!(fetched.extra["updated_at"], input.extra["updated_at"]);

        let put = super::update(&db, &p, FIXTURE_ID, fetched.clone(), true)
            .await
            .unwrap();
        assert_eq!(put.client_secret, None);
        let after = get(&db, FIXTURE_ID).await.unwrap().unwrap();
        assert_eq!(after.created_at, fetched.created_at);

        let want = without_server_set(input);
        for got in [created.clone(), fetched, put, after.clone()] {
            assert_eq!(without_server_set(got), want);
        }
        let wire = serde_json::to_string(&after).unwrap();
        assert!(!wire.contains("$argon2"), "{wire}");
        assert!(!after.extra.contains_key("client_secret"));
        let secret = created.client_secret.as_deref().unwrap();
        assert!(basic(&db, FIXTURE_ID, secret).await.is_ok());
        assert!(basic(&db, FIXTURE_ID, "wrong").await.is_err());
    }

    #[tokio::test]
    async fn get_many_returns_the_existing_clients_by_id() {
        let db = test_pool().await;
        for id in ["a", "b"] {
            create(&db, &permits(), client(id, "none")).await.unwrap();
        }
        assert!(get_many(&db, &[]).await.unwrap().is_empty());
        let ids = ["a", "b", "missing"].map(String::from);
        let found = get_many(&db, &ids).await.unwrap();
        assert_eq!(found.len(), 2);
        for id in ["a", "b"] {
            assert_eq!(found[id], get(&db, id).await.unwrap().unwrap());
        }
    }

    #[tokio::test]
    async fn create_mints_a_secret_for_confidential_clients_only() {
        let db = test_pool().await;
        let p = permits();

        let public = create(&db, &p, client("pub", AUTH_NONE)).await.unwrap();
        assert_eq!(public.client_secret, None);
        assert_eq!(stored_hash(&db, "pub").await, None);

        let mut supplied = client("pub-with-secret", AUTH_NONE);
        supplied.client_secret = Some("ignored".to_string());
        let public = create(&db, &p, supplied).await.unwrap();
        assert_eq!(public.client_secret, None);
        assert_eq!(stored_hash(&db, "pub-with-secret").await, None);

        let conf = create(&db, &p, client("conf", AUTH_POST)).await.unwrap();
        let secret = conf.client_secret.clone().unwrap();
        assert_eq!(secret.len(), 40);
        assert!(stored_hash(&db, "conf").await.is_some());
        assert_eq!(get(&db, "conf").await.unwrap().unwrap().client_secret, None);
        let (listed, _) = list(&db, 10, None, None).await.unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|c| c.client_secret.is_none()));

        let mut given = client("given", AUTH_BASIC);
        given.client_secret = Some("operator-secret".to_string());
        let given = create(&db, &p, given).await.unwrap();
        assert_eq!(given.client_secret.as_deref(), Some("operator-secret"));
        assert!(basic(&db, "given", "operator-secret").await.is_ok());

        let err = create(&db, &p, client("conf", AUTH_NONE))
            .await
            .unwrap_err();
        assert!(matches!(client_error(&err), Some(ClientError::Conflict)));
    }

    #[tokio::test]
    async fn create_generates_a_uuid_and_defaults_the_method() {
        let db = test_pool().await;
        let created = create(&db, &permits(), OAuthClient::default())
            .await
            .unwrap();
        let id = created.client_id.unwrap();
        assert!(uuid::Uuid::parse_str(&id).is_ok(), "{id}");
        assert_eq!(
            created.token_endpoint_auth_method.as_deref(),
            Some(AUTH_BASIC)
        );
        assert!(created.client_secret.is_some());
    }

    #[tokio::test]
    async fn create_and_update_refuse_invalid_clients() {
        let db = test_pool().await;
        let p = permits();
        let mut bad = vec![client("x", "private_key_jwt")];
        for uri in ["/cb", "https://app.example/cb#frag", "not a uri"] {
            let mut c = client("x", AUTH_NONE);
            c.redirect_uris = Some(vec![uri.to_string()]);
            bad.push(c);
        }
        let mut c = client("x", AUTH_NONE);
        c.post_logout_redirect_uris = Some(vec!["https://app.example/bye#x".to_string()]);
        bad.push(c);
        create(&db, &p, client("x", AUTH_NONE)).await.unwrap();
        for c in bad {
            let err = create(&db, &p, c.clone()).await.unwrap_err();
            assert!(matches!(client_error(&err), Some(ClientError::Invalid(_))));
            let err = update(&db, &p, "x", c).await.unwrap_err();
            assert!(matches!(client_error(&err), Some(ClientError::Invalid(_))));
        }
        let mut native = client("native", AUTH_NONE);
        native.redirect_uris = Some(vec!["com.example.app:/oauth".to_string()]);
        create(&db, &p, native).await.unwrap();
    }

    #[tokio::test]
    async fn http_redirect_uris_need_a_loopback_host() {
        let db = test_pool().await;
        let p = permits();
        let mut web = client("web", AUTH_NONE);
        web.redirect_uris = strings(&["https://app.example/cb", "http://app.example/cb"]);
        let err = create(&db, &p, web.clone()).await.unwrap_err();
        assert!(
            matches!(client_error(&err), Some(ClientError::Invalid(m)) if m.contains("[::1]")),
            "{err:#}"
        );
        create(&db, &p, client("web", AUTH_NONE)).await.unwrap();
        let err = update(&db, &p, "web", web.clone()).await.unwrap_err();
        assert!(matches!(client_error(&err), Some(ClientError::Invalid(_))));
        delete(&db, "web").await.unwrap();
        assert!(!store_accepts(&db, web.clone()).await);
        assert!(store_accepts_with(&db, web, true).await);

        let mut loopback = client("loopback", AUTH_NONE);
        loopback.redirect_uris = strings(&[
            "http://localhost:8080/cb",
            "http://127.0.0.1:5555/cb",
            "http://[::1]:9999/cb",
        ]);
        assert!(store_accepts(&db, loopback).await);

        let mut logout = client("logout", AUTH_NONE);
        logout.post_logout_redirect_uris = strings(&["http://app.example/bye"]);
        assert!(!store_accepts(&db, logout.clone()).await);
        assert!(store_accepts_with(&db, logout, true).await);

        let mut logout = client("logout", AUTH_NONE);
        logout.post_logout_redirect_uris = strings(&[
            "http://127.0.0.1:5555/bye",
            "http://[::1]:9999/bye",
            "com.example.app:/bye",
        ]);
        assert!(store_accepts(&db, logout).await);
    }

    #[test]
    fn redirect_uri_table() {
        for uri in [
            "https://app.example.com/cb",
            "http://127.0.0.1:5555/callback",
            "https://grafana.lan/login/generic_oauth",
            "com.example.app:/oauth2redirect",
            "myapp:/cb",
            "HTTPS://app.example.com/cb",
        ] {
            assert!(acceptable_uri(uri), "{uri}");
        }
        for uri in [
            "/cb",
            "not a uri",
            "https://app.example/cb#frag",
            "https://app.example/cb#",
            "java\tscript:alert(1)",
            "https://app.example/cb\r\nSet-Cookie: x=1",
            "https://app.example/c\nb",
            " https://app.example/cb",
            "https://app.example/cb ",
            "https://app.example/\u{7f}cb",
            "https://app.example/\u{0}cb",
            "https://good@evil/",
            "https://user:pass@app.example/cb",
            "https://:pass@app.example/cb",
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,hi",
            "DATA:text/html,hi",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "blob:https://app.example/1234",
            "https://app.example/caf\u{e9}",
            "https://b\u{fc}cher.example/cb",
            "https:app.example/cb",
            "https:/app.example/cb",
            "http:\\\\app.example/cb",
            "HTTP:/app.example/cb",
        ] {
            assert!(!acceptable_uri(uri), "{uri:?}");
            let mut c = client("x", AUTH_NONE);
            c.redirect_uris = Some(vec![uri.to_string()]);
            assert!(matches!(
                check_uris(&c, AUTH_NONE, false),
                Err(ClientError::Invalid(_))
            ));
            let mut c = client("x", AUTH_NONE);
            c.post_logout_redirect_uris = Some(vec![uri.to_string()]);
            assert!(matches!(
                check_uris(&c, AUTH_NONE, false),
                Err(ClientError::Invalid(_))
            ));
        }
    }

    fn strings(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| (*s).to_string()).collect())
    }

    /// Whether create accepts `c`; an update of a stored client to `c` must agree.
    async fn store_accepts(db: &DbPool, c: OAuthClient) -> bool {
        store_accepts_with(db, c, false).await
    }

    async fn store_accepts_with(db: &DbPool, c: OAuthClient, allow_private: bool) -> bool {
        let p = permits();
        let id = c.client_id.clone().unwrap();
        let created = super::create(db, &p, c.clone(), allow_private).await;
        let updated = match &created {
            Ok(_) => super::update(db, &p, &id, c, allow_private).await,
            Err(_) => {
                create(db, &p, client(&id, AUTH_BASIC)).await.unwrap();
                super::update(db, &p, &id, c, allow_private).await
            }
        };
        delete(db, &id).await.unwrap();
        for r in [&created, &updated] {
            if let Err(e) = r {
                assert!(
                    matches!(client_error(e), Some(ClientError::Invalid(_))),
                    "{e:#}"
                );
            }
        }
        assert_eq!(created.is_ok(), updated.is_ok());
        created.is_ok()
    }

    #[tokio::test]
    async fn grant_and_response_type_allowlist() {
        let db = test_pool().await;
        let pam = crate::oauth::device::pam_client_model("forseti-linux-pam", Some("s3cret"));
        // The model `cimd::upsert_client` builds from a document.
        let cimd = OAuthClient {
            client_id: Some("https://cimd.example/client".to_string()),
            client_name: Some("CIMD app".to_string()),
            client_uri: Some("https://cimd.example/".to_string()),
            logo_uri: Some("https://cimd.example/logo.png".to_string()),
            token_endpoint_auth_method: Some(AUTH_NONE.to_string()),
            grant_types: strings(&["authorization_code", "refresh_token"]),
            response_types: strings(&["code"]),
            scope: Some("openid".to_string()),
            redirect_uris: strings(&["https://cimd.example/cb"]),
            skip_consent: Some(false),
            ..OAuthClient::default()
        };
        // The M2M preset in `admin/clients/presets.rs`.
        let m2m = OAuthClient {
            grant_types: strings(&["client_credentials"]),
            response_types: Some(vec![]),
            redirect_uris: Some(vec![]),
            ..client("m2m", AUTH_POST)
        };
        let typed = |grants: Option<Vec<String>>, responses: Option<Vec<String>>| OAuthClient {
            grant_types: grants,
            response_types: responses,
            ..client("typed", AUTH_BASIC)
        };
        let device = "urn:ietf:params:oauth:grant-type:device_code";
        let accepted = [
            ("pam", pam),
            ("cimd", cimd),
            ("fixture", fixture()),
            ("m2m", m2m),
            ("unset", typed(None, None)),
            ("empty", typed(Some(vec![]), Some(vec![]))),
            (
                "all",
                typed(
                    strings(&[
                        "authorization_code",
                        "refresh_token",
                        device,
                        "client_credentials",
                        JWT_BEARER,
                    ]),
                    strings(&["code", "id_token"]),
                ),
            ),
        ];
        for (name, c) in accepted {
            assert!(store_accepts_with(&db, c, true).await, "{name}");
        }
        let refused = [
            (
                "public client_credentials",
                OAuthClient {
                    grant_types: strings(&["authorization_code", "client_credentials"]),
                    ..client("typed", AUTH_NONE)
                },
            ),
            (
                "public jwt-bearer",
                OAuthClient {
                    grant_types: strings(&[JWT_BEARER]),
                    ..client("typed", AUTH_NONE)
                },
            ),
            (
                "implicit",
                typed(strings(&["authorization_code", "implicit"]), None),
            ),
            ("password", typed(strings(&["password"]), None)),
            (
                "joined",
                typed(strings(&["authorization_code,refresh_token"]), None),
            ),
            ("token", typed(None, strings(&["token"]))),
            ("hybrid", typed(None, strings(&["code id_token"]))),
            ("none", typed(None, strings(&["none"]))),
            ("case", typed(None, strings(&["Code"]))),
        ];
        for (name, c) in refused {
            assert!(!store_accepts(&db, c).await, "{name}");
        }

        // A confidential client holding client_credentials cannot switch to `none`.
        let p = permits();
        let held = OAuthClient {
            grant_types: strings(&["client_credentials"]),
            ..client("m2m-held", AUTH_BASIC)
        };
        create(&db, &p, held).await.unwrap();
        let mut edit = get(&db, "m2m-held").await.unwrap().unwrap();
        edit.token_endpoint_auth_method = Some(AUTH_NONE.to_string());
        let err = update(&db, &p, "m2m-held", edit).await.unwrap_err();
        assert!(matches!(client_error(&err), Some(ClientError::Invalid(_))));
    }

    #[tokio::test]
    async fn registration_needs_exactly_one_of_jwks_and_jwks_uri() {
        let db = test_pool().await;
        let p = permits();
        let keys = super::super::keys::load_or_bootstrap(
            &test_pool().await,
            &crate::seal::SealKey::new(&[7; 32]),
        )
        .await
        .unwrap();
        let public = keys.public_jwks();
        let set = json!({ "keys": public });
        let rsa = public.iter().find(|k| k["kty"] == "RSA").unwrap().clone();
        let ec = public.iter().find(|k| k["kty"] == "EC").unwrap().clone();
        let uri = "https://rp.example/jwks.json";
        let keyed = |method: &str, fields: Value| OAuthClient {
            extra: fields.as_object().unwrap().clone(),
            grant_types: strings(&["client_credentials"]),
            ..client("keyed", method)
        };
        let pkjwt = |fields: Value| keyed(AUTH_PRIVATE_KEY_JWT, fields);
        let with_key = |key: Value| pkjwt(json!({ "jwks": { "keys": [key] } }));
        let member = |name: &str, v: Value| {
            let mut k = rsa.clone();
            k[name] = v;
            k
        };
        let small_rsa = member("n", json!(URL_SAFE_NO_PAD.encode([0xff_u8; 128])));
        let enc = member("use", json!("enc"));
        let wrong_alg = member("alg", json!("ES256"));
        let private_rsa = member("d", json!("AQAB"));

        for (name, c) in [
            ("inline", pkjwt(json!({ "jwks": set }))),
            ("one EC key", with_key(ec.clone())),
            ("uri", pkjwt(json!({ "jwks_uri": uri }))),
            (
                "uri, Hydra's unset jwks",
                pkjwt(json!({ "jwks_uri": uri, "jwks": {} })),
            ),
            (
                "basic without keys",
                keyed(AUTH_BASIC, json!({ "jwks": {}, "jwks_uri": "" })),
            ),
            (
                "basic with a set",
                keyed(AUTH_BASIC, json!({ "jwks": set })),
            ),
        ] {
            assert!(store_accepts(&db, c).await, "{name}");
        }
        for (name, c) in [
            ("neither", pkjwt(json!({}))),
            ("unset values", pkjwt(json!({ "jwks": {}, "jwks_uri": "" }))),
            ("both", pkjwt(json!({ "jwks": set, "jwks_uri": uri }))),
            (
                "basic with both",
                keyed(AUTH_BASIC, json!({ "jwks": set, "jwks_uri": uri })),
            ),
            ("empty set", pkjwt(json!({ "jwks": { "keys": [] } }))),
            ("not a set", pkjwt(json!({ "jwks": [rsa.clone()] }))),
            ("RSA under 2048 bits", with_key(small_rsa)),
            ("encryption key", with_key(enc)),
            ("alg of another type", with_key(wrong_alg)),
            ("private RSA member", with_key(private_rsa)),
            (
                "symmetric key",
                with_key(json!({ "kty": "oct", "k": "c2VjcmV0" })),
            ),
            (
                "P-384",
                with_key(json!({ "kty": "EC", "crv": "P-384", "x": "AA", "y": "AA" })),
            ),
            (
                "OKP",
                with_key(json!({ "kty": "OKP", "crv": "Ed25519", "x": "AA" })),
            ),
            (
                "http uri",
                pkjwt(json!({ "jwks_uri": "http://rp.example/jwks.json" })),
            ),
            (
                "loopback uri",
                pkjwt(json!({ "jwks_uri": "https://127.0.0.1/jwks" })),
            ),
            (
                "uri fragment",
                pkjwt(json!({ "jwks_uri": "https://rp.example/jwks#k" })),
            ),
            (
                "uri userinfo",
                pkjwt(json!({ "jwks_uri": "https://u@rp.example/jwks" })),
            ),
            ("uri not a string", pkjwt(json!({ "jwks_uri": 7 }))),
            (
                "basic, private key",
                keyed(
                    AUTH_BASIC,
                    json!({ "jwks": { "keys": [member("p", json!("AQAB"))] } }),
                ),
            ),
        ] {
            assert!(!store_accepts(&db, c).await, "{name}");
        }
        let err = create(&db, &p, with_key(member("d", json!("AQAB"))))
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("private"), "{err:#}");
        assert!(get(&db, "keyed").await.unwrap().is_none());

        // Loopback http only through the private-target hatch.
        let local = pkjwt(json!({ "jwks_uri": "http://127.0.0.1:9999/jwks" }));
        assert!(create(&db, &p, local.clone()).await.is_err());
        super::create(&db, &p, local, true).await.unwrap();
        delete(&db, "keyed").await.unwrap();

        // No secret: none is minted or kept, and a rotated one is never accepted.
        let mut given = pkjwt(json!({ "jwks": set }));
        given.client_secret = Some("ignored".to_string());
        let created = create(&db, &p, given).await.unwrap();
        assert_eq!(created.client_secret, None);
        assert_eq!(stored_hash(&db, "keyed").await, None);
        let rotated = rotate_secret(&db, "keyed")
            .await
            .unwrap()
            .client_secret
            .unwrap();
        assert!(matches!(
            basic(&db, "keyed", &rotated).await,
            Err(ClientAuthError::InvalidClient)
        ));
        let mut conf = keyed(AUTH_BASIC, json!({}));
        conf.client_id = Some("switch".to_string());
        create(&db, &p, conf).await.unwrap();
        let mut edit = get(&db, "switch").await.unwrap().unwrap();
        edit.token_endpoint_auth_method = Some(AUTH_PRIVATE_KEY_JWT.to_string());
        edit.extra.insert("jwks".to_string(), set.clone());
        update(&db, &p, "switch", edit).await.unwrap();
        assert_eq!(stored_hash(&db, "switch").await, None);
        let stored = get(&db, "switch").await.unwrap().unwrap();
        assert_eq!(stored.extra["jwks"], set);
    }

    #[tokio::test]
    async fn request_uris_follow_the_jwks_uri_rule() {
        let db = test_pool().await;
        let with = |fields: Value| OAuthClient {
            extra: fields.as_object().unwrap().clone(),
            ..client("objects", AUTH_BASIC)
        };
        let long = format!("https://rp.example/{}", "r".repeat(500));
        let many: Vec<String> = (0..21)
            .map(|i| format!("https://rp.example/r{i}"))
            .collect();
        for (name, fields) in [
            ("unset", json!({})),
            ("null", json!({ "request_uris": null })),
            ("empty", json!({ "request_uris": [] })),
            (
                "two",
                json!({ "request_uris": ["https://rp.example/a", "https://rp.example/b"] }),
            ),
            (
                "signing alg",
                json!({ "request_object_signing_alg": "ES256" }),
            ),
            (
                "unset signing alg",
                json!({ "request_object_signing_alg": "" }),
            ),
        ] {
            assert!(store_accepts(&db, with(fields)).await, "{name}");
        }
        for (name, fields) in [
            (
                "not a list",
                json!({ "request_uris": "https://rp.example/a" }),
            ),
            ("not a string", json!({ "request_uris": [7] })),
            ("http", json!({ "request_uris": ["http://rp.example/a"] })),
            (
                "loopback",
                json!({ "request_uris": ["https://127.0.0.1/a"] }),
            ),
            ("private", json!({ "request_uris": ["https://10.0.0.1/a"] })),
            (
                "fragment",
                json!({ "request_uris": ["https://rp.example/a#h"] }),
            ),
            (
                "userinfo",
                json!({ "request_uris": ["https://u@rp.example/a"] }),
            ),
            (
                "duplicate",
                json!({ "request_uris": ["https://rp.example/a", "https://rp.example/a"] }),
            ),
            ("over 512 bytes", json!({ "request_uris": [long] })),
            ("over 20", json!({ "request_uris": many })),
            ("none alg", json!({ "request_object_signing_alg": "none" })),
            ("HS256", json!({ "request_object_signing_alg": "HS256" })),
        ] {
            assert!(!store_accepts(&db, with(fields)).await, "{name}");
        }
        let local = with(json!({ "request_uris": ["http://127.0.0.1:9999/r"] }));
        assert!(create(&db, &permits(), local.clone()).await.is_err());
        super::create(&db, &permits(), local, true).await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_kids_are_refused_at_registration() {
        let db = test_pool().await;
        let one = super::super::keys::load_or_bootstrap(
            &test_pool().await,
            &crate::seal::SealKey::new(&[7; 32]),
        )
        .await
        .unwrap();
        let two = super::super::keys::load_or_bootstrap(
            &test_pool().await,
            &crate::seal::SealKey::new(&[8; 32]),
        )
        .await
        .unwrap();
        let of = |keys: &super::super::keys::KeySet, kty: &str| {
            keys.public_jwks()
                .into_iter()
                .find(|k| k["kty"] == kty)
                .unwrap()
        };
        let renamed = |mut k: Value, kid: Option<&str>| {
            match kid {
                Some(kid) => k["kid"] = json!(kid),
                None => {
                    k.as_object_mut().unwrap().remove("kid");
                }
            }
            k
        };
        let registered = |keys: Vec<Value>| OAuthClient {
            extra: json!({ "jwks": { "keys": keys } })
                .as_object()
                .unwrap()
                .clone(),
            grant_types: strings(&["client_credentials"]),
            ..client("keyed", AUTH_PRIVATE_KEY_JWT)
        };
        let (rsa1, rsa2, ec1) = (of(&one, "RSA"), of(&two, "RSA"), of(&one, "EC"));
        for (name, keys) in [
            (
                "distinct kids",
                vec![rsa1.clone(), rsa2.clone(), ec1.clone()],
            ),
            (
                "one kid on two types",
                vec![
                    renamed(rsa1.clone(), Some("k")),
                    renamed(ec1.clone(), Some("k")),
                ],
            ),
            (
                "one kid-less key per type",
                vec![renamed(rsa1.clone(), None), renamed(ec1.clone(), None)],
            ),
        ] {
            assert!(store_accepts(&db, registered(keys)).await, "{name}");
        }
        for (name, keys) in [
            (
                "two RSA keys, one kid",
                vec![
                    renamed(rsa1.clone(), Some("k")),
                    renamed(rsa2.clone(), Some("k")),
                ],
            ),
            ("the same key twice", vec![rsa1.clone(), rsa1.clone()]),
            (
                "two kid-less RSA keys",
                vec![renamed(rsa1.clone(), None), renamed(rsa2.clone(), None)],
            ),
        ] {
            assert!(!store_accepts(&db, registered(keys)).await, "{name}");
        }
    }

    #[tokio::test]
    async fn http_backchannel_refused_for_public_clients() {
        let db = test_pool().await;
        let p = permits();
        for uri in [
            "http://rp.example/bcl",
            "http://127.0.0.1:9999/bcl",
            "HTTP://rp.example/bcl",
        ] {
            let mut c = client("pub", AUTH_NONE);
            c.backchannel_logout_uri = Some(uri.to_string());
            assert!(!store_accepts_with(&db, c, true).await, "{uri}");
        }
        let mut c = client("pub", AUTH_NONE);
        c.backchannel_logout_uri = Some("https://rp.example/bcl".to_string());
        assert!(store_accepts(&db, c).await);

        // A confidential client holding an http URI cannot switch to `none`.
        let mut conf = client("conf", AUTH_BASIC);
        conf.backchannel_logout_uri = Some("http://rp.example/bcl".to_string());
        super::create(&db, &p, conf, true).await.unwrap();
        let mut edit = get(&db, "conf").await.unwrap().unwrap();
        edit.token_endpoint_auth_method = Some(AUTH_NONE.to_string());
        let err = super::update(&db, &p, "conf", edit, true)
            .await
            .unwrap_err();
        assert!(matches!(client_error(&err), Some(ClientError::Invalid(_))));
    }

    #[tokio::test]
    async fn backchannel_uri_must_be_fetchable() {
        let db = test_pool().await;
        let private = [
            "http://rp.example/bcl",
            "http://127.0.0.1:9999/bcl",
            "https://127.0.0.1/bcl",
            "https://localhost/bcl",
            "https://10.0.0.1/bcl",
            "https://[::1]/bcl",
        ];
        for method in [AUTH_BASIC, AUTH_POST, ""] {
            for uri in private {
                let mut c = client("conf", method);
                c.backchannel_logout_uri = Some(uri.to_string());
                assert!(!store_accepts(&db, c.clone()).await, "{method} {uri}");
                assert!(store_accepts_with(&db, c, true).await, "{method} {uri}");
            }
            let mut c = client("conf", method);
            c.backchannel_logout_uri = Some("https://rp.example/bcl".to_string());
            assert!(store_accepts(&db, c).await, "{method}");
            let mut c = client("conf", method);
            c.backchannel_logout_uri = Some(String::new());
            assert!(store_accepts(&db, c).await, "{method} unset");
        }
    }

    #[tokio::test]
    async fn frontchannel_uri_on_a_redirect_origin() {
        let db = test_pool().await;
        let redirects = vec![
            "https://app.example/cb".to_string(),
            "http://127.0.0.1:9999/cb".to_string(),
            "http://localhost:8080/cb".to_string(),
        ];
        // The hatch lets the http redirect origin in; the frontchannel URI on it stays refused.
        let mut c = client("fcl", AUTH_BASIC);
        c.redirect_uris = strings(&["http://rp.example/cb"]);
        c.frontchannel_logout_uri = Some("http://rp.example/fcl".to_string());
        assert!(!store_accepts_with(&db, c, true).await);
        for method in [AUTH_NONE, AUTH_BASIC] {
            for uri in [
                "https://app.example/fcl",
                "https://app.example:443/fcl?tenant=a",
                "HTTPS://APP.example/fcl",
                "http://127.0.0.1:9999/fcl",
                "http://localhost:8080/fcl",
            ] {
                let mut c = client("fcl", method);
                c.redirect_uris = Some(redirects.clone());
                c.frontchannel_logout_uri = Some(uri.to_string());
                assert!(store_accepts(&db, c).await, "{method} {uri}");
            }
            for uri in [
                "http://rp.example/fcl",
                "https://other.example/fcl",
                "https://app.example:8443/fcl",
                "http://127.0.0.1:9998/fcl",
                "http://app.example/fcl",
                "https://app.example/fcl#frag",
                "https://user@app.example/fcl",
                "https://app.example/f cl",
                "https:app.example/fcl",
                "javascript:alert(1)",
                "/fcl",
            ] {
                let mut c = client("fcl", method);
                c.redirect_uris = Some(redirects.clone());
                c.frontchannel_logout_uri = Some(uri.to_string());
                assert!(!store_accepts(&db, c).await, "{method} {uri}");
            }
            for unset in [None, Some(String::new())] {
                let mut c = client("fcl", method);
                c.frontchannel_logout_uri = unset;
                c.frontchannel_logout_session_required = Some(false);
                assert!(store_accepts(&db, c).await, "{method}");
            }
        }
        let mut c = client("kept", AUTH_BASIC);
        c.frontchannel_logout_uri = Some("https://app.example/fcl".to_string());
        c.frontchannel_logout_session_required = Some(true);
        create(&db, &permits(), c).await.unwrap();
        let stored = get(&db, "kept").await.unwrap().unwrap();
        assert_eq!(
            stored.frontchannel_logout_uri.as_deref(),
            Some("https://app.example/fcl")
        );
        assert_eq!(stored.frontchannel_logout_session_required, Some(true));
    }

    #[tokio::test]
    async fn client_and_logout_uris_must_be_absolute_http() {
        let db = test_pool().await;
        type Field = fn(&mut OAuthClient) -> &mut Option<String>;
        let fields: [(&str, Field); 3] = [
            ("backchannel_logout_uri", |c| &mut c.backchannel_logout_uri),
            ("client_uri", |c| &mut c.client_uri),
            ("logo_uri", |c| &mut c.logo_uri),
        ];
        let good = [
            "",
            "https://app.example/logout",
            "http://127.0.0.1:9999/bcl",
            "HTTPS://app.example/",
        ];
        let bad = [
            "https://user@app.example/logout",
            "https://user:pass@app.example/logout",
            "https://app.example/logout#frag",
            "https://app.example/log\nout",
            "https://app.example/\u{0}",
            "https://app.example/log\tout",
            "/logout",
            "app.example/logout",
            "ftp://app.example/logout",
            "myapp:/logout",
            "javascript:alert(1)",
            "https:app.example/logout",
        ];
        for (name, field) in fields {
            for (uri, want) in good
                .iter()
                .map(|u| (u, true))
                .chain(bad.iter().map(|u| (u, false)))
            {
                let mut c = client("uris", AUTH_BASIC);
                *field(&mut c) = Some((*uri).to_string());
                assert_eq!(
                    store_accepts_with(&db, c, true).await,
                    want,
                    "{name} {uri:?}"
                );
            }
            let mut c = client("uris", AUTH_BASIC);
            *field(&mut c) = None;
            assert!(store_accepts(&db, c).await, "{name} unset");
        }
    }

    #[tokio::test]
    async fn rotate_replaces_the_secret() {
        let db = test_pool().await;
        let p = permits();
        let old = create(&db, &p, client("conf", AUTH_BASIC))
            .await
            .unwrap()
            .client_secret
            .unwrap();
        let rotated = rotate_secret(&db, "conf").await.unwrap();
        let new = rotated.client_secret.clone().unwrap();
        assert_ne!(new, old);
        assert_eq!(new.len(), 40);
        assert!(matches!(
            basic(&db, "conf", &old).await,
            Err(ClientAuthError::InvalidClient)
        ));
        assert!(basic(&db, "conf", &new).await.is_ok());
        assert_eq!(get(&db, "conf").await.unwrap().unwrap().client_secret, None);

        let err = rotate_secret(&db, "missing").await.unwrap_err();
        assert!(is_not_found(&err));
    }

    #[tokio::test]
    async fn rotate_on_a_public_client_returns_a_secret_it_never_accepts() {
        let db = test_pool().await;
        let p = permits();
        create(&db, &p, client("pub", AUTH_NONE)).await.unwrap();
        let rotated = rotate_secret(&db, "pub").await.unwrap();
        let secret = rotated.client_secret.unwrap();
        assert_eq!(
            rotated.token_endpoint_auth_method.as_deref(),
            Some(AUTH_NONE)
        );
        assert!(
            authenticate(&db, &p, ClientCredentials::None { client_id: "pub" })
                .await
                .is_ok()
        );
        assert!(matches!(
            basic(&db, "pub", &secret).await,
            Err(ClientAuthError::InvalidClient)
        ));
    }

    #[tokio::test]
    async fn update_keeps_replaces_or_clears_the_secret() {
        let db = test_pool().await;
        let p = permits();
        let first = create(&db, &p, client("conf", AUTH_BASIC))
            .await
            .unwrap()
            .client_secret
            .unwrap();

        let mut edit = get(&db, "conf").await.unwrap().unwrap();
        edit.client_name = Some("Renamed".to_string());
        edit.client_id = Some("ignored".to_string());
        let updated = update(&db, &p, "conf", edit.clone()).await.unwrap();
        assert_eq!(updated.client_name.as_deref(), Some("Renamed"));
        assert_eq!(updated.client_id.as_deref(), Some("conf"));
        assert_eq!(updated.client_secret, None);
        assert!(basic(&db, "conf", &first).await.is_ok());

        edit.client_secret = Some("replaced".to_string());
        let updated = update(&db, &p, "conf", edit.clone()).await.unwrap();
        assert_eq!(updated.client_secret.as_deref(), Some("replaced"));
        assert!(basic(&db, "conf", &first).await.is_err());
        assert!(basic(&db, "conf", "replaced").await.is_ok());

        edit.client_secret = None;
        edit.token_endpoint_auth_method = Some(AUTH_NONE.to_string());
        update(&db, &p, "conf", edit).await.unwrap();
        assert_eq!(stored_hash(&db, "conf").await, None);

        let err = update(&db, &p, "missing", client("missing", AUTH_NONE))
            .await
            .unwrap_err();
        assert!(is_not_found(&err));
        assert!(get(&db, "missing").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn list_pages_by_client_id() {
        let db = test_pool().await;
        let p = permits();
        let ids = ["c3", "c0", "c6", "c1", "c5", "c2", "c4"];
        for id in ids {
            create(&db, &p, client(id, AUTH_NONE)).await.unwrap();
        }
        for (id, name) in [("b9", "Other"), ("c35", "Other")] {
            let mut c = client(id, AUTH_NONE);
            c.client_name = Some(name.to_string());
            create(&db, &p, c).await.unwrap();
        }

        let walk = |name: Option<&'static str>, size: i64| {
            let db = db.clone();
            async move {
                let mut pages: Vec<Vec<String>> = Vec::new();
                let mut token: Option<String> = None;
                loop {
                    let (page, next) = list(&db, size, token.as_deref(), name).await.unwrap();
                    let page_ids: Vec<String> =
                        page.into_iter().map(|c| c.client_id.unwrap()).collect();
                    if let Some(next) = &next {
                        assert_eq!(page_ids.last(), Some(next));
                    }
                    pages.push(page_ids);
                    match next {
                        Some(next) => token = Some(next),
                        None => return pages,
                    }
                }
            }
        };

        assert_eq!(
            walk(None, 3).await,
            [
                vec!["b9", "c0", "c1"],
                vec!["c2", "c3", "c35"],
                vec!["c4", "c5", "c6"],
            ]
        );
        assert_eq!(
            walk(None, 4).await,
            [
                vec!["b9", "c0", "c1", "c2"],
                vec!["c3", "c35", "c4", "c5"],
                vec!["c6"],
            ]
        );
        assert_eq!(walk(Some("Other"), 1).await, [vec!["b9"], vec!["c35"]]);
        assert_eq!(walk(Some("Other"), 2).await, [vec!["b9", "c35"]]);
        assert_eq!(walk(Some("c2"), 3).await, [vec!["c2"]]);
        let (one, next) = list(&db, 0, None, None).await.unwrap();
        assert_eq!((one.len(), next.as_deref()), (1, Some("b9")));
        let (all, next) = list(&db, 10_000, None, None).await.unwrap();
        assert_eq!((all.len(), next), (9, None));
        let (rest, next) = list(&db, 8, Some("b9"), None).await.unwrap();
        assert_eq!((rest.len(), next), (8, None));
    }

    #[tokio::test]
    async fn authentication_matrix() {
        let db = test_pool().await;
        let p = permits();
        create(&db, &p, client("pub", AUTH_NONE)).await.unwrap();
        for (id, method) in [("basic", AUTH_BASIC), ("post", AUTH_POST)] {
            let mut c = client(id, method);
            c.client_secret = Some(format!("{id}-secret"));
            create(&db, &p, c).await.unwrap();
        }
        let none = |client_id| ClientCredentials::None { client_id };
        let basic = |client_id, client_secret| ClientCredentials::Basic {
            client_id,
            client_secret,
        };
        let post = |client_id, client_secret| ClientCredentials::Post {
            client_id,
            client_secret,
        };

        for (credentials, want) in [
            (none("pub"), "pub"),
            (basic("basic", "basic-secret"), "basic"),
            (post("post", "post-secret"), "post"),
        ] {
            let got = authenticate(&db, &p, credentials).await.unwrap();
            assert_eq!(got.client_id.as_deref(), Some(want));
            assert_eq!(got.client_secret, None);
        }

        for credentials in [
            none("basic"),
            none("post"),
            none("unknown"),
            basic("pub", "anything"),
            post("pub", "anything"),
            post("basic", "basic-secret"),
            basic("post", "post-secret"),
            basic("basic", "wrong"),
            post("post", "wrong"),
            basic("basic", ""),
            basic("unknown", "basic-secret"),
            post("unknown", "post-secret"),
        ] {
            let err = authenticate(&db, &p, credentials).await.unwrap_err();
            assert!(matches!(err, ClientAuthError::InvalidClient), "{err:?}");
            assert_eq!(err.to_string(), "invalid_client");
        }
    }

    fn closed() -> Arc<Semaphore> {
        let closed = Arc::new(Semaphore::new(1));
        closed.close();
        closed
    }

    async fn set_stored_hash(db: &DbPool, id: &str, hash: Option<String>) -> Result<()> {
        let id = id.to_string();
        db_interact!(db, |c| {
            diesel::update(oauth_clients::table.find(id))
                .set(oauth_clients::secret_hash.eq(hash))
                .execute(c)
        })?;
        Ok(())
    }

    fn is_sha256_form(stored: &str) -> bool {
        stored.strip_prefix("sha256$").is_some_and(|hex| {
            hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }

    fn is_argon2id(stored: &str) -> bool {
        stored.starts_with("$argon2id$v=19$m=19456,t=2,p=1$")
    }

    #[tokio::test]
    async fn generated_secret_is_stored_as_sha256_and_verifies() {
        let db = test_pool().await;
        let p = permits();
        let created = create(&db, &p, client("gen", AUTH_BASIC))
            .await
            .unwrap()
            .client_secret
            .unwrap();
        let stored = stored_hash(&db, "gen").await.unwrap();
        assert!(is_sha256_form(&stored), "{stored}");
        assert!(basic(&db, "gen", &created).await.is_ok());

        let rotated = rotate_secret(&db, "gen")
            .await
            .unwrap()
            .client_secret
            .unwrap();
        assert_eq!(rotated.len(), 40);
        let stored = stored_hash(&db, "gen").await.unwrap();
        assert!(is_sha256_form(&stored), "{stored}");

        let closed = closed();
        for (secret, ok) in [
            (rotated.as_str(), true),
            (&created, false),
            ("wrong", false),
        ] {
            let credentials = ClientCredentials::Basic {
                client_id: "gen",
                client_secret: secret,
            };
            let got = authenticate(&db, &closed, credentials).await;
            assert_eq!(got.is_ok(), ok, "{secret}: {got:?}");
            if !ok {
                assert!(matches!(got, Err(ClientAuthError::InvalidClient)));
            }
        }
    }

    #[tokio::test]
    async fn operator_secret_stays_argon2() {
        let db = test_pool().await;
        let p = permits();
        let mut given = client("op", AUTH_BASIC);
        given.client_secret = Some("operator-secret".to_string());
        create(&db, &p, given).await.unwrap();
        let stored = stored_hash(&db, "op").await.unwrap();
        assert!(is_argon2id(&stored), "{stored}");

        let mut edit = get(&db, "op").await.unwrap().unwrap();
        edit.client_secret = Some("replaced-secret".to_string());
        update(&db, &p, "op", edit).await.unwrap();
        let stored = stored_hash(&db, "op").await.unwrap();
        assert!(is_argon2id(&stored), "{stored}");
        assert!(basic(&db, "op", "replaced-secret").await.is_ok());
    }

    #[tokio::test]
    async fn pam_client_keeps_a_configured_secret_and_reveals_a_generated_one() {
        use crate::oauth::device::{EnsureOutcome, ensure_pam_client};
        let db = test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        let oauth = crate::backend::build_oauth(&cfg, &db, &crate::secrets::Secrets::single(&[]));

        cfg.posix.pam_client_id = "pam-configured".to_string();
        cfg.posix.pam_client_secret = Some("pam-secret".into());
        let outcome = ensure_pam_client(&oauth, &cfg.posix).await.unwrap();
        assert!(matches!(outcome, EnsureOutcome::Created { secret } if secret.is_empty()));
        let stored = stored_hash(&db, "pam-configured").await.unwrap();
        assert!(is_argon2id(&stored), "{stored}");
        assert!(basic(&db, "pam-configured", "pam-secret").await.is_ok());

        cfg.posix.pam_client_id = "pam-generated".to_string();
        cfg.posix.pam_client_secret = None;
        let EnsureOutcome::Created { secret } =
            ensure_pam_client(&oauth, &cfg.posix).await.unwrap()
        else {
            panic!("pam-generated already existed");
        };
        assert_eq!(secret.len(), 40);
        assert!(secret.chars().all(|ch| ch.is_ascii_alphanumeric()));
        let stored = stored_hash(&db, "pam-generated").await.unwrap();
        assert!(is_sha256_form(&stored), "{stored}");
        assert!(basic(&db, "pam-generated", &secret).await.is_ok());
        assert!(matches!(
            ensure_pam_client(&oauth, &cfg.posix).await.unwrap(),
            EnsureOutcome::AlreadyExists
        ));
    }

    #[tokio::test]
    async fn existing_argon2_hash_still_verifies() {
        let db = test_pool().await;
        let p = permits();
        create(&db, &p, client("legacy", AUTH_BASIC)).await.unwrap();
        let secret = generate_secret();
        set_stored_hash(&db, "legacy", Some(hash_secret(&secret).unwrap()))
            .await
            .unwrap();
        let before = argon2_pool::argon2_runs::count(&p);
        for (presented, ok) in [(secret.as_str(), true), ("wrong", false)] {
            let credentials = ClientCredentials::Basic {
                client_id: "legacy",
                client_secret: presented,
            };
            assert_eq!(authenticate(&db, &p, credentials).await.is_ok(), ok);
        }
        assert_eq!(argon2_pool::argon2_runs::count(&p) - before, 2);
    }

    #[tokio::test]
    async fn unknown_client_costs_no_argon2() {
        let db = test_pool().await;
        let p = permits();
        create(&db, &p, client("pub", AUTH_NONE)).await.unwrap();
        create(&db, &p, client("no-hash", AUTH_BASIC))
            .await
            .unwrap();
        set_stored_hash(&db, "no-hash", None).await.unwrap();
        let mut op = client("op", AUTH_BASIC);
        op.client_secret = Some("operator-secret".to_string());
        create(&db, &p, op).await.unwrap();

        let before = argon2_pool::argon2_runs::count(&p);
        for credentials in [
            ClientCredentials::Basic {
                client_id: "unknown",
                client_secret: "s",
            },
            ClientCredentials::Post {
                client_id: "unknown",
                client_secret: "s",
            },
            ClientCredentials::Post {
                client_id: "pub",
                client_secret: "s",
            },
            ClientCredentials::Basic {
                client_id: "no-hash",
                client_secret: "s",
            },
            ClientCredentials::Post {
                client_id: "op",
                client_secret: "operator-secret",
            },
        ] {
            let err = authenticate(&db, &p, credentials).await.unwrap_err();
            assert!(matches!(err, ClientAuthError::InvalidClient), "{err:?}");
        }
        assert_eq!(argon2_pool::argon2_runs::count(&p), before);
    }

    #[tokio::test]
    async fn oversized_secret_is_a_mismatch() {
        let db = test_pool().await;
        let p = permits();
        let generated = create(&db, &p, client("gen", AUTH_BASIC))
            .await
            .unwrap()
            .client_secret
            .unwrap();
        let mut op = client("op", AUTH_BASIC);
        op.client_secret = Some("operator-secret".to_string());
        create(&db, &p, op).await.unwrap();

        let closed = closed();
        let before = argon2_pool::argon2_runs::count(&p);
        for (id, secret) in [("gen", generated.as_str()), ("op", "operator-secret")] {
            let oversized = format!("{secret}{}", "x".repeat(MAX_SECRET_BYTES));
            for permits in [&p, &closed] {
                let credentials = ClientCredentials::Basic {
                    client_id: id,
                    client_secret: &oversized,
                };
                let err = authenticate(&db, permits, credentials).await.unwrap_err();
                assert!(
                    matches!(err, ClientAuthError::InvalidClient),
                    "{id}: {err:?}"
                );
            }
        }
        assert_eq!(argon2_pool::argon2_runs::count(&p), before);

        let edge = "x".repeat(MAX_SECRET_BYTES);
        set_stored_hash(&db, "op", Some(hash_secret(&edge).unwrap()))
            .await
            .unwrap();
        assert!(basic(&db, "op", &edge).await.is_ok());
    }

    #[tokio::test]
    async fn delete_removes_the_client() {
        let db = test_pool().await;
        create(&db, &permits(), client("gone", AUTH_NONE))
            .await
            .unwrap();
        delete(&db, "gone").await.unwrap();
        assert!(get(&db, "gone").await.unwrap().is_none());
        assert!(is_not_found(&delete(&db, "gone").await.unwrap_err()));
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn create_list_and_rotate_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let p = permits();
        let run = uuid::Uuid::new_v4().simple().to_string();
        let ids: Vec<String> = (0..5).map(|i| format!("{run}{i:02}")).collect();
        for id in ids.iter().rev() {
            let mut c = client(id, AUTH_NONE);
            c.client_name = Some(run.clone());
            c.metadata = Some(json!({"forseti": {"client_type": "web_app"}}));
            create(&db, &p, c).await.unwrap();
        }
        let mut seen = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let (page, next) = list(&db, 2, token.as_deref(), Some(&run)).await.unwrap();
            seen.extend(page.into_iter().map(|c| c.client_id.unwrap()));
            token = next;
            if token.is_none() {
                break;
            }
        }
        let conf_id = format!("{run}c");
        let mut conf = client(&conf_id, AUTH_BASIC);
        conf.client_name = Some(run.clone());
        let old = create(&db, &p, conf).await.unwrap().client_secret.unwrap();
        let new = rotate_secret(&db, &conf_id)
            .await
            .unwrap()
            .client_secret
            .unwrap();
        let old_ok = basic(&db, &conf_id, &old).await.is_ok();
        let new_ok = basic(&db, &conf_id, &new).await.is_ok();
        let fetched = get(&db, &ids[0]).await.unwrap().unwrap();

        for id in ids.iter().chain([&conf_id]) {
            delete(&db, id).await.unwrap();
        }
        assert_eq!(seen, ids);
        assert!(!old_ok);
        assert!(new_ok);
        assert_eq!(
            fetched.metadata,
            Some(json!({"forseti": {"client_type": "web_app"}}))
        );
    }
}
