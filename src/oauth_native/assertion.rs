//! RFC 7523 JWT assertions: `private_key_jwt` client authentication (RFC 7523 section 2.2, OIDC
//! Core section 9), the keys a client registers, signature and claim checks, and the single-use
//! `jti` store the JWT bearer grant shares.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use jsonwebtoken::{Algorithm, Validation};
use moka::future::Cache;
use serde_json::{Map, Value};

use super::NativeOAuth;
use super::clients::{self, AUTH_PRIVATE_KEY_JWT};
use super::keys::Alg;
use crate::backend::oauth::OAuthClient;
use crate::db::{DbPool, rfc3339};
use crate::db_interact;
use crate::oidc_rp::discovery::{self as rp, Jwk, Jwks};
use crate::oidc_rp::id_token::{decoding_key, select_key};
use crate::schema::oauth_assertion_jtis;

pub(crate) const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub(crate) const JWKS_FIELD: &str = "jwks";
pub(crate) const JWKS_URI_FIELD: &str = "jwks_uri";
/// Longer assertions are refused before they are parsed.
pub(super) const MAX_ASSERTION_BYTES: usize = 8 * 1024;
const MAX_JTI_BYTES: usize = 256;
/// Clock skew allowed on `exp`, `nbf` and `iat`.
pub(super) const SKEW_SECS: i64 = 60;
/// How far ahead a client assertion's `exp` may be, skew aside.
const MAX_LIFETIME_SECS: i64 = 300;
const MIN_RSA_BITS: usize = 2048;
/// A registered `jwks` may be as large as a fetched one.
const MAX_JWKS_BYTES: usize = 64 * 1024;
const KEY_TTL: Duration = Duration::from_secs(5 * 60);
const REFETCH_INTERVAL: Duration = Duration::from_secs(30);
/// Bound of the fetched key sets, weighed by the bytes of their members.
const KEY_CACHE_BYTES: u64 = 8 * 1024 * 1024;
const REFETCH_ENTRIES: u64 = 10_000;
/// Members of a private or symmetric JWK (RFC 7518 section 6).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Key sets fetched from `jwks_uri`s, and the fetch attempts of the last [`REFETCH_INTERVAL`],
/// both per client id and URI. Per process: a key a client removes stays usable here for up to
/// [`KEY_TTL`].
pub(crate) struct KeyCache {
    sets: Cache<(String, String), Arc<Jwks>>,
    refetched: Cache<(String, String), ()>,
}

impl KeyCache {
    pub(crate) fn new() -> Self {
        Self {
            sets: Cache::builder()
                .time_to_live(KEY_TTL)
                .weigher(|_, set: &Arc<Jwks>| weight(set))
                .max_capacity(KEY_CACHE_BYTES)
                .build(),
            refetched: Cache::builder()
                .time_to_live(REFETCH_INTERVAL)
                .max_capacity(REFETCH_ENTRIES)
                .build(),
        }
    }
}

fn weight(set: &Jwks) -> u32 {
    let bytes: usize = set
        .keys
        .iter()
        .map(|k| {
            let members = [&k.kid, &k.use_, &k.alg, &k.crv, &k.n, &k.e, &k.x, &k.y];
            64 + k.kty.len()
                + members
                    .iter()
                    .map(|m| m.as_ref().map_or(0, String::len))
                    .sum::<usize>()
        })
        .sum();
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

/// Why client assertion authentication did not produce a client.
#[derive(Debug)]
pub(super) enum AssertionError {
    /// Every refusal; the reason is logged, never sent.
    Refused(&'static str),
    /// The request's `client_id` names another client than the assertion.
    ClientIdMismatch,
    Failed(anyhow::Error),
}

/// Why a signature did not verify.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SignatureError {
    /// The header names a `kid` the set lacks.
    UnknownKid,
    Refused(&'static str),
}

/// The `private_key_jwt` client `assertion` authenticates (RFC 7523 section 2.2). `form_client_id`
/// is the request's `client_id`, which must name the same client. The `jti` is consumed last,
/// once the signature and the claims pass.
pub(super) async fn authenticate(
    oauth: &NativeOAuth,
    assertion_type: &str,
    assertion: &str,
    form_client_id: Option<&str>,
) -> Result<OAuthClient, AssertionError> {
    use AssertionError::{ClientIdMismatch, Failed, Refused};
    if assertion_type != ASSERTION_TYPE {
        return Err(Refused("unsupported client_assertion_type"));
    }
    if assertion.len() > MAX_ASSERTION_BYTES {
        return Err(Refused("assertion too large"));
    }
    let client_id = unverified_client_id(assertion)
        .ok_or(Refused("assertion iss and sub differ or are missing"))?;
    if form_client_id.is_some_and(|id| id != client_id) {
        return Err(ClientIdMismatch);
    }
    let header = jsonwebtoken::decode_header(assertion)
        .map_err(|_| Refused("malformed assertion header"))?;
    alg_of(header.alg).map_err(Refused)?;
    // RFC 9101 section 10.8: a request object signed with the same keys is not an assertion.
    if header.typ.as_deref().is_some_and(is_request_object_typ) {
        return Err(Refused("assertion typed as a request object"));
    }
    let client = clients::get(&oauth.db, &client_id)
        .await
        .map_err(Failed)?
        .filter(|c| c.token_endpoint_auth_method.as_deref() == Some(AUTH_PRIVATE_KEY_JWT))
        .ok_or(Refused("unknown client or not a private_key_jwt client"))?;
    let claims = verify_with_client_keys(oauth, &client_id, &client.extra, assertion)
        .await
        .map_err(Refused)?;
    if claims.get("response_type").is_some() {
        return Err(Refused("assertion carries response_type"));
    }
    let now = Utc::now().timestamp();
    let checked = validate(
        &claims,
        &client_id,
        &client_id,
        Audience::Sole(&oauth.issuer),
        MAX_LIFETIME_SECS,
        now,
    )
    .map_err(Refused)?;
    if !consume_jti(
        &oauth.db,
        JtiOf::Client(&client_id),
        &checked.jti,
        checked.expires_at,
    )
    .await
    .map_err(Failed)?
    {
        return Err(Refused("replayed jti"));
    }
    Ok(client)
}

/// The claims of an assertion before its signature is checked.
pub(super) fn unverified_claims(assertion: &str) -> Option<Value> {
    let payload = assertion.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// The client an assertion names before its signature is checked: `sub`, when `iss` equals it.
pub(super) fn unverified_client_id(assertion: &str) -> Option<String> {
    let claims = unverified_claims(assertion)?;
    let sub = claims.get("sub")?.as_str()?;
    (!sub.is_empty() && claims.get("iss")?.as_str()? == sub).then(|| sub.to_string())
}

fn alg_of(alg: Algorithm) -> Result<Alg, &'static str> {
    match alg {
        Algorithm::RS256 => Ok(Alg::Rs256),
        Algorithm::ES256 => Ok(Alg::Es256),
        _ => Err("assertion algorithm is not RS256 or ES256"),
    }
}

/// Where a client's keys are registered; `{}`, `null` and `""` count as unset, as Hydra reports
/// them.
enum Registered<'a> {
    Inline(&'a Value),
    Remote(&'a str),
}

fn registered(extra: &Map<String, Value>) -> (Option<Registered<'_>>, Option<Registered<'_>>) {
    let inline = extra
        .get(JWKS_FIELD)
        .filter(|v| !v.is_null() && v.as_object().is_none_or(|o| !o.is_empty()))
        .map(Registered::Inline);
    let remote = extra
        .get(JWKS_URI_FIELD)
        .filter(|v| !v.is_null() && v.as_str() != Some(""))
        .map(|v| Registered::Remote(v.as_str().unwrap_or_default()));
    (inline, remote)
}

/// The key set a client registered: its inline `jwks`, or its `jwks_uri` as cached for
/// [`KEY_TTL`] under the client id and URI. A cache miss fetches the URI and `refetch` fetches it
/// again; either is one attempt per client and URI per [`REFETCH_INTERVAL`], failed ones
/// included. A failed refetch leaves the cached set in place.
pub(crate) async fn client_keys(
    oauth: &NativeOAuth,
    client_id: &str,
    extra: &Map<String, Value>,
    refetch: bool,
) -> Result<Arc<Jwks>, &'static str> {
    let uri = match registered(extra) {
        (Some(Registered::Inline(set)), _) if !refetch => {
            return serde_json::from_value(set.clone())
                .map(Arc::new)
                .map_err(|_| "registered jwks is malformed");
        }
        (Some(Registered::Inline(_)), _) => return Err("unknown kid"),
        (None, Some(Registered::Remote(uri))) => uri,
        _ => return Err("the client registered no keys"),
    };
    let url = url::Url::parse(uri).map_err(|_| "registered jwks_uri is malformed")?;
    let cache = &oauth.assertion_keys;
    let key = (client_id.to_string(), uri.to_string());
    if !refetch && let Some(set) = cache.sets.get(&key).await {
        return Ok(set);
    }
    let allow_private = oauth.allow_private_targets;
    let fetched = async {
        let first = cache
            .refetched
            .entry(key.clone())
            .or_insert(())
            .await
            .is_fresh();
        if !first {
            return Err("jwks_uri was fetched within the last 30 seconds");
        }
        rp::fetch_jwks(&url, allow_private).await.map(Arc::new)
    };
    if refetch {
        let set = fetched.await?;
        cache.sets.insert(key, set.clone()).await;
        return Ok(set);
    }
    cache
        .sets
        .try_get_with(key.clone(), fetched)
        .await
        .map_err(|e| *e)
}

/// Whether a JWT `typ` header names a request object (RFC 9101 section 10.8), either form.
pub(super) fn is_request_object_typ(typ: &str) -> bool {
    ["oauth-authz-req+jwt", "application/oauth-authz-req+jwt"]
        .iter()
        .any(|t| t.eq_ignore_ascii_case(typ))
}

/// The claims of `token` once its signature verifies under the keys `client_id` registered; an
/// unknown `kid` refetches a `jwks_uri` once, within the refetch limit of [`client_keys`].
pub(crate) async fn verify_with_client_keys(
    oauth: &NativeOAuth,
    client_id: &str,
    extra: &Map<String, Value>,
    token: &str,
) -> Result<Value, &'static str> {
    let keys = client_keys(oauth, client_id, extra, false).await?;
    match verify_signature(token, &keys) {
        Ok(claims) => Ok(claims),
        Err(SignatureError::UnknownKid) => {
            let keys = client_keys(oauth, client_id, extra, true).await?;
            verify_signature(token, &keys).map_err(|e| match e {
                SignatureError::UnknownKid => "unknown kid",
                SignatureError::Refused(why) => why,
            })
        }
        Err(SignatureError::Refused(why)) => Err(why),
    }
}

/// The claims of `token` once its signature verifies under the key of `keys` its header selects:
/// RS256 or ES256, the key its `kid` names, or without a `kid` the one key of the algorithm's
/// type. No claim is checked.
pub(crate) fn verify_signature(token: &str, keys: &Jwks) -> Result<Value, SignatureError> {
    use SignatureError::{Refused, UnknownKid};
    let header = jsonwebtoken::decode_header(token).map_err(|_| Refused("malformed header"))?;
    let alg = alg_of(header.alg).map_err(Refused)?;
    if let Some(kid) = header.kid.as_deref()
        && !keys.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    {
        return Err(UnknownKid);
    }
    let jwk = select_key(keys, alg.jwt(), header.kid.as_deref()).map_err(Refused)?;
    if jwk.kty == "RSA" && rsa_bits(jwk) < MIN_RSA_BITS {
        return Err(Refused("RSA key under 2048 bits"));
    }
    let key = decoding_key(jwk).map_err(Refused)?;
    let mut validation = Validation::new(alg.jwt());
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    jsonwebtoken::decode::<Value>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|_| Refused("signature does not verify"))
}

/// What a validated assertion leaves to consume: its `jti`, recorded until `expires_at`, the
/// first whole second after the last instant [`validate`] accepts the assertion.
pub(crate) struct Checked {
    pub(crate) jti: String,
    pub(crate) expires_at: DateTime<Utc>,
}

/// The `aud` an assertion must carry (RFC 10070 section 4).
#[derive(Clone, Copy)]
pub(crate) enum Audience<'a> {
    /// This value alone, as a string or a one-element array: client authentication.
    Sole(&'a str),
    /// Any one entry among these: the authorization grant.
    AnyOf(&'a [&'a str]),
}

impl Audience<'_> {
    fn accepts(self, aud: Option<&Value>) -> bool {
        match (self, aud) {
            (Self::Sole(want), Some(Value::String(a))) => a == want,
            (Self::Sole(want), Some(Value::Array(list))) => {
                matches!(list.as_slice(), [Value::String(a)] if a == want)
            }
            (Self::AnyOf(all), Some(Value::String(a))) => all.contains(&a.as_str()),
            (Self::AnyOf(all), Some(Value::Array(list))) => list
                .iter()
                .filter_map(Value::as_str)
                .any(|a| all.contains(&a)),
            _ => false,
        }
    }
}

/// RFC 7523 section 3: `iss` and `sub` as given, an `aud` that `aud` accepts (exact string
/// match), an `exp` neither past nor more than `max_lifetime_secs` ahead, `nbf` and `iat` when
/// present not ahead, and a `jti`. Every time allows [`SKEW_SECS`]; `now` is unix seconds.
pub(crate) fn validate(
    claims: &Value,
    iss: &str,
    sub: &str,
    aud: Audience<'_>,
    max_lifetime_secs: i64,
    now: i64,
) -> Result<Checked, &'static str> {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    if text("iss") != Some(iss) || text("sub") != Some(sub) {
        return Err("iss or sub does not name the client");
    }
    if !aud.accepts(claims.get("aud")) {
        return Err(match aud {
            Audience::Sole(_) => "aud is not the issuer alone",
            Audience::AnyOf(_) => "aud names neither the issuer nor the token endpoint",
        });
    }
    let exp = claims
        .get("exp")
        .and_then(numeric)
        .ok_or("exp is missing")?;
    if exp > now + max_lifetime_secs + SKEW_SECS {
        return Err("exp is too far ahead");
    }
    if exp + SKEW_SECS < now {
        return Err("assertion expired");
    }
    for name in ["nbf", "iat"] {
        if let Some(v) = claims.get(name) {
            let at = numeric(v).ok_or("nbf or iat is not a number")?;
            if at > now + SKEW_SECS {
                return Err("nbf or iat is ahead");
            }
        }
    }
    let jti = text("jti")
        .filter(|j| !j.is_empty() && j.len() <= MAX_JTI_BYTES)
        .ok_or("jti is missing or too long")?;
    let expires_at =
        DateTime::from_timestamp(exp + SKEW_SECS + 1, 0).ok_or("exp is out of range")?;
    Ok(Checked {
        jti: jti.to_string(),
        expires_at,
    })
}

/// A NumericDate (RFC 7519 section 2), fractions dropped.
pub(super) fn numeric(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| {
        v.as_f64()
            .filter(|f| f.is_finite() && f.abs() < 1e15)
            .map(|f| f.floor() as i64)
    })
}

/// Who issued an assertion, which keys its `jti` namespace.
#[derive(Clone, Copy)]
pub(crate) enum JtiOf<'a> {
    /// A client assertion of this client id.
    Client(&'a str),
    /// A JWT bearer grant assertion of this trusted issuer.
    Issuer(&'a str),
}

impl JtiOf<'_> {
    /// The stored `issuer`; the prefixes keep a client id and an equal issuer string apart.
    fn key(self) -> String {
        match self {
            Self::Client(id) => format!("client:{id}"),
            Self::Issuer(iss) => format!("issuer:{iss}"),
        }
    }
}

/// Records `jti` of `issuer` as used until `expires_at`; `false` when it already was.
pub(crate) async fn consume_jti(
    db: &DbPool,
    issuer: JtiOf<'_>,
    jti: &str,
    expires_at: DateTime<Utc>,
) -> Result<bool> {
    let row = (
        oauth_assertion_jtis::issuer.eq(issuer.key()),
        oauth_assertion_jtis::jti.eq(jti.to_string()),
        oauth_assertion_jtis::expires_at.eq(rfc3339(expires_at)),
    );
    let inserted = db_interact!(db, |c| {
        diesel::insert_into(oauth_assertion_jtis::table)
            .values(row)
            .execute(c)
    });
    match inserted {
        Ok(_) => Ok(true),
        Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => Ok(false),
        Err(e) => Err(anyhow::Error::new(e).context("record an assertion jti")),
    }
}

/// The registration rules for `jwks` and `jwks_uri` in `extra`: at most one of them, exactly one
/// for a `private_key_jwt` client; an inline set holds public RS256 or ES256 signing keys only,
/// and a URI must be a target outbound fetches may reach.
pub(crate) fn check_registration(
    extra: &Map<String, Value>,
    method: &str,
    allow_private: bool,
) -> Result<(), &'static str> {
    let (inline, remote) = registered(extra);
    // RFC 7591 section 2: the two "MUST NOT both be present".
    if inline.is_some() && remote.is_some() {
        return Err("jwks and jwks_uri must not both be set");
    }
    if method == AUTH_PRIVATE_KEY_JWT && inline.is_none() && remote.is_none() {
        return Err("private_key_jwt needs one of jwks and jwks_uri");
    }
    if let Some(Registered::Inline(set)) = inline {
        check_set(set)?;
    }
    if remote.is_some() {
        check_uri(
            extra.get(JWKS_URI_FIELD).unwrap_or(&Value::Null),
            allow_private,
        )?;
    }
    Ok(())
}

fn check_set(set: &Value) -> Result<(), &'static str> {
    if set.to_string().len() > MAX_JWKS_BYTES {
        return Err("jwks is larger than 64 KiB");
    }
    let keys = set
        .get("keys")
        .and_then(Value::as_array)
        .filter(|k| !k.is_empty())
        .ok_or("jwks must be a JSON Web Key Set with at least one key")?;
    let mut seen = std::collections::HashSet::new();
    for key in keys {
        check_jwk(key)?;
        // `select_key` finds two candidates for such a pair and refuses every assertion.
        let pair = (key["kty"].as_str(), key.get("kid").and_then(Value::as_str));
        if !seen.insert(pair) {
            return Err("jwks holds two keys of one type with the same kid, or without a kid");
        }
    }
    Ok(())
}

/// One public signing key under the rules of [`check_set`], with a `kid`, which it returns.
pub(crate) fn check_single_key(jwk: &Value) -> Result<String, &'static str> {
    if jwk.to_string().len() > MAX_JWKS_BYTES {
        return Err("the key is larger than 64 KiB");
    }
    check_jwk(jwk)?;
    jwk.get("kid")
        .and_then(Value::as_str)
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .ok_or("the key has no kid")
}

fn check_jwk(jwk: &Value) -> Result<(), &'static str> {
    let obj = jwk.as_object().ok_or("jwks keys must be JSON objects")?;
    if obj.get("kty").and_then(Value::as_str) == Some("oct")
        || PRIVATE_MEMBERS.iter().any(|m| obj.contains_key(*m))
    {
        return Err(
            "jwks must hold public keys only: it holds a private or symmetric key, which was not \
             stored",
        );
    }
    let parsed: Jwk =
        serde_json::from_value(jwk.clone()).map_err(|_| "jwks holds a malformed key")?;
    if parsed.use_.as_deref().is_some_and(|u| u != "sig") {
        return Err("jwks keys must have use sig or no use");
    }
    let alg = match (parsed.kty.as_str(), parsed.crv.as_deref()) {
        ("RSA", _) => Alg::Rs256,
        ("EC", Some("P-256")) => Alg::Es256,
        _ => return Err("jwks keys must be RSA or EC P-256 keys"),
    };
    if parsed.alg.as_deref().is_some_and(|a| a != alg.name()) {
        return Err("a jwks key's alg must be RS256 for an RSA key and ES256 for an EC key");
    }
    let usable = match alg {
        Alg::Rs256 => rsa_bits(&parsed) >= MIN_RSA_BITS,
        Alg::Es256 => [&parsed.x, &parsed.y].iter().all(|c| {
            c.as_deref()
                .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
                .is_some_and(|c| c.len() == 32)
        }),
    };
    if !usable || decoding_key(&parsed).is_err() {
        return Err("jwks keys must be RSA keys of at least 2048 bits or complete EC P-256 keys");
    }
    Ok(())
}

fn check_uri(raw: &Value, allow_private: bool) -> Result<(), &'static str> {
    const SHAPE: &str = "jwks_uri must be an absolute https URI without whitespace or fragment, \
                         and not a loopback or private address";
    raw.as_str()
        .filter(|raw| is_fetchable_uri(raw, allow_private))
        .map(|_| ())
        .ok_or(SHAPE)
}

/// An absolute ASCII URI without whitespace or fragment that outbound fetches may reach.
pub(super) fn is_fetchable_uri(raw: &str, allow_private: bool) -> bool {
    raw.is_ascii()
        && !clients::has_whitespace_or_control(raw)
        && url::Url::parse(raw).is_ok_and(|url| {
            url.fragment().is_none() && crate::outbound::check_target(&url, allow_private).is_ok()
        })
}

/// Bits of an RSA key's modulus, leading zero bits aside; 0 without a readable `n`.
fn rsa_bits(jwk: &Jwk) -> usize {
    let Some(n) = jwk
        .n
        .as_deref()
        .and_then(|n| URL_SAFE_NO_PAD.decode(n).ok())
    else {
        return 0;
    };
    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
    n.first()
        .map_or(0, |top| n.len() * 8 - top.leading_zeros() as usize)
}

#[cfg(test)]
mod tests;
