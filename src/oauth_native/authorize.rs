//! Authorization request validation (RFC 6749 section 4.1.1, OIDC Core 3.1.2.1, RFC 7636,
//! RFC 8707), request objects (OIDC Core section 6) and the login-skip decision. Only [`expand`]
//! does I/O; the client and the login session are inputs.

use std::collections::HashSet;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde_json::Value;

use super::clients::{
    AUTH_NONE, REQUEST_OBJECT_ALG_FIELD, REQUEST_URIS_FIELD, has_whitespace_or_control,
};
use super::{NativeOAuth, assertion, claims};
use crate::backend::oauth::{OAuthClient, OidcContext};
use crate::oauth::claims_request::ClaimsRequest;

pub(crate) const AUTHORIZE_PATH: &str = "/oauth2/authorize";

/// RFC 8707 defines `resource` as repeatable; Hydra's `audience` is sent both ways.
const REPEATABLE: [&str; 2] = ["audience", "resource"];

const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// Length of a base64url SHA-256 digest without padding.
const S256_CHALLENGE_LEN: usize = 43;

/// `request_uri` fetch attempts per minute and instance, failed ones included: per client id and
/// client address (an IPv6 /64), and per client id as a ceiling.
pub(super) const REQUEST_URI_FETCHES_PER_IP: usize = 10;
const REQUEST_URI_FETCHES_PER_CLIENT: usize = 600;

pub(crate) struct RequestUriLimit {
    pub(super) per_client_ip: crate::rate_limit::KeyedQuota,
    pub(super) per_client: crate::rate_limit::KeyedQuota,
}

impl RequestUriLimit {
    pub(super) fn new() -> Self {
        let quota = |limit| {
            crate::rate_limit::KeyedQuota::bounded(
                Duration::from_secs(60),
                limit,
                crate::rate_limit::MAX_KEYS,
            )
        };
        Self {
            per_client_ip: quota(REQUEST_URI_FETCHES_PER_IP),
            per_client: quota(REQUEST_URI_FETCHES_PER_CLIENT),
        }
    }

    /// Without a client address nothing is fetched, as the governor layers refuse a request
    /// whose key cannot be extracted.
    fn admit(&self, client_id: &str, ip: Option<std::net::IpAddr>) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        let key = format!("{}|{client_id}", crate::client_ip::limiter_key(ip));
        self.per_client_ip.admit(&key) && self.per_client.admit(client_id)
    }
}

/// Longer request objects are refused before they are parsed.
const MAX_REQUEST_OBJECT_BYTES: usize = 8 * 1024;
/// Read cap on a `request_uri` body; the object in it is held to [`MAX_REQUEST_OBJECT_BYTES`].
const MAX_REQUEST_URI_BODY_BYTES: usize = 16 * 1024;
const REQUEST_URI_TIMEOUT: Duration = Duration::from_secs(5);
/// Accepted `typ` headers of a request object, compared ignoring case (RFC 9101 section 10.8).
const OBJECT_TYPES: [&str; 3] = [
    "JWT",
    "oauth-authz-req+jwt",
    "application/oauth-authz-req+jwt",
];
/// Single-valued parameters a request object may set, as strings. `max_age`, `claims` and the
/// [`REPEATABLE`] ones are converted apart; `client_id` and `response_type` are only compared.
const OBJECT_STRING_PARAMS: [&str; 15] = [
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "prompt",
    "login_hint",
    "id_token_hint",
    "acr_values",
    "ui_locales",
    "display",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "idp_hint",
    "organization_id",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ResponseMode {
    #[default]
    Query,
    FormPost,
}

/// Where and how an authorization response goes back to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delivery {
    /// The request's `redirect_uri`, already matched against the registration.
    pub(crate) redirect_uri: String,
    pub(crate) mode: ResponseMode,
    pub(crate) state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorCode {
    InvalidRequest,
    UnsupportedResponseType,
    InvalidScope,
    InvalidRequestObject,
    InvalidRequestUri,
    InvalidTarget,
    LoginRequired,
    UnauthorizedClient,
}

impl ErrorCode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::InvalidRequestUri => "invalid_request_uri",
            Self::InvalidTarget => "invalid_target",
            Self::LoginRequired => "login_required",
            Self::UnauthorizedClient => "unauthorized_client",
        }
    }
}

/// Failures that leave no trustworthy `redirect_uri`; shown on Forseti's `/error` page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PageError {
    /// `client_id` missing or not registered.
    UnknownClient,
    MissingRedirectUri,
    /// Not an absolute URI, or carries a fragment or userinfo.
    InvalidRedirectUri,
    UnregisteredRedirectUri,
    /// `client_id` or `redirect_uri` sent more than once.
    DuplicateParameter(&'static str),
}

impl PageError {
    /// The `error` and `error_description` of the page; never echoes request input.
    pub(crate) fn describe(self) -> (&'static str, String) {
        let (error, description) = match self {
            Self::UnknownClient => (
                "invalid_client",
                "The client_id is missing or not registered.",
            ),
            Self::MissingRedirectUri => ("invalid_request", "The redirect_uri is missing."),
            Self::InvalidRedirectUri => (
                "invalid_request",
                "The redirect_uri is not an absolute URI without fragment and userinfo.",
            ),
            Self::UnregisteredRedirectUri => (
                "invalid_request",
                "The redirect_uri is not registered for the client.",
            ),
            Self::DuplicateParameter(name) => {
                return (
                    "invalid_request",
                    format!("The {name} parameter was sent more than once."),
                );
            }
        };
        (error, description.to_string())
    }
}

/// A failure answered at the client's `redirect_uri` (RFC 6749 section 4.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RedirectError {
    pub(crate) delivery: Delivery,
    pub(crate) error: ErrorCode,
    /// Fixed ASCII text; never echoes request input.
    pub(crate) description: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AuthorizeError {
    Page(PageError),
    Redirect(RedirectError),
}

/// The `prompt` set (OIDC Core 3.1.2.1, Initiating User Registration 4.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Prompt {
    pub(crate) none: bool,
    pub(crate) login: bool,
    pub(crate) consent: bool,
    pub(crate) create: bool,
}

/// A validated authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorizeRequest {
    pub(crate) client_id: String,
    pub(crate) delivery: Delivery,
    /// False when the request omitted `redirect_uri` and the only registered one stands in.
    pub(crate) redirect_uri_sent: bool,
    /// Deduplicated, in request order.
    pub(crate) scope: Vec<String>,
    /// An `S256` challenge.
    pub(crate) code_challenge: Option<String>,
    pub(crate) prompt: Prompt,
    pub(crate) max_age: Option<u64>,
    pub(crate) nonce: Option<String>,
    pub(crate) acr_values: Vec<String>,
    pub(crate) login_hint: Option<String>,
    pub(crate) ui_locales: Vec<String>,
    pub(crate) display: Option<String>,
    pub(crate) id_token_hint: Option<String>,
    pub(crate) idp_hint: Option<String>,
    /// Each on the client's `audience`.
    pub(crate) audience: Vec<String>,
    /// Absolute URIs as sent; granting them is the consent handler's call.
    pub(crate) resource: Vec<String>,
    /// Within the client's registered scope.
    pub(crate) claims: ClaimsRequest,
}

impl AuthorizeRequest {
    pub(crate) fn oidc_context(&self) -> OidcContext {
        let non_empty = |v: &Vec<String>| (!v.is_empty()).then(|| v.clone());
        let p = &self.prompt;
        let prompt = [(p.none, "none"), (p.login, "login"), (p.consent, "consent")]
            .into_iter()
            .filter(|(set, _)| *set)
            .map(|(_, name)| name.to_string())
            .collect();
        OidcContext {
            acr_values: non_empty(&self.claims.acr_values(&self.acr_values)),
            login_hint: self.login_hint.clone(),
            ui_locales: non_empty(&self.ui_locales),
            prompt,
            max_age: self.max_age.and_then(|n| i64::try_from(n).ok()),
            id_token_hint: self.id_token_hint.clone(),
            claims: self.claims.clone(),
        }
    }
}

/// The decoded parameters of an authorization request.
#[derive(Debug, Clone, Default)]
pub(crate) struct AuthorizeQuery {
    pairs: Vec<(String, String)>,
}

impl AuthorizeQuery {
    /// Parses one raw `application/x-www-form-urlencoded` string: the query of a GET, or the body
    /// alone of a POST, never a merge of both. Empty values count as omitted (RFC 6749 section
    /// 3.1) but still count towards duplicates.
    pub(crate) fn parse(raw: &str) -> Self {
        let pairs = url::form_urlencoded::parse(raw.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        Self { pairs }
    }

    /// The `client_id` to look up, when sent exactly once.
    pub(crate) fn client_id(&self) -> Option<&str> {
        (self.count("client_id") == 1)
            .then(|| self.get("client_id"))
            .flatten()
    }

    /// Every decoded pair, in request order.
    pub(crate) fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Whether a parameter that may appear once appears more than once.
    pub(crate) fn has_duplicate(&self) -> bool {
        self.first_duplicate().is_some()
    }

    /// The pairs as `application/x-www-form-urlencoded`.
    pub(crate) fn encode(&self) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(&self.pairs)
            .finish()
    }

    fn count(&self, name: &str) -> usize {
        self.pairs.iter().filter(|(k, _)| k == name).count()
    }

    fn get<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.all(name).next()
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.pairs
            .iter()
            .filter(move |(k, v)| k == name && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    fn first_duplicate(&self) -> Option<&str> {
        let mut seen = HashSet::new();
        self.pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| !REPEATABLE.contains(k))
            .find(|k| !seen.insert(*k))
    }
}

/// Validates `query` for `client`, the registration found under [`AuthorizeQuery::client_id`].
pub(crate) fn validate(
    query: &AuthorizeQuery,
    client: Option<&OAuthClient>,
) -> Result<AuthorizeRequest, AuthorizeError> {
    use ErrorCode::{
        InvalidRequest, InvalidScope, InvalidTarget, UnauthorizedClient, UnsupportedResponseType,
    };

    let client = named_client(query, client)?;
    let client_id = query.client_id();
    let (delivery, redirect_uri_sent) = delivery(query, client)?;
    let fail = |delivery: &Delivery, error, description| {
        Err(AuthorizeError::Redirect(RedirectError {
            delivery: delivery.clone(),
            error,
            description,
        }))
    };

    if query.has_duplicate() {
        return fail(&delivery, InvalidRequest, "a parameter is repeated");
    }
    match query.get("response_type") {
        None => return fail(&delivery, InvalidRequest, "response_type is missing"),
        Some("code") => {}
        Some(_) => {
            return fail(
                &delivery,
                UnsupportedResponseType,
                "only response_type=code is supported",
            );
        }
    }
    if !code_flow_client(client) {
        return fail(
            &delivery,
            UnauthorizedClient,
            "the client is not registered for the authorization code flow",
        );
    }

    let scope = space_list(query.get("scope"));
    let allowed = space_list(client.scope.as_deref());
    if !scope.iter().all(|s| allowed.contains(s)) {
        return fail(
            &delivery,
            InvalidScope,
            "a requested scope is not allowed for this client",
        );
    }
    let claims = match query.get("claims") {
        None => ClaimsRequest::default(),
        Some(raw) => match claims::parse(raw) {
            Some(claims) => claims.restricted_to(&allowed),
            None => return fail(&delivery, InvalidRequest, "claims must be a JSON object"),
        },
    };

    let public = client.token_endpoint_auth_method.as_deref() == Some(AUTH_NONE);
    let code_challenge = match (
        query.get("code_challenge"),
        query.get("code_challenge_method"),
    ) {
        (None, None) if public => {
            return fail(
                &delivery,
                InvalidRequest,
                "PKCE is required for public clients",
            );
        }
        (None, None) => None,
        (None, Some(_)) => return fail(&delivery, InvalidRequest, "code_challenge is missing"),
        (Some(_), m) if m != Some("S256") => {
            return fail(
                &delivery,
                InvalidRequest,
                "code_challenge_method must be S256",
            );
        }
        (Some(c), _) if !is_s256_challenge(c) => {
            return fail(&delivery, InvalidRequest, "code_challenge is malformed");
        }
        (Some(c), _) => Some(c.to_string()),
    };

    let Some(prompt) = parse_prompt(query.get("prompt")) else {
        return fail(&delivery, InvalidRequest, "unsupported prompt value");
    };
    if prompt.none && (prompt.login || prompt.consent || prompt.create) {
        return fail(
            &delivery,
            InvalidRequest,
            "prompt=none can't be combined with other values",
        );
    }
    let max_age = match query.get("max_age") {
        None => None,
        Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
            Some(v.parse::<u64>().unwrap_or(u64::MAX))
        }
        Some(_) => {
            return fail(
                &delivery,
                InvalidRequest,
                "max_age must be a non-negative integer",
            );
        }
    };

    let registered_audience = client.audience.as_deref().unwrap_or_default();
    let mut audience: Vec<String> = Vec::new();
    for value in query.all("audience").flat_map(|v| v.split(' ')) {
        if value.is_empty() || audience.iter().any(|a| a == value) {
            continue;
        }
        if !registered_audience.iter().any(|a| a == value) {
            return fail(
                &delivery,
                InvalidRequest,
                "a requested audience is not allowed for this client",
            );
        }
        audience.push(value.to_string());
    }

    let mut resource: Vec<String> = Vec::new();
    for value in query.all("resource") {
        if value.contains('#')
            || has_whitespace_or_control(value)
            || url::Url::parse(value).is_err()
        {
            return fail(
                &delivery,
                InvalidTarget,
                "resource must be an absolute URI without a fragment",
            );
        }
        if !resource.iter().any(|r| r == value) {
            resource.push(value.to_string());
        }
    }

    let owned = |name| query.get(name).map(str::to_string);
    Ok(AuthorizeRequest {
        client_id: client_id.unwrap_or_default().to_string(),
        delivery,
        redirect_uri_sent,
        scope,
        code_challenge,
        prompt,
        max_age,
        nonce: owned("nonce"),
        acr_values: space_list(query.get("acr_values")),
        login_hint: owned("login_hint"),
        ui_locales: space_list(query.get("ui_locales")),
        display: owned("display"),
        id_token_hint: owned("id_token_hint"),
        idp_hint: owned("idp_hint"),
        audience,
        resource,
        claims,
    })
}

/// The registration `query` names, when `client` is it.
fn named_client<'a>(
    query: &AuthorizeQuery,
    client: Option<&'a OAuthClient>,
) -> Result<&'a OAuthClient, AuthorizeError> {
    if query.count("client_id") > 1 {
        return Err(AuthorizeError::Page(PageError::DuplicateParameter(
            "client_id",
        )));
    }
    let client_id = query.client_id();
    client
        .filter(|c| client_id.is_some() && c.client_id.as_deref() == client_id)
        .ok_or(AuthorizeError::Page(PageError::UnknownClient))
}

/// Where the response to `query` goes, and whether it sent `redirect_uri`.
fn delivery(
    query: &AuthorizeQuery,
    client: &OAuthClient,
) -> Result<(Delivery, bool), AuthorizeError> {
    let (redirect_uri, redirect_uri_sent) =
        checked_redirect_uri(query, client).map_err(AuthorizeError::Page)?;
    let state = (query.count("state") == 1)
        .then(|| query.get("state").map(str::to_string))
        .flatten();
    let mut delivery = Delivery {
        redirect_uri,
        mode: ResponseMode::Query,
        state,
    };
    let fail = |delivery: Delivery, description| {
        Err(AuthorizeError::Redirect(RedirectError {
            delivery,
            error: ErrorCode::InvalidRequest,
            description,
        }))
    };
    if query.count("response_mode") > 1 {
        return fail(delivery, "response_mode is repeated");
    }
    delivery.mode = match query.get("response_mode") {
        None | Some("query") => ResponseMode::Query,
        Some("form_post")
            if url::Url::parse(&delivery.redirect_uri)
                .is_ok_and(|u| matches!(u.scheme(), "http" | "https")) =>
        {
            ResponseMode::FormPost
        }
        Some("form_post") => {
            return fail(
                delivery,
                "response_mode=form_post needs an http or https redirect_uri",
            );
        }
        Some(_) => return fail(delivery, "unsupported response_mode"),
    };
    Ok((delivery, redirect_uri_sent))
}

/// Resolves a request object (OIDC Core section 6): `None` when the request carries neither
/// `request` nor `request_uri`, else the query with the verified object's parameters in place of
/// its own and without `request` and `request_uri`. Refusals go where the query alone says.
pub(crate) async fn expand(
    oauth: &NativeOAuth,
    query: &AuthorizeQuery,
    client: Option<&OAuthClient>,
    ip: Option<std::net::IpAddr>,
) -> Result<Option<AuthorizeQuery>, AuthorizeError> {
    use ErrorCode::{InvalidRequest, InvalidRequestObject, InvalidRequestUri};
    let (by_value, by_reference) = (query.get("request"), query.get("request_uri"));
    // `validate` refuses a repeated parameter.
    if (by_value.is_none() && by_reference.is_none()) || query.has_duplicate() {
        return Ok(None);
    }
    let client = named_client(query, client)?;
    let refuse = |error, description, reason: &str| {
        tracing::info!(reason, "authorization request object refused");
        refusal(query, client, error, description)
    };
    // Nothing is fetched or verified for a request no object could make answerable: the
    // object may supply a missing `redirect_uri`, never repair a wrong one.
    match delivery(query, client) {
        Err(AuthorizeError::Page(PageError::MissingRedirectUri)) | Ok(_) => {}
        Err(e) => return Err(e),
    }
    if !code_flow_client(client) {
        return Err(refuse(
            ErrorCode::UnauthorizedClient,
            "the client is not registered for the authorization code flow",
            "no code grant",
        ));
    }
    let object = match (by_value, by_reference) {
        (Some(_), Some(_)) => {
            return Err(refuse(
                InvalidRequest,
                "request and request_uri are both present",
                "both present",
            ));
        }
        (Some(object), None) if object.len() > MAX_REQUEST_OBJECT_BYTES => {
            return Err(refuse(
                InvalidRequestObject,
                "the request object is larger than 8 KiB",
                "too large",
            ));
        }
        (Some(object), None) => object.to_string(),
        (None, Some(uri)) => fetch_request_uri(oauth, client, uri, ip)
            .await
            .map_err(|why| refuse(InvalidRequestUri, "request_uri can't be used", why))?,
        (None, None) => return Ok(None),
    };
    let (claims, jar) = verify_object(oauth, client, &object)
        .await
        .map_err(|why| refuse(InvalidRequestObject, "the request object is not valid", why))?;
    merge(query, &claims, jar, &oauth.issuer, Utc::now().timestamp())
        .map(Some)
        .map_err(|(error, description)| refuse(error, description, description))
}

/// `error` at the query's redirect URI, or the page error that leaves none.
fn refusal(
    query: &AuthorizeQuery,
    client: &OAuthClient,
    error: ErrorCode,
    description: &'static str,
) -> AuthorizeError {
    let delivery = match delivery(query, client) {
        Ok((delivery, _)) => delivery,
        Err(AuthorizeError::Redirect(e)) => e.delivery,
        Err(page @ AuthorizeError::Page(_)) => return page,
    };
    AuthorizeError::Redirect(RedirectError {
        delivery,
        error,
        description,
    })
}

/// The compact JWT at `uri`, one of the client's registered `request_uris`, fetched through
/// `outbound` within the client's fetch limit.
async fn fetch_request_uri(
    oauth: &NativeOAuth,
    client: &OAuthClient,
    uri: &str,
    ip: Option<std::net::IpAddr>,
) -> Result<String, &'static str> {
    let registered = client
        .extra
        .get(REQUEST_URIS_FIELD)
        .and_then(Value::as_array)
        .is_some_and(|uris| uris.iter().any(|r| r.as_str() == Some(uri)));
    if !registered {
        return Err("request_uri is not registered for the client");
    }
    let allow_private = oauth.allow_private_targets;
    let url = url::Url::parse(uri).map_err(|_| "registered request_uri is malformed")?;
    crate::outbound::check_target(&url, allow_private)
        .map_err(|_| "registered request_uri is not an allowed target")?;
    if !oauth
        .request_uri_fetches
        .admit(client.client_id.as_deref().unwrap_or_default(), ip)
    {
        return Err("request_uri fetch limit reached");
    }
    let resp = crate::outbound::get_ok(
        crate::outbound::client(allow_private),
        url.as_str(),
        Some("application/oauth-authz-req+jwt"),
        REQUEST_URI_TIMEOUT,
    )
    .await
    .map_err(|_| "request_uri fetch failed")?;
    let body = crate::outbound::read_capped(resp, MAX_REQUEST_URI_BODY_BYTES)
        .await
        .map_err(|_| "request_uri body is over 16 KiB or unreadable")?;
    let object = String::from_utf8(body)
        .map(|b| b.trim().to_string())
        .map_err(|_| "request_uri body is not UTF-8")?;
    if object.len() > MAX_REQUEST_OBJECT_BYTES {
        return Err("the fetched request object is larger than 8 KiB");
    }
    Ok(object)
}

/// The claims of `object` once it verifies as a JWS under the client's registered keys: RS256 or
/// ES256, never `none`, an HMAC or a JWE. The flag is whether its `typ` marks it as an RFC 9101
/// request object.
async fn verify_object(
    oauth: &NativeOAuth,
    client: &OAuthClient,
    object: &str,
) -> Result<(Value, bool), &'static str> {
    match object.split('.').count() {
        3 => {}
        5 => return Err("encrypted request object"),
        _ => return Err("not a compact JWS"),
    }
    let header: Value = object
        .split('.')
        .next()
        .and_then(|h| URL_SAFE_NO_PAD.decode(h).ok())
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or("malformed header")?;
    if header.get("enc").is_some() {
        return Err("encrypted request object");
    }
    let jar = match header.get("typ") {
        None => false,
        Some(Value::String(typ)) if OBJECT_TYPES.iter().any(|t| t.eq_ignore_ascii_case(typ)) => {
            assertion::is_request_object_typ(typ)
        }
        Some(_) => return Err("typ is not JWT or oauth-authz-req+jwt"),
    };
    let alg = header.get("alg").and_then(Value::as_str);
    if alg.is_none_or(|a| a == "none") {
        return Err("unsigned request object");
    }
    if let Some(Value::String(registered)) = client.extra.get(REQUEST_OBJECT_ALG_FIELD)
        && !registered.is_empty()
        && alg != Some(registered.as_str())
    {
        return Err("alg is not the client's request_object_signing_alg");
    }
    let client_id = client.client_id.as_deref().unwrap_or_default();
    let claims =
        assertion::verify_with_client_keys(oauth, client_id, &client.extra, object).await?;
    Ok((claims, jar))
}

/// `query` with the parameters of the verified object `claims` in place of its own, and without
/// `request` and `request_uri`; for a `jar` object (RFC 9101 6.3) the object's parameters and the
/// query's `client_id` alone. `now` is unix seconds.
fn merge(
    query: &AuthorizeQuery,
    claims: &Value,
    jar: bool,
    issuer: &str,
    now: i64,
) -> Result<AuthorizeQuery, (ErrorCode, &'static str)> {
    let refuse = |description| Err((ErrorCode::InvalidRequestObject, description));
    let Some(object) = claims.as_object() else {
        return refuse("the request object's payload is not a JSON object");
    };
    if object.contains_key("request") || object.contains_key("request_uri") {
        return refuse("the request object carries request or request_uri");
    }
    let client_id = query.client_id().unwrap_or_default();
    // A plain object may omit both (OIDC Core 6.1); a JAR object must carry them (RFC 9101 6.3).
    match object.get("client_id") {
        None if !jar => {}
        Some(Value::String(id)) if id == client_id => {}
        _ => return refuse("the request object's client_id is missing or not the query's"),
    }
    let response_type = match object.get("response_type") {
        None if !jar => "",
        Some(Value::String(rt)) if jar || query.get("response_type") == Some(rt.as_str()) => {
            rt.as_str()
        }
        _ => return refuse("the request object's response_type is missing or not the query's"),
    };
    if object
        .get("iss")
        .is_some_and(|iss| iss.as_str() != Some(client_id))
    {
        return refuse("the request object's iss is not the client_id");
    }
    let aud_ok = match object.get("aud") {
        None => true,
        Some(Value::String(aud)) => aud == issuer,
        Some(Value::Array(aud)) => aud.iter().any(|a| a.as_str() == Some(issuer)),
        Some(_) => false,
    };
    if !aud_ok {
        return refuse("the request object's aud does not name the issuer");
    }
    if let Some(exp) = object.get("exp")
        && assertion::numeric(exp).is_none_or(|exp| exp.saturating_add(assertion::SKEW_SECS) < now)
    {
        return refuse("the request object expired");
    }
    if let Some(nbf) = object.get("nbf")
        && assertion::numeric(nbf).is_none_or(|nbf| nbf > now + assertion::SKEW_SECS)
    {
        return refuse("the request object is not valid yet");
    }

    let mut pairs: Vec<(String, String)> = if jar {
        [("client_id", client_id), ("response_type", response_type)]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .to_vec()
    } else {
        query
            .pairs
            .iter()
            .filter(|(k, _)| k != "request" && k != "request_uri")
            .cloned()
            .collect()
    };
    for (name, value) in object {
        let name = name.as_str();
        let values = if OBJECT_STRING_PARAMS.contains(&name) {
            match value {
                Value::String(v) => vec![v.clone()],
                _ => return refuse("a request object parameter is not a string"),
            }
        } else if name == "max_age" {
            match value {
                Value::String(v) => vec![v.clone()],
                Value::Number(n) if n.as_u64().is_some() => vec![n.to_string()],
                _ => return refuse("the request object's max_age is not a non-negative integer"),
            }
        } else if REPEATABLE.contains(&name) {
            match value {
                Value::String(v) => vec![v.clone()],
                Value::Array(list) => match list
                    .iter()
                    .map(|v| v.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                {
                    Some(list) => list,
                    None => return refuse("a request object resource or audience is not a string"),
                },
                _ => return refuse("a request object resource or audience is not a string"),
            }
        } else if name == "claims" {
            match value {
                Value::Object(_) => vec![value.to_string()],
                _ => return refuse("the request object's claims is not a JSON object"),
            }
        } else {
            continue;
        };
        pairs.retain(|(k, _)| k != name);
        pairs.extend(values.into_iter().map(|v| (name.to_string(), v)));
    }
    let merged = AuthorizeQuery { pairs };
    // OIDC Core 6.1: an OpenID request keeps `openid` in the query's `scope`.
    let openid = |q: &AuthorizeQuery| space_list(q.get("scope")).iter().any(|s| s == "openid");
    if !jar && openid(query) != openid(&merged) {
        return Err((
            ErrorCode::InvalidRequest,
            "the query's scope must hold openid exactly when the request object's does",
        ));
    }
    Ok(merged)
}

/// The redirect URI and whether the request sent it.
fn checked_redirect_uri(
    query: &AuthorizeQuery,
    client: &OAuthClient,
) -> Result<(String, bool), PageError> {
    if query.count("redirect_uri") > 1 {
        return Err(PageError::DuplicateParameter("redirect_uri"));
    }
    let registered = client.redirect_uris.as_deref().unwrap_or_default();
    let Some(requested) = query.get("redirect_uri") else {
        // RFC 6749 3.1.2.3 allows the default; OIDC Core 3.1.2.1 requires the parameter.
        let openid = space_list(query.get("scope")).iter().any(|s| s == "openid");
        return match registered {
            [only] if !openid => Ok((only.clone(), false)),
            _ => Err(PageError::MissingRedirectUri),
        };
    };
    if !is_acceptable_redirect_uri(requested) {
        return Err(PageError::InvalidRedirectUri);
    }
    if registered
        .iter()
        .any(|r| redirect_uri_matches(requested, r))
    {
        Ok((requested.to_string(), true))
    } else {
        Err(PageError::UnregisteredRedirectUri)
    }
}

fn is_acceptable_redirect_uri(raw: &str) -> bool {
    // `Url` drops an empty userinfo (`http://@host/`), so the authority is checked as sent.
    let authority_has_userinfo = raw
        .split_once("://")
        .is_some_and(|(_, rest)| split_authority(rest).0.contains('@'));
    !raw.contains('#')
        && !authority_has_userinfo
        && url::Url::parse(raw).is_ok_and(|u| u.username().is_empty() && u.password().is_none())
}

/// Byte-exact match, except the port of an `http` loopback URI (RFC 8252 section 7.3,
/// RFC 9700 section 2.1).
fn redirect_uri_matches(requested: &str, registered: &str) -> bool {
    if requested == registered {
        return true;
    }
    let (Some(req), Some(reg)) = (
        requested.strip_prefix("http://"),
        registered.strip_prefix("http://"),
    ) else {
        return false;
    };
    let (req_authority, req_rest) = split_authority(req);
    let (reg_authority, reg_rest) = split_authority(reg);
    match (loopback_host(req_authority), loopback_host(reg_authority)) {
        (Some(a), Some(b)) => a == b && req_rest == reg_rest,
        _ => false,
    }
}

fn split_authority(after_scheme: &str) -> (&str, &str) {
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme.split_at(end)
}

/// The literal loopback host of `host[:port]`, compared as written so `127.1` or a zone id
/// never qualifies.
fn loopback_host(authority: &str) -> Option<&'static str> {
    LOOPBACK_HOSTS.into_iter().find(|host| {
        authority.strip_prefix(host).is_some_and(|rest| {
            rest.is_empty()
                || rest.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty()
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok()
                })
        })
    })
}

fn code_flow_client(client: &OAuthClient) -> bool {
    registered_or(client.grant_types.as_deref(), "authorization_code")
        && registered_or(client.response_types.as_deref(), "code")
}

/// Whether `registered` names `value`; an empty or missing list stands for `value` alone, as
/// fosite defaults a client's grant and response types.
fn registered_or(registered: Option<&[String]>, value: &str) -> bool {
    match registered {
        None | Some([]) => true,
        Some(list) => list.iter().any(|v| v == value),
    }
}

fn is_s256_challenge(c: &str) -> bool {
    c.len() == S256_CHALLENGE_LEN
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A space-delimited list, deduplicated in order.
pub(super) fn space_list(raw: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in raw.unwrap_or_default().split(' ') {
        if !item.is_empty() && !out.iter().any(|o| o == item) {
            out.push(item.to_string());
        }
    }
    out
}

/// `None` on a value outside `prompt_values_supported` (Initiating User Registration 4.1).
fn parse_prompt(raw: Option<&str>) -> Option<Prompt> {
    let mut prompt = Prompt::default();
    for value in raw.unwrap_or_default().split(' ') {
        match value {
            "" => {}
            "none" => prompt.none = true,
            "login" => prompt.login = true,
            "consent" => prompt.consent = true,
            "create" => prompt.create = true,
            _ => return None,
        }
    }
    Some(prompt)
}

/// A remembered OP login session, as loaded from the `forseti_op` cookie and its row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginSessionSnapshot {
    pub(crate) sid: String,
    pub(crate) auth_time: DateTime<Utc>,
    pub(crate) remember: bool,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LoginStep {
    /// Reuse the session's `sid` and `auth_time`.
    Skip {
        sid: String,
        auth_time: DateTime<Utc>,
    },
    /// Show the login handler under a fresh `sid`.
    ShowLogin,
    /// `prompt=create`: send the browser to `/oauth/register`.
    Register,
    /// `prompt=none` without a skippable session.
    LoginRequired,
}

pub(crate) fn login_step(
    prompt: &Prompt,
    max_age: Option<u64>,
    now: DateTime<Utc>,
    session: Option<&LoginSessionSnapshot>,
) -> LoginStep {
    if prompt.create {
        return LoginStep::Register;
    }
    let within_max_age = |auth_time: DateTime<Utc>| match max_age {
        None => true,
        Some(0) => false,
        Some(max) => {
            let age = (now - auth_time).num_seconds();
            !u64::try_from(age).is_ok_and(|age| age > max)
        }
    };
    match session {
        Some(s)
            if s.remember && s.expires_at > now && !prompt.login && within_max_age(s.auth_time) =>
        {
            LoginStep::Skip {
                sid: s.sid.clone(),
                auth_time: s.auth_time,
            }
        }
        _ if prompt.none => LoginStep::LoginRequired,
        _ => LoginStep::ShowLogin,
    }
}

/// The `request_url` handed to the login and consent handlers: the configured issuer, never the
/// Host header, plus the raw query as received.
pub(crate) fn request_url(issuer: &str, raw_query: &str) -> String {
    if raw_query.is_empty() {
        format!("{issuer}{AUTHORIZE_PATH}")
    } else {
        format!("{issuer}{AUTHORIZE_PATH}?{raw_query}")
    }
}

#[cfg(test)]
mod tests;
