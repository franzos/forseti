//! Public routes of the native authorization server. Mounted outside the CSRF layer.

use std::net::{IpAddr, SocketAddr};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use chrono::Utc;
use serde::Deserialize;
use tower_http::cors::{Any, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;

use super::authorize::{self, AUTHORIZE_PATH, AuthorizeError, AuthorizeQuery, LoginStep};
use super::challenge::{self, RESUME_ROUTE, Resumed};
use super::device::{self, DEVICE_AUTHORIZATION_PATH};
use super::logout::{self, LOGOUT_PATH};
use super::response::{self, Navigation};
use super::revocation::{self, INTROSPECT_PATH, REVOKE_PATH};
use super::token_endpoint::{self, TOKEN_PATH};
use super::userinfo::{self, USERINFO_PATH};
use super::{clients, sessions};
use crate::audit::AuditCtx;
use crate::backend::IdentityBackend;
use crate::config::AppConfig;
use crate::locale::LanguageIdentifier;
use crate::oauth::cimd;
use crate::page_chrome::ReqLocale;
use crate::rate_limit;
use crate::state::AppState;

/// Defaults of `[oauth].authorize_rate_per_*`: per-IP limits shared by the authorization and
/// resume endpoints, and separately of logout.
const AUTHORIZE_RATE_PER_MINUTE: u32 = 120;
const AUTHORIZE_RATE_PER_HOUR: u32 = 1200;
/// Defaults of `[oauth].token_rate_per_*`: per-IP limits of the token endpoint, and separately
/// of device authorization, revocation, introspection, userinfo and the JWKS.
const TOKEN_RATE_PER_MINUTE: u32 = 300;
const TOKEN_RATE_PER_HOUR: u32 = 3000;

fn no_store() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
}

fn no_cache() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(header::PRAGMA, HeaderValue::from_static("no-cache"))
}

/// `*` without credentials, as discovery and the JWKS send it; none of these routes reads a cookie.
fn cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
}

pub(crate) fn router(cfg: &AppConfig) -> Router<AppState> {
    // RFC 6749 section 5.1.
    let token = Router::new()
        .route(TOKEN_PATH, post(token_endpoint::token))
        .route_layer(no_store())
        .route_layer(no_cache());
    let device_authorization = Router::new()
        .route(DEVICE_AUTHORIZATION_PATH, post(device::authorize))
        .route_layer(no_store())
        .route_layer(no_cache());
    let revoke = Router::new()
        .route(REVOKE_PATH, post(revocation::revoke))
        .route_layer(no_store());
    let userinfo = Router::new()
        .route(USERINFO_PATH, get(userinfo::get).post(userinfo::post))
        .route_layer(no_store());
    let key_set = Router::new().route("/.well-known/jwks.json", get(jwks));
    let (per_minute, per_hour) = token_limits(&cfg.oauth);
    let (authorize_per_minute, authorize_per_hour) = authorize_limits(&cfg.oauth);
    let rate_limited = |r: Router<AppState>| {
        rate_limit::route_dual_window(
            r,
            &cfg.proxy,
            per_minute,
            per_hour,
            token_endpoint::rate_limited,
        )
    };
    let flow = Router::new()
        .route("/oauth2/auth", get(authorize_get).post(authorize_post))
        .route(AUTHORIZE_PATH, get(authorize_get).post(authorize_post))
        .route(RESUME_ROUTE, get(resume))
        .route_layer(no_store());
    let end_session = Router::new()
        .route(LOGOUT_PATH, get(logout::get).post(logout::post))
        .route_layer(no_store());
    // Outside the limiters, so a preflight is answered without spending a token.
    let cross_origin = Router::new()
        .merge(rate_limited(token))
        .merge(rate_limited(device_authorization))
        .merge(rate_limited(revoke))
        .merge(rate_limited(userinfo))
        .layer(cors());
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/.well-known/oauth-authorization-server", get(discovery))
        .merge(rate_limit::route_dual_window(
            flow,
            &cfg.proxy,
            authorize_per_minute,
            authorize_per_hour,
            rate_limit::plain_text_error("authorization"),
        ))
        .merge(rate_limit::route_dual_window(
            end_session,
            &cfg.proxy,
            authorize_per_minute,
            authorize_per_hour,
            rate_limit::plain_text_error("logout"),
        ))
        .merge(cross_origin)
        .merge(rate_limited(key_set))
}

/// Routes of the internal listener: introspection, at the token endpoint's per-IP limits.
pub(crate) fn internal_router(cfg: &AppConfig) -> Router<AppState> {
    let introspect = Router::new()
        .route(INTROSPECT_PATH, post(revocation::introspect))
        .route_layer(no_store());
    let (per_minute, per_hour) = token_limits(&cfg.oauth);
    rate_limit::route_dual_window(
        introspect,
        &cfg.internal_proxy(),
        per_minute,
        per_hour,
        token_endpoint::rate_limited,
    )
}

/// `[oauth].authorize_rate_per_*` (per minute, per hour), or the defaults when unset.
fn authorize_limits(cfg: &crate::config::OAuthConfig) -> (u32, u32) {
    (
        cfg.authorize_rate_per_minute
            .unwrap_or(AUTHORIZE_RATE_PER_MINUTE),
        cfg.authorize_rate_per_hour
            .unwrap_or(AUTHORIZE_RATE_PER_HOUR),
    )
}

/// `[oauth].token_rate_per_*` (per minute, per hour), or the defaults when unset.
fn token_limits(cfg: &crate::config::OAuthConfig) -> (u32, u32) {
    (
        cfg.token_rate_per_minute.unwrap_or(TOKEN_RATE_PER_MINUTE),
        cfg.token_rate_per_hour.unwrap_or(TOKEN_RATE_PER_HOUR),
    )
}

fn error_page() -> Response {
    Redirect::to("/error").into_response()
}

async fn authorize_get(
    State(state): State<AppState>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    actx: AuditCtx,
    ReqLocale(locale): ReqLocale,
) -> Response {
    let raw = raw.as_deref().unwrap_or_default();
    let query = AuthorizeQuery::parse(raw);
    let peer = peer.map(|Extension(ConnectInfo(addr))| addr.ip());
    let ip = crate::client_ip::client_ip(&headers, &state.cfg.proxy, peer);
    if let Err(resp) = resolve_cimd(&state, &actx, &query, ip).await {
        return resp;
    }
    authorize_request(&state, raw, &query, &headers, ip, &locale).await
}

/// Registers or refreshes a URL-shaped `client_id` from its metadata document; `Err` is the
/// response to send instead. A request with a repeated parameter is left to validation.
async fn resolve_cimd(
    state: &AppState,
    actx: &AuditCtx,
    query: &AuthorizeQuery,
    ip: Option<IpAddr>,
) -> Result<(), Response> {
    let allow_private = state.cfg.oauth.cimd.allow_private_targets;
    if query.has_duplicate() || !cimd::client_id_is_cimd(query.client_id(), allow_private) {
        return Ok(());
    }
    cimd::resolve(state, actx, query.pairs(), ip).await
}

/// The body alone is the request; it is answered with the same request as a GET.
async fn authorize_post(State(state): State<AppState>, body: Bytes) -> Response {
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(url::form_urlencoded::parse(&body))
        .finish();
    Redirect::to(&authorize::request_url(&state.oauth.issuer, &query)).into_response()
}

async fn authorize_request(
    state: &AppState,
    raw_query: &str,
    query: &AuthorizeQuery,
    headers: &HeaderMap,
    ip: Option<IpAddr>,
    locale: &LanguageIdentifier,
) -> Response {
    let oauth = &state.oauth;
    let issuer = oauth.issuer.as_str();
    let client = match query.client_id() {
        Some(id) => match clients::get(&oauth.db, id).await {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = ?e, "oauth client lookup failed");
                return error_page();
            }
        },
        None => None,
    };
    let expanded = match authorize::expand(oauth, query, client.as_ref(), ip).await {
        Ok(expanded) => expanded,
        Err(e) => return refused(e, issuer, locale),
    };
    let query = expanded.as_ref().unwrap_or(query);
    let req = match authorize::validate(query, client.as_ref()) {
        Ok(req) => req,
        Err(e) => return refused(e, issuer, locale),
    };
    // Initiating User Registration 4.1: `create` is left out of discovery while closed.
    if req.prompt.create && !state.identity.registration_enabled() {
        return response::error(
            &req.delivery,
            issuer,
            authorize::ErrorCode::InvalidRequest.as_str(),
            "unsupported prompt value",
            Navigation::Redirect,
            locale,
        );
    }
    // OIDC Core 3.1.2.1: an ID token this server issued to this client; `exp` is not checked.
    if let Some(hint) = &req.id_token_hint {
        let usable = oauth.verify_hint(hint).await.is_ok_and(|claims| {
            super::logout::hint_audience(&claims) == Some(req.client_id.as_str())
                && claims["sub"].as_str().is_some_and(|s| !s.is_empty())
        });
        if !usable {
            return response::error(
                &req.delivery,
                issuer,
                authorize::ErrorCode::InvalidRequest.as_str(),
                "id_token_hint is not an ID token this server issued to the client",
                Navigation::Redirect,
                locale,
            );
        }
    }

    let secure = state.cfg.self_.is_https();
    let now = Utc::now();
    let named = sessions::read_op_cookie(&oauth.cookie_secret, headers, secure);
    let remembered = match &named {
        Some(sid) => match sessions::find(&oauth.db, sid).await {
            Ok(s) => s.filter(|s| s.expires_at > now),
            Err(e) => {
                tracing::error!(error = ?e, "oauth login session lookup failed");
                return error_page();
            }
        },
        None => None,
    };
    let clear_op =
        (named.is_some() && remembered.is_none()).then(|| sessions::clear_op_cookie(secure));

    let snapshot = remembered.as_ref().map(sessions::LoginSession::snapshot);
    let (skip, page) = match authorize::login_step(&req.prompt, req.max_age, now, snapshot.as_ref())
    {
        LoginStep::LoginRequired => {
            let mut resp = response::error(
                &req.delivery,
                issuer,
                authorize::ErrorCode::LoginRequired.as_str(),
                "the user is not signed in",
                Navigation::Redirect,
                locale,
            );
            crate::web::append_set_cookie(&mut resp, clear_op);
            return resp;
        }
        LoginStep::Skip { .. } => (remembered.as_ref(), "/oauth/login"),
        LoginStep::ShowLogin => (None, "/oauth/login"),
        LoginStep::Register => (None, "/oauth/register"),
    };
    let request_url = match &expanded {
        Some(merged) => authorize::request_url(issuer, &merged.encode()),
        None => authorize::request_url(issuer, raw_query),
    };
    let (flow_id, login_challenge) =
        match challenge::create(&oauth.db, &req, request_url, skip).await {
            Ok(created) => created,
            Err(e) => {
                tracing::error!(error = ?e, "storing the authorization request failed");
                return error_page();
            }
        };
    let mut resp = Redirect::to(&format!(
        "{issuer}{page}?login_challenge={}",
        crate::web::urlencode(&login_challenge)
    ))
    .into_response();
    let (browser, mint_browser) = sessions::browser_value(&oauth.cookie_secret, headers, secure);
    let binding = challenge::bind(&oauth.cookie_secret, &flow_id, &browser, secure);
    crate::web::append_set_cookie(&mut resp, mint_browser);
    crate::web::append_set_cookie(&mut resp, Some(binding));
    crate::web::append_set_cookie(&mut resp, clear_op);
    resp
}

fn refused(e: AuthorizeError, issuer: &str, locale: &LanguageIdentifier) -> Response {
    match e {
        AuthorizeError::Page(reason) => {
            tracing::info!(?reason, "authorization request refused");
            let (error, description) = reason.describe();
            response::refusal_page(error, &description)
        }
        AuthorizeError::Redirect(e) => response::error(
            &e.delivery,
            issuer,
            e.error.as_str(),
            e.description,
            Navigation::Redirect,
            locale,
        ),
    }
}

#[derive(Deserialize)]
struct ResumeQuery {
    verifier: Option<String>,
}

/// The login and consent handlers come back here; consent results and errors reach it from a
/// [`crate::oauth::continue_nav`] document, never from a form submission.
async fn resume(
    State(state): State<AppState>,
    Path(flow_id): Path<String>,
    Query(query): Query<ResumeQuery>,
    headers: HeaderMap,
    ReqLocale(locale): ReqLocale,
) -> Response {
    let Some(verifier) = query.verifier.filter(|v| !v.is_empty()) else {
        return error_page();
    };
    let oauth = &state.oauth;
    let issuer = oauth.issuer.as_str();
    let secure = state.cfg.self_.is_https();
    let is_bound = |id: &str| challenge::is_bound(&oauth.cookie_secret, &headers, id, secure);
    match challenge::resume(&oauth.db, &flow_id, &verifier, is_bound).await {
        Ok(Resumed::Consent {
            challenge,
            remembered,
        }) => {
            let mut resp = Redirect::to(&format!(
                "{issuer}/oauth/consent?consent_challenge={}",
                crate::web::urlencode(&challenge)
            ))
            .into_response();
            if let Some((sid, max_age)) = remembered {
                let cookie = sessions::set_op_cookie(&oauth.cookie_secret, &sid, max_age, secure);
                crate::web::append_set_cookie(&mut resp, Some(cookie));
            }
            resp
        }
        Ok(Resumed::Code {
            flow_id,
            delivery,
            code,
        }) => {
            let mut resp =
                response::success(&delivery, issuer, &code, Navigation::Redirect, &locale);
            crate::web::append_set_cookie(&mut resp, Some(challenge::unbind(&flow_id, secure)));
            resp
        }
        Ok(Resumed::Error {
            flow_id,
            delivery,
            error,
            description,
            nav,
        }) => {
            let mut resp = response::error(&delivery, issuer, &error, &description, nav, &locale);
            crate::web::append_set_cookie(&mut resp, Some(challenge::unbind(&flow_id, secure)));
            resp
        }
        Ok(Resumed::Device(end)) => {
            let mut resp = Redirect::to(&challenge::device_done_url(issuer, end)).into_response();
            crate::web::append_set_cookie(&mut resp, Some(challenge::unbind(&flow_id, secure)));
            resp
        }
        Err(e) => {
            tracing::info!(error = %e, "authorization resume refused");
            error_page()
        }
    }
}

async fn discovery(State(state): State<AppState>) -> Response {
    let providers = state.idp_provider_ids().await;
    let doc = super::discovery::document(
        &state.oauth.issuer,
        &providers,
        state.identity.registration_enabled(),
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        doc.to_string(),
    )
        .into_response()
}

/// `max-age` is [`super::JWKS_MAX_AGE_SECS`].
const JWKS_CACHE_CONTROL: &str = "public, max-age=300";

async fn jwks(State(state): State<AppState>) -> Response {
    let doc = match state.oauth.published_jwks().await {
        Ok(doc) => doc,
        Err(e) => {
            tracing::error!(error = ?e, "oauth signing keys unavailable");
            return (StatusCode::SERVICE_UNAVAILABLE, "signing keys unavailable").into_response();
        }
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            (header::CACHE_CONTROL, JWKS_CACHE_CONTROL),
        ],
        doc.body.to_string(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt;

    use crate::backend::OAuthBackend;
    use crate::config::AppConfig;
    use crate::state::AppState;

    const UNKNOWN_CLIENT: &str =
        "/error?error=invalid_client&error_description=The+client_id+is+missing+or+not+registered.";
    const UNREGISTERED_REDIRECT: &str = "/error?error=invalid_request&error_description=The+redirect_uri+is+not+registered+for+the+client.";

    async fn app() -> (axum::Router, AppState) {
        app_at("https://id.example.com/").await
    }

    async fn app_at(self_url: &str) -> (axum::Router, AppState) {
        app_with(|cfg| cfg.self_.url = self_url.to_string()).await
    }

    async fn app_with(configure: impl FnOnce(&mut AppConfig)) -> (axum::Router, AppState) {
        let mut cfg = AppConfig::test_fixture();
        cfg.self_.url = "https://id.example.com/".to_string();
        configure(&mut cfg);
        // Refused at once, so the provider probe does not wait on DNS.
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url = "http://127.0.0.1:1".to_string();
        }
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let state = AppState::for_test(cfg, db, identity, &[0x42; 32]);
        state.oauth.init().await.unwrap();
        let app = axum::Router::new()
            .merge(super::router(&state.cfg))
            .with_state(state.clone());
        (app, state)
    }

    #[test]
    fn authorize_limits_use_config_or_default() {
        let mut oauth = crate::config::OAuthConfig::default();
        assert_eq!(
            super::authorize_limits(&oauth),
            (
                super::AUTHORIZE_RATE_PER_MINUTE,
                super::AUTHORIZE_RATE_PER_HOUR
            )
        );
        oauth.authorize_rate_per_minute = Some(7);
        oauth.authorize_rate_per_hour = Some(0);
        assert_eq!(super::authorize_limits(&oauth), (7, 0));
    }

    #[test]
    fn token_limits_use_config_or_default() {
        let mut oauth = crate::config::OAuthConfig::default();
        assert_eq!(
            super::token_limits(&oauth),
            (super::TOKEN_RATE_PER_MINUTE, super::TOKEN_RATE_PER_HOUR)
        );
        oauth.token_rate_per_minute = Some(7);
        oauth.token_rate_per_hour = Some(0);
        assert_eq!(super::token_limits(&oauth), (7, 0));
    }

    #[tokio::test]
    async fn a_lower_token_rate_limits_the_jwks_route() {
        const N: u32 = 3;
        let (app, _) = app_with(|cfg| cfg.oauth.token_rate_per_minute = Some(N)).await;
        // The bucket refills while the test runs, so a slow run gets a few more through.
        let mut passed = 0;
        let limited = loop {
            let resp = app
                .clone()
                .oneshot(crate::oauth_native::test_support::with_peer(
                    Request::get("/.well-known/jwks.json")
                        .body(Body::empty())
                        .unwrap(),
                ))
                .await
                .unwrap();
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                break resp;
            }
            assert_eq!(resp.status(), StatusCode::OK);
            passed += 1;
            assert!(passed < 10 * N, "never limited");
        };
        assert!(passed >= N, "limited after {passed}");
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        assert_rate_limited_body(limited).await;
    }

    async fn get(app: &axum::Router, path: &str) -> (axum::http::HeaderMap, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(crate::oauth_native::test_support::with_peer(
                Request::get(path).body(Body::empty()).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        let headers = resp.headers().clone();
        assert_eq!(headers[header::CONTENT_TYPE], "application/json", "{path}");
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*", "{path}");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (headers, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn well_known_routes_serve_discovery_and_the_active_key() {
        let (app, state) = app().await;

        let (_, oidc) = get(&app, "/.well-known/openid-configuration").await;
        let (_, oauth) = get(&app, "/.well-known/oauth-authorization-server").await;
        assert_eq!(oidc, oauth);
        assert_eq!(oidc["issuer"], "https://id.example.com");
        let (_, raw) = state.oauth.fetch_discovery().await.unwrap();
        assert_eq!(oidc, raw);

        let (_, jwks) = get(&app, "/.well-known/jwks.json").await;
        let mut kids: Vec<&str> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap())
            .collect();
        kids.sort_unstable();
        let loaded = state.oauth.keys().unwrap();
        let mut want = vec![
            loaded.signing().kid.as_str(),
            loaded
                .signing_for(crate::oauth_native::Alg::Es256)
                .kid
                .as_str(),
        ];
        want.sort_unstable();
        assert_eq!(kids, want);
    }

    #[tokio::test]
    async fn only_the_jwks_route_is_cacheable_for_its_max_age() {
        assert_eq!(
            super::JWKS_CACHE_CONTROL,
            format!("public, max-age={}", crate::oauth_native::JWKS_MAX_AGE_SECS)
        );
        let (app, _) = app().await;
        let (headers, _) = get(&app, "/.well-known/jwks.json").await;
        assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=300");
        for path in [
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
        ] {
            let (headers, _) = get(&app, path).await;
            assert!(headers.get(header::CACHE_CONTROL).is_none(), "{path}");
        }
    }

    #[tokio::test]
    async fn the_jwks_route_serves_a_key_rotated_by_another_instance() {
        let (app, state) = app().await;
        let elsewhere = crate::oauth_native::NativeOAuth::new(
            &state.cfg,
            &state.db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let rotated = elsewhere
            .rotate_key(crate::oauth_native::Alg::Es256)
            .await
            .unwrap();
        let (_, jwks) = get(&app, "/.well-known/jwks.json").await;
        let mut kids: Vec<&str> = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap())
            .collect();
        kids.sort_unstable();
        let rsa = state.oauth.keys().unwrap().signing().kid.clone();
        let mut want = vec![
            rotated.pending.as_str(),
            rotated.current.as_str(),
            rsa.as_str(),
        ];
        want.sort_unstable();
        assert_eq!(kids, want);
    }

    #[tokio::test]
    async fn the_jwks_route_is_rate_limited() {
        let (app, _) = app().await;
        let send = || async {
            app.clone()
                .oneshot(crate::oauth_native::test_support::with_peer(
                    Request::get("/.well-known/jwks.json")
                        .body(Body::empty())
                        .unwrap(),
                ))
                .await
                .unwrap()
        };
        // The bucket refills while a slow run works through it, so the refusal can come late.
        let mut refused = None;
        for sent in 0..super::TOKEN_RATE_PER_MINUTE * 2 {
            let resp = send().await;
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                refused = Some((sent, resp));
                break;
            }
            assert_eq!(resp.status(), StatusCode::OK);
        }
        let (sent, resp) = refused.expect("the limiter refuses within twice its burst");
        assert!(sent >= super::TOKEN_RATE_PER_MINUTE);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
        assert_rate_limited_body(resp).await;
    }

    #[tokio::test]
    async fn token_userinfo_revoke_device_send_acao_and_answer_preflight() {
        let (app, state) = app_with(|cfg| cfg.oauth.token_rate_per_minute = Some(1)).await;
        let send = |req: Request<Body>| {
            let app = app.clone();
            async move {
                app.oneshot(crate::oauth_native::test_support::with_peer(req))
                    .await
                    .unwrap()
            }
        };
        let preflight = |path: &str| {
            Request::options(path)
                .header(header::ORIGIN, "https://spa.example")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, content-type",
                )
                .body(Body::empty())
                .unwrap()
        };
        let actual = |path: &str| {
            Request::post(path)
                .header(header::ORIGIN, "https://spa.example")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::empty())
                .unwrap()
        };
        let paths = [
            super::TOKEN_PATH,
            super::USERINFO_PATH,
            super::REVOKE_PATH,
            super::DEVICE_AUTHORIZATION_PATH,
        ];
        for path in paths {
            // The minute bucket holds one request: the first spends it, the second is refused.
            for want in [None, Some(StatusCode::TOO_MANY_REQUESTS)] {
                let resp = send(actual(path)).await;
                assert!(resp.status().is_client_error(), "{path}: {}", resp.status());
                if let Some(want) = want {
                    assert_eq!(resp.status(), want, "{path}");
                }
                assert_eq!(resp.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
                assert!(
                    !resp
                        .headers()
                        .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                );
                if want.is_some() {
                    assert_rate_limited_body(resp).await;
                }
            }
            for _ in 0..3 {
                let resp = send(preflight(path)).await;
                assert_eq!(resp.status(), StatusCode::OK, "{path}");
                let h = resp.headers();
                assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*", "{path}");
                let methods = h[header::ACCESS_CONTROL_ALLOW_METHODS].to_str().unwrap();
                assert!(
                    methods.contains("GET") && methods.contains("POST"),
                    "{methods}"
                );
                let allowed = h[header::ACCESS_CONTROL_ALLOW_HEADERS].to_str().unwrap();
                assert!(
                    allowed.contains("authorization") && allowed.contains("content-type"),
                    "{allowed}"
                );
                assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
            }
        }

        let internal = axum::Router::new()
            .merge(super::internal_router(&state.cfg))
            .with_state(state.clone());
        let resp = internal
            .oneshot(crate::oauth_native::test_support::with_peer(preflight(
                super::INTROSPECT_PATH,
            )))
            .await
            .unwrap();
        assert!(
            !resp
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }

    const REDIRECT: &str = "https://app.example/cb";

    fn client(id: &str) -> crate::backend::oauth::OAuthClient {
        crate::backend::oauth::OAuthClient {
            client_id: Some(id.to_string()),
            redirect_uris: Some(vec![REDIRECT.to_string()]),
            scope: Some("openid email".to_string()),
            token_endpoint_auth_method: Some("client_secret_basic".to_string()),
            ..Default::default()
        }
    }

    fn authorize_query(extra: &str) -> String {
        format!(
            "/oauth2/authorize?client_id=app&redirect_uri={}&response_type=code&scope=openid&state=xyz{extra}",
            crate::web::urlencode(REDIRECT)
        )
    }

    /// One browser: its cookie jar, keyed by name and `Path`, and the requests it sends.
    #[derive(Default, Clone)]
    struct Browser {
        cookies: std::collections::BTreeMap<(String, String), String>,
        /// The `Cookie` header of the last request.
        sent: String,
    }

    /// RFC 6265 section 5.1.4.
    fn path_matches(cookie_path: &str, request_path: &str) -> bool {
        request_path == cookie_path
            || (request_path.starts_with(cookie_path)
                && (cookie_path.ends_with('/')
                    || request_path[cookie_path.len()..].starts_with('/')))
    }

    impl Browser {
        async fn send(
            &mut self,
            app: &axum::Router,
            req: Request<Body>,
        ) -> axum::response::Response {
            let (mut parts, body) = req.into_parts();
            let path = parts.uri.path().to_string();
            let mut matching: Vec<_> = self
                .cookies
                .iter()
                .filter(|((_, p), _)| path_matches(p, &path))
                .collect();
            matching.sort_by_key(|((_, p), _)| std::cmp::Reverse(p.len()));
            let jar: Vec<String> = matching
                .into_iter()
                .map(|((k, _), v)| format!("{k}={v}"))
                .collect();
            self.sent = jar.join("; ");
            if !jar.is_empty() {
                parts
                    .headers
                    .insert(header::COOKIE, self.sent.parse().unwrap());
            }
            let addr: std::net::SocketAddr = "192.0.2.7:443".parse().unwrap();
            parts.extensions.insert(axum::extract::ConnectInfo(addr));
            let resp = app
                .clone()
                .oneshot(Request::from_parts(parts, body))
                .await
                .unwrap();
            for line in resp.headers().get_all(header::SET_COOKIE) {
                let line = line.to_str().unwrap();
                let (name, rest) = line.split_once('=').unwrap();
                let value = rest.split(';').next().unwrap();
                let cookie_path = line
                    .split("; ")
                    .find_map(|a| a.strip_prefix("Path="))
                    .unwrap_or("/");
                let key = (name.to_string(), cookie_path.to_string());
                if value.is_empty() || line.contains("Expires=Thu, 01 Jan 1970") {
                    self.cookies.remove(&key);
                } else {
                    self.cookies.insert(key, value.to_string());
                }
            }
            resp
        }

        async fn get(&mut self, app: &axum::Router, uri: &str) -> axum::response::Response {
            self.send(app, Request::get(uri).body(Body::empty()).unwrap())
                .await
        }

        fn has(&self, name: &str) -> bool {
            self.cookies.keys().any(|(n, _)| n == name)
        }

        /// The paths of the flow bindings this browser holds.
        fn binding_paths(&self) -> Vec<String> {
            self.cookies
                .keys()
                .filter(|(n, _)| n == "forseti_flow")
                .map(|(_, p)| p.clone())
                .collect()
        }

        /// The value of the `__Host-forseti_browser` cookie this browser holds.
        fn browser_cookie(&self) -> Option<String> {
            self.cookies
                .get(&("__Host-forseti_browser".to_string(), "/".to_string()))
                .cloned()
        }
    }

    fn location(resp: &axum::response::Response) -> String {
        resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_string()
    }

    fn set_cookie<'a>(resp: &'a axum::response::Response, name: &str) -> Option<&'a str> {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .find(|v| v.starts_with(&format!("{name}=")))
    }

    /// The flow-binding `Set-Cookie` a response mints.
    fn binding_set(resp: &axum::response::Response) -> Option<&str> {
        set_cookie(resp, "forseti_flow").filter(|v| !v.contains("Expires=Thu, 01 Jan 1970"))
    }

    fn param(url: &str, name: &str) -> Option<String> {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    /// Path and query of an absolute `url`, for sending it to the router.
    fn local(url: &str) -> String {
        let u = url::Url::parse(url).unwrap();
        format!("{}?{}", u.path(), u.query().unwrap_or_default())
    }

    async fn flow_app() -> (axum::Router, AppState) {
        let (app, state) = app().await;
        state.oauth.create_client(client("app")).await.unwrap();
        (app, state)
    }

    /// Authorize in `browser`: the login challenge.
    async fn authorize(app: &axum::Router, browser: &mut Browser, extra: &str) -> String {
        let resp = browser.get(app, &authorize_query(extra)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let to = location(&resp);
        assert!(
            to.starts_with("https://id.example.com/oauth/login?login_challenge="),
            "{to}"
        );
        param(&to, "login_challenge").unwrap()
    }

    async fn accept_login(state: &AppState, challenge: &str) -> String {
        state
            .oauth
            .accept_login_request(
                challenge,
                crate::oauth_native::test_support::login_accept("alice", true),
            )
            .await
            .unwrap()
            .redirect_to
    }

    #[tokio::test]
    async fn authorize_sends_the_browser_to_the_login_handler_and_binds_the_request() {
        let (app, _) = flow_app().await;
        let mut browser = Browser::default();
        let resp = browser.get(&app, &authorize_query("")).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let binding = binding_set(&resp).unwrap();
        for attr in ["HttpOnly", "SameSite=Lax", "Secure", "Max-Age=1800"] {
            assert!(binding.contains(attr), "{attr}: {binding}");
        }
        let [path] = <[String; 1]>::try_from(browser.binding_paths()).unwrap();
        let flow_id = path.strip_prefix("/oauth2/auth/resume/").unwrap();
        assert!(uuid::Uuid::try_parse(flow_id).is_ok(), "{binding}");
        assert!(
            binding.split("; ").any(|a| a == format!("Path={path}")),
            "{binding}"
        );
        let to = location(&resp);
        let challenge = param(&to, "login_challenge").unwrap();
        assert_eq!(challenge.len(), 43);

        // The alias path serves the same endpoint; neither path receives the binding.
        let resp = browser
            .get(
                &app,
                &authorize_query("").replace("/oauth2/authorize", "/oauth2/auth"),
            )
            .await;
        assert!(location(&resp).contains("/oauth/login?login_challenge="));
        assert!(!browser.sent.contains("forseti_flow"), "{}", browser.sent);
        browser.get(&app, &authorize_query("")).await;
        assert!(!browser.sent.contains("forseti_flow"), "{}", browser.sent);
        assert_eq!(browser.binding_paths().len(), 3);
    }

    #[tokio::test]
    async fn authorize_errors_go_to_the_error_page_or_the_client() {
        let (app, _) = flow_app().await;
        let mut browser = Browser::default();
        let resp = browser
            .get(
                &app,
                &authorize_query("").replace("client_id=app", "client_id=ghost"),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), UNKNOWN_CLIENT);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert!(binding_set(&resp).is_none());

        let resp = browser
            .get(
                &app,
                &authorize_query("").replace(
                    &crate::web::urlencode(REDIRECT),
                    &crate::web::urlencode("https://evil.example/cb"),
                ),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), UNREGISTERED_REDIRECT);

        let resp = browser
            .get(
                &app,
                &authorize_query("").replace("scope=openid", "scope=openid+admin"),
            )
            .await;
        let to = location(&resp);
        assert!(to.starts_with(REDIRECT), "{to}");
        assert_eq!(param(&to, "error").as_deref(), Some("invalid_scope"));
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn a_post_is_answered_with_its_body_as_a_get() {
        let (app, _) = flow_app().await;
        let body = "client_id=app&scope=openid%20email&state=a+b";
        let req = Request::post("/oauth2/authorize?client_id=ignored&prompt=none")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let resp = Browser::default().send(&app, req).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            location(&resp),
            "https://id.example.com/oauth2/authorize?client_id=app&scope=openid+email&state=a+b"
        );
    }

    #[tokio::test]
    async fn an_expired_or_handled_challenge_ends_on_the_expired_page() {
        const EXPIRED: &str = "/error?error=request_expired";
        async fn consent_post(state: &AppState, challenge: &str, decision: &str) -> String {
            let form = serde_json::json!({ "consent_challenge": challenge, "decision": decision });
            let resp = crate::oauth::consent::oauth_consent_submit(
                axum::extract::State(state.clone()),
                axum::http::Uri::from_static("/oauth/consent"),
                axum::http::HeaderMap::new(),
                crate::extractors::OptionalSession::Ok {
                    session: Box::default(),
                    identity_id: "alice".to_string(),
                    email: "alice@example.com".to_string(),
                },
                crate::audit::AuditCtx::default(),
                crate::page_chrome::ReqLocale(crate::locale::default_locale()),
                crate::csrf::CsrfForm(serde_json::from_value(form).unwrap()),
            )
            .await;
            location(&resp)
        }
        let flow_id = |b: &Browser| only_binding(b).rsplit('/').next().unwrap().to_string();

        let (app, state) = flow_app().await;
        let handlers = axum::Router::new()
            .merge(crate::oauth::router(&state.cfg.oauth, &state.cfg.proxy))
            .with_state(state.clone());
        let mut browser = Browser::default();
        let login = authorize(&app, &mut browser, "").await;
        crate::oauth_native::test_support::expire_flow(&state.oauth.db, &flow_id(&browser)).await;
        for page in ["login", "register"] {
            let uri = format!("/oauth/{page}?login_challenge={login}");
            let resp = Browser::default().get(&handlers, &uri).await;
            assert_eq!(location(&resp), EXPIRED, "{page}");
        }

        let mut browser = Browser::default();
        let login = authorize(&app, &mut browser, "").await;
        let consent = to_consent(&app, &state, &mut browser, &login).await;
        crate::oauth_native::test_support::expire_flow(&state.oauth.db, &flow_id(&browser)).await;
        let uri = format!("/oauth/consent?consent_challenge={consent}");
        let resp = Browser::default().get(&handlers, &uri).await;
        assert_eq!(location(&resp), EXPIRED);
        for decision in ["allow", "deny", "switch_account"] {
            assert_eq!(consent_post(&state, &consent, decision).await, EXPIRED);
            assert_eq!(consent_post(&state, "unknown", decision).await, "/error");
        }

        let mut browser = Browser::default();
        let login = authorize(&app, &mut browser, "").await;
        let consent = to_consent(&app, &state, &mut browser, &login).await;
        let rejected = state
            .oauth
            .reject_consent_request(&consent, "access_denied", "x")
            .await;
        assert!(rejected.is_ok());
        assert_eq!(consent_post(&state, &consent, "allow").await, EXPIRED);
    }

    #[tokio::test]
    async fn resume_without_the_binding_cookie_consumes_nothing() {
        let (app, state) = flow_app().await;
        let mut attacker = Browser::default();
        let challenge = authorize(&app, &mut attacker, "").await;
        let resume = accept_login(&state, &challenge).await;

        let mut victim = Browser::default();
        let resp = victim.get(&app, &local(&resume)).await;
        assert_eq!(location(&resp), "/error");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        assert!(set_cookie(&resp, "__Host-forseti_op").is_none());

        // The verifier is untouched: only the browser holding the binding can still use it.
        let resp = attacker.get(&app, &local(&resume)).await;
        assert!(
            location(&resp).starts_with("https://id.example.com/oauth/consent?consent_challenge=")
        );
        let resp = attacker.get(&app, &local(&resume)).await;
        assert_eq!(location(&resp), "/error");
    }

    #[tokio::test]
    async fn a_rejection_reaches_the_client_from_a_browser_without_the_binding() {
        let (app, state) = flow_app().await;
        let mut owner = Browser::default();
        let challenge = authorize(&app, &mut owner, "").await;
        let consent = to_consent(&app, &state, &mut owner, &challenge).await;
        let resume = state
            .oauth
            .reject_consent_request(&consent, "access_denied", "x")
            .await
            .unwrap()
            .redirect_to;

        let mut other = Browser::default();
        let resp = other.get(&app, &local(&resume)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let to = location(&resp);
        assert!(to.starts_with(&format!("{REDIRECT}?")), "{to}");
        assert_eq!(param(&to, "error").as_deref(), Some("access_denied"));
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
        assert!(param(&to, "code").is_none());
        assert!(set_cookie(&resp, "__Host-forseti_op").is_none());

        let resp = owner.get(&app, &local(&resume)).await;
        assert_eq!(location(&resp), "/error");
    }

    #[tokio::test]
    async fn the_whole_flow_ends_at_the_client_with_a_code() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, "").await;
        let login = state.oauth.get_login_request(&challenge).await.unwrap();
        assert!(!login.skip);
        let resume = accept_login(&state, &challenge).await;

        let resp = browser.get(&app, &local(&resume)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let op = set_cookie(&resp, "__Host-forseti_op").unwrap();
        for attr in [
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            "Max-Age=86400",
            "Secure",
        ] {
            assert!(op.split("; ").any(|a| a == attr), "{attr}: {op}");
        }
        let consent = param(&location(&resp), "consent_challenge").unwrap();
        let req = state.oauth.get_consent_request(&consent).await.unwrap();
        assert_eq!(req.login_session_id, login.session_id);
        let resume = state
            .oauth
            .accept_consent_request(
                &consent,
                vec!["openid".to_string()],
                vec![],
                crate::backend::oauth::GrantPath::Interactive { remember: true },
                serde_json::json!({}),
                serde_json::Map::new(),
                crate::oauth::claims_request::GrantedClaims::default(),
            )
            .await
            .unwrap()
            .redirect_to;

        let resp = browser.get(&app, &local(&resume)).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        let to = location(&resp);
        assert!(to.starts_with(&format!("{REDIRECT}?code=")), "{to}");
        let code = param(&to, "code").unwrap();
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
        let hash = super::super::token_hash(&code);
        let found: anyhow::Result<i64> = async {
            use diesel::prelude::*;
            Ok(crate::db_interact!(state.db, |c| {
                crate::schema::oauth_authorization_codes::table
                    .filter(crate::schema::oauth_authorization_codes::code_hash.eq(hash))
                    .count()
                    .get_result(c)
            })?)
        }
        .await;
        assert_eq!(found.unwrap(), 1);
    }

    /// Signs `browser` in with a remembered login: the `sid`.
    async fn remembered_login(
        app: &axum::Router,
        state: &AppState,
        browser: &mut Browser,
    ) -> String {
        let challenge = authorize(app, browser, "").await;
        let sid = state
            .oauth
            .get_login_request(&challenge)
            .await
            .unwrap()
            .session_id
            .unwrap();
        let resume = accept_login(state, &challenge).await;
        browser.get(app, &local(&resume)).await;
        assert!(browser.has("__Host-forseti_op"));
        sid
    }

    #[tokio::test]
    async fn a_remembered_login_is_skipped_unless_the_client_asks_for_a_login() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let sid = remembered_login(&app, &state, &mut browser).await;

        let challenge = authorize(&app, &mut browser, "").await;
        let req = state.oauth.get_login_request(&challenge).await.unwrap();
        assert!(req.skip);
        assert_eq!(req.subject, "alice");
        assert_eq!(req.session_id.as_deref(), Some(sid.as_str()));

        let challenge = authorize(&app, &mut browser, "&prompt=login").await;
        let req = state.oauth.get_login_request(&challenge).await.unwrap();
        assert!(!req.skip);
        assert_eq!(req.subject, "");
        assert_ne!(req.session_id.as_deref(), Some(sid.as_str()));

        let challenge = authorize(&app, &mut browser, "&prompt=none").await;
        assert!(
            state
                .oauth
                .get_login_request(&challenge)
                .await
                .unwrap()
                .skip
        );
    }

    #[tokio::test]
    async fn a_revoked_session_clears_the_cookie() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let sid = remembered_login(&app, &state, &mut browser).await;
        state.oauth.revoke_login_session_by_sid(&sid).await.unwrap();

        let resp = browser.get(&app, &authorize_query("")).await;
        let cleared = set_cookie(&resp, "__Host-forseti_op").unwrap();
        assert!(cleared.contains("Expires=Thu, 01 Jan 1970"), "{cleared}");
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        assert!(
            !state
                .oauth
                .get_login_request(&challenge)
                .await
                .unwrap()
                .skip
        );
    }

    #[tokio::test]
    async fn unverifiable_id_token_hint_is_invalid_request() {
        let (app, state) = flow_app().await;
        let signed =
            crate::oauth_native::test_support::id_token(&state.oauth, "app", "alice", "s", 60);
        let (head, _) = signed.rsplit_once('.').unwrap();
        for hint in ["junk", &format!("{head}.AAAA")] {
            let resp = Browser::default()
                .get(
                    &app,
                    &authorize_query(&format!("&id_token_hint={}", crate::web::urlencode(hint))),
                )
                .await;
            let to = location(&resp);
            assert!(to.starts_with(REDIRECT), "{to}");
            assert_eq!(param(&to, "error").as_deref(), Some("invalid_request"));
            assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
            assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
            assert!(binding_set(&resp).is_none());
        }
        let mut browser = Browser::default();
        authorize(
            &app,
            &mut browser,
            &format!("&id_token_hint={}", crate::web::urlencode(&signed)),
        )
        .await;
    }

    #[tokio::test]
    async fn hint_issued_to_another_client_is_invalid_request() {
        let (app, state) = flow_app().await;
        let other =
            crate::oauth_native::test_support::id_token(&state.oauth, "other", "alice", "s", 60);
        let resp = Browser::default()
            .get(
                &app,
                &authorize_query(&format!(
                    "&prompt=none&id_token_hint={}",
                    crate::web::urlencode(&other)
                )),
            )
            .await;
        let to = location(&resp);
        assert!(to.starts_with(REDIRECT), "{to}");
        assert_eq!(param(&to, "error").as_deref(), Some("invalid_request"));
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert!(binding_set(&resp).is_none());
    }

    #[tokio::test]
    async fn prompt_none_without_a_session_answers_login_required() {
        let (app, _) = flow_app().await;
        let resp = Browser::default()
            .get(&app, &authorize_query("&prompt=none"))
            .await;
        let to = location(&resp);
        assert!(to.starts_with(REDIRECT), "{to}");
        assert_eq!(param(&to, "error").as_deref(), Some("login_required"));
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn prompt_create_goes_to_registration() {
        let (app, state) = flow_app().await;
        let resp = Browser::default()
            .get(&app, &authorize_query("&prompt=create"))
            .await;
        let to = location(&resp);
        assert!(
            to.starts_with("https://id.example.com/oauth/register?login_challenge="),
            "{to}"
        );
        let challenge = param(&to, "login_challenge").unwrap();
        let req = state.oauth.get_login_request(&challenge).await.unwrap();
        assert!(!req.skip);
        assert!(req.request_url.contains("prompt=create"));
    }

    async fn closed_flow_app() -> (axum::Router, AppState) {
        let (app, state) = app_with(|cfg| cfg.identity.registration_enabled = false).await;
        state.oauth.create_client(client("app")).await.unwrap();
        (app, state)
    }

    fn advertises_create(doc: &serde_json::Value) -> bool {
        doc["prompt_values_supported"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("create"))
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn prompt_create_is_invalid_request_while_registration_is_closed() {
        let (app, _) = closed_flow_app().await;
        let (_, doc) = get(&app, "/.well-known/openid-configuration").await;
        assert!(!advertises_create(&doc));
        let resp = Browser::default()
            .get(&app, &authorize_query("&prompt=create"))
            .await;
        let to = location(&resp);
        assert!(to.starts_with(REDIRECT), "{to}");
        assert_eq!(param(&to, "error").as_deref(), Some("invalid_request"));
        assert_eq!(param(&to, "state").as_deref(), Some("xyz"));
        assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
        assert!(binding_set(&resp).is_none());
        let resp = Browser::default().get(&app, &authorize_query("")).await;
        assert!(
            location(&resp).starts_with("https://id.example.com/oauth/login?"),
            "{}",
            location(&resp)
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn a_kratos_build_keeps_prompt_create_whatever_the_key_says() {
        let (app, _) = closed_flow_app().await;
        let (_, doc) = get(&app, "/.well-known/openid-configuration").await;
        assert!(advertises_create(&doc));
        let resp = Browser::default()
            .get(&app, &authorize_query("&prompt=create"))
            .await;
        let to = location(&resp);
        assert!(
            to.starts_with("https://id.example.com/oauth/register?login_challenge="),
            "{to}"
        );
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn a_stale_register_challenge_ends_on_the_error_page() {
        let (_, state) = closed_flow_app().await;
        let app = axum::Router::new()
            .merge(super::router(&state.cfg))
            .merge(crate::oauth::router(&state.cfg.oauth, &state.cfg.proxy))
            .merge(crate::auth::router(&state.cfg.proxy, &state.cfg.auth))
            .merge(crate::identity_native::routes::router(&state.cfg))
            .with_state(state.clone());
        let mut browser = Browser::default();
        let resp = browser.get(&app, &authorize_query("")).await;
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let mut to = format!(
            "/oauth/register?login_challenge={}",
            crate::web::urlencode(&challenge)
        );
        for _ in 0..5 {
            if to == "/error?id=self_service_flow_disabled" {
                return;
            }
            let path = to.strip_prefix("https://id.example.com").unwrap_or(&to);
            let resp = browser.get(&app, path).await;
            assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{to}");
            to = location(&resp);
        }
        panic!("ended on {to}");
    }

    #[tokio::test]
    async fn cookies_are_secure_only_on_https() {
        let (app, state) = app_at("http://id.example.com/").await;
        state.oauth.create_client(client("app")).await.unwrap();
        let mut browser = Browser::default();
        let resp = browser.get(&app, &authorize_query("")).await;
        let binding = binding_set(&resp).unwrap();
        assert!(!binding.contains("Secure"), "{binding}");
        let id = set_cookie(&resp, "forseti_browser").unwrap();
        assert!(
            !id.contains("Secure") && id.split("; ").any(|a| a == "Path=/"),
            "{id}"
        );
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let resume = accept_login(&state, &challenge).await;
        let resp = browser.get(&app, &local(&resume)).await;
        let op = set_cookie(&resp, "forseti_op").unwrap();
        assert!(!op.contains("Secure"), "{op}");
        assert!(
            op.contains("HttpOnly") && op.contains("Path=/oauth2"),
            "{op}"
        );
    }

    /// Accepts the login of `challenge` and follows the browser to the consent handler: the
    /// consent challenge.
    async fn to_consent(
        app: &axum::Router,
        state: &AppState,
        browser: &mut Browser,
        challenge: &str,
    ) -> String {
        let resume = accept_login(state, challenge).await;
        let resp = browser.get(app, &local(&resume)).await;
        let to = location(&resp);
        assert!(
            to.starts_with("https://id.example.com/oauth/consent?consent_challenge="),
            "{to}"
        );
        assert!(
            !resp
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .any(|v| v.to_str().unwrap().starts_with("forseti_flow=")),
            "the hop to consent keeps the binding"
        );
        param(&to, "consent_challenge").unwrap()
    }

    /// Accepts the consent and follows the browser back: the final response.
    async fn to_code(
        app: &axum::Router,
        state: &AppState,
        browser: &mut Browser,
        consent: &str,
    ) -> axum::response::Response {
        let resume = state
            .oauth
            .accept_consent_request(
                consent,
                vec!["openid".to_string()],
                vec![],
                crate::backend::oauth::GrantPath::Interactive { remember: false },
                serde_json::json!({}),
                serde_json::Map::new(),
                crate::oauth::claims_request::GrantedClaims::default(),
            )
            .await
            .unwrap()
            .redirect_to;
        browser.get(app, &local(&resume)).await
    }

    /// Whether `resp` clears the binding on `path`.
    fn cleared(resp: &axum::response::Response, path: &str) -> bool {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .any(|c| {
                c.starts_with("forseti_flow=;")
                    && c.contains("Expires=Thu, 01 Jan 1970")
                    && c.split("; ").any(|a| a == format!("Path={path}"))
            })
    }

    fn code_of(resp: &axum::response::Response) -> String {
        let to = location(resp);
        assert!(to.starts_with(&format!("{REDIRECT}?code=")), "{to}");
        param(&to, "code").unwrap()
    }

    fn only_binding(browser: &Browser) -> String {
        let [path] = <[String; 1]>::try_from(browser.binding_paths()).unwrap();
        path
    }

    /// `GET /oauth/consent` for `challenge`, signed in as `alice`: the status and the body.
    async fn consent_page(state: &AppState, challenge: &str) -> (StatusCode, String) {
        let resp = consent_response(state, challenge).await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn consent_response(state: &AppState, challenge: &str) -> axum::response::Response {
        use crate::backend::identity::{Identity, Session, WhoamiOutcome};
        let app = axum::Router::new()
            .route(
                "/oauth/consent",
                axum::routing::get(crate::oauth::consent::oauth_consent),
            )
            .with_state(state.clone());
        let session = Session {
            id: "sess-alice".to_string(),
            active: Some(true),
            identity: Some(Box::new(Identity {
                id: "alice".to_string(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::get(format!("/oauth/consent?consent_challenge={challenge}"))
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(crate::orgs::middleware::CachedWhoami(std::sync::Arc::new(
                WhoamiOutcome::Ok(Box::new(session)),
            )));
        app.oneshot(req).await.unwrap()
    }

    /// `(skipped, granted_claims, userinfo_claims)` of the grants of `alice`, oldest first.
    async fn claim_grants(state: &AppState) -> Vec<(i32, String, String)> {
        use crate::schema::oauth_consent_grants as g;
        use diesel::prelude::*;
        let r: anyhow::Result<_> = async {
            Ok(crate::db_interact!(state.db, |c| {
                g::table
                    .filter(g::subject.eq("alice"))
                    .order(g::handled_at.asc())
                    .select((g::skipped, g::granted_claims, g::userinfo_claims))
                    .load::<(i32, String, String)>(c)
            })?)
        }
        .await;
        r.unwrap()
    }

    /// Posts the consent form as `alice` with `fields`, then the metadata of the
    /// `oauth.consent.granted` audit row.
    async fn consent_granted_metadata(
        state: &AppState,
        challenge: &str,
        fields: &str,
    ) -> serde_json::Value {
        use crate::backend::identity::{Identity, Session, WhoamiOutcome};
        let app = axum::Router::new()
            .route(
                "/oauth/consent",
                axum::routing::post(crate::oauth::consent::oauth_consent_submit),
            )
            .with_state(state.clone());
        let session = Session {
            id: "sess-alice".to_string(),
            active: Some(true),
            identity: Some(Box::new(Identity {
                id: "alice".to_string(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::post("/oauth/consent")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(
                header::COOKIE,
                format!("{}=csrf", crate::csrf::CSRF_COOKIE_NAME),
            )
            .body(Body::from(format!(
                "_csrf=csrf&consent_challenge={challenge}&decision=accept&grant_scope=openid{fields}"
            )))
            .unwrap();
        req.extensions_mut()
            .insert(crate::orgs::middleware::CachedWhoami(std::sync::Arc::new(
                WhoamiOutcome::Ok(Box::new(session)),
            )));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        use crate::schema::audit_events as a;
        use diesel::prelude::*;
        let r: anyhow::Result<_> = async {
            Ok(crate::db_interact!(state.db, |c| {
                a::table
                    .filter(a::action.eq(crate::audit::action::OAUTH_CONSENT_GRANTED))
                    .select(a::metadata)
                    .first::<String>(c)
            })?)
        }
        .await;
        serde_json::from_str(&r.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn the_consent_audit_row_carries_the_granted_claim_names_only_when_there_are_some() {
        let (app, state) = flow_app().await;
        let email = format!(
            "&claims={}",
            crate::web::urlencode(r#"{"id_token":{"email":null},"userinfo":{"email":null}}"#)
        );
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, &email).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let metadata = consent_granted_metadata(&state, &consent, "&grant_claim_scope=email").await;
        assert_eq!(
            metadata,
            serde_json::json!({
                "scope": "openid",
                "remember": false,
                "groups_count": 0,
                "groups_truncated": false,
                "claims": {"id_token": ["email"], "userinfo": ["email"]},
            })
        );

        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, &email).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let unticked = consent_granted_metadata(&state, &consent, "").await;
        assert_eq!(
            unticked.to_string(),
            r#"{"scope":"openid","remember":false,"groups_count":0,"groups_truncated":false}"#
        );
    }

    fn is_consent_page(body: &str) -> bool {
        body.contains(r#"name="decision""#) && body.contains(r#"value="accept""#)
    }

    #[tokio::test]
    async fn a_claims_request_for_email_sends_an_unverified_address_to_verification() {
        use crate::backend::identity::{Identity, Session, VerifiableAddress};
        use crate::extractors::OptionalSession;
        use crate::oauth::login::{OAuthLoginQuery, oauth_login};

        let (app, state) = flow_app().await;
        let login = async |challenge: &str| {
            let uri: axum::http::Uri = format!("/oauth/login?login_challenge={challenge}")
                .parse()
                .unwrap();
            let query = axum::extract::Query::<OAuthLoginQuery>::try_from_uri(&uri).unwrap();
            let identity = Identity {
                id: "alice".to_string(),
                traits: Some(serde_json::json!({"email": "alice@example.com"})),
                verifiable_addresses: Some(vec![VerifiableAddress {
                    value: "alice@example.com".to_string(),
                    via: "email".to_string(),
                    status: "pending".to_string(),
                    ..VerifiableAddress::default()
                }]),
                ..Identity::default()
            };
            let session = OptionalSession::Ok {
                session: Box::new(Session {
                    id: "browser-session".to_string(),
                    identity: Some(Box::new(identity)),
                    ..Session::default()
                }),
                identity_id: "alice".to_string(),
                email: "alice@example.com".to_string(),
            };
            let resp = oauth_login(
                axum::extract::State(state.clone()),
                query,
                uri,
                axum::http::HeaderMap::new(),
                session,
            )
            .await;
            location(&resp)
        };

        let claims = crate::web::urlencode(r#"{"id_token":{"email":null}}"#);
        let challenge =
            authorize(&app, &mut Browser::default(), &format!("&claims={claims}")).await;
        let to = login(&challenge).await;
        assert!(to.starts_with("/verification?return_to="), "{to}");

        let challenge = authorize(&app, &mut Browser::default(), "").await;
        let to = login(&challenge).await;
        assert!(
            to.starts_with("https://id.example.com/oauth2/auth/resume/"),
            "{to}"
        );
    }

    #[tokio::test]
    async fn a_remembered_claims_grant_is_reused_only_while_it_covers_the_request() {
        let (app, state) = app().await;
        state
            .oauth
            .create_client(crate::backend::oauth::OAuthClient {
                scope: Some("openid email orgs".to_string()),
                ..client("app")
            })
            .await
            .unwrap();
        assert!(
            crate::oauth_client_metadata::backfill_legacy_admin(&state.db, "app")
                .await
                .unwrap()
        );
        let orgs = format!(
            "&claims={}",
            crate::web::urlencode(r#"{"userinfo":{"orgs":null}}"#)
        );
        let mut browser = Browser::default();

        let challenge = authorize(&app, &mut browser, &orgs).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (status, body) = consent_page(&state, &consent).await;
        assert_eq!(status, StatusCode::OK);
        assert!(is_consent_page(&body), "{body}");
        assert!(
            body.contains(r#"name="grant_claim_scope""#) && body.contains(r#"value="orgs""#),
            "{body}"
        );
        let mut granted = crate::oauth::claims_request::GrantedClaims::default();
        granted.names.userinfo = vec!["orgs".to_string()];
        granted
            .userinfo
            .insert("orgs".to_string(), serde_json::json!([]));
        state
            .oauth
            .accept_consent_request(
                &consent,
                vec!["openid".to_string()],
                vec![],
                crate::backend::oauth::GrantPath::Interactive { remember: true },
                serde_json::json!({}),
                serde_json::Map::new(),
                granted,
            )
            .await
            .unwrap();

        let challenge = authorize(&app, &mut browser, &orgs).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (status, body) = consent_page(&state, &consent).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!is_consent_page(&body), "{body}");
        let grants = claim_grants(&state).await;
        assert_eq!(grants.len(), 2);
        assert_eq!(
            grants[1],
            (
                1,
                r#"{"id_token":[],"userinfo":["orgs"]}"#.to_string(),
                r#"{"orgs":[]}"#.to_string()
            )
        );

        let both = format!(
            "&claims={}",
            crate::web::urlencode(r#"{"userinfo":{"orgs":null,"email":null}}"#)
        );
        let challenge = authorize(&app, &mut browser, &both).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (status, body) = consent_page(&state, &consent).await;
        assert_eq!(status, StatusCode::OK);
        assert!(is_consent_page(&body), "{body}");
        assert!(body.contains(r#"id="claim-scope-email""#), "{body}");
        assert_eq!(claim_grants(&state).await.len(), 2);
    }

    const RESOURCE: &str = "https://api.example/orders";

    /// `alice` remembers a consent to the operator's client `app` while [`RESOURCE`] is disabled.
    /// The registry row's id and the query parameter that asks for it.
    async fn remembered_without_the_resource() -> (axum::Router, AppState, Browser, i64, String) {
        let (app, state) = flow_app().await;
        crate::oauth_client_metadata::backfill_legacy_admin(&state.db, "app")
            .await
            .unwrap();
        let row = crate::oauth_native::test_support::enroll(&state.db, RESOURCE).await;
        crate::resource_registry::set_enabled(&state.db, row, false)
            .await
            .unwrap();
        let extra = format!("&resource={}", crate::web::urlencode(RESOURCE));
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, &extra).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (_, body) = consent_page(&state, &consent).await;
        assert!(is_consent_page(&body), "{body}");
        state
            .oauth
            .accept_consent_request(
                &consent,
                vec!["openid".to_string()],
                vec![],
                crate::backend::oauth::GrantPath::Interactive { remember: true },
                serde_json::json!({}),
                serde_json::Map::new(),
                crate::oauth::claims_request::GrantedClaims::default(),
            )
            .await
            .unwrap();
        (app, state, browser, row, extra)
    }

    /// `(skipped, audience)` of the grants of `alice`, oldest first.
    async fn audience_grants(state: &AppState) -> Vec<(i32, String)> {
        use crate::schema::oauth_consent_grants as g;
        use diesel::prelude::*;
        let r: anyhow::Result<_> = async {
            Ok(crate::db_interact!(state.db, |c| {
                g::table
                    .filter(g::subject.eq("alice"))
                    .order(g::handled_at.asc())
                    .select((g::skipped, g::audience))
                    .load::<(i32, String)>(c)
            })?)
        }
        .await;
        r.unwrap()
    }

    #[tokio::test]
    async fn a_disabled_resource_does_not_bring_a_remembered_consent_back() {
        let (app, state, mut browser, _, extra) = remembered_without_the_resource().await;
        for prompt in ["", "&prompt=none"] {
            let query = format!("{extra}{prompt}");
            let challenge = authorize(&app, &mut browser, &query).await;
            let consent = to_consent(&app, &state, &mut browser, &challenge).await;
            let (status, body) = consent_page(&state, &consent).await;
            assert_eq!(status, StatusCode::OK);
            assert!(!is_consent_page(&body), "{prompt}: {body}");
        }
        let none = "[]".to_string();
        assert_eq!(
            audience_grants(&state).await,
            [(0, none.clone()), (1, none.clone()), (1, none)]
        );
    }

    #[tokio::test]
    async fn a_resource_enabled_again_after_the_login_step_shows_the_page() {
        let (app, state, mut browser, row, extra) = remembered_without_the_resource().await;
        let challenge = authorize(&app, &mut browser, &extra).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        crate::resource_registry::set_enabled(&state.db, row, true)
            .await
            .unwrap();
        let resp = consent_response(&state, &consent).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let restart = location(&resp);
        assert_eq!(param(&restart, "prompt").as_deref(), Some("consent"));

        let resp = browser.get(&app, &local(&restart)).await;
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (_, body) = consent_page(&state, &consent).await;
        assert!(
            is_consent_page(&body) && body.contains("Orders API"),
            "{body}"
        );
        assert_eq!(audience_grants(&state).await.len(), 1);
    }

    #[tokio::test]
    async fn an_audience_granted_under_skip_consent_is_not_the_users_approval() {
        use crate::oauth_native::test_support::set_skip_consent;
        use crate::resource_registry::set_enabled;
        let (app, state, mut browser, row, extra) = remembered_without_the_resource().await;
        set_skip_consent(&state.oauth, "app", true).await;
        set_enabled(&state.db, row, true).await.unwrap();
        let challenge = authorize(&app, &mut browser, &extra).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        consent_page(&state, &consent).await;
        let grants = audience_grants(&state).await;
        assert_eq!(grants[1..], [(0, format!("[\"{RESOURCE}\"]"))]);

        set_skip_consent(&state.oauth, "app", false).await;
        set_enabled(&state.db, row, false).await.unwrap();
        let challenge = authorize(&app, &mut browser, &extra).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        set_enabled(&state.db, row, true).await.unwrap();
        let resp = consent_response(&state, &consent).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            param(&location(&resp), "prompt").as_deref(),
            Some("consent")
        );
        assert_eq!(audience_grants(&state).await.len(), 2);
    }

    #[tokio::test]
    async fn an_unreadable_registry_shows_the_page() {
        let (app, state, mut browser, _, extra) = remembered_without_the_resource().await;
        let dropped: anyhow::Result<usize> = async {
            use diesel::RunQueryDsl as _;
            Ok(crate::db_interact!(state.db, |c| {
                diesel::sql_query("DROP TABLE resource_registry").execute(c)
            })?)
        }
        .await;
        dropped.unwrap();
        let challenge = authorize(&app, &mut browser, &extra).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (_, body) = consent_page(&state, &consent).await;
        assert!(is_consent_page(&body), "{body}");
        assert_eq!(audience_grants(&state).await.len(), 1);
    }

    #[tokio::test]
    async fn a_skip_consent_client_is_granted_every_extra_name() {
        let (app, state) = app().await;
        state
            .oauth
            .create_client(crate::backend::oauth::OAuthClient {
                scope: Some("openid email orgs".to_string()),
                skip_consent: Some(true),
                ..client("app")
            })
            .await
            .unwrap();
        crate::oauth_client_metadata::backfill_legacy_admin(&state.db, "app")
            .await
            .unwrap();
        let claims = format!(
            "&claims={}",
            crate::web::urlencode(r#"{"id_token":{"email":null},"userinfo":{"orgs":null}}"#)
        );
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, &claims).await;
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let (status, body) = consent_page(&state, &consent).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!is_consent_page(&body), "{body}");
        assert_eq!(
            claim_grants(&state).await,
            vec![(
                0,
                r#"{"id_token":["email"],"userinfo":["orgs"]}"#.to_string(),
                r#"{"orgs":[]}"#.to_string()
            )]
        );
    }

    /// [`flow_app`] with `POST /oauth/device` and a device client `tv`.
    async fn device_app() -> (axum::Router, AppState) {
        let (app, state) = flow_app().await;
        let tv = crate::oauth_native::test_support::device_client(
            "tv",
            crate::oauth_native::clients::AUTH_BASIC,
        );
        state.oauth.create_client(tv).await.unwrap();
        let verify = axum::Router::new()
            .route(
                "/oauth/device",
                axum::routing::post(crate::oauth::device_verify::device_verify_submit),
            )
            .with_state(state.clone());
        (app.merge(verify), state)
    }

    /// `POST /oauth/device` with `user_code` in `browser`, signed in as `alice`.
    async fn confirm_code(
        app: &axum::Router,
        browser: &mut Browser,
        user_code: &str,
    ) -> axum::response::Response {
        use crate::backend::identity::{Identity, Session, WhoamiOutcome};
        let csrf = (crate::csrf::CSRF_COOKIE_NAME.to_string(), "/".to_string());
        browser.cookies.insert(csrf, "csrf".to_string());
        let session = Session {
            id: "sess-alice".to_string(),
            active: Some(true),
            identity: Some(Box::new(Identity {
                id: "alice".to_string(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::post("/oauth/device")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "_csrf=csrf&user_code={}",
                crate::web::urlencode(user_code)
            )))
            .unwrap();
        req.extensions_mut()
            .insert(crate::orgs::middleware::CachedWhoami(std::sync::Arc::new(
                WhoamiOutcome::Ok(Box::new(session)),
            )));
        browser.send(app, req).await
    }

    #[tokio::test]
    async fn a_device_login_url_completes_only_in_the_browser_that_confirmed_the_code() {
        let (app, state) = device_app().await;
        let a =
            crate::oauth_native::test_support::start_device(&state.oauth, "tv", &["openid"]).await;
        let (mut owner, mut other) = (Browser::default(), Browser::default());
        let resp = confirm_code(&app, &mut owner, &a.user_code).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let login = location(&resp);
        assert!(
            login.starts_with("https://id.example.com/oauth/login?login_challenge="),
            "{login}"
        );
        let binding = binding_set(&resp).unwrap();
        for attr in ["HttpOnly", "SameSite=Lax", "Secure", "Max-Age=1800"] {
            assert!(binding.contains(attr), "{attr}: {binding}");
        }
        assert!(owner.browser_cookie().is_some());
        let path = only_binding(&owner);

        // Whoever signs in on the login URL, only the browser that confirmed the code goes on.
        let resume = accept_login(&state, &param(&login, "login_challenge").unwrap()).await;
        assert!(resume.contains(&path), "{resume}");
        let resp = other.get(&app, &local(&resume)).await;
        assert_eq!(location(&resp), "/error");
        let resp = owner.get(&app, &local(&resume)).await;
        let to = location(&resp);
        assert!(
            to.starts_with("https://id.example.com/oauth/consent?consent_challenge="),
            "{to}"
        );
        assert!(set_cookie(&resp, "__Host-forseti_op").is_none());

        let accepted = crate::oauth_native::test_support::accept_consent(
            &state.oauth,
            &param(&to, "consent_challenge").unwrap(),
            &["openid"],
            &[],
            false,
        )
        .await
        .unwrap();
        let resp = other.get(&app, &local(&accepted.redirect_to)).await;
        assert_eq!(location(&resp), "/error");
        let resp = owner.get(&app, &local(&accepted.redirect_to)).await;
        assert_eq!(location(&resp), "https://id.example.com/oauth/device/done");
        assert!(cleared(&resp, &path));
        assert!(owner.binding_paths().is_empty());
    }

    #[tokio::test]
    async fn a_refused_user_code_binds_nothing() {
        let (app, state) = device_app().await;
        let a =
            crate::oauth_native::test_support::start_device(&state.oauth, "tv", &["openid"]).await;
        let resp = confirm_code(&app, &mut Browser::default(), &a.user_code).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let resp = confirm_code(&app, &mut Browser::default(), &a.user_code).await;
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "a confirmed code stays confirmable until it is settled"
        );
        crate::oauth_native::test_support::approve_device(
            &state.oauth,
            &a.device_code,
            "alice",
            &["openid"],
        )
        .await;
        for code in ["BCDF-GHJK", a.user_code.as_str()] {
            let mut browser = Browser::default();
            let resp = confirm_code(&app, &mut browser, code).await;
            assert_eq!(resp.status(), StatusCode::OK, "{code}");
            assert!(binding_set(&resp).is_none(), "{code}");
            assert!(browser.browser_cookie().is_none(), "{code}");
        }
    }

    #[tokio::test]
    async fn the_binding_survives_the_hop_to_consent_and_goes_with_the_code() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let challenge = authorize(&app, &mut browser, "").await;
        let path = only_binding(&browser);
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        assert!(
            browser.sent.contains("forseti_flow="),
            "the resume carried it"
        );
        assert_eq!(browser.binding_paths(), std::slice::from_ref(&path));

        let resp = to_code(&app, &state, &mut browser, &consent).await;
        code_of(&resp);
        assert!(cleared(&resp, &path));
        assert!(browser.binding_paths().is_empty());
    }

    #[tokio::test]
    async fn error_responses_clear_the_binding() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();

        let challenge = authorize(&app, &mut browser, "").await;
        let path = only_binding(&browser);
        let resume = state
            .oauth
            .reject_login_request(&challenge, "login_required", "x")
            .await
            .unwrap()
            .redirect_to;
        let resp = browser.get(&app, &local(&resume)).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a login rejection is a document"
        );
        assert!(cleared(&resp, &path));

        let challenge = authorize(&app, &mut browser, "").await;
        let path = only_binding(&browser);
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let resume = state
            .oauth
            .reject_consent_request(&consent, "access_denied", "x")
            .await
            .unwrap()
            .redirect_to;
        let resp = browser.get(&app, &local(&resume)).await;
        assert_eq!(
            param(&location(&resp), "error").as_deref(),
            Some("access_denied")
        );
        assert!(cleared(&resp, &path));
        assert!(browser.binding_paths().is_empty());
    }

    #[tokio::test]
    async fn two_concurrent_authorizes_in_one_browser_both_stay_bound_and_complete() {
        let (app, state) = flow_app().await;
        let mut first = Browser::default();
        // Two jars without a browser cookie would each be minted their own.
        authorize(&app, &mut first, "").await;
        // Two tabs send from the same jar before either response lands.
        let mut second = first.clone();
        let (a, b) = tokio::join!(
            authorize(&app, &mut first, ""),
            authorize(&app, &mut second, "")
        );
        first.cookies.extend(second.cookies);
        assert_eq!(first.binding_paths().len(), 3);

        let consent_a = to_consent(&app, &state, &mut first, &a).await;
        let consent_b = to_consent(&app, &state, &mut first, &b).await;
        let code_a = code_of(&to_code(&app, &state, &mut first, &consent_a).await);
        let code_b = code_of(&to_code(&app, &state, &mut first, &consent_b).await);
        assert_ne!(code_a, code_b);
        assert_eq!(first.binding_paths().len(), 1);
    }

    #[tokio::test]
    async fn eight_pending_flows_all_stay_bound() {
        let (app, state) = flow_app().await;
        let mut browser = Browser::default();
        let mut challenges = Vec::new();
        for _ in 0..8 {
            challenges.push(authorize(&app, &mut browser, "").await);
        }
        assert_eq!(browser.binding_paths().len(), 8);
        for challenge in &challenges {
            to_consent(&app, &state, &mut browser, challenge).await;
            assert_eq!(
                browser.sent.matches("forseti_flow=").count(),
                1,
                "a resume carries only its own binding"
            );
        }
        assert_eq!(browser.binding_paths().len(), 8);
    }

    #[tokio::test]
    async fn authorize_sets_the_browser_cookie_once_and_reuses_it() {
        let (app, _) = flow_app().await;
        let mut browser = Browser::default();
        let resp = browser.get(&app, &authorize_query("")).await;
        let set = set_cookie(&resp, "__Host-forseti_browser").unwrap();
        for attr in [
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Secure",
            "Max-Age=2592000",
        ] {
            assert!(set.split("; ").any(|a| a == attr), "{attr}: {set}");
        }
        let value = browser.browser_cookie().unwrap();
        for _ in 0..2 {
            let resp = browser.get(&app, &authorize_query("")).await;
            assert!(set_cookie(&resp, "__Host-forseti_browser").is_none());
        }
        assert_eq!(browser.browser_cookie(), Some(value));

        let key = ("__Host-forseti_browser".to_string(), "/".to_string());
        browser.cookies.insert(key, "1.00.00".to_string());
        let resp = browser.get(&app, &authorize_query("")).await;
        assert!(set_cookie(&resp, "__Host-forseti_browser").is_some());
        assert_ne!(browser.browser_cookie().as_deref(), Some("1.00.00"));
    }

    #[tokio::test]
    async fn a_binding_planted_in_another_browser_is_refused() {
        let (app, state) = flow_app().await;
        let mut owner = Browser::default();
        let challenge = authorize(&app, &mut owner, "").await;
        let resume = accept_login(&state, &challenge).await;
        let key = ("forseti_flow".to_string(), only_binding(&owner));
        let planted = owner.cookies[&key].clone();

        let mut with_own_cookie = Browser::default();
        authorize(&app, &mut with_own_cookie, "").await;
        for victim in [&mut with_own_cookie, &mut Browser::default()] {
            victim.cookies.insert(key.clone(), planted.clone());
            let resp = victim.get(&app, &local(&resume)).await;
            assert!(victim.sent.contains(&planted));
            assert_eq!(location(&resp), "/error");
            assert!(set_cookie(&resp, "__Host-forseti_op").is_none());
            assert!(set_cookie(&resp, "__Host-forseti_browser").is_none());
        }

        let resp = owner.get(&app, &local(&resume)).await;
        assert!(
            location(&resp).starts_with("https://id.example.com/oauth/consent?consent_challenge=")
        );
    }

    #[tokio::test]
    async fn another_flows_binding_on_this_flows_path_is_refused() {
        let (app, state) = flow_app().await;
        let mut owner = Browser::default();
        let challenge = authorize(&app, &mut owner, "").await;
        let resume = accept_login(&state, &challenge).await;
        let owner_path = only_binding(&owner);

        let mut attacker = Browser::default();
        authorize(&app, &mut attacker, "").await;
        let own = ("forseti_flow".to_string(), only_binding(&attacker));
        let value = attacker.cookies.remove(&own).unwrap();
        attacker
            .cookies
            .insert(("forseti_flow".to_string(), owner_path), value);

        let resp = attacker.get(&app, &local(&resume)).await;
        assert!(attacker.sent.contains("forseti_flow="));
        assert_eq!(location(&resp), "/error");
        assert!(set_cookie(&resp, "__Host-forseti_op").is_none());

        let resp = owner.get(&app, &local(&resume)).await;
        assert!(
            location(&resp).starts_with("https://id.example.com/oauth/consent?consent_challenge=")
        );
    }

    #[tokio::test]
    async fn a_resume_path_naming_another_flow_is_refused() {
        let (app, state) = flow_app().await;
        let mut owner = Browser::default();
        let challenge = authorize(&app, &mut owner, "").await;
        let resume = accept_login(&state, &challenge).await;
        let owner_path = only_binding(&owner);

        // The attacker's own, valid binding, presented with the owner's verifier.
        let mut attacker = Browser::default();
        authorize(&app, &mut attacker, "").await;
        let attacker_path = only_binding(&attacker);
        let swapped = local(&resume).replace(&owner_path, &attacker_path);
        let resp = attacker.get(&app, &swapped).await;
        assert!(attacker.sent.contains("forseti_flow="));
        assert_eq!(location(&resp), "/error");
        assert!(set_cookie(&resp, "__Host-forseti_op").is_none());
        assert!(set_cookie(&resp, "forseti_flow").is_none());

        // The same within one browser holding both bindings.
        let other = authorize(&app, &mut owner, "").await;
        let other_path = owner
            .binding_paths()
            .into_iter()
            .find(|p| *p != owner_path)
            .unwrap();
        let resp = owner
            .get(&app, &local(&resume).replace(&owner_path, &other_path))
            .await;
        assert_eq!(location(&resp), "/error");

        let resp = owner.get(&app, &local(&resume)).await;
        assert!(
            location(&resp).starts_with("https://id.example.com/oauth/consent?consent_challenge=")
        );
        assert!(state.oauth.get_login_request(&other).await.is_ok());
    }

    // --- CIMD -------------------------------------------------------------------

    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    /// Refuses connections, so a CIMD fetch of it fails.
    const DEAD_DOC: &str = "http://127.0.0.1:1/doc";

    async fn cimd_app(ip_rate_per_minute: Option<u32>) -> (axum::Router, AppState) {
        let (app, state) = app_with(|cfg| {
            cfg.oauth.cimd.allow_private_targets = true;
            cfg.oauth.cimd.ip_rate_per_minute = ip_rate_per_minute;
        })
        .await;
        state.oauth.create_client(client("app")).await.unwrap();
        (app, state)
    }

    async fn serve_cimd_doc() -> String {
        serve_cimd_doc_with_logo("https://cimd.example/logo.png").await
    }

    async fn serve_cimd_doc_with_logo(logo_uri: &str) -> String {
        serve_cimd_doc_with(serde_json::json!({ "logo_uri": logo_uri })).await
    }

    /// Serves a CIMD document, `fields` over a valid one, on a loopback port; its URL is the
    /// client_id.
    async fn serve_cimd_doc_with(fields: serde_json::Value) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/doc", listener.local_addr().unwrap());
        let mut body = serde_json::json!({
            "client_id": url,
            "client_name": "cimd-fixture",
            "client_uri": "https://cimd.example/",
            "logo_uri": "https://cimd.example/logo.png",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        });
        for (k, v) in fields.as_object().unwrap() {
            body[k] = v.clone();
        }
        let body = body.to_string();
        let doc = axum::Router::new().route(
            "/doc",
            axum::routing::get(move || {
                let body = body.clone();
                async move { ([(header::CONTENT_TYPE, "application/json")], body) }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, doc).await.unwrap() });
        url
    }

    fn cimd_query(client_id: &str, redirect_uri: &str, extra: &str) -> String {
        format!(
            "/oauth2/authorize?client_id={}&redirect_uri={}&response_type=code&scope=openid\
             &state=xyz&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
            crate::web::urlencode(client_id),
            crate::web::urlencode(redirect_uri)
        )
    }

    async fn body_text(resp: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn assert_rate_limited_body(resp: axum::response::Response) {
        let body: serde_json::Value = serde_json::from_str(&body_text(resp).await).unwrap();
        assert_eq!(body, json!({ "error_description": "too many requests" }));
    }

    fn is_login_page(resp: &axum::response::Response) -> bool {
        resp.status() == StatusCode::SEE_OTHER
            && location(resp).starts_with("https://id.example.com/oauth/login?login_challenge=")
    }

    #[tokio::test]
    async fn a_cimd_client_id_is_registered_before_the_client_lookup() {
        let (app, state) = cimd_app(None).await;
        let url = serve_cimd_doc().await;
        let resp = Browser::default()
            .get(
                &app,
                &cimd_query(&url, "http://127.0.0.1:43210/callback", ""),
            )
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());

        let registered = state.oauth.get_client(&url).await.unwrap();
        assert_eq!(
            registered.token_endpoint_auth_method.as_deref(),
            Some("none")
        );
        assert_eq!(
            registered.redirect_uris.unwrap(),
            ["http://127.0.0.1/callback"],
            "no loopback literal is stored"
        );
        assert_eq!(
            registered.client_uri.as_deref(),
            Some("https://cimd.example/")
        );
        assert_eq!(
            registered.logo_uri.as_deref(),
            Some("https://cimd.example/logo.png")
        );
        let meta = crate::oauth_client_metadata::get(&state.db, &url)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(meta.source, crate::oauth_client_metadata::source::CIMD);
    }

    #[tokio::test]
    async fn a_cimd_logo_the_store_refuses_is_dropped_and_the_client_registers() {
        let (app, state) = cimd_app(None).await;
        let url = serve_cimd_doc_with_logo("https://cimd.example/logo.png#frag").await;
        let resp = Browser::default()
            .get(&app, &cimd_query(&url, "http://127.0.0.1/callback", ""))
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
        let registered = state.oauth.get_client(&url).await.unwrap();
        assert_eq!(registered.logo_uri, None);
        assert_eq!(
            registered.client_uri.as_deref(),
            Some("https://cimd.example/")
        );
    }

    #[tokio::test]
    async fn a_cimd_documents_logout_uris_are_not_read() {
        let (app, state) = cimd_app(None).await;
        let url = serve_cimd_doc_with(serde_json::json!({
            "backchannel_logout_uri": "http://127.0.0.1/bcl",
            "frontchannel_logout_uri": "https://cimd.example/fcl",
        }))
        .await;
        let resp = Browser::default()
            .get(&app, &cimd_query(&url, "http://127.0.0.1/callback", ""))
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
        let registered = state.oauth.get_client(&url).await.unwrap();
        assert_eq!(registered.backchannel_logout_uri, None);
        assert_eq!(registered.frontchannel_logout_uri, None);
    }

    #[tokio::test]
    async fn a_failing_cimd_document_is_a_plain_400() {
        let (app, state) = cimd_app(None).await;
        let resp = Browser::default()
            .get(&app, &cimd_query(DEAD_DOC, "http://127.0.0.1/callback", ""))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(body_text(resp).await.starts_with("cimd: "));
        assert!(
            state
                .oauth
                .get_client_opt(DEAD_DOC)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_cimd_limit_refuses_once_spent_and_leaves_other_clients_alone() {
        let (app, _) = cimd_app(Some(1)).await;
        let mut browser = Browser::default();
        let query = cimd_query(DEAD_DOC, "http://127.0.0.1/callback", "");
        let resp = browser.get(&app, &query).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = browser.get(&app, &query).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        let resp = browser.get(&app, &authorize_query("")).await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
    }

    #[tokio::test]
    async fn a_known_cimd_client_is_not_charged_against_the_cimd_limit() {
        let (app, state) = cimd_app(Some(1)).await;
        let url = serve_cimd_doc().await;
        crate::oauth_client_metadata::insert_or_get_cimd(&state.db, &url, chrono::Utc::now())
            .await
            .unwrap();
        let mut browser = Browser::default();
        for _ in 0..3 {
            let resp = browser
                .get(&app, &cimd_query(&url, "http://127.0.0.1/callback", ""))
                .await;
            assert!(is_login_page(&resp), "{:?}", resp.headers());
        }
    }

    #[tokio::test]
    async fn a_known_cimd_clients_rejections_are_limited_and_never_block_its_sign_in() {
        let (app, state) = cimd_app(Some(1)).await;
        let url = serve_cimd_doc().await;
        crate::oauth_client_metadata::insert_or_get_cimd(&state.db, &url, chrono::Utc::now())
            .await
            .unwrap();
        crate::oauth_client_metadata::set_cimd_doc_hash(&state.db, &url, "earlier")
            .await
            .unwrap();
        let mut browser = Browser::default();
        let mismatch = cimd_query(&url, "https://elsewhere.example/cb", "");
        let resp = browser.get(&app, &mismatch).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let resp = browser.get(&app, &mismatch).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));

        let resp = browser
            .get(&app, &cimd_query(&url, "http://127.0.0.1/callback", ""))
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
    }

    #[tokio::test]
    async fn an_unseen_cimd_client_is_refused_at_the_cimd_limit() {
        let (app, _) = cimd_app(Some(1)).await;
        let mut browser = Browser::default();
        let resp = browser
            .get(
                &app,
                &cimd_query(&serve_cimd_doc().await, "http://127.0.0.1/callback", ""),
            )
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
        let resp = browser
            .get(
                &app,
                &cimd_query(&serve_cimd_doc().await, "http://127.0.0.1/callback", ""),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn a_repeated_parameter_skips_cimd_and_fails_validation() {
        let (app, _) = cimd_app(Some(1)).await;
        let mut browser = Browser::default();
        let resp = browser
            .get(
                &app,
                &cimd_query(DEAD_DOC, "http://127.0.0.1/callback", "&state=again"),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), UNKNOWN_CLIENT);

        // The skipped request spent nothing from the CIMD limit.
        let resp = browser
            .get(&app, &cimd_query(DEAD_DOC, "http://127.0.0.1/callback", ""))
            .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_cold_path_keeps_only_the_documents_redirect_uris() {
        let (app, state) = cimd_app(None).await;
        let url = serve_cimd_doc().await;
        let mut browser = Browser::default();
        let query = cimd_query(&url, "http://127.0.0.1:43210/callback", "");
        assert!(is_login_page(&browser.get(&app, &query).await));

        // The row as an earlier document left it: one more URI and another hash.
        let mut row = state.oauth.get_client(&url).await.unwrap();
        row.redirect_uris = Some(vec![
            "http://127.0.0.1/callback".to_string(),
            "https://dropped.example/cb".to_string(),
        ]);
        state.oauth.update_client(&url, row).await.unwrap();
        crate::oauth_client_metadata::set_cimd_doc_hash(&state.db, &url, "earlier")
            .await
            .unwrap();

        assert!(is_login_page(&browser.get(&app, &query).await));
        let row = state.oauth.get_client(&url).await.unwrap();
        assert_eq!(row.redirect_uris.unwrap(), ["http://127.0.0.1/callback"]);
    }

    #[tokio::test]
    async fn another_loopback_port_takes_the_warm_path() {
        let (app, state) = cimd_app(None).await;
        let url = serve_cimd_doc().await;
        let mut browser = Browser::default();
        let resp = browser
            .get(
                &app,
                &cimd_query(&url, "http://127.0.0.1:43210/callback", ""),
            )
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());

        // A cold-path upsert would reset the name from the document.
        let mut row = state.oauth.get_client(&url).await.unwrap();
        row.client_name = Some("warm-canary".to_string());
        state.oauth.update_client(&url, row).await.unwrap();

        let resp = browser
            .get(
                &app,
                &cimd_query(&url, "http://127.0.0.1:43211/callback", ""),
            )
            .await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
        let row = state.oauth.get_client(&url).await.unwrap();
        assert_eq!(row.client_name.as_deref(), Some("warm-canary"));
        assert_eq!(row.redirect_uris.unwrap(), ["http://127.0.0.1/callback"]);
    }

    // --- Request objects ------------------------------------------------------

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::{Value, json};

    use crate::backend::oauth::LoginRequest;
    use crate::oauth_native::Alg;
    use crate::oauth_native::keys::KeySet;

    /// A loopback server: `GET /{name}` answers the body stored under `name` and counts the
    /// request; `/redirect` answers 302 to `/obj`.
    #[derive(Clone, Default)]
    struct ObjectStub {
        base: String,
        bodies: Arc<Mutex<HashMap<String, String>>>,
        hits: Arc<Mutex<HashMap<String, usize>>>,
    }

    impl ObjectStub {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stub = Self {
                base: format!("http://{}", listener.local_addr().unwrap()),
                ..Self::default()
            };
            let app = axum::Router::new()
                .route("/{name}", axum::routing::get(serve_object))
                .with_state(stub.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            stub
        }

        fn serve(&self, name: &str, body: String) {
            self.bodies.lock().unwrap().insert(name.to_string(), body);
        }

        fn url(&self, name: &str) -> String {
            format!("{}/{name}", self.base)
        }

        fn hits(&self, name: &str) -> usize {
            self.hits.lock().unwrap().get(name).copied().unwrap_or(0)
        }
    }

    async fn serve_object(
        axum::extract::State(stub): axum::extract::State<ObjectStub>,
        axum::extract::Path(name): axum::extract::Path<String>,
    ) -> axum::response::Response {
        use axum::response::IntoResponse;
        *stub.hits.lock().unwrap().entry(name.clone()).or_default() += 1;
        if name == "redirect" {
            return (StatusCode::FOUND, [(header::LOCATION, "/obj")]).into_response();
        }
        match stub.bodies.lock().unwrap().get(&name) {
            Some(body) => body.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn client_key_pairs() -> KeySet {
        crate::oauth_native::keys::load_or_bootstrap(
            &crate::db::test_pool().await,
            &crate::seal::SealKey::new(&[7; 32]),
        )
        .await
        .unwrap()
    }

    /// The claims of a valid object for `app`, `overrides` applied; a `null` removes a claim.
    fn object_claims(overrides: Value) -> Value {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": "app",
            "aud": "https://id.example.com",
            "exp": now + 300,
            "client_id": "app",
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid",
            "state": "xyz",
        });
        for (k, v) in overrides.as_object().unwrap() {
            if v.is_null() {
                claims.as_object_mut().unwrap().remove(k);
            } else {
                claims[k] = v.clone();
            }
        }
        claims
    }

    fn sign_object(keys: &KeySet, alg: Alg, claims: &Value) -> String {
        sign_typed(keys, alg, claims, "oauth-authz-req+jwt")
    }

    fn sign_typed(keys: &KeySet, alg: Alg, claims: &Value, typ: &str) -> String {
        let mut header = jsonwebtoken::Header::new(alg.jwt());
        header.kid = Some(keys.signing_for(alg).kid.clone());
        header.typ = Some(typ.to_string());
        jsonwebtoken::encode(&header, claims, &keys.signing_for(alg).key).unwrap()
    }

    fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(v.to_string())
    }

    /// The routes with `app` registered with `keys` and `extra`; `allow_private` opens the
    /// private-target hatch.
    async fn object_app(
        keys: Option<&KeySet>,
        extra: Value,
        allow_private: bool,
    ) -> (axum::Router, AppState) {
        let (app, state) =
            app_with(|cfg| cfg.oauth.cimd.allow_private_targets = allow_private).await;
        let mut fields = extra.as_object().unwrap().clone();
        if let Some(keys) = keys {
            fields.insert("jwks".to_string(), json!({ "keys": keys.public_jwks() }));
        }
        state
            .oauth
            .create_client(crate::backend::oauth::OAuthClient {
                extra: fields,
                ..client("app")
            })
            .await
            .unwrap();
        (app, state)
    }

    /// The error a response sends to [`REDIRECT`], and its `state`.
    fn client_error(resp: &axum::response::Response) -> (String, Option<String>) {
        let to = location(resp);
        assert!(to.starts_with(REDIRECT), "{to}");
        assert_eq!(param(&to, "iss").as_deref(), Some("https://id.example.com"));
        assert!(binding_set(resp).is_none());
        (param(&to, "error").unwrap(), param(&to, "state"))
    }

    fn with_request(object: &str) -> String {
        authorize_query(&format!("&request={}", crate::web::urlencode(object)))
    }

    fn with_request_uri(uri: &str) -> String {
        authorize_query(&format!("&request_uri={}", crate::web::urlencode(uri)))
    }

    async fn login_of(state: &AppState, resp: &axum::response::Response) -> LoginRequest {
        assert!(is_login_page(resp), "{:?}", resp.headers());
        let challenge = param(&location(resp), "login_challenge").unwrap();
        state.oauth.get_login_request(&challenge).await.unwrap()
    }

    #[tokio::test]
    async fn signed_request_object_overrides_the_query() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let claims = object_claims(json!({
            "state": "from-object",
            "scope": "openid email",
            "nonce": "n-1",
            "login_hint": "bob@example.com",
        }));
        for (alg, path) in [
            (Alg::Rs256, "/oauth2/authorize"),
            (Alg::Es256, "/oauth2/auth"),
        ] {
            let uri = with_request(&sign_object(&keys, alg, &claims))
                .replace("/oauth2/authorize", path)
                + "&nonce=from-query";
            let resp = Browser::default().get(&app, &uri).await;
            let login = login_of(&state, &resp).await;
            assert_eq!(
                param(&login.request_url, "state").as_deref(),
                Some("from-object")
            );
            assert_eq!(param(&login.request_url, "nonce").as_deref(), Some("n-1"));
            assert_eq!(
                login.requested_scope.unwrap(),
                ["openid".to_string(), "email".to_string()]
            );
            assert_eq!(
                login.oidc_context.unwrap().login_hint.as_deref(),
                Some("bob@example.com")
            );
        }

        // A POST is answered as the same GET, and the code reaches the client with the object's
        // state.
        let object = sign_object(&keys, Alg::Rs256, &claims);
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", "app"),
                ("response_type", "code"),
                ("scope", "openid"),
                ("state", "xyz"),
                ("redirect_uri", REDIRECT),
                ("request", object.as_str()),
            ])
            .finish();
        let mut browser = Browser::default();
        let resp = browser
            .send(
                &app,
                Request::post("/oauth2/authorize")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await;
        let resp = browser.get(&app, &local(&location(&resp))).await;
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let consent = to_consent(&app, &state, &mut browser, &challenge).await;
        let resp = to_code(&app, &state, &mut browser, &consent).await;
        code_of(&resp);
        assert_eq!(
            param(&location(&resp), "state").as_deref(),
            Some("from-object")
        );
    }

    #[tokio::test]
    async fn alg_none_is_invalid_request_object() {
        let keys = client_key_pairs().await;
        let (app, _) = object_app(Some(&keys), json!({}), false).await;
        let claims = object_claims(json!({}));
        let unsigned = format!("{}.{}.", b64(&json!({ "alg": "none" })), b64(&claims));
        let hmac = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"0123456789abcdef0123456789abcdef").unwrap(),
        )
        .unwrap();
        let jwe = format!(
            "{}.a.b.c.d",
            b64(&json!({ "alg": "RSA-OAEP", "enc": "A256GCM" }))
        );
        let signed = sign_object(&keys, Alg::Rs256, &claims);
        let (_, rest) = signed.split_once('.').unwrap();
        let with_enc = format!(
            "{}.{rest}",
            b64(&json!({ "alg": "RS256", "enc": "A256GCM", "kid": keys.signing().kid }))
        );
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.typ = Some("at+jwt".to_string());
        let wrong_typ =
            jsonwebtoken::encode(&header, &claims, &keys.signing_for(Alg::Rs256).key).unwrap();
        let other_key = crate::oauth_native::keys::load_or_bootstrap(
            &crate::db::test_pool().await,
            &crate::seal::SealKey::new(&[8; 32]),
        )
        .await
        .unwrap();
        let foreign = sign_object(&other_key, Alg::Rs256, &claims);
        let padded = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "nonce": "x".repeat(8 * 1024) })),
        );
        for (name, object) in [
            ("none", unsigned.as_str()),
            ("HS256", &hmac),
            ("JWE", &jwe),
            ("enc header", &with_enc),
            ("typ", &wrong_typ),
            ("unknown key", &foreign),
            ("over 8 KiB", &padded),
            ("garbage", "not-a-jwt"),
        ] {
            let resp = Browser::default().get(&app, &with_request(object)).await;
            let (error, state) = client_error(&resp);
            assert_eq!(error, "invalid_request_object", "{name}");
            assert_eq!(state.as_deref(), Some("xyz"), "{name}");
        }
    }

    #[tokio::test]
    async fn client_id_or_response_type_mismatch_is_refused() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        for (overrides, typ) in [
            (json!({ "client_id": "other" }), "oauth-authz-req+jwt"),
            (json!({ "client_id": null }), "oauth-authz-req+jwt"),
            (json!({ "client_id": 7 }), "oauth-authz-req+jwt"),
            (json!({ "client_id": 7 }), "JWT"),
            (json!({ "response_type": "token" }), "JWT"),
            (json!({ "response_type": null }), "oauth-authz-req+jwt"),
        ] {
            let claims = object_claims(overrides.clone());
            let object = sign_typed(&keys, Alg::Es256, &claims, typ);
            let resp = Browser::default().get(&app, &with_request(&object)).await;
            let (error, state) = client_error(&resp);
            assert_eq!(error, "invalid_request_object", "{overrides} {typ}");
            assert_eq!(state.as_deref(), Some("xyz"));
        }
        // Without a JAR typ the query must carry response_type itself; with one it is ignored.
        let without = |object: &str| with_request(object).replace("&response_type=code", "");
        let claims = object_claims(json!({}));
        let object = sign_typed(&keys, Alg::Es256, &claims, "JWT");
        let resp = Browser::default().get(&app, &without(&object)).await;
        assert_eq!(client_error(&resp).0, "invalid_request_object");
        let object = sign_object(&keys, Alg::Es256, &claims);
        let resp = Browser::default().get(&app, &without(&object)).await;
        login_of(&state, &resp).await;
        // A plain object without client_id and response_type takes them from the query.
        let claims = object_claims(json!({ "client_id": null, "response_type": null }));
        let object = sign_typed(&keys, Alg::Es256, &claims, "JWT");
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        login_of(&state, &resp).await;
    }

    #[tokio::test]
    async fn object_claims_and_parameters_are_checked() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let now = chrono::Utc::now().timestamp();
        for (overrides, want) in [
            (json!({ "iss": "other" }), "invalid_request_object"),
            (
                json!({ "aud": "https://elsewhere.example" }),
                "invalid_request_object",
            ),
            (
                json!({ "aud": ["https://elsewhere.example"] }),
                "invalid_request_object",
            ),
            (json!({ "exp": now - 3600 }), "invalid_request_object"),
            (json!({ "exp": "soon" }), "invalid_request_object"),
            (json!({ "nbf": now + 3600 }), "invalid_request_object"),
            (json!({ "request": "x" }), "invalid_request_object"),
            (
                json!({ "request_uri": "https://app.example/r" }),
                "invalid_request_object",
            ),
            (json!({ "max_age": -1 }), "invalid_request_object"),
            (json!({ "max_age": 1.5 }), "invalid_request_object"),
            (json!({ "prompt": ["login"] }), "invalid_request_object"),
            (json!({ "state": 7 }), "invalid_request_object"),
            (json!({ "resource": [7] }), "invalid_request_object"),
        ] {
            let object = sign_object(&keys, Alg::Rs256, &object_claims(overrides.clone()));
            let resp = Browser::default().get(&app, &with_request(&object)).await;
            let (error, state) = client_error(&resp);
            assert_eq!(error, want, "{overrides}");
            assert_eq!(state.as_deref(), Some("xyz"), "{overrides}");
        }
        // Without a JAR typ the query's scope must agree on openid.
        let claims = object_claims(json!({ "scope": "email" }));
        let object = sign_typed(&keys, Alg::Rs256, &claims, "JWT");
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        assert_eq!(client_error(&resp).0, "invalid_request");

        // Object values pass the rules query values do; the error goes out with its state.
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "scope": "openid admin", "state": "s-obj" })),
        );
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        assert_eq!(
            client_error(&resp),
            ("invalid_scope".to_string(), Some("s-obj".to_string()))
        );
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "redirect_uri": "https://evil.example/cb" })),
        );
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        assert_eq!(location(&resp), UNREGISTERED_REDIRECT);

        // Without iss, aud and exp, and with aud as an array and repeatable values as arrays.
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({
                "iss": null, "exp": null, "aud": ["https://id.example.com", "x"],
                "resource": ["https://api.example/a", "https://api.example/b"],
            })),
        );
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        let login = login_of(&state, &resp).await;
        let url = url::Url::parse(&login.request_url).unwrap();
        let resources: Vec<String> = url
            .query_pairs()
            .filter(|(k, _)| k == "resource")
            .map(|(_, v)| v.into_owned())
            .collect();
        assert_eq!(
            resources,
            ["https://api.example/a", "https://api.example/b"]
        );
    }

    #[tokio::test]
    async fn request_uri_must_be_pre_registered() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let registered = stub.url("obj");
        let (app, state) =
            object_app(Some(&keys), json!({ "request_uris": [registered] }), true).await;
        let object = sign_object(&keys, Alg::Rs256, &object_claims(json!({ "state": "s" })));
        stub.serve("obj", object.clone());
        stub.serve("other", object.clone());

        for uri in [
            stub.url("other"),
            format!("{registered}#frag"),
            format!("{registered}/"),
            format!("{registered}?x=1"),
        ] {
            let resp = Browser::default().get(&app, &with_request_uri(&uri)).await;
            let (error, state) = client_error(&resp);
            assert_eq!(error, "invalid_request_uri", "{uri}");
            assert_eq!(state.as_deref(), Some("xyz"));
        }
        assert_eq!((stub.hits("obj"), stub.hits("other")), (0, 0));

        let both =
            with_request_uri(&registered) + &format!("&request={}", crate::web::urlencode(&object));
        let resp = Browser::default().get(&app, &both).await;
        assert_eq!(client_error(&resp).0, "invalid_request");

        let resp = Browser::default()
            .get(
                &app,
                &with_request_uri(&registered).replace("client_id=app", "client_id=ghost"),
            )
            .await;
        assert_eq!(location(&resp), UNKNOWN_CLIENT);
        assert_eq!(stub.hits("obj"), 0);

        let resp = Browser::default()
            .get(&app, &with_request_uri(&registered))
            .await;
        let login = login_of(&state, &resp).await;
        assert_eq!(param(&login.request_url, "state").as_deref(), Some("s"));
        assert_eq!(stub.hits("obj"), 1);
    }

    #[tokio::test]
    async fn request_uri_is_fetched_through_outbound() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let names = ["obj", "redirect", "big", "over-8-kib", "missing"];
        let uris: Vec<String> = names.iter().map(|n| stub.url(n)).collect();
        let (app, state) = object_app(Some(&keys), json!({ "request_uris": uris }), true).await;
        let object = sign_object(&keys, Alg::Rs256, &object_claims(json!({})));
        stub.serve("obj", format!("{object}\n"));
        stub.serve("big", format!("{object}{}", " ".repeat(16 * 1024)));
        let padded = object_claims(json!({ "nonce": "x".repeat(7 * 1024) }));
        stub.serve("over-8-kib", sign_object(&keys, Alg::Rs256, &padded));

        let resp = Browser::default()
            .get(&app, &with_request_uri(&stub.url("obj")))
            .await;
        login_of(&state, &resp).await;
        for name in ["redirect", "big", "over-8-kib", "missing"] {
            let resp = Browser::default()
                .get(&app, &with_request_uri(&stub.url(name)))
                .await;
            assert_eq!(client_error(&resp).0, "invalid_request_uri", "{name}");
        }
        assert_eq!(
            names.map(|n| stub.hits(n)),
            [1, 1, 1, 1, 1],
            "one fetch each, no redirect followed"
        );

        // Every fetch counts towards the client's ceiling; past it, nothing is fetched.
        while state.oauth.request_uri_fetches.per_client.admit("app") {}
        let resp = Browser::default()
            .get(&app, &with_request_uri(&stub.url("obj")))
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request_uri");
        assert_eq!(stub.hits("obj"), 1);
    }

    /// GET `uri` from `ip`, without cookies.
    async fn get_from(app: &axum::Router, uri: &str, ip: &str) -> axum::response::Response {
        let mut req = Request::get(uri).body(Body::empty()).unwrap();
        let addr = std::net::SocketAddr::new(ip.parse().unwrap(), 443);
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        app.clone().oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn one_ip_cannot_drain_another_ips_request_uri_budget() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let (app, state) = object_app(
            Some(&keys),
            json!({ "request_uris": [stub.url("obj")] }),
            true,
        )
        .await;
        stub.serve(
            "obj",
            sign_object(&keys, Alg::Rs256, &object_claims(json!({}))),
        );
        let uri = with_request_uri(&stub.url("obj"));
        let mut admitted = 0;
        loop {
            let resp = get_from(&app, &uri, "198.51.100.1").await;
            if !is_login_page(&resp) {
                assert_eq!(client_error(&resp).0, "invalid_request_uri");
                break;
            }
            admitted += 1;
            assert!(admitted <= 100, "never limited");
        }
        assert_eq!(
            admitted,
            super::super::authorize::REQUEST_URI_FETCHES_PER_IP
        );
        assert_eq!(stub.hits("obj"), admitted);

        // Another /64 of the same IPv6 network shares nothing with the first address.
        let resp = get_from(&app, &uri, "203.0.113.9").await;
        login_of(&state, &resp).await;
        let resp = get_from(&app, &uri, "2001:db8:1:2::1").await;
        login_of(&state, &resp).await;
        for _ in 1..super::super::authorize::REQUEST_URI_FETCHES_PER_IP {
            assert!(is_login_page(
                &get_from(&app, &uri, "2001:db8:1:2::ffff").await
            ));
        }
        let resp = get_from(&app, &uri, "2001:db8:1:2:abcd::1").await;
        assert_eq!(client_error(&resp).0, "invalid_request_uri", "same /64");
        assert!(is_login_page(
            &get_from(&app, &uri, "2001:db8:1:3::1").await
        ));
    }

    #[tokio::test]
    async fn an_undeliverable_request_fetches_nothing() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let (app, state) = object_app(
            Some(&keys),
            json!({ "request_uris": [stub.url("obj")] }),
            true,
        )
        .await;
        stub.serve(
            "obj",
            sign_object(&keys, Alg::Rs256, &object_claims(json!({}))),
        );
        let uri = with_request_uri(&stub.url("obj"));
        for (bad, page) in [
            (
                uri.replace(
                    &crate::web::urlencode(REDIRECT),
                    &crate::web::urlencode("https://evil.example/cb"),
                ),
                UNREGISTERED_REDIRECT,
            ),
            (
                uri.clone() + "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb",
                "/error?error=invalid_request&error_description=The+redirect_uri+parameter+was+sent+more+than+once.",
            ),
        ] {
            let resp = Browser::default().get(&app, &bad).await;
            assert_eq!(location(&resp), page, "{bad}");
        }

        // A client without the code grant gets no fetch either.
        state
            .oauth
            .create_client(crate::backend::oauth::OAuthClient {
                grant_types: Some(vec!["client_credentials".to_string()]),
                extra: json!({
                    "jwks": { "keys": keys.public_jwks() },
                    "request_uris": [stub.url("obj")],
                })
                .as_object()
                .unwrap()
                .clone(),
                ..client("m2m")
            })
            .await
            .unwrap();
        let resp = Browser::default()
            .get(&app, &uri.replace("client_id=app", "client_id=m2m"))
            .await;
        assert_eq!(client_error(&resp).0, "unauthorized_client");
        assert_eq!(stub.hits("obj"), 0);
    }

    #[tokio::test]
    async fn the_pinned_request_object_alg_is_enforced() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(
            Some(&keys),
            json!({ "request_object_signing_alg": "ES256" }),
            false,
        )
        .await;
        let claims = object_claims(json!({}));
        let resp = Browser::default()
            .get(
                &app,
                &with_request(&sign_object(&keys, Alg::Rs256, &claims)),
            )
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request_object");
        let resp = Browser::default()
            .get(
                &app,
                &with_request(&sign_object(&keys, Alg::Es256, &claims)),
            )
            .await;
        login_of(&state, &resp).await;
    }

    #[tokio::test]
    async fn a_request_with_a_repeated_query_parameter_is_refused() {
        let keys = client_key_pairs().await;
        let (app, _) = object_app(Some(&keys), json!({}), false).await;
        let object = sign_object(&keys, Alg::Rs256, &object_claims(json!({})));
        let resp = Browser::default()
            .get(&app, &(with_request(&object) + "&nonce=a&nonce=b"))
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request");
        let resp = Browser::default()
            .get(
                &app,
                &(with_request(&object) + &format!("&request={}", crate::web::urlencode(&object))),
            )
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request");
    }

    #[tokio::test]
    async fn the_header_kid_selects_the_key() {
        let keys = client_key_pairs().await;
        let other = crate::oauth_native::keys::load_or_bootstrap(
            &crate::db::test_pool().await,
            &crate::seal::SealKey::new(&[8; 32]),
        )
        .await
        .unwrap();
        let claims = object_claims(json!({}));
        let without_kid = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &claims,
            &keys.signing_for(Alg::Rs256).key,
        )
        .unwrap();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("nope".to_string());
        let unknown_kid =
            jsonwebtoken::encode(&header, &claims, &keys.signing_for(Alg::Rs256).key).unwrap();

        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        login_of(
            &state,
            &Browser::default()
                .get(&app, &with_request(&without_kid))
                .await,
        )
        .await;
        let resp = Browser::default()
            .get(&app, &with_request(&unknown_kid))
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request_object");

        // Two RSA keys: a header without kid names neither.
        let mut both = keys.public_jwks();
        both.extend(other.public_jwks());
        let mut row = state.oauth.get_client("app").await.unwrap();
        row.extra
            .insert("jwks".to_string(), json!({ "keys": both }));
        state.oauth.update_client("app", row).await.unwrap();
        let resp = Browser::default()
            .get(&app, &with_request(&without_kid))
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request_object");
        login_of(
            &state,
            &Browser::default()
                .get(
                    &app,
                    &with_request(&sign_object(&keys, Alg::Rs256, &claims)),
                )
                .await,
        )
        .await;
    }

    #[tokio::test]
    async fn an_id_token_hint_in_the_object_is_verified_and_rechecked() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let bad = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "id_token_hint": "junk" })),
        );
        let resp = Browser::default().get(&app, &with_request(&bad)).await;
        assert_eq!(client_error(&resp).0, "invalid_request");

        let bobs = crate::oauth_native::test_support::id_token(&state.oauth, "app", "bob", "s", 60);
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "id_token_hint": bobs })),
        );
        let mut browser = Browser::default();
        let resp = browser.get(&app, &with_request(&object)).await;
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let resume = accept_login(&state, &challenge).await;
        let resp = browser.get(&app, &local(&resume)).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "a login rejection is a document"
        );
        assert!(body_text(resp).await.contains("login_required"));
    }

    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    #[tokio::test]
    async fn redirect_uri_and_pkce_from_the_object_bind_the_code() {
        let keys = client_key_pairs().await;
        let (app, state) = app().await;
        state
            .oauth
            .create_client(crate::backend::oauth::OAuthClient {
                token_endpoint_auth_method: Some("none".to_string()),
                extra: json!({ "jwks": { "keys": keys.public_jwks() } })
                    .as_object()
                    .unwrap()
                    .clone(),
                ..client("app")
            })
            .await
            .unwrap();
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({
                "redirect_uri": REDIRECT,
                "code_challenge": CHALLENGE,
                "code_challenge_method": "S256",
            })),
        );
        let query = format!(
            "/oauth2/authorize?client_id=app&response_type=code&scope=openid&state=xyz&request={}",
            crate::web::urlencode(&object)
        );
        let code = || async {
            let mut browser = Browser::default();
            let resp = browser.get(&app, &query).await;
            let challenge = param(&location(&resp), "login_challenge").unwrap();
            let consent = to_consent(&app, &state, &mut browser, &challenge).await;
            code_of(&to_code(&app, &state, &mut browser, &consent).await)
        };
        let exchange = |code: String, extra: Vec<(&'static str, &'static str)>| {
            let app = app.clone();
            async move {
                let mut pairs = vec![
                    ("grant_type", "authorization_code"),
                    ("client_id", "app"),
                    ("code", code.as_str()),
                ];
                pairs.extend(extra);
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs)
                    .finish();
                app.oneshot(crate::oauth_native::test_support::with_peer(
                    Request::post(super::TOKEN_PATH)
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .unwrap(),
                ))
                .await
                .unwrap()
                .status()
            }
        };
        let missing_redirect = exchange(code().await, vec![("code_verifier", VERIFIER)]).await;
        assert_eq!(missing_redirect, StatusCode::BAD_REQUEST);
        let missing_verifier = exchange(code().await, vec![("redirect_uri", REDIRECT)]).await;
        assert_eq!(missing_verifier, StatusCode::BAD_REQUEST);
        let ok = exchange(
            code().await,
            vec![("redirect_uri", REDIRECT), ("code_verifier", VERIFIER)],
        )
        .await;
        assert_eq!(ok, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_post_with_request_uri_is_answered_as_the_get() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let (app, state) = object_app(
            Some(&keys),
            json!({ "request_uris": [stub.url("obj")] }),
            true,
        )
        .await;
        stub.serve(
            "obj",
            sign_object(&keys, Alg::Rs256, &object_claims(json!({ "state": "s" }))),
        );
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", "app"),
                ("response_type", "code"),
                ("scope", "openid"),
                ("redirect_uri", REDIRECT),
                ("request_uri", stub.url("obj").as_str()),
            ])
            .finish();
        let mut browser = Browser::default();
        let resp = browser
            .send(
                &app,
                Request::post("/oauth2/auth")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let resp = browser.get(&app, &local(&location(&resp))).await;
        let login = login_of(&state, &resp).await;
        assert_eq!(param(&login.request_url, "state").as_deref(), Some("s"));
        assert_eq!(stub.hits("obj"), 1);
    }

    #[tokio::test]
    async fn a_private_request_uri_is_not_fetched_once_the_hatch_is_closed() {
        let stub = ObjectStub::start().await;
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let mut row = state.oauth.get_client("app").await.unwrap();
        row.extra
            .insert("request_uris".to_string(), json!([stub.url("obj")]));
        assert!(state.oauth.update_client("app", row.clone()).await.is_err());
        super::super::clients::update(&state.oauth.db, &state.oauth.hash_permits, "app", row, true)
            .await
            .unwrap();
        stub.serve(
            "obj",
            sign_object(&keys, Alg::Rs256, &object_claims(json!({}))),
        );
        let resp = Browser::default()
            .get(&app, &with_request_uri(&stub.url("obj")))
            .await;
        assert_eq!(client_error(&resp).0, "invalid_request_uri");
        assert_eq!(stub.hits("obj"), 0);
    }

    #[tokio::test]
    async fn client_without_keys_is_invalid_request_object() {
        let keys = client_key_pairs().await;
        let (app, _) = object_app(None, json!({ "jwks": {} }), false).await;
        let object = sign_object(&keys, Alg::Rs256, &object_claims(json!({})));
        let resp = Browser::default().get(&app, &with_request(&object)).await;
        assert_eq!(
            client_error(&resp),
            (
                "invalid_request_object".to_string(),
                Some("xyz".to_string())
            )
        );
    }

    #[tokio::test]
    async fn a_cimd_client_gets_no_request_objects() {
        let (app, _) = cimd_app(None).await;
        let url = serve_cimd_doc_with(json!({
            "jwks": { "keys": client_key_pairs().await.public_jwks() },
            "request_uris": ["http://127.0.0.1:1/obj"],
        }))
        .await;
        let keys = client_key_pairs().await;
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "client_id": url, "iss": url })),
        );
        let callback = "http://127.0.0.1/callback";
        for (extra, want) in [
            (
                format!("&request={}", crate::web::urlencode(&object)),
                "invalid_request_object",
            ),
            (
                format!(
                    "&request_uri={}",
                    crate::web::urlencode("http://127.0.0.1:1/obj")
                ),
                "invalid_request_uri",
            ),
        ] {
            let resp = Browser::default()
                .get(&app, &cimd_query(&url, callback, &extra))
                .await;
            let to = location(&resp);
            assert!(to.starts_with(callback), "{to}");
            assert_eq!(param(&to, "error").as_deref(), Some(want));
        }
    }

    #[tokio::test]
    async fn request_url_holds_the_merged_query() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let claims = object_claims(json!({ "state": "s-obj", "ui_locales": "de" }));
        let object = sign_typed(&keys, Alg::Rs256, &claims, "JWT");
        let mut browser = Browser::default();
        let resp = browser
            .get(&app, &(with_request(&object) + "&display=page"))
            .await;
        let challenge = param(&location(&resp), "login_challenge").unwrap();
        let login = state.oauth.get_login_request(&challenge).await.unwrap();
        let url = url::Url::parse(&login.request_url).unwrap();
        assert_eq!(url.path(), "/oauth2/authorize");
        let mut names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        let total = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), total, "each parameter once: {url}");
        assert!(!names.iter().any(|n| n == "request" || n == "request_uri"));
        for (name, want) in [
            ("client_id", "app"),
            ("redirect_uri", REDIRECT),
            ("state", "s-obj"),
            ("ui_locales", "de"),
            ("display", "page"),
        ] {
            assert_eq!(param(url.as_str(), name).as_deref(), Some(want), "{name}");
        }

        // A reload of a handled request replays the stored URL, which needs no object.
        let resp = browser.get(&app, &local(url.as_str())).await;
        assert!(is_login_page(&resp), "{:?}", resp.headers());
    }

    #[tokio::test]
    async fn a_jar_object_ignores_the_query() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let claims = object_claims(json!({ "state": null, "scope": "email", "nonce": "n-obj" }));
        let extra = "&nonce=n-query&prompt=login&max_age=0&display=page&login_hint=bob";
        for typ in ["oauth-authz-req+jwt", "application/oauth-authz-req+jwt"] {
            let object = sign_typed(&keys, Alg::Rs256, &claims, typ);
            let uri = with_request(&object).replace("scope=openid", "scope=openid+email") + extra;
            let login = login_of(&state, &Browser::default().get(&app, &uri).await).await;
            let url = url::Url::parse(&login.request_url).unwrap();
            let mut names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
            names.sort();
            assert_eq!(
                names,
                [
                    "client_id",
                    "nonce",
                    "redirect_uri",
                    "response_type",
                    "scope"
                ],
                "{typ}"
            );
            assert_eq!(param(url.as_str(), "nonce").as_deref(), Some("n-obj"));
            assert_eq!(login.requested_scope.unwrap(), ["email".to_string()]);
        }

        // Nor is the query's redirect_uri.
        let claims = object_claims(json!({ "redirect_uri": null }));
        let resp = Browser::default()
            .get(
                &app,
                &with_request(&sign_object(&keys, Alg::Rs256, &claims)),
            )
            .await;
        assert_eq!(
            location(&resp),
            "/error?error=invalid_request&error_description=The+redirect_uri+is+missing."
        );
    }

    #[tokio::test]
    async fn prompt_and_max_age_from_the_object_reach_reauth() {
        let keys = client_key_pairs().await;
        let (app, state) = object_app(Some(&keys), json!({}), false).await;
        let object = sign_object(
            &keys,
            Alg::Rs256,
            &object_claims(json!({ "prompt": "login", "max_age": 300 })),
        );
        let resp = Browser::default()
            .get(
                &app,
                &(with_request(&object) + "&max_age=10&prompt=consent"),
            )
            .await;
        let login = login_of(&state, &resp).await;
        let ctx = login.oidc_context.unwrap();
        assert_eq!(ctx.prompt, ["login"]);
        assert_eq!(ctx.max_age, Some(300));
        let ask = crate::oauth::reauth::ReauthAsk::from_context(Some(&ctx));
        assert!(ask.prompt_login);
        assert_eq!(ask.max_age, Some(300));
    }
}
