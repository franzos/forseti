use axum::http::Request;
use tower::ServiceExt;

use super::*;
use crate::backend::OAuthBackend;
use crate::backend::oauth::GrantPath;
use crate::oauth::claims_request::{ClaimNames, GrantedClaims};
use crate::oauth_native::challenge::Resumed;
use crate::oauth_native::jwt;
use crate::oauth_native::test_support::*;

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn send(app: &axum::Router, req: Request<Body>) -> Answer {
    let resp = app.clone().oneshot(with_peer(req)).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}

/// The token response for a fresh code of `basic` with `scope`, and the grant id.
async fn tokens(app: &axum::Router, state: &AppState, scope: &[&str]) -> (Value, String) {
    let (grant_id, code) = code_with(&state.oauth, "basic", "alice", scope, &[API], "").await;
    (redeem(app, &code).await, grant_id)
}

/// The token response for `code` of `basic`.
async fn redeem(app: &axum::Router, code: &str) -> Value {
    token_request(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", "basic"),
        ],
    )
    .await
}

/// `values` granted as userinfo claims of the `claims` parameter.
fn userinfo_grant(values: Value) -> GrantedClaims {
    let Value::Object(userinfo) = values else {
        panic!("not an object: {values}");
    };
    GrantedClaims {
        names: ClaimNames {
            id_token: vec![],
            userinfo: userinfo.keys().cloned().collect(),
        },
        userinfo,
    }
}

/// A successful token endpoint response for `pairs`, authenticated as `basic`.
async fn token_request(app: &axum::Router, pairs: &[(&str, &str)]) -> Value {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let req = Request::post("/oauth2/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            header::AUTHORIZATION,
            format!(
                "Basic {}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    "basic:basic-secret"
                )
            ),
        )
        .body(Body::from(body))
        .unwrap();
    let a = send(app, req).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    a.body
}

fn get_with(token: &str) -> Request<Body> {
    Request::get(USERINFO_PATH)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

fn post_form(body: String, bearer: Option<&str>) -> Request<Body> {
    let mut req = Request::post(USERINFO_PATH)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(token) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    req.body(Body::from(body)).unwrap()
}

fn assert_bearer_error(a: &Answer, status: StatusCode, challenge: &str) {
    assert_eq!(a.status, status, "{}", a.body);
    assert_eq!(a.headers[header::WWW_AUTHENTICATE], challenge);
    assert_eq!(a.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(a.headers[header::CONTENT_TYPE], "application/json");
    assert!(a.body["error"].is_string(), "{}", a.body);
}

/// RFC 6750 section 3.1: a bare challenge and no body.
fn assert_missing_token(a: &Answer) {
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.headers[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(a.headers[header::CACHE_CONTROL], "no-store");
    assert!(!a.headers.contains_key(header::CONTENT_TYPE));
    assert_eq!(a.body, Value::Null);
}

const INVALID_TOKEN: &str = "Bearer error=\"invalid_token\"";

#[tokio::test]
async fn a_valid_token_returns_sub_and_the_snapshot() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid", "email"]).await;
    let access = t["access_token"].as_str().unwrap();
    let want = json!({"sub": "alice", "email": "alice@example.com"});

    let a = send(&app, get_with(access)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(a.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(a.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(a.body, want);

    let req = Request::get(USERINFO_PATH)
        .header(header::AUTHORIZATION, format!("bearer {access}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.body, want);

    let a = send(&app, post_form(format!("access_token={access}"), None)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body, want);
    let a = send(&app, post_form(String::new(), Some(access))).await;
    assert_eq!(a.body, want);
}

#[tokio::test]
async fn a_narrowed_token_gets_only_the_claims_of_its_scope() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, OFFLINE).await;
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(
        a.body,
        json!({"sub": "alice", "email": "alice@example.com"})
    );

    let refreshed = token_request(
        &app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
            ("scope", "openid offline_access"),
        ],
    )
    .await;
    assert_eq!(refreshed["scope"], "openid offline_access");
    let a = send(&app, get_with(refreshed["access_token"].as_str().unwrap())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body, json!({"sub": "alice"}));

    // The grant snapshot holds `email`; a code for `openid` alone still releases only `sub`.
    let (t, _) = tokens(&app, &state, &["openid"]).await;
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(a.body, json!({"sub": "alice"}));
}

#[tokio::test]
async fn userinfo_adds_the_stored_userinfo_claims() {
    let (app, state) = token_app().await;
    let granted = userinfo_grant(json!({"name": "Alice", "email": "stale@example.com"}));
    let (_, code) = code_with_claims(
        &state.oauth,
        &["openid", "email"],
        r#"{"userinfo":{"name":null,"email":null}}"#,
        json!({"email": "alice@example.com"}),
        granted.clone(),
    )
    .await;
    let t = redeem(&app, &code).await;
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(
        a.body,
        json!({"sub": "alice", "email": "alice@example.com", "name": "Alice"})
    );

    // A consent skipped on that remembered grant stores the values again for its own tokens.
    let raw = format!(
        "client_id=basic&redirect_uri={}&response_type=code&scope=openid&state=xyz&claims={}",
        crate::web::urlencode(REDIRECT),
        crate::web::urlencode(r#"{"userinfo":{"name":null}}"#),
    );
    let o = &state.oauth;
    let s = start_raw(o, &raw, None).await;
    let consent = to_consent(o, &s, "alice", true).await;
    assert_eq!(
        o.get_consent_request(&consent).await.unwrap().skip,
        Some(true)
    );
    let granted = userinfo_grant(json!({"name": "Alice"}));
    let r = accept_consent_with(
        o,
        &consent,
        &["openid"],
        &[API],
        GrantPath::Auto,
        json!({}),
        granted,
    )
    .await
    .unwrap();
    let code = match resume(o, &s, &r).await.unwrap() {
        Resumed::Code { code, .. } => code,
        other => panic!("expected a code, got {other:?}"),
    };
    let t = redeem(&app, &code).await;
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(a.body, json!({"sub": "alice", "name": "Alice"}));
}

#[tokio::test]
async fn userinfo_claims_survive_a_narrowing_refresh() {
    let (app, state) = token_app().await;
    let (_, code) = code_with_claims(
        &state.oauth,
        OFFLINE,
        r#"{"userinfo":{"name":null}}"#,
        json!({"email": "alice@example.com"}),
        userinfo_grant(json!({"name": "Alice"})),
    )
    .await;
    let t = redeem(&app, &code).await;
    let refreshed = token_request(
        &app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", t["refresh_token"].as_str().unwrap()),
            ("scope", "openid"),
        ],
    )
    .await;
    assert_eq!(refreshed["scope"], "openid");
    let a = send(&app, get_with(refreshed["access_token"].as_str().unwrap())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body, json!({"sub": "alice", "name": "Alice"}));
}

#[tokio::test]
async fn id_token_only_claims_stay_out_of_userinfo() {
    let (app, state) = token_app().await;
    let granted = GrantedClaims {
        names: ClaimNames {
            id_token: vec!["name".to_string()],
            userinfo: vec![],
        },
        ..GrantedClaims::default()
    };
    let (_, code) = code_with_claims(
        &state.oauth,
        &["openid"],
        r#"{"id_token":{"name":null}}"#,
        json!({"name": "Alice"}),
        granted,
    )
    .await;
    let t = redeem(&app, &code).await;
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body, json!({"sub": "alice"}));
}

#[tokio::test]
async fn an_id_token_is_not_an_access_token() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid"]).await;
    let a = send(&app, get_with(t["id_token"].as_str().unwrap())).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);
    let a = send(&app, get_with("not-a-jwt")).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);
}

#[tokio::test]
async fn an_expired_token_is_refused() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid"]).await;
    let keys = state.oauth.keys().unwrap();
    let mut claims = jwt::verify(
        &keys,
        ISSUER,
        t["access_token"].as_str().unwrap(),
        Typ::AccessToken,
        None,
    )
    .unwrap();
    let past = i64::try_from(jsonwebtoken::get_current_timestamp()).unwrap() - 3600;
    claims["iat"] = json!(past - 300);
    claims["nbf"] = json!(past - 300);
    claims["exp"] = json!(past);
    let expired = jwt::sign(
        &keys,
        crate::oauth_native::Alg::Rs256,
        Typ::AccessToken,
        &claims,
    )
    .unwrap();
    let a = send(&app, get_with(&expired)).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);
}

#[tokio::test]
async fn a_token_without_openid_has_insufficient_scope() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["email"]).await;
    assert!(t.get("id_token").is_none());
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_bearer_error(
        &a,
        StatusCode::FORBIDDEN,
        "Bearer error=\"insufficient_scope\", scope=\"openid\"",
    );
    assert_eq!(a.body["error"], "insufficient_scope");
}

#[tokio::test]
async fn a_revoked_grant_refuses_its_tokens() {
    let (app, state) = token_app().await;
    let (t, grant_id) = tokens(&app, &state, &["openid", "email"]).await;
    state
        .oauth
        .revoke_consent_sessions_by_request_id(&grant_id)
        .await
        .unwrap();
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);
}

#[tokio::test]
async fn grantless_token_is_refused_at_userinfo() {
    let (app, state) = token_app().await;
    state.oauth.create_client(m2m_client("m2m")).await.unwrap();
    let (status, body) = client_credentials(&app, "m2m", &[("scope", "read")]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["access_token"].as_str().unwrap();
    let a = send(&app, get_with(access)).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);

    // Not even with `openid` in its scope.
    let keys = state.oauth.keys().unwrap();
    let mut claims = jwt::verify(&keys, ISSUER, access, Typ::AccessToken, None).unwrap();
    claims["scope"] = json!("openid");
    let forged = jwt::sign(
        &keys,
        crate::oauth_native::Alg::Rs256,
        Typ::AccessToken,
        &claims,
    )
    .unwrap();
    let a = send(&app, get_with(&forged)).await;
    assert_bearer_error(&a, StatusCode::UNAUTHORIZED, INVALID_TOKEN);
}

#[tokio::test]
async fn the_query_string_is_never_read() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid"]).await;
    let access = t["access_token"].as_str().unwrap();
    let req = Request::get(format!("{USERINFO_PATH}?access_token={access}"))
        .body(Body::empty())
        .unwrap();
    assert_missing_token(&send(&app, req).await);
    let req = Request::post(format!("{USERINFO_PATH}?access_token={access}"))
        .body(Body::empty())
        .unwrap();
    assert_missing_token(&send(&app, req).await);
}

#[tokio::test]
async fn one_token_per_request() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid"]).await;
    let access = t["access_token"].as_str().unwrap();
    let invalid_request = "Bearer error=\"invalid_request\"";
    let a = send(
        &app,
        post_form(format!("access_token={access}"), Some(access)),
    )
    .await;
    assert_bearer_error(&a, StatusCode::BAD_REQUEST, invalid_request);
    let a = send(
        &app,
        post_form(format!("access_token={access}&access_token={access}"), None),
    )
    .await;
    assert_bearer_error(&a, StatusCode::BAD_REQUEST, invalid_request);
    let req = Request::get(USERINFO_PATH)
        .header(header::AUTHORIZATION, "Bearer ")
        .body(Body::empty())
        .unwrap();
    assert_bearer_error(
        &send(&app, req).await,
        StatusCode::UNAUTHORIZED,
        INVALID_TOKEN,
    );
}

#[tokio::test]
async fn a_token_signed_after_a_rotation_elsewhere_is_accepted() {
    let (app, state) = token_app().await;
    let (t, _) = tokens(&app, &state, &["openid", "email"]).await;
    let old = &state.oauth.keys().unwrap();
    let claims = jwt::verify(
        old,
        ISSUER,
        t["access_token"].as_str().unwrap(),
        Typ::AccessToken,
        None,
    )
    .unwrap();

    let elsewhere = crate::oauth_native::NativeOAuth::new(
        &state.cfg,
        &state.db,
        &crate::secrets::Secrets::single(&[0x42; 32]),
    );
    let rotated = elsewhere
        .rotate_key(crate::oauth_native::Alg::Rs256)
        .await
        .unwrap();
    crate::oauth_native::keys::activate_pending_now(&state.db).await;
    elsewhere.init().await.unwrap();
    let new = &elsewhere.keys().unwrap();
    assert_eq!(new.signing().kid, rotated.pending);
    let token = jwt::sign(
        new,
        crate::oauth_native::Alg::Rs256,
        Typ::AccessToken,
        &claims,
    )
    .unwrap();

    let a = send(&app, get_with(&token)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["sub"], "alice");
    assert_eq!(state.oauth.keys().unwrap().signing().kid, rotated.pending);
    let a = send(&app, get_with(t["access_token"].as_str().unwrap())).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}
