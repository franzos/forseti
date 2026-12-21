use axum::http::Request;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use tower::ServiceExt;

use super::*;
use crate::backend::OAuthBackend;
use crate::oauth_native::test_support::*;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

async fn app() -> (axum::Router, AppState) {
    token_app().await
}

fn basic_header(id: &str, secret: &str) -> String {
    let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", encode(id), encode(secret)))
    )
}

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

async fn post_token(app: &axum::Router, body: &str, basic: Option<(&str, &str)>) -> Answer {
    let mut req =
        Request::post(TOKEN_PATH).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        req = req.header(header::AUTHORIZATION, basic_header(id, secret));
    }
    send(app, req.body(Body::from(body.to_string())).unwrap()).await
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn code_form(code: &str, extra: &[(&str, &str)]) -> String {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
    ];
    pairs.extend_from_slice(extra);
    form(&pairs)
}

fn assert_no_store(a: &Answer) {
    assert_eq!(a.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(a.headers[header::PRAGMA], "no-cache");
    assert_eq!(a.headers[header::CONTENT_TYPE], "application/json");
}

fn assert_error(a: &Answer, status: StatusCode, error: &str) {
    assert_eq!(a.status, status, "{}", a.body);
    assert_eq!(a.body["error"], error, "{}", a.body);
    let description = a.body["error_description"].as_str().unwrap();
    assert!(description.is_ascii() && !description.is_empty());
    assert_no_store(a);
}

async fn code_for(state: &AppState, client_id: &str, extra: &str) -> String {
    code_with(&state.oauth, client_id, "alice", OFFLINE, &[API], extra)
        .await
        .1
}

#[tokio::test]
async fn each_auth_method_exchanges_a_code() {
    let (app, state) = app().await;
    let keys = &state.oauth.keys().unwrap();
    let pkce = format!(
        "&nonce=n-1&code_challenge={}&code_challenge_method=S256",
        URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
    );
    for client_id in ["basic", "post", "pub"] {
        let code = code_for(&state, client_id, &pkce).await;
        let secret = format!("{client_id}-secret");
        let mut extra = vec![("code_verifier", VERIFIER)];
        let basic = match client_id {
            "basic" => Some((client_id, secret.as_str())),
            "post" => {
                extra.extend([("client_id", client_id), ("client_secret", &secret)]);
                None
            }
            _ => {
                extra.push(("client_id", client_id));
                None
            }
        };
        let a = post_token(&app, &code_form(&code, &extra), basic).await;
        assert_eq!(a.status, StatusCode::OK, "{client_id}: {}", a.body);
        assert_no_store(&a);
        let mut members: Vec<&String> = a.body.as_object().unwrap().keys().collect();
        members.sort();
        assert_eq!(
            members,
            [
                "access_token",
                "expires_in",
                "id_token",
                "refresh_token",
                "scope",
                "token_type"
            ]
        );
        assert_eq!(a.body["token_type"], "bearer");
        assert_eq!(a.body["expires_in"], 300);
        assert_eq!(a.body["scope"], "openid email offline_access");
        assert_eq!(a.body["refresh_token"].as_str().unwrap().len(), 43);

        let access = a.body["access_token"].as_str().unwrap();
        let at = jwt::verify(keys, ISSUER, access, Typ::AccessToken, Some(API)).unwrap();
        assert_eq!(at["client_id"], client_id);
        assert_eq!(at["sub"], "alice");
        assert_eq!(at["ext"], json!({"tenant": "t1"}));
        assert!(at.get("tenant").is_none());
        let id = a.body["id_token"].as_str().unwrap();
        let claims = jwt::verify(keys, ISSUER, id, Typ::IdToken, Some(client_id)).unwrap();
        assert_eq!(claims["nonce"], "n-1");
        assert_eq!(claims["at_hash"], jwt::at_hash(access));
        assert_eq!(claims["email"], "alice@example.com");
        assert_eq!(claims["aud"], json!([client_id]));
    }
}

#[tokio::test]
async fn registry_claims_are_promoted_to_the_top_level() {
    let (app, state) = app().await;
    use crate::resource_registry as registry;
    registry::insert(
        &state.db,
        registry::NewResource {
            resource: API.to_string(),
            display_name: "API".to_string(),
            org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
            created_by: "test@example.com".to_string(),
        },
    )
    .await
    .unwrap();
    let row = registry::find_by_resource(&state.db, API)
        .await
        .unwrap()
        .unwrap();
    registry::set_access_token_claims(&state.db, row.id, &strings(&["tenant"]))
        .await
        .unwrap();
    let code = code_for(&state, "basic", "").await;
    let a = post_token(
        &app,
        &code_form(&code, &[]),
        Some(("basic", "basic-secret")),
    )
    .await;
    let keys = &state.oauth.keys().unwrap();
    let access = a.body["access_token"].as_str().unwrap();
    let at = jwt::verify(keys, ISSUER, access, Typ::AccessToken, None).unwrap();
    assert_eq!(at["tenant"], "t1");
    assert_eq!(at["ext"]["tenant"], "t1");
}

#[tokio::test]
async fn client_authentication_failures_are_401() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let body = code_form(&code, &[]);

    let a = post_token(&app, &body, Some(("basic", "wrong"))).await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
    assert_eq!(
        a.headers[header::WWW_AUTHENTICATE],
        "Basic realm=\"oauth2\""
    );

    for malformed in ["Basic !!!", "Basic Zm9v", "basic "] {
        let req = Request::post(TOKEN_PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, malformed)
            .body(Body::from(body.clone()))
            .unwrap();
        let a = send(&app, req).await;
        assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
        assert_eq!(
            a.headers[header::WWW_AUTHENTICATE],
            "Basic realm=\"oauth2\"",
            "{malformed}"
        );
    }

    for extra in [
        vec![("client_id", "post"), ("client_secret", "wrong")],
        vec![("client_id", "basic"), ("client_secret", "basic-secret")],
        vec![("client_id", "ghost"), ("client_secret", "x")],
        vec![("client_id", "ghost")],
        vec![("client_id", "basic")],
        vec![],
    ] {
        let a = post_token(&app, &code_form(&code, &extra), None).await;
        assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
        assert_eq!(
            a.headers[header::WWW_AUTHENTICATE],
            "Basic realm=\"oauth2\"",
            "{extra:?}"
        );
    }

    let a = post_token(&app, &body, Some(("ghost", "x"))).await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");

    // The code was never touched.
    let a = post_token(&app, &body, Some(("basic", "basic-secret"))).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn protocol_errors_are_400() {
    let (app, state) = app().await;
    let basic = Some(("basic", "basic-secret"));
    let a = post_token(&app, &code_form("unknown", &[]), basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_grant");
    assert!(!a.headers.contains_key(header::WWW_AUTHENTICATE));

    let a = post_token(&app, &form(&[("grant_type", "authorization_code")]), basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    let a = post_token(&app, &form(&[("grant_type", "refresh_token")]), basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    let a = post_token(&app, &form(&[("code", "x")]), basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");

    let code = code_for(&state, "basic", "").await;
    let a = post_token(
        &app,
        &code_form(&code, &[("resource", "https://other.example")]),
        basic,
    )
    .await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_target");

    let req = Request::post(TOKEN_PATH)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, basic_header("basic", "basic-secret"))
        .body(Body::from("{}"))
        .unwrap();
    assert_error(
        &send(&app, req).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );

    let a = post_token(&app, &code_form(&code, &[("resource", API)]), basic).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn two_auth_methods_at_once_are_refused() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let basic = Some(("basic", "basic-secret"));
    for extra in [
        vec![("client_secret", "basic-secret")],
        vec![("client_id", "post")],
        vec![("client_id", "basic"), ("client_secret", "basic-secret")],
    ] {
        let a = post_token(&app, &code_form(&code, &extra), basic).await;
        assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    }
    // A matching body client_id next to Basic is one method.
    let a = post_token(&app, &code_form(&code, &[("client_id", "basic")]), basic).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn a_public_client_authenticates_with_an_empty_basic_secret() {
    let (app, state) = app().await;
    let pkce = format!(
        "&code_challenge={}&code_challenge_method=S256",
        URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
    );
    let basic = Some(("pub", ""));
    for extra in [
        vec![("client_id", "basic")],
        vec![("client_secret", "pub-secret")],
        vec![("client_id", "pub"), ("client_secret", "pub-secret")],
    ] {
        let code = code_for(&state, "pub", &pkce).await;
        let mut extra = extra;
        extra.push(("code_verifier", VERIFIER));
        let a = post_token(&app, &code_form(&code, &extra), basic).await;
        assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    }
    for extra in [vec![], vec![("client_id", "pub")]] {
        let code = code_for(&state, "pub", &pkce).await;
        let mut extra = extra;
        extra.push(("code_verifier", VERIFIER));
        let a = post_token(&app, &code_form(&code, &extra), basic).await;
        assert_eq!(a.status, StatusCode::OK, "{extra:?}: {}", a.body);
        let at = jwt::verify(
            &state.oauth.keys().unwrap(),
            ISSUER,
            a.body["access_token"].as_str().unwrap(),
            Typ::AccessToken,
            None,
        )
        .unwrap();
        assert_eq!(at["client_id"], "pub");
    }
}

#[tokio::test]
async fn a_confidential_client_with_an_empty_basic_secret_is_invalid_client() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let body = code_form(&code, &[]);
    for id in ["basic", "post"] {
        let a = post_token(&app, &body, Some((id, ""))).await;
        assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
        assert_eq!(
            a.headers[header::WWW_AUTHENTICATE],
            "Basic realm=\"oauth2\""
        );
    }
    let a = post_token(
        &app,
        &code_form(&code, &[("client_id", "basic")]),
        Some(("basic", "")),
    )
    .await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");

    state.oauth.create_client(m2m_client("m2m")).await.unwrap();
    let grant = form(&[("grant_type", "client_credentials")]);
    for id in ["m2m", "pub"] {
        let a = post_token(&app, &grant, Some((id, ""))).await;
        assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
        assert_eq!(
            a.headers[header::WWW_AUTHENTICATE],
            "Basic realm=\"oauth2\""
        );
    }

    // The code was never touched.
    let a = post_token(&app, &body, Some(("basic", "basic-secret"))).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn a_code_redeemed_by_another_client_is_refused() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let a = post_token(
        &app,
        &code_form(
            &code,
            &[("client_id", "post"), ("client_secret", "post-secret")],
        ),
        None,
    )
    .await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_grant");
    let a = post_token(
        &app,
        &code_form(&code, &[]),
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let a = post_token(
        &app,
        &code_form(&code, &[]),
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_grant");
}

#[tokio::test]
async fn an_unknown_code_is_invalid_grant_and_a_storage_error_is_500() {
    let (app, state) = app().await;
    let basic = Some(("basic", "basic-secret"));
    let a = post_token(&app, &code_form("unknown", &[]), basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_grant");

    let dropped = async {
        Ok::<_, anyhow::Error>(crate::db_interact!(&state.oauth.db, |c| {
            diesel::RunQueryDsl::execute(
                diesel::sql_query("DROP TABLE oauth_authorization_codes"),
                c,
            )
        })?)
    };
    dropped.await.unwrap();
    let a = post_token(&app, &code_form("unknown", &[]), basic).await;
    assert_error(&a, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
}

#[tokio::test]
async fn grant_types_are_enforced() {
    let (app, state) = app().await;
    let mut code_only = client("code-only");
    code_only.client_secret = Some("code-only-secret".to_string());
    state.oauth.create_client(code_only).await.unwrap();
    let mut refresh_only = offline_client("refresh-only");
    refresh_only.grant_types = Some(strings(&["refresh_token"]));
    refresh_only.client_secret = Some("refresh-only-secret".to_string());
    state.oauth.create_client(refresh_only).await.unwrap();

    let refresh = form(&[("grant_type", "refresh_token"), ("refresh_token", "x")]);
    let a = post_token(&app, &refresh, Some(("code-only", "code-only-secret"))).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "unauthorized_client");
    let a = post_token(
        &app,
        &code_form("x", &[]),
        Some(("refresh-only", "refresh-only-secret")),
    )
    .await;
    assert_error(&a, StatusCode::BAD_REQUEST, "unauthorized_client");

    // Without the refresh_token grant type there is no refresh token.
    let code = code_with(&state.oauth, "code-only", "alice", OFFLINE, &[], "")
        .await
        .1;
    let a = post_token(
        &app,
        &code_form(&code, &[]),
        Some(("code-only", "code-only-secret")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("refresh_token").is_none());

    let a = post_token(
        &app,
        &form(&[("grant_type", "password")]),
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_error(&a, StatusCode::BAD_REQUEST, "unsupported_grant_type");
    let device = form(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", "x"),
    ]);
    let a = post_token(&app, &device, Some(("basic", "basic-secret"))).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "unauthorized_client");
}

#[tokio::test]
async fn duplicate_parameters_are_refused() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let basic = Some(("basic", "basic-secret"));
    for dup in [
        ("code", code.as_str()),
        ("grant_type", "authorization_code"),
        ("redirect_uri", ""),
    ] {
        let a = post_token(&app, &code_form(&code, &[dup]), basic).await;
        assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    }
    let a = post_token(
        &app,
        &code_form(&code, &[("resource", API), ("resource", API)]),
        basic,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[test]
fn repeated_over_thousands_of_distinct_keys() {
    let distinct: String = (0..5000).map(|i| format!("k{i}=v&")).collect();
    assert!(!Form::parse(distinct.as_bytes()).repeated(&[]));
    let late = format!("{distinct}k4999=");
    assert!(Form::parse(late.as_bytes()).repeated(&[]));
    assert!(!Form::parse(late.as_bytes()).repeated(&["k4999"]));
}

#[tokio::test]
async fn a_body_over_16_kib_is_refused() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let padding = "x".repeat(MAX_BODY_BYTES);
    let body = code_form(&code, &[("padding", &padding)]);
    let a = post_token(&app, &body, Some(("basic", "basic-secret"))).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_request");
    let a = post_token(
        &app,
        &code_form(&code, &[]),
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn busy_hashing_is_503() {
    let (app, state) = app().await;
    let permits = state.oauth.hash_permits.clone();
    let held = permits
        .clone()
        .acquire_many_owned(u32::try_from(permits.available_permits()).unwrap())
        .await
        .unwrap();
    let a = post_token(&app, &code_form("x", &[]), Some(("basic", "basic-secret"))).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(a.body, json!({ "error_description": "the server is busy" }));
    assert_no_store(&a);
    assert_eq!(a.headers[header::RETRY_AFTER], "3");
    drop(held);
}

#[tokio::test]
async fn refresh_returns_new_tokens_and_an_id_token_without_nonce() {
    let (app, state) = app().await;
    let keys = &state.oauth.keys().unwrap();
    let code = code_for(&state, "basic", "&nonce=n-1").await;
    let basic = Some(("basic", "basic-secret"));
    let first = post_token(&app, &code_form(&code, &[]), basic).await;
    let first_id = jwt::verify(
        keys,
        ISSUER,
        first.body["id_token"].as_str().unwrap(),
        Typ::IdToken,
        Some("basic"),
    )
    .unwrap();
    let refresh_token = first.body["refresh_token"].as_str().unwrap();

    let a = post_token(
        &app,
        &form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("scope", "openid"),
        ]),
        basic,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_no_store(&a);
    assert_eq!(a.body["scope"], "openid");
    let next = a.body["refresh_token"].as_str().unwrap();
    assert_ne!(next, refresh_token);
    let access = a.body["access_token"].as_str().unwrap();
    let id = jwt::verify(
        keys,
        ISSUER,
        a.body["id_token"].as_str().unwrap(),
        Typ::IdToken,
        Some("basic"),
    )
    .unwrap();
    assert!(id.get("nonce").is_none());
    assert_eq!(id["auth_time"], first_id["auth_time"]);
    assert_eq!(id["sid"], first_id["sid"]);
    assert_eq!(id["at_hash"], jwt::at_hash(access));
    let at = jwt::verify(keys, ISSUER, access, Typ::AccessToken, None).unwrap();
    assert_eq!(at["scp"], json!(["openid"]));

    let replay = form(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ]);
    assert_error(
        &post_token(&app, &replay, basic).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
    );
    let newest = form(&[("grant_type", "refresh_token"), ("refresh_token", next)]);
    assert_error(
        &post_token(&app, &newest, basic).await,
        StatusCode::BAD_REQUEST,
        "invalid_grant",
    );
}

#[tokio::test]
async fn id_token_carries_the_claims_extras_on_code_and_refresh() {
    let (app, state) = app().await;
    let keys = &state.oauth.keys().unwrap();
    let granted = crate::oauth::claims_request::GrantedClaims {
        names: crate::oauth::claims_request::ClaimNames {
            id_token: vec!["name".to_string()],
            userinfo: vec![],
        },
        ..Default::default()
    };
    let (_, code) = code_with_claims(
        &state.oauth,
        OFFLINE,
        r#"{"id_token":{"name":null}}"#,
        json!({"email": "alice@example.com", "name": "Alice"}),
        granted,
    )
    .await;
    let basic = Some(("basic", "basic-secret"));
    let id_token = |a: &Answer| {
        assert_eq!(a.status, StatusCode::OK, "{}", a.body);
        jwt::verify(
            keys,
            ISSUER,
            a.body["id_token"].as_str().unwrap(),
            Typ::IdToken,
            Some("basic"),
        )
        .unwrap()
    };
    let first = post_token(&app, &code_form(&code, &[]), basic).await;
    assert_eq!(id_token(&first)["name"], "Alice");

    let refresh = form(&[
        ("grant_type", "refresh_token"),
        (
            "refresh_token",
            first.body["refresh_token"].as_str().unwrap(),
        ),
        ("scope", "openid"),
    ]);
    let a = post_token(&app, &refresh, basic).await;
    assert_eq!(a.body["scope"], "openid");
    assert_eq!(id_token(&a)["name"], "Alice");
}

#[tokio::test]
async fn a_refresh_follows_the_client_scope() {
    let (app, state) = app().await;
    let code = code_for(&state, "basic", "").await;
    let basic = Some(("basic", "basic-secret"));
    let first = post_token(&app, &code_form(&code, &[]), basic).await;
    let refresh = form(&[
        ("grant_type", "refresh_token"),
        (
            "refresh_token",
            first.body["refresh_token"].as_str().unwrap(),
        ),
    ]);

    let full = state.oauth.get_client("basic").await.unwrap();
    let narrowed = OAuthClient {
        scope: Some("openid profile offline_access".to_string()),
        ..full.clone()
    };
    state.oauth.update_client("basic", narrowed).await.unwrap();
    let a = post_token(&app, &refresh, basic).await;
    assert_error(&a, StatusCode::BAD_REQUEST, "invalid_scope");

    state.oauth.update_client("basic", full).await.unwrap();
    let a = post_token(&app, &refresh, basic).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
}

#[tokio::test]
async fn client_credentials_for_a_confidential_client() {
    let (app, state) = app().await;
    let keys = &state.oauth.keys().unwrap();
    state.oauth.create_client(m2m_client("m2m")).await.unwrap();
    state
        .oauth
        .create_client(OAuthClient {
            token_endpoint_auth_method: Some(clients::AUTH_POST.to_string()),
            audience: None,
            ..m2m_client("m2m-post")
        })
        .await
        .unwrap();

    let body = form(&[
        ("grant_type", "client_credentials"),
        ("scope", "read"),
        ("resource", API),
    ]);
    let a = post_token(&app, &body, Some(("m2m", "m2m-secret"))).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_no_store(&a);
    let mut members: Vec<&String> = a.body.as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(
        members,
        ["access_token", "expires_in", "scope", "token_type"]
    );
    assert_eq!(a.body["token_type"], "bearer");
    assert_eq!(a.body["expires_in"], 300);
    assert_eq!(a.body["scope"], "read");

    let access = a.body["access_token"].as_str().unwrap();
    let header = jsonwebtoken::decode_header(access).unwrap();
    assert_eq!(header.typ.as_deref(), Some("at+jwt"));
    let mut at = jwt::verify(keys, ISSUER, access, Typ::AccessToken, Some(API)).unwrap();
    let at = at.as_object_mut().unwrap();
    let (iat, jti) = (at["iat"].as_i64().unwrap(), at["jti"].clone());
    assert!(uuid::Uuid::parse_str(jti.as_str().unwrap()).is_ok());
    assert_eq!(
        Value::Object(at.clone()),
        json!({
            "iss": ISSUER,
            "sub": "m2m",
            "aud": [API],
            "client_id": "m2m",
            "iat": iat,
            "nbf": iat,
            "exp": iat + 300,
            "jti": jti,
            "scope": "read",
            "scp": ["read"],
            "ext": {},
        })
    );
    assert_eq!(grant_count(&state.db, "m2m").await, 0);

    // No scope asks for none; no audience leaves the issuer as `aud`.
    let a = post_token(
        &app,
        &form(&[("grant_type", "client_credentials")]),
        Some(("m2m", "m2m-secret")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert_eq!(a.body["scope"], "");
    let at = jwt::verify(
        keys,
        ISSUER,
        a.body["access_token"].as_str().unwrap(),
        Typ::AccessToken,
        None,
    )
    .unwrap();
    assert_eq!(at["aud"], json!([ISSUER]));
    assert_eq!(at["scp"], json!([]));

    // Hydra's `audience` asks like `resource`, repeated or space-separated.
    let spaced = format!("{API} {API}");
    for pairs in [
        vec![("audience", API)],
        vec![("audience", spaced.as_str())],
        vec![("audience", API), ("audience", API)],
        vec![("audience", API), ("resource", API)],
    ] {
        let mut pairs = pairs;
        pairs.push(("grant_type", "client_credentials"));
        let a = post_token(&app, &form(&pairs), Some(("m2m", "m2m-secret"))).await;
        assert_eq!(a.status, StatusCode::OK, "{pairs:?}: {}", a.body);
        let access = a.body["access_token"].as_str().unwrap();
        let at = jwt::verify(keys, ISSUER, access, Typ::AccessToken, Some(API)).unwrap();
        assert_eq!(at["aud"], json!([API]), "{pairs:?}");
    }

    // client_secret_post, and no registered audience names the issuer.
    let a = post_token(
        &app,
        &form(&[
            ("grant_type", "client_credentials"),
            ("scope", "read write"),
            ("client_id", "m2m-post"),
            ("client_secret", "m2m-post-secret"),
        ]),
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    let at = jwt::verify(
        keys,
        ISSUER,
        a.body["access_token"].as_str().unwrap(),
        Typ::AccessToken,
        None,
    )
    .unwrap();
    assert_eq!(at["aud"], json!([ISSUER]));
    assert_eq!(at["sub"], "m2m-post");
    assert_eq!(at["scp"], json!(["read", "write"]));

    let basic = Some(("m2m", "m2m-secret"));
    for (pairs, error) in [
        (vec![("scope", "admin")], "invalid_scope"),
        (vec![("scope", "read admin")], "invalid_scope"),
        (
            vec![("resource", "https://other.example")],
            "invalid_target",
        ),
        (
            vec![("audience", "https://other.example")],
            "invalid_target",
        ),
    ] {
        let mut pairs = pairs;
        pairs.push(("grant_type", "client_credentials"));
        let a = post_token(&app, &form(&pairs), basic).await;
        assert_error(&a, StatusCode::BAD_REQUEST, error);
    }

    // The client's lifespan for this grant applies.
    let mut longer = state.oauth.get_client("m2m").await.unwrap();
    longer.extra.insert(
        "client_credentials_grant_access_token_lifespan".into(),
        json!("10m"),
    );
    state.oauth.update_client("m2m", longer).await.unwrap();
    let a = post_token(&app, &form(&[("grant_type", "client_credentials")]), basic).await;
    assert_eq!(a.body["expires_in"], 600, "{}", a.body);
}

#[tokio::test]
async fn public_client_gets_invalid_client() {
    let (app, state) = app().await;
    let public = OAuthClient {
        token_endpoint_auth_method: Some(clients::AUTH_NONE.to_string()),
        ..m2m_client("pub-m2m")
    };
    assert!(state.oauth.create_client(public).await.is_err());

    let grant = [("grant_type", "client_credentials")];
    let a = post_token(&app, &form(&[grant[0], ("client_id", "pub")]), None).await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
    assert_eq!(
        a.headers[header::WWW_AUTHENTICATE],
        "Basic realm=\"oauth2\""
    );
    let a = post_token(&app, &form(&grant), Some(("pub", "pub-secret"))).await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
    assert_eq!(
        a.headers[header::WWW_AUTHENTICATE],
        "Basic realm=\"oauth2\""
    );
    let a = post_token(&app, &form(&grant), Some(("ghost", "x"))).await;
    assert_error(&a, StatusCode::UNAUTHORIZED, "invalid_client");
}

#[tokio::test]
async fn grant_not_registered_is_unauthorized_client() {
    let (app, state) = app().await;
    let mut code_only = client("code-only");
    code_only.client_secret = Some("code-only-secret".to_string());
    state.oauth.create_client(code_only).await.unwrap();
    let grant = form(&[("grant_type", "client_credentials")]);
    for (id, secret) in [("basic", "basic-secret"), ("code-only", "code-only-secret")] {
        let a = post_token(&app, &grant, Some((id, secret))).await;
        assert_error(&a, StatusCode::BAD_REQUEST, "unauthorized_client");
    }
}

#[tokio::test]
async fn openid_scope_is_invalid_scope() {
    let (app, state) = app().await;
    state
        .oauth
        .create_client(OAuthClient {
            scope: Some("openid offline_access offline read".to_string()),
            ..m2m_client("m2m")
        })
        .await
        .unwrap();
    let basic = Some(("m2m", "m2m-secret"));
    for scope in ["openid", "offline_access", "offline", "read openid"] {
        let a = post_token(
            &app,
            &form(&[("grant_type", "client_credentials"), ("scope", scope)]),
            basic,
        )
        .await;
        assert_error(&a, StatusCode::BAD_REQUEST, "invalid_scope");
    }
    let a = post_token(
        &app,
        &form(&[("grant_type", "client_credentials"), ("scope", "read")]),
        basic,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.body);
    assert!(a.body.get("id_token").is_none());
}

#[tokio::test]
async fn grantless_token_is_rs256_for_any_client_alg() {
    let (app, state) = app().await;
    let keys = &state.oauth.keys().unwrap();
    let mut es = m2m_client("m2m-es");
    es.extra
        .insert("id_token_signed_response_alg".into(), json!("ES256"));
    state.oauth.create_client(es).await.unwrap();
    state
        .oauth
        .create_client(m2m_client("m2m-rs"))
        .await
        .unwrap();
    for id in ["m2m-es", "m2m-rs"] {
        let (status, body) = client_credentials(&app, id, &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let access = body["access_token"].as_str().unwrap();
        let header = jsonwebtoken::decode_header(access).unwrap();
        assert_eq!(header.alg, Alg::Rs256.jwt(), "{id}");
        assert_eq!(
            header.kid.as_deref(),
            Some(keys.signing_for(Alg::Rs256).kid.as_str())
        );
        assert!(jwt::verify(keys, ISSUER, access, Typ::AccessToken, None).is_ok());
    }
}
