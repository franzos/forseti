use std::collections::HashMap;
use std::sync::Mutex;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::{EncodingKey, Header};
use serde_json::json;
use tower::ServiceExt as _;

use super::*;
use crate::backend::OAuthBackend;
use crate::oauth_native::clients::ClientError;
use crate::oauth_native::device::DEVICE_CODE_GRANT;
use crate::oauth_native::jwt::{self, Typ};
use crate::oauth_native::keys::{self, KeySet};
use crate::oauth_native::test_support::*;
use crate::state::AppState;

const TOKEN_URL: &str = "https://id.example.com/oauth2/token";

/// A client's own key pairs, one per algorithm, generated as the server's are.
async fn key_pairs(seed: u8) -> KeySet {
    keys::load_or_bootstrap(
        &crate::db::test_pool().await,
        &crate::seal::SealKey::new(&[seed; 32]),
    )
    .await
    .unwrap()
}

fn public_set(keys: &KeySet) -> Value {
    json!({ "keys": keys.public_jwks() })
}

fn kid(keys: &KeySet, alg: Alg) -> String {
    keys.signing_for(alg).kid.clone()
}

fn claims(client_id: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "iss": client_id, "sub": client_id, "aud": ISSUER, "iat": now, "exp": now + 120,
        "jti": uuid::Uuid::new_v4().to_string(),
    })
}

/// `claims` with `overrides` applied; a `null` removes the claim.
fn with(mut claims: Value, overrides: Value) -> Value {
    for (k, v) in overrides.as_object().unwrap() {
        if v.is_null() {
            claims.as_object_mut().unwrap().remove(k);
        } else {
            claims[k] = v.clone();
        }
    }
    claims
}

/// `claims` signed by `signer`'s key of `alg`, the header naming `kid`.
fn sign_as(signer: &KeySet, alg: Alg, kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(alg.jwt());
    header.kid = kid.map(str::to_string);
    jsonwebtoken::encode(&header, claims, &signer.signing_for(alg).key).unwrap()
}

fn sign(keys: &KeySet, alg: Alg, claims: &Value) -> String {
    sign_as(keys, alg, Some(&kid(keys, alg)), claims)
}

fn extra(pairs: Value) -> Map<String, Value> {
    pairs.as_object().unwrap().clone()
}

fn pkjwt_client(id: &str, keys: Value) -> OAuthClient {
    OAuthClient {
        token_endpoint_auth_method: Some(AUTH_PRIVATE_KEY_JWT.to_string()),
        client_secret: None,
        grant_types: Some(strings(&["client_credentials", DEVICE_CODE_GRANT])),
        extra: extra(keys),
        ..m2m_client(id)
    }
}

async fn register(state: &AppState, id: &str, keys: Value) -> OAuthClient {
    state
        .oauth
        .create_client(pkjwt_client(id, keys))
        .await
        .unwrap()
}

async fn private_app() -> (axum::Router, AppState) {
    token_app_with(|cfg| cfg.oauth.cimd.allow_private_targets = true).await
}

async fn post(
    app: &axum::Router,
    path: &str,
    pairs: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    let mut req =
        Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        let encoded = STANDARD.encode(format!("{id}:{secret}"));
        req = req.header(header::AUTHORIZATION, format!("Basic {encoded}"));
    }
    let resp = app
        .clone()
        .oneshot(with_peer(req.body(Body::from(body)).unwrap()))
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A `client_credentials` request authenticated by `assertion`, plus `extra` pairs.
async fn token_with(
    app: &axum::Router,
    assertion: &str,
    extra: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> (StatusCode, Value) {
    let mut pairs = vec![
        ("grant_type", "client_credentials"),
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", assertion),
    ];
    pairs.extend_from_slice(extra);
    post(app, "/oauth2/token", &pairs, basic).await
}

async fn token(app: &axum::Router, assertion: &str) -> (StatusCode, Value) {
    token_with(app, assertion, &[], None).await
}

fn assert_ok(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
}

/// The one body every refusal gets, whatever the reason.
fn assert_invalid_client(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{}", answer.1);
    assert_eq!(
        answer.1,
        json!({"error": "invalid_client", "error_description": "client authentication failed"})
    );
}

fn assert_invalid_request(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
    assert_eq!(answer.1["error"], "invalid_request", "{}", answer.1);
}

/// A JWKS server on loopback: `GET /{name}` serves the set stored under `name` and counts the
/// request; `/redirect` answers 302 to `/jwks`.
#[derive(Clone, Default)]
struct Stub {
    base: String,
    sets: Arc<Mutex<HashMap<String, String>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
}

impl Stub {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            ..Self::default()
        };
        let app = axum::Router::new()
            .route("/{name}", axum::routing::get(serve))
            .with_state(stub.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        stub
    }

    fn serve(&self, name: &str, body: &Value) {
        self.serve_raw(name, body.to_string());
    }

    fn serve_raw(&self, name: &str, body: String) {
        self.sets.lock().unwrap().insert(name.to_string(), body);
    }

    fn stop_serving(&self, name: &str) {
        self.sets.lock().unwrap().remove(name);
    }

    fn url(&self, name: &str) -> String {
        format!("{}/{name}", self.base)
    }

    fn hits(&self, name: &str) -> usize {
        self.hits.lock().unwrap().get(name).copied().unwrap_or(0)
    }
}

async fn serve(State(stub): State<Stub>, Path(name): Path<String>) -> Response {
    *stub.hits.lock().unwrap().entry(name.clone()).or_default() += 1;
    if name == "redirect" {
        return (StatusCode::FOUND, [(header::LOCATION, "/jwks")]).into_response();
    }
    match stub.sets.lock().unwrap().get(&name) {
        Some(body) => ([(header::CONTENT_TYPE, "application/json")], body.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::test]
async fn valid_rs256_and_es256_assertions_authenticate() {
    let (app, state) = token_app().await;
    let internal = axum::Router::new()
        .merge(crate::oauth_native::routes::internal_router(&state.cfg))
        .with_state(state.clone());
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let server_keys = state.oauth.keys().unwrap();

    let mut access = String::new();
    for alg in Alg::ALL {
        let answer = token(&app, &sign(&keys, alg, &claims("pkjwt"))).await;
        assert_ok(&answer);
        access = answer.1["access_token"].as_str().unwrap().to_string();
        let at = jwt::verify(&server_keys, ISSUER, &access, Typ::AccessToken, None).unwrap();
        assert_eq!(at["client_id"], "pkjwt");
        assert_eq!(at["sub"], "pkjwt");
    }
    // A header without `kid` selects the one key of its algorithm's type.
    for alg in Alg::ALL {
        assert_ok(&token(&app, &sign_as(&keys, alg, None, &claims("pkjwt"))).await);
    }

    let with_assertion = |a: &str, pairs: &[(&'static str, &str)]| -> Vec<(String, String)> {
        let mut all = vec![
            (
                "client_assertion_type".to_string(),
                ASSERTION_TYPE.to_string(),
            ),
            ("client_assertion".to_string(), a.to_string()),
        ];
        all.extend(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string())),
        );
        all
    };
    let send = |app: &axum::Router, path: &'static str, pairs: Vec<(String, String)>| {
        let app = app.clone();
        async move {
            let pairs: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            post(&app, path, &pairs, None).await
        }
    };

    let a = sign(&keys, Alg::Rs256, &claims("pkjwt"));
    let introspect = with_assertion(&a, &[("token", &access)]);
    let introspected = send(&internal, "/oauth2/introspect", introspect).await;
    assert_ok(&introspected);
    assert_eq!(introspected.1["active"], true);
    assert_eq!(introspected.1["client_id"], "pkjwt");

    let a = sign(&keys, Alg::Es256, &claims("pkjwt"));
    let device = send(
        &app,
        "/oauth2/device/auth",
        with_assertion(&a, &[("scope", "read")]),
    )
    .await;
    assert_ok(&device);
    assert!(device.1["device_code"].is_string());

    let a = sign(&keys, Alg::Rs256, &claims("pkjwt"));
    let revoked = send(
        &app,
        "/oauth2/revoke",
        with_assertion(&a, &[("token", &access)]),
    )
    .await;
    assert_eq!(revoked.0, StatusCode::OK, "{}", revoked.1);
    let a = sign(&keys, Alg::Rs256, &claims("pkjwt"));
    let after = send(
        &internal,
        "/oauth2/introspect",
        with_assertion(&a, &[("token", &access)]),
    )
    .await;
    assert_ok(&after);
    assert_eq!(after.1["active"], false);
}

#[tokio::test]
async fn replayed_jti_is_refused() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    let other = key_pairs(8).await;
    for id in ["pkjwt", "pkjwt-2"] {
        register(&state, id, json!({ "jwks": public_set(&keys) })).await;
    }

    let a = sign(&keys, Alg::Rs256, &claims("pkjwt"));
    assert_ok(&token(&app, &a).await);
    assert_invalid_client(&token(&app, &a).await);

    // A forgery carrying a jti does not use it up.
    let c = claims("pkjwt");
    let forged = sign_as(&other, Alg::Rs256, Some(&kid(&keys, Alg::Rs256)), &c);
    assert_invalid_client(&token(&app, &forged).await);
    assert_ok(&token(&app, &sign(&keys, Alg::Rs256, &c)).await);

    // The store is per issuer: another client may use the same jti.
    let jti = c["jti"].clone();
    let c2 = with(claims("pkjwt-2"), json!({ "jti": jti }));
    assert_ok(&token(&app, &sign(&keys, Alg::Es256, &c2)).await);
}

#[tokio::test]
async fn concurrent_replays_have_one_winner() {
    let db = crate::db::test_pool().await;
    let at = Utc::now() + chrono::Duration::minutes(5);
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let db = db.clone();
            tokio::spawn(async move {
                consume_jti(&db, JtiOf::Client("c"), "j-1", at)
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut fresh = 0;
    for t in tasks {
        fresh += usize::from(t.await.unwrap());
    }
    assert_eq!(fresh, 1);
    assert!(
        consume_jti(&db, JtiOf::Client("other"), "j-1", at)
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
async fn concurrent_replays_have_one_winner_on_postgres() {
    let jti = uuid::Uuid::new_v4().to_string();
    let at = Utc::now() + chrono::Duration::minutes(5);
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let db = crate::db::test_postgres_pool().await;
        let jti = jti.clone();
        tasks.push(tokio::spawn(async move {
            consume_jti(&db, JtiOf::Client("pg-client"), &jti, at)
                .await
                .unwrap()
        }));
    }
    let mut fresh = 0;
    for t in tasks {
        fresh += usize::from(t.await.unwrap());
    }
    assert_eq!(fresh, 1);
}

#[tokio::test]
async fn aud_must_be_the_issuer_alone() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    for aud in [json!(ISSUER), json!([ISSUER])] {
        let c = with(claims("pkjwt"), json!({ "aud": aud }));
        assert_ok(&token(&app, &sign(&keys, Alg::Rs256, &c)).await);
    }
    for aud in [
        json!(TOKEN_URL),
        json!([TOKEN_URL]),
        json!([ISSUER, TOKEN_URL]),
        json!(["https://other.example", ISSUER]),
        json!([ISSUER, ISSUER]),
        json!("https://id.example.com/"),
        json!("https://id.example.com/oauth2/revoke"),
        json!("https://other.example"),
        json!(["https://other.example"]),
        json!([]),
        Value::Null,
    ] {
        let c = with(claims("pkjwt"), json!({ "aud": aud }));
        assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &c)).await);
    }
}

#[tokio::test]
async fn exp_over_five_minutes_is_refused() {
    // The grant assertion maximum does not apply to client assertions.
    let (app, state) =
        token_app_with(|cfg| cfg.oauth.jwt_bearer_assertion_max_age_secs = Some(3600)).await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let now = Utc::now().timestamp();
    for ok in [
        json!({ "exp": now + 300 }),
        json!({ "exp": now + 340 }),
        json!({ "exp": now - 30 }),
        json!({ "nbf": now + 30, "iat": now + 30 }),
        json!({ "iat": null }),
    ] {
        let c = with(claims("pkjwt"), ok.clone());
        assert_ok(&token(&app, &sign(&keys, Alg::Es256, &c)).await);
    }
    for refused in [
        json!({ "exp": now + 400 }),
        json!({ "exp": now + 3600 }),
        json!({ "exp": now - 120 }),
        json!({ "exp": i64::MAX }),
        json!({ "exp": i64::MIN }),
        json!({ "exp": null }),
        json!({ "exp": "soon" }),
        json!({ "nbf": now + 120 }),
        json!({ "iat": now + 120 }),
        json!({ "jti": null }),
        json!({ "jti": "" }),
        json!({ "jti": "j".repeat(300) }),
    ] {
        let c = with(claims("pkjwt"), refused.clone());
        assert_invalid_client(&token(&app, &sign(&keys, Alg::Es256, &c)).await);
    }
}

#[test]
fn a_consumed_jti_outlives_every_replay_window() {
    let now = Utc::now().timestamp();
    let c = with(claims("c"), json!({ "exp": now - 30 }));
    let checked = validate(&c, "c", "c", Audience::Sole(ISSUER), MAX_LIFETIME_SECS, now).unwrap();
    let last = (now..)
        .take_while(|t| {
            validate(&c, "c", "c", Audience::Sole(ISSUER), MAX_LIFETIME_SECS, *t).is_ok()
        })
        .last()
        .unwrap();
    // Validation reads whole seconds, so it still accepts at `last` plus a fraction; prune
    // deletes rows whose `expires_at` lies before now.
    let latest_accepted = DateTime::from_timestamp(last, 999_999_000).unwrap();
    assert!(checked.expires_at > latest_accepted);
    assert!(
        validate(
            &c,
            "c",
            "c",
            Audience::Sole(ISSUER),
            MAX_LIFETIME_SECS,
            last + 1
        )
        .is_err()
    );
}

#[tokio::test]
async fn wrong_key_is_invalid_client() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    let other = key_pairs(8).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let mut two_rsa = public_set(&keys);
    let other_rsa = other
        .public_jwks()
        .into_iter()
        .find(|k| k["kty"] == "RSA")
        .unwrap();
    two_rsa["keys"].as_array_mut().unwrap().push(other_rsa);
    register(&state, "two-rsa", json!({ "jwks": two_rsa })).await;
    let c = || claims("pkjwt");

    let hs256 = jsonwebtoken::encode(
        &Header::new(jsonwebtoken::Algorithm::HS256),
        &c(),
        &EncodingKey::from_secret(b"secret").unwrap(),
    )
    .unwrap();
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(c().to_string())
    );
    let es_kid = kid(&keys, Alg::Es256);
    let rsa_jwk = keys
        .public_jwks()
        .into_iter()
        .find(|k| k["kty"] == "RSA")
        .unwrap();
    let hs256_with = |secret: &[u8]| {
        let mut header = Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(kid(&keys, Alg::Rs256));
        jsonwebtoken::encode(&header, &c(), &EncodingKey::from_secret(secret).unwrap()).unwrap()
    };
    let hs256_public_jwk = hs256_with(rsa_jwk.to_string().as_bytes());
    let hs256_modulus = hs256_with(
        &URL_SAFE_NO_PAD
            .decode(rsa_jwk["n"].as_str().unwrap())
            .unwrap(),
    );
    let none_with_kid = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none", "kid": kid(&keys, Alg::Rs256) }).to_string()),
        URL_SAFE_NO_PAD.encode(c().to_string())
    );
    register(&state, "neighbour", json!({ "jwks": public_set(&other) })).await;
    let public = OAuthClient {
        token_endpoint_auth_method: Some("none".to_string()),
        extra: extra(json!({ "jwks": public_set(&keys) })),
        ..client("public")
    };
    state.oauth.create_client(public).await.unwrap();
    let oversized = sign(
        &keys,
        Alg::Rs256,
        &with(c(), json!({ "pad": "x".repeat(9 * 1024) })),
    );
    let refused = [
        ("another key, unknown kid", sign(&other, Alg::Rs256, &c())),
        (
            "another key under the registered kid",
            sign_as(&other, Alg::Rs256, Some(&kid(&keys, Alg::Rs256)), &c()),
        ),
        (
            "RS256 under the EC key's kid",
            sign_as(&keys, Alg::Rs256, Some(&es_kid), &c()),
        ),
        ("HS256", hs256),
        ("alg none", none),
        ("alg none with the registered kid", none_with_kid),
        ("HS256 keyed with the public JWK", hs256_public_jwk),
        ("HS256 keyed with the RSA modulus", hs256_modulus),
        (
            "another registered client's key",
            sign(&other, Alg::Es256, &c()),
        ),
        ("over 8 KiB", oversized),
        ("not a JWT", "abc".to_string()),
        (
            "two RSA keys and no kid",
            sign_as(&keys, Alg::Rs256, None, &claims("two-rsa")),
        ),
        ("unknown client", sign(&keys, Alg::Rs256, &claims("nobody"))),
        (
            "a client_secret_basic client",
            sign(&keys, Alg::Rs256, &claims("basic")),
        ),
        (
            "a public client's own key",
            sign(&keys, Alg::Rs256, &claims("public")),
        ),
        (
            "iss is not sub",
            sign(&keys, Alg::Rs256, &with(c(), json!({ "iss": "basic" }))),
        ),
    ];
    for (name, assertion) in refused {
        let answer = token(&app, &assertion).await;
        assert_eq!(answer.0, StatusCode::UNAUTHORIZED, "{name}: {}", answer.1);
        assert_invalid_client(&answer);
    }

    // A private_key_jwt client has no secret to present instead.
    for (id, secret) in [("pkjwt", ""), ("pkjwt", "anything")] {
        let a = post(
            &app,
            "/oauth2/token",
            &[("grant_type", "client_credentials")],
            Some((id, secret)),
        )
        .await;
        assert_eq!(a.0, StatusCode::UNAUTHORIZED, "{}", a.1);
        let a = post(
            &app,
            "/oauth2/token",
            &[
                ("grant_type", "client_credentials"),
                ("client_id", id),
                ("client_secret", secret),
            ],
            None,
        )
        .await;
        assert_eq!(a.0, StatusCode::UNAUTHORIZED, "{}", a.1);
    }
}

#[tokio::test]
async fn jwks_uri_is_fetched_through_outbound_and_cached() {
    let (app, state) = private_app().await;
    let stub = Stub::start().await;
    let keys = key_pairs(7).await;
    stub.serve("jwks", &public_set(&keys));
    stub.serve_raw(
        "big",
        format!("{{\"keys\":[],\"pad\":\"{}\"}}", "x".repeat(70 * 1024)),
    );
    register(&state, "remote", json!({ "jwks_uri": stub.url("jwks") })).await;
    for alg in [Alg::Rs256, Alg::Es256, Alg::Rs256] {
        assert_ok(&token(&app, &sign(&keys, alg, &claims("remote"))).await);
    }
    assert_eq!(stub.hits("jwks"), 1);

    // No redirect is followed and no body past 64 KiB is read.
    register(
        &state,
        "redirected",
        json!({ "jwks_uri": stub.url("redirect") }),
    )
    .await;
    register(&state, "big", json!({ "jwks_uri": stub.url("big") })).await;
    register(
        &state,
        "missing",
        json!({ "jwks_uri": stub.url("missing") }),
    )
    .await;
    for id in ["redirected", "big", "missing"] {
        assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &claims(id))).await);
    }
    assert_eq!(stub.hits("redirect"), 1);
    assert_eq!(stub.hits("jwks"), 1);
}

#[tokio::test]
async fn unknown_kid_refetch_is_rate_limited() {
    let (app, state) = private_app().await;
    let stub = Stub::start().await;
    let (first, second, third) = (key_pairs(7).await, key_pairs(8).await, key_pairs(9).await);
    stub.serve("jwks", &public_set(&first));
    register(&state, "remote", json!({ "jwks_uri": stub.url("jwks") })).await;
    assert_ok(&token(&app, &sign(&first, Alg::Rs256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 1);

    // The client adds a key; the fetch on the miss counts towards the interval.
    let mut both = public_set(&first);
    both["keys"]
        .as_array_mut()
        .unwrap()
        .extend(second.public_jwks());
    stub.serve("jwks", &both);
    for _ in 0..3 {
        assert_invalid_client(&token(&app, &sign(&second, Alg::Rs256, &claims("remote"))).await);
    }
    assert_eq!(stub.hits("jwks"), 1);

    // Once the interval has passed, one unknown kid refetches.
    state.oauth.assertion_keys.refetched.invalidate_all();
    assert_ok(&token(&app, &sign(&second, Alg::Es256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 2);
    for _ in 0..3 {
        assert_invalid_client(&token(&app, &sign(&third, Alg::Rs256, &claims("remote"))).await);
    }
    assert_ok(&token(&app, &sign(&first, Alg::Es256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 2);

    // A known kid that fails to verify never refetches.
    state.oauth.assertion_keys.refetched.invalidate_all();
    let forged = sign_as(
        &third,
        Alg::Rs256,
        Some(&kid(&first, Alg::Rs256)),
        &claims("remote"),
    );
    assert_invalid_client(&token(&app, &forged).await);
    assert_eq!(stub.hits("jwks"), 2);
}

#[tokio::test]
async fn editing_the_client_drops_cached_keys() {
    let (app, state) = private_app().await;
    let stub = Stub::start().await;
    let (one, two, three) = (key_pairs(7).await, key_pairs(8).await, key_pairs(9).await);
    stub.serve("one", &public_set(&one));
    stub.serve("two", &public_set(&two));
    register(&state, "remote", json!({ "jwks_uri": stub.url("one") })).await;
    assert_ok(&token(&app, &sign(&one, Alg::Rs256, &claims("remote"))).await);

    let edit = |keys: Value| {
        let state = state.clone();
        async move {
            let mut c = state.oauth.get_client("remote").await.unwrap();
            c.extra.remove(JWKS_FIELD);
            c.extra.remove(JWKS_URI_FIELD);
            c.extra.extend(extra(keys));
            state.oauth.update_client("remote", c).await.unwrap();
        }
    };
    edit(json!({ "jwks_uri": stub.url("two") })).await;
    assert_invalid_client(&token(&app, &sign(&one, Alg::Rs256, &claims("remote"))).await);
    assert_ok(&token(&app, &sign(&two, Alg::Rs256, &claims("remote"))).await);
    assert_eq!((stub.hits("one"), stub.hits("two")), (1, 1));

    edit(json!({ "jwks": public_set(&three) })).await;
    assert_invalid_client(&token(&app, &sign(&two, Alg::Rs256, &claims("remote"))).await);
    assert_ok(&token(&app, &sign(&three, Alg::Es256, &claims("remote"))).await);
    assert_eq!((stub.hits("one"), stub.hits("two")), (1, 1));
}

#[tokio::test]
async fn private_target_jwks_uri_is_refused() {
    let (app, state) = token_app().await;
    let stub = Stub::start().await;
    let keys = key_pairs(7).await;
    stub.serve("jwks", &public_set(&keys));
    let local = stub.url("jwks");
    for uri in [
        local.as_str(),
        "https://127.0.0.1/jwks",
        "https://localhost/jwks",
        "https://10.0.0.1/jwks",
        "https://[::1]/jwks",
        "http://keys.example/jwks",
    ] {
        let err = state
            .oauth
            .create_client(pkjwt_client("remote", json!({ "jwks_uri": uri })))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<ClientError>(),
                Some(ClientError::Invalid(_))
            ),
            "{uri}: {err:#}"
        );
    }

    // A row stored while the hatch was open is not fetched once it is closed.
    clients::create(
        &state.oauth.db,
        &state.oauth.hash_permits,
        pkjwt_client("remote", json!({ "jwks_uri": local })),
        true,
    )
    .await
    .unwrap();
    assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 0);
}

#[tokio::test]
async fn a_request_object_is_not_a_client_assertion() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let base = claims("pkjwt");
    let object = with(
        base.clone(),
        json!({ "response_type": "code", "client_id": "pkjwt" }),
    );
    assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &object)).await);
    for typ in ["oauth-authz-req+jwt", "Application/OAuth-Authz-Req+JWT"] {
        let mut header = Header::new(Alg::Es256.jwt());
        header.kid = Some(kid(&keys, Alg::Es256));
        header.typ = Some(typ.to_string());
        let typed =
            jsonwebtoken::encode(&header, &base, &keys.signing_for(Alg::Es256).key).unwrap();
        assert_invalid_client(&token(&app, &typed).await);
    }
    // Neither refusal used up the jti; `client_id` alone is no reason to refuse.
    let assertion = with(base, json!({ "client_id": "pkjwt" }));
    assert_ok(&token(&app, &sign(&keys, Alg::Rs256, &assertion)).await);
}

#[tokio::test]
async fn an_unknown_crit_header_is_refused() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let set: Jwks = serde_json::from_value(public_set(&keys)).unwrap();
    let c = claims("pkjwt");
    let mut header = Header::new(Alg::Rs256.jwt());
    header.kid = Some(kid(&keys, Alg::Rs256));
    header.crit = Some(vec!["exp-ext".to_string()]);
    header.extras.insert("exp-ext", true);
    let critical = jsonwebtoken::encode(&header, &c, &keys.signing_for(Alg::Rs256).key).unwrap();
    assert!(matches!(
        verify_signature(&critical, &set),
        Err(SignatureError::Refused("signature does not verify"))
    ));
    assert_invalid_client(&token(&app, &critical).await);
    // The refusal did not use up the jti.
    let plain = sign(&keys, Alg::Rs256, &c);
    assert!(verify_signature(&plain, &set).is_ok());
    assert_ok(&token(&app, &plain).await);
}

#[tokio::test]
async fn a_numeric_iss_or_aud_is_refused() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let now = Utc::now().timestamp();
    let numeric_iss = with(claims("pkjwt"), json!({ "iss": 1234 }));
    let numeric_aud = with(claims("pkjwt"), json!({ "aud": 1234 }));
    let checked = |c: &Value| validate(c, "pkjwt", "pkjwt", Audience::Sole(ISSUER), 300, now);
    assert_eq!(
        checked(&numeric_iss).err(),
        Some("iss or sub does not name the client")
    );
    assert_eq!(
        checked(&numeric_aud).err(),
        Some("aud is not the issuer alone")
    );
    for c in [numeric_iss, numeric_aud] {
        assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &c)).await);
    }
}

#[tokio::test]
async fn assertion_plus_secret_is_invalid_request() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    register(&state, "pkjwt", json!({ "jwks": public_set(&keys) })).await;
    let a = sign(&keys, Alg::Rs256, &claims("pkjwt"));

    for (extra, basic) in [
        (vec![("client_secret", "s")], None),
        (vec![], Some(("pkjwt", "s"))),
        (vec![], Some(("pkjwt", ""))),
        (vec![], Some(("basic", "basic-secret"))),
    ] {
        assert_invalid_request(&token_with(&app, &a, &extra, basic).await);
    }
    // RFC 7521 section 4.2.1: a client_id naming another client fails authentication.
    assert_invalid_client(&token_with(&app, &a, &[("client_id", "basic")], None).await);
    let only_assertion = post(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion", &a),
        ],
        None,
    )
    .await;
    assert_invalid_request(&only_assertion);
    let only_type = post(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_id", "pkjwt"),
        ],
        None,
    )
    .await;
    assert_invalid_request(&only_type);
    let saml = post(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:saml2-bearer",
            ),
            ("client_assertion", &a),
        ],
        None,
    )
    .await;
    assert_invalid_client(&saml);
    let revoke = post(
        &app,
        "/oauth2/revoke",
        &[
            ("token", "t"),
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", &a),
            ("client_secret", "s"),
        ],
        None,
    )
    .await;
    assert_invalid_request(&revoke);

    // None of the refusals used the jti up; a matching client_id is fine.
    assert_ok(&token_with(&app, &a, &[("client_id", "pkjwt")], None).await);
    // Secret methods are unaffected when no assertion is sent: Basic authenticates, and the
    // refusal is about the grant.
    let (status, body) = client_credentials(&app, "basic", &[]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "unauthorized_client");
}

#[tokio::test]
async fn a_failing_jwks_uri_is_fetched_once_per_interval() {
    let (app, state) = private_app().await;
    let stub = Stub::start().await;
    let keys = key_pairs(7).await;
    register(&state, "remote", json!({ "jwks_uri": stub.url("jwks") })).await;
    for _ in 0..2 {
        assert_invalid_client(&token(&app, &sign(&keys, Alg::Rs256, &claims("remote"))).await);
    }
    assert_eq!(stub.hits("jwks"), 1);

    // Once the interval has passed, the next request fetches again.
    stub.serve("jwks", &public_set(&keys));
    state.oauth.assertion_keys.refetched.invalidate_all();
    assert_ok(&token(&app, &sign(&keys, Alg::Rs256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 2);
}

#[tokio::test]
async fn a_failed_refetch_keeps_the_cached_keys() {
    let (app, state) = private_app().await;
    let stub = Stub::start().await;
    let (keys, stranger) = (key_pairs(7).await, key_pairs(8).await);
    stub.serve("jwks", &public_set(&keys));
    register(&state, "remote", json!({ "jwks_uri": stub.url("jwks") })).await;
    assert_ok(&token(&app, &sign(&keys, Alg::Rs256, &claims("remote"))).await);

    // The client's JWKS host goes down; an unknown kid triggers a refetch that fails.
    stub.stop_serving("jwks");
    state.oauth.assertion_keys.refetched.invalidate_all();
    assert_invalid_client(&token(&app, &sign(&stranger, Alg::Rs256, &claims("remote"))).await);
    assert_eq!(stub.hits("jwks"), 2);
    for alg in Alg::ALL {
        assert_ok(&token(&app, &sign(&keys, alg, &claims("remote"))).await);
    }
    assert_eq!(stub.hits("jwks"), 2);
}

#[tokio::test]
async fn a_private_key_jwt_client_never_passes_without_an_assertion() {
    let (app, state) = token_app().await;
    let keys = key_pairs(7).await;
    let mut client = pkjwt_client("pkjwt", json!({ "jwks": public_set(&keys) }));
    client.grant_types = Some(strings(&[
        "authorization_code",
        "refresh_token",
        DEVICE_CODE_GRANT,
    ]));
    client.redirect_uris = Some(vec![REDIRECT.to_string()]);
    state.oauth.create_client(client).await.unwrap();
    let cases: [(&str, &[(&str, &str)]); 4] = [
        ("/oauth2/device/auth", &[("scope", "read")]),
        ("/oauth2/revoke", &[("token", "t")]),
        (
            "/oauth2/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", "c"),
                ("redirect_uri", REDIRECT),
            ],
        ),
        (
            "/oauth2/token",
            &[("grant_type", "refresh_token"), ("refresh_token", "r")],
        ),
    ];
    for (path, extra) in cases {
        let mut pairs = vec![("client_id", "pkjwt")];
        pairs.extend_from_slice(extra);
        let answer = post(&app, path, &pairs, None).await;
        assert_invalid_client(&answer);
        assert_invalid_client(&post(&app, path, extra, Some(("pkjwt", ""))).await);
    }
}
