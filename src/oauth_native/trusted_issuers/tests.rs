use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{EncodingKey, Header};
use serde_json::{Map, json};
use tower::ServiceExt as _;

use super::*;
use crate::backend::OAuthBackend;
use crate::oauth_native::clients::{AUTH_NONE, AUTH_PRIVATE_KEY_JWT, ClientError};
use crate::oauth_native::grantless::TRUSTED_ISSUER_CLAIM;
use crate::oauth_native::jwt::{self, Typ};
use crate::oauth_native::keys::{self, Alg, KeySet};
use crate::oauth_native::test_support::*;
use crate::state::AppState;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const IDP: &str = "https://idp.example";
const TOKEN_URL: &str = "https://id.example.com/oauth2/token";

/// An issuer's own key pairs, one per algorithm, generated as the server's are.
async fn key_pairs(seed: u8) -> KeySet {
    keys::load_or_bootstrap(
        &crate::db::test_pool().await,
        &crate::seal::SealKey::new(&[seed; 32]),
    )
    .await
    .unwrap()
}

fn public_jwk(keys: &KeySet, alg: Alg) -> Value {
    let kid = keys.signing_for(alg).kid.clone();
    keys.public_jwks()
        .into_iter()
        .find(|k| k["kid"] == kid.as_str())
        .unwrap()
}

fn claims(sub: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "iss": IDP, "sub": sub, "aud": TOKEN_URL, "iat": now, "exp": now + 120,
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

fn sign_as(signer: &KeySet, alg: Alg, kid: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(alg.jwt());
    header.kid = kid.map(str::to_string);
    jsonwebtoken::encode(&header, claims, &signer.signing_for(alg).key).unwrap()
}

fn sign(keys: &KeySet, alg: Alg, claims: &Value) -> String {
    sign_as(keys, alg, Some(&keys.signing_for(alg).kid), claims)
}

struct Row<'a> {
    subject: &'a str,
    any: bool,
    scope: &'a str,
    days: i64,
}

const USER_1: Row<'static> = Row {
    subject: "user-1",
    any: false,
    scope: "read write",
    days: 30,
};

async fn trust(db: &DbPool, keys: &KeySet, alg: Alg, row: &Row<'_>) -> TrustedIssuer {
    let jwk = public_jwk(keys, alg).to_string();
    let now = Utc::now();
    add(
        db,
        &NewTrustedIssuer {
            issuer: IDP,
            subject: row.subject,
            any_subject: row.any,
            jwk: &jwk,
            scope: row.scope,
            expires_at: now + chrono::Duration::days(row.days),
        },
        ISSUER,
        "admin-id",
        now,
    )
    .await
    .unwrap()
    .unwrap()
}

/// A confidential `bearer` client holding the grant, scope `read write`, audience [`API`]; its
/// secret is `bearer-secret`.
async fn bearer_client(state: &AppState, extra: Map<String, Value>) -> OAuthClient {
    let client = OAuthClient {
        grant_types: Some(strings(&[GRANT])),
        extra,
        ..m2m_client("bearer")
    };
    state.oauth.create_client(client).await.unwrap()
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(with_peer(req)).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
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
    send(app, req.body(Body::from(body)).unwrap()).await
}

/// A JWT bearer grant request by `bearer` over Basic, plus `extra` pairs.
async fn grant_with(
    app: &axum::Router,
    assertion: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut pairs = vec![("grant_type", GRANT), ("assertion", assertion)];
    pairs.extend_from_slice(extra);
    post(
        app,
        "/oauth2/token",
        &pairs,
        Some(("bearer", "bearer-secret")),
    )
    .await
}

async fn grant(app: &axum::Router, assertion: &str) -> (StatusCode, Value) {
    grant_with(app, assertion, &[]).await
}

fn assert_ok(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
}

/// The one body every refused assertion gets, whatever the reason.
fn assert_invalid_grant(answer: &(StatusCode, Value)) {
    assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{}", answer.1);
    assert_eq!(
        answer.1,
        json!({
            "error": "invalid_grant",
            "error_description": "the grant is invalid, expired, used or revoked"
        })
    );
}

fn assert_error(answer: &(StatusCode, Value), status: StatusCode, error: &str) {
    assert_eq!(answer.0, status, "{}", answer.1);
    assert_eq!(answer.1["error"], error, "{}", answer.1);
}

fn internal(state: &AppState) -> axum::Router {
    axum::Router::new()
        .merge(crate::oauth_native::routes::internal_router(&state.cfg))
        .with_state(state.clone())
}

/// Introspects `token` as the `basic` client.
async fn active(state: &AppState, token: &str) -> bool {
    let answer = post(
        &internal(state),
        "/oauth2/introspect",
        &[("token", token)],
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_ok(&answer);
    answer.1["active"] == true
}

fn access_token(answer: &(StatusCode, Value)) -> String {
    assert_ok(answer);
    answer.1["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn trusted_issuer_assertion_mints_a_grantless_token() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    let rs = trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    let es = trust(
        &state.oauth.db,
        &issuer,
        Alg::Es256,
        &Row {
            subject: "user-2",
            ..USER_1
        },
    )
    .await;
    bearer_client(&state, Map::new()).await;

    let read_write = [("scope", "read write")];
    let answer = grant_with(
        &app,
        &sign(&issuer, Alg::Rs256, &claims("user-1")),
        &read_write,
    )
    .await;
    assert_ok(&answer);
    let body = answer.1.as_object().unwrap();
    let mut fields: Vec<&str> = body.keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        ["access_token", "expires_in", "scope", "token_type"]
    );
    assert_eq!(body["token_type"], "bearer");
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["scope"], "read write");

    let token = access_token(&answer);
    let server_keys = state.oauth.keys().unwrap();
    let at = jwt::verify(&server_keys, ISSUER, &token, Typ::AccessToken, None).unwrap();
    assert_eq!(at["sub"], "user-1");
    assert_eq!(at["client_id"], "bearer");
    assert_eq!(at["aud"], json!([ISSUER]));
    assert_eq!(at["scp"], json!(["read", "write"]));
    assert_eq!(at["ext"], json!({}));
    assert_eq!(at[TRUSTED_ISSUER_CLAIM], rs.id.as_str());
    for absent in ["gid", "sid", "acr", "auth_time", "email"] {
        assert!(at.get(absent).is_none(), "{absent}");
    }
    let introspected = post(
        &internal(&state),
        "/oauth2/introspect",
        &[("token", &token)],
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_ok(&introspected);
    assert_eq!(introspected.1["active"], true);
    assert_eq!(introspected.1["ext"], json!({}));

    // Userinfo has no user to answer for.
    let userinfo = send(
        &app,
        Request::get("/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(userinfo.0, StatusCode::UNAUTHORIZED);

    // The ES256 key of the same issuer selects its own row by kid.
    let token = access_token(&grant(&app, &sign(&issuer, Alg::Es256, &claims("user-2"))).await);
    let at = jwt::verify(&server_keys, ISSUER, &token, Typ::AccessToken, None).unwrap();
    assert_eq!(at["sub"], "user-2");
    assert_eq!(at[TRUSTED_ISSUER_CLAIM], es.id.as_str());
}

#[tokio::test]
async fn the_lifespan_applies_and_stops_at_the_row_expiry() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    let row = trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    let mut extra = Map::new();
    extra.insert("jwt_bearer_grant_access_token_lifespan".into(), json!("2h"));
    bearer_client(&state, extra).await;

    let answer = grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await;
    assert_ok(&answer);
    assert_eq!(answer.1["expires_in"], 7200);

    let soon = rfc3339(Utc::now() + chrono::Duration::minutes(10));
    let id = row.id.clone();
    let db = &state.oauth.db;
    let set = async {
        Ok::<_, anyhow::Error>(db_interact!(db, |c| {
            diesel::update(oauth_trusted_issuers::table.find(id))
                .set(oauth_trusted_issuers::expires_at.eq(soon))
                .execute(c)
        })?)
    };
    set.await.unwrap();
    let answer = grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await;
    assert_ok(&answer);
    let ttl = answer.1["expires_in"].as_i64().unwrap();
    assert!((590..=600).contains(&ttl), "{ttl}");
}

#[tokio::test]
async fn subject_is_matched_unless_any() {
    let (app, state) = token_app().await;
    let (exact, anyone) = (key_pairs(7).await, key_pairs(8).await);
    trust(&state.oauth.db, &exact, Alg::Rs256, &USER_1).await;
    bearer_client(&state, Map::new()).await;

    assert_ok(&grant(&app, &sign(&exact, Alg::Rs256, &claims("user-1"))).await);
    for sub in [json!("user-2"), json!(""), json!(7), Value::Null] {
        let c = with(claims("user-1"), json!({ "sub": sub }));
        assert_invalid_grant(&grant(&app, &sign(&exact, Alg::Rs256, &c)).await);
    }

    // An any-subject row trusts its key for every subject; it does not widen the exact row's key.
    trust(
        &state.oauth.db,
        &anyone,
        Alg::Es256,
        &Row {
            subject: "",
            any: true,
            ..USER_1
        },
    )
    .await;
    for sub in ["user-2", "someone-else", "user-1"] {
        let token = access_token(&grant(&app, &sign(&anyone, Alg::Es256, &claims(sub))).await);
        let at = jwt::verify(
            &state.oauth.keys().unwrap(),
            ISSUER,
            &token,
            Typ::AccessToken,
            None,
        )
        .unwrap();
        assert_eq!(at["sub"], sub);
    }
    assert_invalid_grant(&grant(&app, &sign(&exact, Alg::Rs256, &claims("user-2"))).await);
    let missing_sub = with(claims("x"), json!({ "sub": null }));
    assert_invalid_grant(&grant(&app, &sign(&anyone, Alg::Es256, &missing_sub)).await);

    // The same kid trusted for one subject and for any: the exact row is used for its subject.
    let both = key_pairs(9).await;
    let one = trust(
        &state.oauth.db,
        &both,
        Alg::Rs256,
        &Row {
            subject: "user-3",
            scope: "read",
            ..USER_1
        },
    )
    .await;
    let any = trust(
        &state.oauth.db,
        &both,
        Alg::Rs256,
        &Row {
            subject: "",
            any: true,
            ..USER_1
        },
    )
    .await;
    let keys = state.oauth.keys().unwrap();
    for (sub, row, scope) in [("user-3", &one, "read"), ("user-4", &any, "read write")] {
        let a = sign(&both, Alg::Rs256, &claims(sub));
        let answer = grant_with(&app, &a, &[("scope", "read write")]).await;
        assert_eq!(answer.1["scope"], scope);
        let at = jwt::verify(
            &keys,
            ISSUER,
            &access_token(&answer),
            Typ::AccessToken,
            None,
        )
        .unwrap();
        assert_eq!(at[TRUSTED_ISSUER_CLAIM], row.id.as_str());
    }
}

#[tokio::test]
async fn scope_is_the_intersection() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    trust(
        &state.oauth.db,
        &issuer,
        Alg::Rs256,
        &Row {
            scope: "read write admin",
            ..USER_1
        },
    )
    .await;
    // The client holds `read write`.
    bearer_client(&state, Map::new()).await;
    let ask = |scope: &'static str| {
        let app = app.clone();
        let issuer = &issuer;
        async move {
            let a = sign(issuer, Alg::Rs256, &claims("user-1"));
            if scope.is_empty() {
                grant(&app, &a).await
            } else {
                grant_with(&app, &a, &[("scope", scope)]).await
            }
        }
    };
    assert_eq!(ask("").await.1["scope"], "");
    assert_eq!(ask("read admin").await.1["scope"], "read");
    assert_eq!(ask("write read write").await.1["scope"], "write read");
    for refused in [
        "admin",
        "delete",
        "openid",
        "read offline_access",
        "offline",
    ] {
        assert_error(
            &ask(refused).await,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
        );
    }
    // A refused scope does not use the jti up.
    let a = sign(&issuer, Alg::Rs256, &claims("user-1"));
    assert_error(
        &grant_with(&app, &a, &[("scope", "admin")]).await,
        StatusCode::BAD_REQUEST,
        "invalid_scope",
    );
    assert_ok(&grant(&app, &a).await);
    // `resource` and `audience` pick from the client's audience as for client_credentials.
    for param in ["resource", "audience"] {
        let a = sign(&issuer, Alg::Rs256, &claims("user-1"));
        assert_error(
            &grant_with(&app, &a, &[(param, "https://other.example")]).await,
            StatusCode::BAD_REQUEST,
            "invalid_target",
        );
        let a = sign(&issuer, Alg::Rs256, &claims("user-1"));
        let token = access_token(&grant_with(&app, &a, &[(param, API)]).await);
        let keys = state.oauth.keys().unwrap();
        let at = jwt::verify(&keys, ISSUER, &token, Typ::AccessToken, Some(API)).unwrap();
        assert_eq!(at["aud"], json!([API]), "{param}");
    }

    // A row whose scope the client holds none of grants nothing, with or without `scope`.
    let billing = key_pairs(8).await;
    trust(
        &state.oauth.db,
        &billing,
        Alg::Es256,
        &Row {
            scope: "billing:read",
            ..USER_1
        },
    )
    .await;
    for extra in [&[][..], &[("scope", "billing:read")][..]] {
        let a = sign(&billing, Alg::Es256, &claims("user-1"));
        assert_error(
            &grant_with(&app, &a, extra).await,
            StatusCode::BAD_REQUEST,
            "invalid_scope",
        );
    }
}

#[tokio::test]
async fn expired_issuer_row_is_refused() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    let row = trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    bearer_client(&state, Map::new()).await;
    let token = access_token(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);

    let past = rfc3339(Utc::now() - chrono::Duration::seconds(1));
    let db = &state.oauth.db;
    let id = row.id.clone();
    let set = async {
        Ok::<_, anyhow::Error>(db_interact!(db, |c| {
            diesel::update(oauth_trusted_issuers::table.find(id))
                .set(oauth_trusted_issuers::expires_at.eq(past))
                .execute(c)
        })?)
    };
    set.await.unwrap();
    assert_invalid_grant(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);
    assert!(!active(&state, &token).await);
}

#[tokio::test]
async fn unknown_issuer_is_invalid_grant() {
    let (app, state) = token_app().await;
    let (issuer, other) = (key_pairs(7).await, key_pairs(8).await);
    trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    bearer_client(&state, Map::new()).await;
    let c = || claims("user-1");
    let now = Utc::now().timestamp();
    let rs_kid = issuer.signing_for(Alg::Rs256).kid.clone();
    let hs256 = {
        let mut header = Header::new(jsonwebtoken::Algorithm::HS256);
        header.kid = Some(rs_kid.clone());
        jsonwebtoken::encode(&header, &c(), &EncodingKey::from_secret(b"secret").unwrap()).unwrap()
    };
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(json!({ "alg": "none", "kid": rs_kid }).to_string()),
        URL_SAFE_NO_PAD.encode(c().to_string())
    );
    // The server's own key and a client's are never candidates.
    let server = state.oauth.keys().unwrap();
    let refused = [
        (
            "unknown issuer",
            sign(
                &issuer,
                Alg::Rs256,
                &with(c(), json!({ "iss": "https://other.example" })),
            ),
        ),
        (
            "no iss",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "iss": null }))),
        ),
        ("unknown kid", sign(&other, Alg::Rs256, &c())),
        ("no kid", sign_as(&issuer, Alg::Rs256, None, &c())),
        (
            "another key under the kid",
            sign_as(&other, Alg::Rs256, Some(&rs_kid), &c()),
        ),
        (
            "ES256 under the RSA kid",
            sign_as(&issuer, Alg::Es256, Some(&rs_kid), &c()),
        ),
        ("HS256", hs256),
        ("alg none", none),
        (
            "the server's key",
            sign(&server, Alg::Rs256, &with(c(), json!({ "iss": ISSUER }))),
        ),
        (
            "wrong aud",
            sign(
                &issuer,
                Alg::Rs256,
                &with(c(), json!({ "aud": "https://other.example" })),
            ),
        ),
        (
            "no aud",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "aud": null }))),
        ),
        (
            "exp too far",
            sign(
                &issuer,
                Alg::Rs256,
                &with(c(), json!({ "exp": now + 3600 })),
            ),
        ),
        (
            "expired",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "exp": now - 120 }))),
        ),
        (
            "no exp",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "exp": null }))),
        ),
        (
            "no jti",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "jti": null }))),
        ),
        (
            "nbf ahead",
            sign(&issuer, Alg::Rs256, &with(c(), json!({ "nbf": now + 120 }))),
        ),
        (
            "over 8 KiB",
            sign(
                &issuer,
                Alg::Rs256,
                &with(c(), json!({ "pad": "x".repeat(9 * 1024) })),
            ),
        ),
        ("not a JWT", "abc".to_string()),
    ];
    for (name, assertion) in refused {
        let answer = grant(&app, &assertion).await;
        assert_eq!(answer.0, StatusCode::BAD_REQUEST, "{name}: {}", answer.1);
        assert_invalid_grant(&answer);
    }
    // The issuer and the token endpoint are both accepted audiences.
    for aud in [json!(ISSUER), json!(["https://other.example", TOKEN_URL])] {
        let assertion = sign(&issuer, Alg::Rs256, &with(c(), json!({ "aud": aud })));
        assert_ok(&grant(&app, &assertion).await);
    }
    let missing = post(
        &app,
        "/oauth2/token",
        &[("grant_type", GRANT)],
        Some(("bearer", "bearer-secret")),
    )
    .await;
    assert_error(&missing, StatusCode::BAD_REQUEST, "invalid_request");
}

#[tokio::test]
async fn exp_is_bounded_by_the_configured_max_age() {
    for (max_age, accepted, refused) in [(None, 300, 400), (Some(900), 900, 1000)] {
        let (app, state) =
            token_app_with(|cfg| cfg.oauth.jwt_bearer_assertion_max_age_secs = max_age).await;
        let issuer = key_pairs(7).await;
        trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
        bearer_client(&state, Map::new()).await;
        let now = Utc::now().timestamp();
        let at = |ahead: i64| {
            let c = with(claims("user-1"), json!({ "exp": now + ahead }));
            sign(&issuer, Alg::Rs256, &c)
        };
        assert_ok(&grant(&app, &at(accepted)).await);
        assert_invalid_grant(&grant(&app, &at(refused)).await);
    }
}

#[tokio::test]
async fn jti_is_single_use() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    bearer_client(&state, Map::new()).await;

    let a = sign(&issuer, Alg::Rs256, &claims("user-1"));
    assert_ok(&grant(&app, &a).await);
    assert_invalid_grant(&grant(&app, &a).await);
    // A forgery carrying a jti does not use it up.
    let c = claims("user-1");
    let forged = sign_as(
        &key_pairs(8).await,
        Alg::Rs256,
        Some(&issuer.signing_for(Alg::Rs256).kid),
        &c,
    );
    assert_invalid_grant(&grant(&app, &forged).await);
    assert_ok(&grant(&app, &sign(&issuer, Alg::Rs256, &c)).await);

    // A private_key_jwt client whose id is the issuer string, with a client assertion and a
    // grant assertion of the same jti in one request: the two are consumed apart.
    let client_keys = key_pairs(9).await;
    state
        .oauth
        .create_client(OAuthClient {
            client_id: Some(IDP.to_string()),
            token_endpoint_auth_method: Some(AUTH_PRIVATE_KEY_JWT.to_string()),
            client_secret: None,
            grant_types: Some(strings(&[GRANT])),
            extra: json!({ "jwks": { "keys": client_keys.public_jwks() } })
                .as_object()
                .unwrap()
                .clone(),
            ..m2m_client(IDP)
        })
        .await
        .unwrap();
    let jti = uuid::Uuid::new_v4().to_string();
    let request = |grant_jti: &str| {
        let now = Utc::now().timestamp();
        let client_assertion = sign(
            &client_keys,
            Alg::Es256,
            &json!({
                "iss": IDP, "sub": IDP, "aud": ISSUER, "exp": now + 60, "jti": jti,
            }),
        );
        let grant_assertion = sign(
            &issuer,
            Alg::Rs256,
            &with(claims("user-1"), json!({ "jti": grant_jti })),
        );
        (client_assertion, grant_assertion)
    };
    let send_both = |(client_assertion, grant_assertion): (String, String)| {
        let app = app.clone();
        async move {
            post(
                &app,
                "/oauth2/token",
                &[
                    ("grant_type", GRANT),
                    ("assertion", &grant_assertion),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &client_assertion),
                ],
                None,
            )
            .await
        }
    };
    let answer = send_both(request(&jti)).await;
    assert_ok(&answer);
    let at = jwt::verify(
        &state.oauth.keys().unwrap(),
        ISSUER,
        &access_token(&answer),
        Typ::AccessToken,
        None,
    )
    .unwrap();
    assert_eq!(
        (at["sub"].as_str(), at["client_id"].as_str()),
        (Some("user-1"), Some(IDP))
    );
    // The client assertion's jti is used up for the client, the grant's for the issuer.
    let fresh = uuid::Uuid::new_v4().to_string();
    let (status, body) = send_both(request(&fresh)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (_, grant_assertion) = request(&jti);
    assert_invalid_grant(&grant(&app, &grant_assertion).await);
}

#[tokio::test]
async fn public_client_is_refused() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    let a = sign(&issuer, Alg::Rs256, &claims("user-1"));

    // `pub` is a public client; it may not authenticate for the grant with a bare client_id.
    let answer = post(
        &app,
        "/oauth2/token",
        &[
            ("grant_type", GRANT),
            ("assertion", &a),
            ("client_id", "pub"),
        ],
        None,
    )
    .await;
    assert_error(&answer, StatusCode::UNAUTHORIZED, "invalid_client");

    // A public client cannot register the grant, nor a holder of it switch to `none`.
    let err = state
        .oauth
        .create_client(OAuthClient {
            token_endpoint_auth_method: Some(AUTH_NONE.to_string()),
            grant_types: Some(strings(&["authorization_code", GRANT])),
            ..client("public-bearer")
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err.downcast_ref::<ClientError>(),
        Some(ClientError::Invalid(_))
    ));
    let held = bearer_client(&state, Map::new()).await;
    let mut edit = OAuthClient {
        token_endpoint_auth_method: Some(AUTH_NONE.to_string()),
        ..held
    };
    edit.client_secret = None;
    let err = state.oauth.update_client("bearer", edit).await.unwrap_err();
    assert!(matches!(
        err.downcast_ref::<ClientError>(),
        Some(ClientError::Invalid(_))
    ));

    // A confidential client without the grant is unauthorized_client, and the jti survives.
    let answer = post(
        &app,
        "/oauth2/token",
        &[("grant_type", GRANT), ("assertion", &a)],
        Some(("basic", "basic-secret")),
    )
    .await;
    assert_error(&answer, StatusCode::BAD_REQUEST, "unauthorized_client");
    let wrong_secret = post(
        &app,
        "/oauth2/token",
        &[("grant_type", GRANT), ("assertion", &a)],
        Some(("bearer", "nope")),
    )
    .await;
    assert_error(&wrong_secret, StatusCode::UNAUTHORIZED, "invalid_client");
    assert_ok(&grant(&app, &a).await);
}

#[tokio::test]
async fn token_introspects_inactive_once_the_issuer_row_is_deleted() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    let row = trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    bearer_client(&state, Map::new()).await;
    let token = access_token(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);
    let kept = access_token(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);
    assert!(active(&state, &token).await);

    // The client revokes one token as any access token.
    let revoked = post(
        &app,
        "/oauth2/revoke",
        &[("token", &token)],
        Some(("bearer", "bearer-secret")),
    )
    .await;
    assert_eq!(revoked.0, StatusCode::OK);
    assert!(!active(&state, &token).await);
    assert!(active(&state, &kept).await);

    assert!(delete(&state.oauth.db, &row.id).await.unwrap());
    assert!(!active(&state, &kept).await);
    assert!(!delete(&state.oauth.db, &row.id).await.unwrap());
    assert_invalid_grant(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);

    // Removing the client ends its tokens as well.
    let row = trust(&state.oauth.db, &issuer, Alg::Rs256, &USER_1).await;
    let token = access_token(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);
    assert!(active(&state, &token).await);
    state.oauth.delete_client("bearer").await.unwrap();
    assert!(!active(&state, &token).await);
    assert!(get(&state.oauth.db, &row.id).await.unwrap().is_some());
}

async fn created_by(db: &DbPool, id: &str) -> String {
    let id = id.to_string();
    let read = async {
        Ok::<_, anyhow::Error>(db_interact!(db, |c| {
            oauth_trusted_issuers::table
                .find(id)
                .select(oauth_trusted_issuers::created_by)
                .first::<String>(c)
        })?)
    };
    read.await.unwrap()
}

#[tokio::test]
async fn add_checks_the_row() {
    let db = crate::db::test_pool().await;
    let issuer = key_pairs(7).await;
    let jwk = public_jwk(&issuer, Alg::Rs256);
    let now = Utc::now();
    let ok = |jwk: String| {
        (
            jwk,
            IDP,
            "user-1",
            false,
            "read",
            now + chrono::Duration::days(1),
        )
    };
    let attempt = |(jwk, iss, sub, any, scope, exp): (
        String,
        &'static str,
        &'static str,
        bool,
        &'static str,
        DateTime<Utc>,
    )| {
        let db = db.clone();
        async move {
            add(
                &db,
                &NewTrustedIssuer {
                    issuer: iss,
                    subject: sub,
                    any_subject: any,
                    jwk: &jwk,
                    scope,
                    expires_at: exp,
                },
                ISSUER,
                "admin-id",
                now,
            )
            .await
            .unwrap()
        }
    };
    let row = attempt(ok(jwk.to_string())).await.unwrap();
    assert_eq!(row.kid, jwk["kid"].as_str().unwrap());
    assert_eq!(created_by(&db, &row.id).await, "admin-id");
    assert_eq!(
        attempt(ok(jwk.to_string())).await.unwrap_err(),
        Refusal::Duplicate
    );

    let mut private = jwk.clone();
    private["d"] = json!("AQAB");
    let mut no_kid = jwk.clone();
    no_kid.as_object_mut().unwrap().remove("kid");
    let mut enc = jwk.clone();
    enc["use"] = json!("enc");
    let set = json!({ "keys": [jwk.clone()] });
    let mut long_kid = jwk.clone();
    long_kid["kid"] = json!("k".repeat(257));
    let day = now + chrono::Duration::days(1);
    let j = || jwk.to_string();
    let refused = [
        ((j(), "", "s", false, "read", day), Refusal::Issuer),
        (
            (j(), " https://idp.example", "s", false, "read", day),
            Refusal::Issuer,
        ),
        (
            (j(), "https://idp.example\n", "s", false, "read", day),
            Refusal::Issuer,
        ),
        ((j(), IDP, "", false, "read", day), Refusal::Subject),
        ((j(), IDP, "s", true, "read", day), Refusal::Subject),
        (
            (private.to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        (
            (no_kid.to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        (
            (enc.to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        (
            (set.to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        (
            ("not json".to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        ((j(), IDP, "s", false, "read openid", day), Refusal::Scope),
        (
            (j(), IDP, "s", false, "offline_access", day),
            Refusal::Scope,
        ),
        ((j(), IDP, "s", false, "a\"b", day), Refusal::Scope),
        ((j(), IDP, "s", false, "", day), Refusal::Scope),
        ((j(), IDP, "s", false, "   ", day), Refusal::Scope),
        (
            (long_kid.to_string(), IDP, "s", false, "read", day),
            Refusal::Key,
        ),
        ((j(), IDP, "s", false, "read", now), Refusal::Expiry),
        (
            (
                j(),
                IDP,
                "s",
                false,
                "read",
                now + chrono::Duration::days(366),
            ),
            Refusal::Expiry,
        ),
    ];
    for (input, want) in refused {
        let name = format!("{:?}", (&input.1, &input.2, input.3, &input.4, input.5));
        assert_eq!(attempt(input).await.unwrap_err(), want, "{name}");
    }
    let any = attempt((j(), IDP, "", true, "read  write read", day))
        .await
        .unwrap();
    assert!(any.any_subject());
    assert_eq!(any.scope, "read write");
    assert_eq!(list(&db).await.unwrap().len(), 2);
}

#[tokio::test]
async fn own_issuer_is_refused() {
    let db = crate::db::test_pool().await;
    let issuer = key_pairs(7).await;
    let jwk = public_jwk(&issuer, Alg::Rs256).to_string();
    let now = Utc::now();
    for own in [ISSUER, "https://id.example.com/"] {
        let refused = add(
            &db,
            &NewTrustedIssuer {
                issuer: own,
                subject: "",
                any_subject: true,
                jwk: &jwk,
                scope: "read",
                expires_at: now + chrono::Duration::days(1),
            },
            ISSUER,
            "admin-id",
            now,
        )
        .await
        .unwrap();
        assert_eq!(refused.unwrap_err(), Refusal::OwnIssuer, "{own}");
    }
    assert!(list(&db).await.unwrap().is_empty());
}

#[tokio::test]
async fn control_characters_in_iss_sub_or_kid_are_invalid_grant() {
    let (app, state) = token_app().await;
    let issuer = key_pairs(7).await;
    trust(
        &state.oauth.db,
        &issuer,
        Alg::Rs256,
        &Row {
            subject: "",
            any: true,
            ..USER_1
        },
    )
    .await;
    bearer_client(&state, Map::new()).await;
    let kid = issuer.signing_for(Alg::Rs256).kid.clone();
    let mut refused = Vec::new();
    for sub in ["user\u{0}", "user\n", " user", "user ", "\u{7f}"] {
        refused.push(sign(&issuer, Alg::Rs256, &claims(sub)));
    }
    for iss in ["https://idp.example\u{0}", "https://idp.example\t"] {
        let c = with(claims("user-1"), json!({ "iss": iss }));
        refused.push(sign(&issuer, Alg::Rs256, &c));
    }
    for bad_kid in [format!("{kid}\u{0}"), "k\u{1}".to_string(), "k".repeat(300)] {
        refused.push(sign_as(
            &issuer,
            Alg::Rs256,
            Some(&bad_kid),
            &claims("user-1"),
        ));
    }
    for assertion in refused {
        assert_invalid_grant(&grant(&app, &assertion).await);
    }
    assert_ok(&grant(&app, &sign(&issuer, Alg::Rs256, &claims("user-1"))).await);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
async fn control_characters_in_iss_sub_or_kid_are_invalid_grant_on_postgres() {
    let oauth = backend_on(&crate::db::test_postgres_pool().await).await;
    let issuer = key_pairs(7).await;
    let kid = issuer.signing_for(Alg::Rs256).kid.clone();
    let nul_iss = with(
        claims("user-1"),
        json!({ "iss": "https://idp.example\u{0}" }),
    );
    let assertions = [
        sign(&issuer, Alg::Rs256, &nul_iss),
        sign(&issuer, Alg::Rs256, &claims("user\u{0}")),
        sign_as(
            &issuer,
            Alg::Rs256,
            Some(&format!("{kid}\u{0}")),
            &claims("user-1"),
        ),
    ];
    let client = m2m_client("pg-bearer");
    for assertion in assertions {
        let result = redeem(
            &oauth,
            "pg-bearer",
            &client,
            &assertion,
            &[],
            &[],
            Utc::now(),
        )
        .await;
        assert!(
            matches!(result, Err(GrantError::Refused(Invalid::Grant, _))),
            "{:?}",
            result.err()
        );
    }
}

#[tokio::test]
async fn a_non_string_tiid_introspects_inactive() {
    let (_app, state) = token_app().await;
    bearer_client(&state, Map::new()).await;
    let keys = state.oauth.keys().unwrap();
    let mint = |tiid: Value| {
        let mut claims = jwt::access_token_claims(&jwt::AccessTokenFor {
            issuer: ISSUER,
            subject: "user-1",
            client_id: "bearer",
            audience: &[],
            scope: &[],
            acr: None,
            grant_id: None,
            snapshot: &Map::new(),
            promoted: &[],
            now: Utc::now().timestamp() + 1,
            ttl_secs: 300,
        });
        if !tiid.is_null() {
            claims.insert(TRUSTED_ISSUER_CLAIM.into(), tiid);
        }
        jwt::sign(&keys, Alg::Rs256, Typ::AccessToken, &claims).unwrap()
    };
    // Without the claim it is a client_credentials-shaped token of a live client.
    assert!(active(&state, &mint(Value::Null)).await);
    for tiid in [
        json!(42),
        json!(["row"]),
        json!({ "id": "row" }),
        json!(true),
    ] {
        assert!(!active(&state, &mint(tiid.clone())).await, "{tiid}");
    }
}

/// A `private_key_jwt` client whose key is also trusted under its own client id may send one
/// JWT as both `client_assertion` and `assertion`: the two uses sit in separate `jti`
/// namespaces, and the key holder could sign two JWTs anyway.
#[tokio::test]
async fn one_jwt_as_client_assertion_and_grant_assertion() {
    let (app, state) = token_app().await;
    let keys = key_pairs(9).await;
    state
        .oauth
        .create_client(OAuthClient {
            client_id: Some(IDP.to_string()),
            token_endpoint_auth_method: Some(AUTH_PRIVATE_KEY_JWT.to_string()),
            client_secret: None,
            grant_types: Some(strings(&[GRANT])),
            extra: json!({ "jwks": { "keys": keys.public_jwks() } })
                .as_object()
                .unwrap()
                .clone(),
            ..m2m_client(IDP)
        })
        .await
        .unwrap();
    trust(
        &state.oauth.db,
        &keys,
        Alg::Es256,
        &Row {
            subject: IDP,
            ..USER_1
        },
    )
    .await;
    // A client assertion takes the issuer as its only audience.
    let jwt = sign(
        &keys,
        Alg::Es256,
        &with(claims(IDP), json!({ "aud": ISSUER })),
    );
    let both = |jwt: &str| {
        let (app, jwt) = (app.clone(), jwt.to_string());
        async move {
            post(
                &app,
                "/oauth2/token",
                &[
                    ("grant_type", GRANT),
                    ("assertion", &jwt),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", &jwt),
                ],
                None,
            )
            .await
        }
    };
    let token = access_token(&both(&jwt).await);
    let at = jwt::verify(
        &state.oauth.keys().unwrap(),
        ISSUER,
        &token,
        Typ::AccessToken,
        None,
    )
    .unwrap();
    assert_eq!(
        (at["sub"].as_str(), at["client_id"].as_str()),
        (Some(IDP), Some(IDP))
    );
    // Each namespace now holds the jti: the client assertion is refused first.
    assert_error(
        &both(&jwt).await,
        StatusCode::UNAUTHORIZED,
        "invalid_client",
    );
}
