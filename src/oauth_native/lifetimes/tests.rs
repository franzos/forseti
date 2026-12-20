use chrono::Utc;
use serde_json::{Value, json};

use super::*;
use crate::backend::OAuthBackend;
use crate::oauth_native::test_support::*;
use crate::oauth_native::{token_endpoint, tokens};

const DEFAULTS: TokenTtls = TokenTtls {
    access: 300,
    id: 3600,
    refresh: 2_592_000,
    refresh_max_age: 7_776_000,
};

fn lifetimes() -> Lifetimes {
    Lifetimes::from_config(&OAuthConfig::default())
}

fn with_extra(id: &str, fields: &[(&str, Value)]) -> OAuthClient {
    let mut c = OAuthClient {
        grant_types: Some(vec!["authorization_code".into(), "refresh_token".into()]),
        ..client(id)
    };
    for (name, value) in fields {
        c.extra.insert((*name).to_string(), value.clone());
    }
    c
}

fn is_invalid(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<ClientError>(),
        Some(ClientError::Invalid(_))
    )
}

#[test]
fn go_durations_read_as_go_does() {
    for (raw, secs) in [
        ("1h", 3600),
        ("30m", 1800),
        ("1h30m", 5400),
        ("90s", 90),
        ("1h0m0s", 3600),
        ("1.5h", 5400),
        ("2h45m30.5s", 9930),
        ("1500ms", 1),
        ("999ms", 0),
        ("3000000us", 3),
        ("3000000µs", 3),
        ("60000000000ns", 60),
    ] {
        assert_eq!(go_duration_secs(raw), Some(secs), "{raw}");
    }
    for raw in [
        "", "1", "h", "-1h", "+1h", "1d", "1.h", ".5h", "1h ", " 1h", "1H", "1h-1m", "1e3s",
    ] {
        assert_eq!(go_duration_secs(raw), None, "{raw}");
    }
    assert_eq!(go_duration_secs(&format!("{}h", u128::MAX)), None);
}

#[tokio::test]
async fn per_client_lifespan_overrides_and_is_capped() {
    let l = lifetimes();
    assert_eq!(
        l.for_client(&client("plain"), GrantKind::AuthorizationCode),
        DEFAULTS
    );

    let o = backend().await;
    o.init().await.unwrap();
    o.create_client(with_extra(
        "app",
        &[
            (
                "authorization_code_grant_access_token_lifespan",
                json!("10m"),
            ),
            ("authorization_code_grant_id_token_lifespan", json!("2h")),
            (
                "authorization_code_grant_refresh_token_lifespan",
                json!("720h"),
            ),
            ("refresh_token_grant_access_token_lifespan", json!("1m30s")),
            ("refresh_token_grant_id_token_lifespan", Value::Null),
            ("refresh_token_grant_refresh_token_lifespan", json!("2160h")),
            ("device_authorization_grant_id_token_lifespan", json!("24h")),
        ],
    ))
    .await
    .unwrap();
    let stored = o.get_client("app").await.unwrap();
    let code_ttls = l.for_client(&stored, GrantKind::AuthorizationCode);
    assert_eq!(
        code_ttls,
        TokenTtls {
            access: 600,
            id: 7200,
            ..DEFAULTS
        }
    );
    assert_eq!(
        l.for_client(&stored, GrantKind::RefreshToken),
        TokenTtls {
            access: 90,
            refresh: 7_776_000,
            ..DEFAULTS
        }
    );
    assert_eq!(
        l.for_client(&stored, GrantKind::DeviceAuthorization),
        TokenTtls {
            id: 86_400,
            ..DEFAULTS
        }
    );

    // The overrides reach the minted tokens.
    let (_, code) = code_with(&o, "app", "alice", &["openid"], &[], "").await;
    let x = tokens::CodeExchange {
        client_id: "app",
        code: &code,
        redirect_uri: Some(REDIRECT),
        code_verifier: None,
        resource: &[],
        refresh_allowed: true,
    };
    let now = Utc::now();
    let issued = tokens::redeem_code(&o.db, &x, &code_ttls, now)
        .await
        .unwrap()
        .unwrap();
    let client = o.get_client("app").await.unwrap();
    let body = token_endpoint::mint(&o, &client, &issued, &code_ttls, now)
        .await
        .unwrap();
    assert_eq!(body["expires_in"], 600);
    let claims = |token: &Value| {
        let payload = token.as_str().unwrap().split('.').nth(1).unwrap();
        let raw =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload)
                .unwrap();
        serde_json::from_slice::<Value>(&raw).unwrap()
    };
    let (access, id) = (claims(&body["access_token"]), claims(&body["id_token"]));
    assert_eq!(
        access["exp"].as_i64().unwrap() - access["iat"].as_i64().unwrap(),
        600
    );
    assert_eq!(
        id["exp"].as_i64().unwrap() - id["iat"].as_i64().unwrap(),
        7200
    );

    // Over the cap: refused at registration.
    for (name, raw) in [
        ("authorization_code_grant_access_token_lifespan", "24h0m1s"),
        ("refresh_token_grant_id_token_lifespan", "25h"),
        (
            "device_authorization_grant_refresh_token_lifespan",
            "2160h1s",
        ),
        ("client_credentials_grant_access_token_lifespan", "48h"),
        ("jwt_bearer_grant_access_token_lifespan", "48h"),
    ] {
        let over = with_extra("over", &[(name, json!(raw))]);
        assert!(
            is_invalid(&o.create_client(over.clone()).await.unwrap_err()),
            "{name}"
        );
        assert!(
            is_invalid(&o.update_client("app", over).await.unwrap_err()),
            "{name}"
        );
    }
    let lower = Lifetimes::from_config(&OAuthConfig {
        refresh_token_ttl_secs: Some(86_400),
        refresh_token_max_age_secs: Some(172_800),
        ..OAuthConfig::default()
    });
    let refresh_3d = with_extra(
        "app",
        &[("refresh_token_grant_refresh_token_lifespan", json!("72h"))],
    );
    assert!(l.check_client(&refresh_3d).is_ok());
    assert!(lower.check_client(&refresh_3d).is_err());

    // Clamped when a row holds more than the caps allow.
    let stored_over = with_extra(
        "app",
        &[
            (
                "authorization_code_grant_access_token_lifespan",
                json!("48h"),
            ),
            ("authorization_code_grant_id_token_lifespan", json!("48h")),
            (
                "authorization_code_grant_refresh_token_lifespan",
                json!("8760h"),
            ),
        ],
    );
    assert_eq!(
        l.for_client(&stored_over, GrantKind::AuthorizationCode),
        TokenTtls {
            access: 86_400,
            id: 86_400,
            refresh: 7_776_000,
            ..DEFAULTS
        }
    );
    assert_eq!(
        lower
            .for_client(&refresh_3d, GrantKind::RefreshToken)
            .refresh,
        172_800
    );
}

#[test]
fn caps_follow_the_field_name() {
    let caps: Vec<(&str, Cap)> = LIFESPAN_FIELDS.iter().map(|n| (*n, Cap::of(n))).collect();
    assert_eq!(
        caps,
        [
            ("authorization_code_grant_access_token_lifespan", Cap::Token),
            ("authorization_code_grant_id_token_lifespan", Cap::Token),
            (
                "authorization_code_grant_refresh_token_lifespan",
                Cap::Refresh
            ),
            ("refresh_token_grant_access_token_lifespan", Cap::Token),
            ("refresh_token_grant_id_token_lifespan", Cap::Token),
            ("refresh_token_grant_refresh_token_lifespan", Cap::Refresh),
            (
                "device_authorization_grant_access_token_lifespan",
                Cap::Token
            ),
            ("device_authorization_grant_id_token_lifespan", Cap::Token),
            (
                "device_authorization_grant_refresh_token_lifespan",
                Cap::Refresh
            ),
            ("client_credentials_grant_access_token_lifespan", Cap::Token),
            ("jwt_bearer_grant_access_token_lifespan", Cap::Token),
        ]
    );
}

#[tokio::test]
async fn unparseable_lifespan_is_refused_at_registration() {
    let o = backend().await;
    for value in [
        json!("1d"),
        json!(""),
        json!("0s"),
        json!("500ms"),
        json!("-1h"),
        json!("1h "),
        json!("soon"),
        json!(3600),
        json!(true),
        json!({"h": 1}),
    ] {
        for name in LIFESPAN_FIELDS {
            let c = with_extra("bad", &[(name, value.clone())]);
            let err = o.create_client(c).await.unwrap_err();
            assert!(is_invalid(&err), "{name} = {value}: {err:#}");
        }
    }
    assert!(o.get_client_opt("bad").await.unwrap().is_none());

    o.create_client(client("app")).await.unwrap();
    let bad = with_extra(
        "app",
        &[("refresh_token_grant_access_token_lifespan", json!("soon"))],
    );
    assert!(is_invalid(&o.update_client("app", bad).await.unwrap_err()));
    let stored = o.get_client("app").await.unwrap();
    assert!(
        !stored
            .extra
            .contains_key("refresh_token_grant_access_token_lifespan")
    );

    // Hydra's implicit-grant fields round-trip unread.
    let implicit = with_extra(
        "implicit",
        &[("implicit_grant_access_token_lifespan", json!("whenever"))],
    );
    assert!(o.create_client(implicit).await.is_ok());
}

#[test]
fn jwt_bearer_assertion_max_age_defaults_and_is_checked() {
    assert_eq!(lifetimes().jwt_bearer_assertion_max_age(), 300);
    let reload = std::time::Duration::from_secs(3600);
    for (secs, accepted) in [(60, true), (900, true), (59, false)] {
        let l = Lifetimes::from_config(&OAuthConfig {
            jwt_bearer_assertion_max_age_secs: Some(secs),
            ..OAuthConfig::default()
        });
        assert_eq!(l.jwt_bearer_assertion_max_age(), i64::from(secs));
        match l.check(reload) {
            Ok(()) => assert!(accepted, "{secs}"),
            Err(e) => {
                assert!(!accepted, "{secs}: {e}");
                assert!(
                    e.starts_with("[oauth].jwt_bearer_assertion_max_age_secs "),
                    "{e}"
                );
            }
        }
    }
}
