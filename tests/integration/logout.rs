//! `/logout` — POST-only, CSRF-protected.

use crate::common::*;

#[tokio::test]
async fn logout_without_csrf_returns_403() {
    let client = browser_client();
    let res = client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", "wrong-token")])
        .send()
        .await
        .expect("POST /logout (no csrf)");
    assert_eq!(
        res.status().as_u16(),
        403,
        "missing CSRF cookie should yield 403"
    );
}

#[tokio::test]
async fn logout_with_valid_csrf_destroys_session() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL} — bring up the playground first"
    );

    let user = register_test_user("logout").await;

    // Trip the portal_csrf cookie + token by visiting /settings (the hub
    // renders the logout form with `_csrf`).
    let res = user
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings");
    assert!(
        res.status().is_success() || res.status().is_redirection(),
        "settings hub status {}",
        res.status()
    );
    let body = res.text().await.expect("settings body");
    let csrf = extract_csrf_form_token(&body).expect("`_csrf` hidden input in /settings");

    // POST /logout with manual-redirect so we can assert the 303.
    let manual = manual_redirect_client();
    // Copy the session + csrf cookies over by visiting /settings on the
    // manual client. Easiest: re-register? No — the cookie store is
    // independent per Client. We instead drive the logout on the same
    // `user.client` and observe the final state via /sessions/whoami.
    let _ = manual;

    let res = user
        .client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST /logout");
    assert!(
        res.status().is_success() || res.status().is_redirection(),
        "logout final status: {}",
        res.status()
    );

    // After logout the session should be gone.
    assert!(
        !whoami_is_active(&user.client).await,
        "whoami should fail after logout"
    );

    user.cleanup().await;
}

/// Pull the `value` of a hidden `_csrf` input out of an HTML form body.
fn extract_csrf_form_token(html: &str) -> Option<String> {
    // The template emits `<input type="hidden" name="_csrf" value="...">`.
    // We do a small substring scan rather than a full HTML parse — it's
    // unambiguous and keeps the dev-graph lean.
    let needle = "name=\"_csrf\"";
    let idx = html.find(needle)?;
    let rest = &html[idx..];
    let val_idx = rest.find("value=\"")?;
    let after = &rest[val_idx + "value=\"".len()..];
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// RP-initiated logout on the built-in OAuth server loads the client's front-channel logout URI,
/// with `iss` and `sid`, in a hidden iframe on the page after confirming.
#[cfg(feature = "oauth-native")]
#[tokio::test]
async fn rp_initiated_logout_renders_the_frontchannel_iframe() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL}: bring up the playground first"
    );
    let doc: serde_json::Value = browser_client()
        .get(format!(
            "{}/.well-known/openid-configuration",
            oauth_issuer()
        ))
        .send()
        .await
        .expect("discovery transport")
        .json()
        .await
        .expect("discovery json");
    assert_eq!(
        doc["frontchannel_logout_supported"],
        serde_json::json!(true)
    );
    assert_eq!(
        doc["frontchannel_logout_session_supported"],
        serde_json::json!(true)
    );

    let user = register_test_user("fc-logout").await;
    mark_identity_verified(&user.identity_id).await;
    let (id, secret, redirect) = oauth_create_test_client(&["openid", "offline_access"]).await;
    let fcl = "http://127.0.0.1:5555/fcl?tenant=a";
    oauth_set_client_frontchannel(&id, fcl, true).await;

    let auth_url = oauth_auth_url(&id, &redirect, "openid offline_access", "");
    let (consent, csrf, _) = drive_to_consent(&user.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &user.manual_client,
        &csrf,
        &consent,
        &["openid", "offline_access"],
        false,
    )
    .await
    .expect("authorization code");
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    let id_token = tokens["id_token"].as_str().expect("id_token");
    let sid = decode_jwt_claims(id_token)["sid"]
        .as_str()
        .expect("sid claim")
        .to_string();

    let res = user
        .manual_client
        .get(format!("{}/oauth2/sessions/logout", oauth_public()))
        .query(&[("id_token_hint", id_token)])
        .send()
        .await
        .expect("GET /oauth2/sessions/logout");
    assert_eq!(res.status().as_u16(), 303);
    let confirm = res.headers()[reqwest::header::LOCATION]
        .to_str()
        .expect("ascii Location")
        .to_string();
    assert!(
        confirm.contains("/oauth/logout?logout_challenge="),
        "{confirm}"
    );

    let body = user
        .client
        .get(&confirm)
        .send()
        .await
        .expect("GET /oauth/logout")
        .text()
        .await
        .expect("confirmation body");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf on the confirmation page");
    let challenge =
        extract_input_value(&body, "logout_challenge").expect("logout_challenge on the page");
    let res = user
        .client
        .post(format!("{PORTAL}/oauth/logout"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("logout_challenge", challenge.as_str()),
        ])
        .send()
        .await
        .expect("POST /oauth/logout");
    assert!(res.status().is_success(), "accept status {}", res.status());
    let page = res.text().await.expect("continue page");

    let mut frame = url::Url::parse(fcl).expect("front-channel URI");
    frame
        .query_pairs_mut()
        .append_pair("iss", oauth_issuer())
        .append_pair("sid", &sid);
    let src = String::from(frame).replace('&', "&#38;");
    assert!(
        page.contains(&format!(r#"<iframe src="{src}" hidden></iframe>"#)),
        "{page}"
    );
    assert!(
        page.contains(r#"http-equiv="refresh" content="3; url="#),
        "{page}"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}
