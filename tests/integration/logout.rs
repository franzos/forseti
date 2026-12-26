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

/// Opens an RP-initiated logout for `id_token` in `user`'s browser and confirms it; the
/// challenge, the form's CSRF token and the confirmation POST's response.
async fn confirm_logout(
    user: &RegisteredUser,
    id_token: &str,
    post_logout: &str,
    state: &str,
) -> (String, String, reqwest::Response) {
    let res = user
        .manual_client
        .get(format!("{}/oauth2/sessions/logout", oauth_public()))
        .query(&[
            ("id_token_hint", id_token),
            ("post_logout_redirect_uri", post_logout),
            ("state", state),
        ])
        .send()
        .await
        .expect("GET /oauth2/sessions/logout");
    assert!(res.status().is_redirection(), "status {}", res.status());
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
        .manual_client
        .post(format!("{PORTAL}/oauth/logout"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("logout_challenge", challenge.as_str()),
        ])
        .send()
        .await
        .expect("POST /oauth/logout");
    (challenge, csrf, res)
}

/// Signs `user` in to the client through consent; the ID token.
async fn id_token_of(
    user: &RegisteredUser,
    (id, secret, redirect): (&str, &str, &str),
    auth_url: &str,
) -> String {
    let (consent, csrf, _) = drive_to_consent(&user.client, auth_url).await;
    let code = consent_accept_chase_code(&user.manual_client, &csrf, &consent, &["openid"], true)
        .await
        .expect("authorization code");
    exchange_code_for_tokens(id, secret, redirect, &code).await["id_token"]
        .as_str()
        .expect("id_token")
        .to_string()
}

/// A logout hinting at a user who is still signed in is refused in another user's browser. Once
/// that user's session is gone, the same logout ends nothing in that browser and continues to
/// the client's registered `post_logout_redirect_uri` with `state`.
#[tokio::test]
async fn a_stale_hint_in_another_users_browser_continues_without_signing_them_out() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL}: bring up the playground first"
    );
    let (id, secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let post_logout = "http://127.0.0.1:5555/logged-out";
    oauth_set_client_post_logout_redirect_uris(&id, &[post_logout]).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let client = (id.as_str(), secret.as_str(), redirect.as_str());

    let alice = register_test_user("stale-hint-a").await;
    let bob = register_test_user("stale-hint-b").await;
    let hint = id_token_of(&alice, client, &auth_url).await;
    id_token_of(&bob, client, &auth_url).await;

    let (_, _, res) = confirm_logout(&bob, &hint, post_logout, "st4te").await;
    assert_eq!(res.status().as_u16(), 303);
    assert_eq!(res.headers()[reqwest::header::LOCATION], "/error");
    assert!(whoami_is_active(&alice.client).await);

    kratos_admin_end_sessions(&alice.identity_id).await;
    let (challenge, _, res) = confirm_logout(&bob, &hint, post_logout, "st4te").await;
    assert!(res.status().is_success(), "status {}", res.status());
    // Hydra answers 410 for an accepted request and 404 for a rejected one.
    #[cfg(feature = "oauth-ory")]
    assert_eq!(oauth_logout_request_status(&challenge).await.as_u16(), 404);
    let reopened = bob
        .manual_client
        .get(format!("{PORTAL}/oauth/logout"))
        .query(&[("logout_challenge", challenge.as_str())])
        .send()
        .await
        .expect("GET /oauth/logout again");
    assert_eq!(reopened.headers()[reqwest::header::LOCATION], "/error");
    let base = res.url().clone();
    let page = res.text().await.expect("continue page");
    assert!(!page.contains("<iframe"), "{page}");
    assert_eq!(
        continue_target(&page, &base).map(String::from).as_deref(),
        Some("http://127.0.0.1:5555/logged-out?state=st4te")
    );

    assert!(whoami_is_active(&bob.client).await);
    let challenge = fresh_login_challenge(&bob.manual_client, &auth_url).await;
    assert!(
        oauth_login_request_skip(&challenge).await,
        "the OP still remembers this browser's login"
    );

    oauth_delete_client(&id).await;
    alice.cleanup().await;
    bob.cleanup().await;
}

/// Drops the browser's remembered login at the OAuth server, so its next authorize gets a new
/// `sid` under the same Kratos session.
fn forget_op_login(jar: &reqwest::cookie::Jar) {
    let (url, path) = if is_native_oauth() {
        (format!("{}/oauth2/auth", oauth_public()), "/oauth2")
    } else {
        (oauth_public().to_string(), "/")
    };
    let url: reqwest::Url = url.parse().expect("OAuth server URL");
    let held = reqwest::cookie::CookieStore::cookies(jar, &url).expect("OAuth server cookies");
    let names: Vec<&str> = held
        .to_str()
        .expect("ascii cookies")
        .split("; ")
        .filter_map(|c| c.split_once('=').map(|(name, _)| name))
        .filter(|name| *name == "forseti_op" || name.contains("hydra_session"))
        .collect();
    assert!(!names.is_empty(), "no remembered login in {held:?}");
    for name in names {
        jar.add_cookie_str(&format!("{name}=; Path={path}; Max-Age=0"), &url);
    }
}

/// Whether `client` holds a session that has to step up to AAL2.
async fn waits_for_second_factor(client: &reqwest::Client) -> bool {
    let res = client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings");
    res.headers()
        .get(reqwest::header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .is_some_and(|l| l.contains("aal=aal2"))
}

#[tokio::test]
async fn rp_initiated_logout_ends_every_sid_of_that_browser() {
    logout_ends_every_sid_of_that_browser(false).await;
}

/// The same for a browser that hasn't done its second factor, whose session names nobody.
#[tokio::test]
async fn rp_initiated_logout_at_aal1_ends_every_sid_of_that_browser() {
    logout_ends_every_sid_of_that_browser(true).await;
}

/// Two apps signed in under two `sid`s in one browser both get their logout token when the user
/// confirms a logout one of them started; another browser's session stays. `second_factor` adds
/// TOTP to the user first, which leaves both browsers at AAL1.
async fn logout_ends_every_sid_of_that_browser(second_factor: bool) {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL}: bring up the playground first"
    );
    let (sink_a, sink_b) = (
        BackchannelSink::start().await,
        BackchannelSink::start().await,
    );
    let user = register_test_user("rp-logout-sids").await;
    mark_identity_verified(&user.identity_id).await;
    let a = oauth_create_backchannel_client(&["openid"], &sink_a.url).await;
    let b = oauth_create_backchannel_client(&["openid"], &sink_b.url).await;
    let post_logout = "http://127.0.0.1:5555/logged-out";
    oauth_set_client_post_logout_redirect_uris(&a.0, &[post_logout]).await;
    let sid_of = |id_token: &str| {
        decode_jwt_claims(id_token)["sid"]
            .as_str()
            .expect("sid claim")
            .to_string()
    };

    let (client, manual_client, jar) = paired_clients();
    password_login_aal1(&client, &user.email, &user.password).await;
    let browser = RegisteredUser {
        client,
        manual_client,
        identity_id: user.identity_id.clone(),
        email: user.email.clone(),
        password: user.password.clone(),
    };
    let sign_in = async |who: &RegisteredUser, rp: &(String, String, String)| {
        let auth_url = oauth_auth_url(&rp.0, &rp.2, "openid", "");
        id_token_of(who, (&rp.0, &rp.1, &rp.2), &auth_url).await
    };
    let hint = sign_in(&browser, &a).await;
    forget_op_login(&jar);
    let sid_b = sid_of(&sign_in(&browser, &b).await);
    assert_ne!(sid_of(&hint), sid_b, "one browser, two OP sessions");
    // The first browser, whose session must survive.
    let kept_hint = sign_in(&user, &a).await;
    if second_factor {
        plant_totp(&user.identity_id, TEST_TOTP_SECRET);
        assert!(waits_for_second_factor(&browser.manual_client).await);
    }

    let (_, _, res) = confirm_logout(&browser, &hint, post_logout, "st4te").await;
    assert!(res.status().is_success(), "status {}", res.status());
    if !is_native_oauth() {
        // Hydra notifies the clients of the request's own `sid` at its logout verifier.
        let verifier = next_hop(res).await.expect("continue to Hydra");
        browser
            .manual_client
            .get(verifier)
            .send()
            .await
            .expect("GET Hydra's logout verifier");
    }

    assert_eq!(sink_a.sids_after(1, 10).await, [sid_of(&hint)]);
    assert_eq!(sink_b.sids_after(1, 10).await, [sid_b]);
    if second_factor {
        assert!(!waits_for_second_factor(&browser.manual_client).await);
        assert!(waits_for_second_factor(&user.manual_client).await);

        // A challenge for the first browser's session ends only the session of the one confirming.
        password_login_aal1(&browser.client, &user.email, &user.password).await;
        assert!(waits_for_second_factor(&browser.manual_client).await);
        let (_, _, res) = confirm_logout(&browser, &kept_hint, post_logout, "st4te").await;
        assert_eq!(res.headers()[reqwest::header::LOCATION], "/error");
        assert!(!waits_for_second_factor(&browser.manual_client).await);
        assert!(waits_for_second_factor(&user.manual_client).await);
        assert_eq!(sink_a.sids_after(1, 10).await, [sid_of(&hint)]);
    } else {
        assert!(whoami_is_active(&user.client).await);
    }

    oauth_delete_client(&a.0).await;
    oauth_delete_client(&b.0).await;
    user.cleanup().await;
}

/// A second submit of the same logout form, after the first one ended the session, lands on
/// `/signed-out`.
#[cfg(feature = "oauth-native")]
#[tokio::test]
async fn a_second_submit_of_a_logout_form_ends_on_signed_out() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL}: bring up the playground first"
    );
    let (id, secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let post_logout = "http://127.0.0.1:5555/logged-out";
    oauth_set_client_post_logout_redirect_uris(&id, &[post_logout]).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let user = register_test_user("double-logout").await;
    let hint = id_token_of(&user, (&id, &secret, &redirect), &auth_url).await;

    let (challenge, csrf, res) = confirm_logout(&user, &hint, post_logout, "st4te").await;
    assert!(res.status().is_success(), "first submit {}", res.status());
    let again = user
        .manual_client
        .post(format!("{PORTAL}/oauth/logout"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("logout_challenge", challenge.as_str()),
        ])
        .send()
        .await
        .expect("POST /oauth/logout again");
    assert_eq!(again.status().as_u16(), 303);
    assert_eq!(again.headers()[reqwest::header::LOCATION], "/signed-out");

    oauth_delete_client(&id).await;
    user.cleanup().await;
}
