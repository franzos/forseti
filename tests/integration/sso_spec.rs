//! Forseti as a standard OP: discovery, logout by `sid`, `prompt` handling,
//! remembered consent and the authorize shim.

use crate::common::*;

/// Discovery advertises only what Forseti serves (Discovery 1.0 §3).
#[tokio::test]
async fn discovery_advertises_only_supported_features() {
    assert!(portal_reachable().await);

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

    assert_eq!(doc["response_types_supported"], serde_json::json!(["code"]));
    assert_eq!(
        doc["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        doc["prompt_values_supported"],
        serde_json::json!(["none", "login", "consent", "create"])
    );
    assert_eq!(
        doc["acr_values_supported"],
        serde_json::json!(["aal1", "aal2"])
    );
    for (key, value) in doc.as_object().unwrap() {
        if key.ends_with("_signing_alg_values_supported") {
            assert!(
                !value.as_array().unwrap().iter().any(|a| a == "none"),
                "{key} must not advertise `none`"
            );
        }
        assert!(!key.starts_with("credentials_"), "{key} must be dropped");
    }
    let listed = |key: &str| -> Vec<String> {
        doc[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} missing"))
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    for key in [
        "token_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
    ] {
        let methods = listed(key);
        assert!(methods.iter().any(|m| m == "none"), "{key}: {methods:?}");
        assert!(
            !methods.iter().any(|m| m == "private_key_jwt"),
            "{key}: {methods:?}"
        );
    }
    for key in [
        "token_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
    ] {
        let algs = listed(key);
        for alg in ["RS256", "ES256"] {
            assert!(algs.iter().any(|a| a == alg), "{key}: {algs:?}");
        }
    }
    let scopes = listed("scopes_supported");
    for s in [
        "openid",
        "offline_access",
        "email",
        "profile",
        "org",
        "orgs",
        "groups",
    ] {
        assert!(
            scopes.iter().any(|x| x == s),
            "scopes_supported lacks {s}: {scopes:?}"
        );
    }
    let claims = listed("claims_supported");
    for c in [
        "sub",
        "sid",
        "email",
        "email_verified",
        "preferred_username",
        "groups",
    ] {
        assert!(
            claims.iter().any(|x| x == c),
            "claims_supported lacks {c}: {claims:?}"
        );
    }
    assert_eq!(doc["backchannel_logout_supported"], serde_json::json!(true));
}

// --- Logout by `sid` (goal 1) ----------------------------------------------

pub(crate) struct Browser {
    pub(crate) client: reqwest::Client,
    pub(crate) manual: reqwest::Client,
}

/// A second, separately signed-in browser for `user`.
async fn second_browser(user: &RegisteredUser) -> Browser {
    let (client, manual, _jar) = paired_clients();
    password_login_aal1(&client, &user.email, &user.password).await;
    Browser { client, manual }
}

/// Authorize `client_id` in `browser` through the consent screen; returns the
/// ID token's `sid` and the refresh token.
pub(crate) async fn authorize(
    browser: &Browser,
    client_id: &str,
    secret: &str,
    redirect_uri: &str,
) -> (String, String) {
    let auth_url = oauth_auth_url(client_id, redirect_uri, "openid offline_access", "");
    let (challenge, csrf, _) = drive_to_consent(&browser.client, &auth_url).await;
    let code = consent_accept_chase_code(
        &browser.manual,
        &csrf,
        &challenge,
        &["openid", "offline_access"],
        false,
    )
    .await
    .expect("authorization code");
    let tokens = exchange_code_for_tokens(client_id, secret, redirect_uri, &code).await;
    let sid = decode_jwt_claims(tokens["id_token"].as_str().expect("id_token"))["sid"]
        .as_str()
        .expect("sid claim")
        .to_string();
    (
        sid,
        tokens["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_string(),
    )
}

/// One user signed in on two browsers, plus a back-channel client posting to `sink`.
async fn two_browsers_authorized(
    prefix: &str,
    sink: &BackchannelSink,
) -> (RegisteredUser, Browser, Browser, (String, String, String)) {
    let user = register_test_user(prefix).await;
    mark_identity_verified(&user.identity_id).await;
    let a = Browser {
        client: user.client.clone(),
        manual: user.manual_client.clone(),
    };
    let b = second_browser(&user).await;
    let rp = oauth_create_backchannel_client(&["openid", "offline_access"], &sink.url).await;
    (user, a, b, rp)
}

#[tokio::test]
async fn dashboard_logout_sends_backchannel_for_that_browser_only() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let (user, a, b, (id, secret, redirect)) =
        two_browsers_authorized("bc-logout-one", &sink).await;
    let (sid_a, _) = authorize(&a, &id, &secret, &redirect).await;
    let (sid_b, refresh_b) = authorize(&b, &id, &secret, &redirect).await;
    assert_ne!(sid_a, sid_b, "two browsers must hold two Hydra sessions");

    let body = a
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    let csrf = extract_csrf_form_token(&body).expect("_csrf on /settings");
    a.client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST /logout");

    assert_eq!(sink.sids_after(1, 10).await, vec![sid_a]);
    assert!(
        refresh_succeeds(&id, &secret, &refresh_b).await,
        "the other browser's grant must survive"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// Waits up to `secs` for the native OP login session `sid` to end, then a short grace for the
/// grant revokes that follow it.
#[cfg(feature = "oauth-native")]
async fn login_session_ends(sid: &str, secs: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while oauth_login_session_exists(sid).await {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    true
}

#[tokio::test]
async fn revoke_others_keeps_current_browser() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let (user, a, b, (id, secret, redirect)) =
        two_browsers_authorized("bc-revoke-others", &sink).await;
    let (_sid_a, refresh_a) = authorize(&a, &id, &secret, &redirect).await;
    let (sid_b, refresh_b) = authorize(&b, &id, &secret, &redirect).await;
    #[cfg(feature = "oauth-native")]
    assert!(oauth_login_session_exists(&sid_b).await);

    let body = a
        .client
        .get(format!("{PORTAL}/settings/sessions"))
        .send()
        .await
        .expect("GET /settings/sessions")
        .text()
        .await
        .unwrap_or_default();
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf on sessions page");
    a.client
        .post(format!("{PORTAL}/settings/sessions/revoke-others"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST revoke-others");

    assert_eq!(sink.sids_after(1, 10).await, vec![sid_b.clone()]);
    #[cfg(feature = "oauth-native")]
    assert!(
        login_session_ends(&sid_b, 10).await,
        "the other browser's OAuth login session must end"
    );
    assert!(
        whoami_is_active(&a.client).await,
        "current browser stays signed in"
    );
    assert!(
        !refresh_succeeds(&id, &secret, &refresh_b).await,
        "the other browser's grant must die"
    );
    assert!(
        refresh_succeeds(&id, &secret, &refresh_a).await,
        "the current browser keeps its grant"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn admin_disable_sends_backchannel_for_every_session() {
    assert!(portal_reachable().await);
    let Some(admin) = try_admin_signed_in_client().await else {
        eprintln!(
            "Skipping admin_disable_sends_backchannel_for_every_session: admin env-vars not set"
        );
        return;
    };
    let sink = BackchannelSink::start().await;
    let (user, a, b, (id, secret, redirect)) =
        two_browsers_authorized("bc-admin-disable", &sink).await;
    let (sid_a, _) = authorize(&a, &id, &secret, &redirect).await;
    let (sid_b, _) = authorize(&b, &id, &secret, &redirect).await;

    let confirm = format!("{PORTAL}/admin/identities/{}/disable", user.identity_id);
    let body = admin
        .get(&confirm)
        .send()
        .await
        .expect("GET disable confirm")
        .text()
        .await
        .unwrap_or_default();
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf in disable confirm");
    admin
        .post(&confirm)
        .form(&[("_csrf", csrf.as_str()), ("confirm", "yes")])
        .send()
        .await
        .expect("POST disable");

    let mut got = sink.sids_after(2, 10).await;
    got.sort();
    let mut want = vec![sid_a, sid_b];
    want.sort();
    assert_eq!(got, want);

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

// --- Security events revoke grants, logout keeps them ------------------------

/// Authorize a `skip_consent` client in `browser` (no consent screen); returns
/// the ID token's `sid` and the refresh token.
async fn authorize_skip_consent(
    browser: &Browser,
    client_id: &str,
    secret: &str,
    redirect_uri: &str,
) -> (String, String) {
    let auth_url = oauth_auth_url(client_id, redirect_uri, "openid offline_access", "");
    let loc = authorize_chase_callback(&browser.manual, &auth_url)
        .await
        .expect("skip_consent authorize reaches the client");
    let code = extract_query_param(&loc, "code").expect("authorization code");
    let tokens = exchange_code_for_tokens(client_id, secret, redirect_uri, &code).await;
    let sid = decode_jwt_claims(tokens["id_token"].as_str().expect("id_token"))["sid"]
        .as_str()
        .expect("sid claim")
        .to_string();
    (
        sid,
        tokens["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_string(),
    )
}

/// Revoke `target`'s Kratos session from `from` through `/settings/sessions`.
async fn revoke_session_from(from: &Browser, target: &Browser) {
    let ksid = whoami_session_id(&target.client)
        .await
        .expect("target browser has a session");
    let body = from
        .client
        .get(format!("{PORTAL}/settings/sessions"))
        .send()
        .await
        .expect("GET /settings/sessions")
        .text()
        .await
        .unwrap_or_default();
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf on sessions page");
    let res = from
        .client
        .post(format!("{PORTAL}/settings/sessions/{ksid}/revoke"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST session revoke");
    assert!(
        res.status().is_success() || res.status().is_redirection(),
        "session revoke status {}",
        res.status()
    );
}

/// Revoking a session is a security event (RFC 9700 §4.14.2): its app
/// sessions end and its grants die, including refresh tokens minted by a
/// later refresh in the chain. `skip_consent` settles whether Hydra still
/// routes such clients through Forseti's consent endpoint.
async fn revoke_session_kills_the_grant_for(skip_consent: bool) {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let (user, a, b, (id, secret, redirect)) =
        two_browsers_authorized("bc-revoke-grant", &sink).await;
    if skip_consent {
        mark_client_verified(&id);
        oauth_set_client_skip_consent(&id, true).await;
    }
    let (sid_b, refresh_b) = if skip_consent {
        authorize_skip_consent(&b, &id, &secret, &redirect).await
    } else {
        authorize(&b, &id, &secret, &redirect).await
    };
    let rotated = refresh_tokens(&id, &secret, &refresh_b)
        .await
        .expect("refresh before the revoke");
    let refresh_b = rotated["refresh_token"]
        .as_str()
        .expect("rotated refresh_token")
        .to_string();
    #[cfg(feature = "oauth-native")]
    assert!(oauth_login_session_exists(&sid_b).await);

    revoke_session_from(&a, &b).await;

    assert_eq!(sink.sids_after(1, 10).await, vec![sid_b.clone()]);
    #[cfg(feature = "oauth-native")]
    assert!(
        login_session_ends(&sid_b, 10).await,
        "the revoked session's OAuth login session must end"
    );
    assert!(
        !refresh_succeeds(&id, &secret, &refresh_b).await,
        "the revoked session's grant must die (skip_consent: {skip_consent})"
    );

    oauth_delete_client(&id).await;
    if skip_consent {
        delete_client_metadata(&id);
    }
    user.cleanup().await;
}

#[tokio::test]
async fn revoke_session_kills_the_grant() {
    revoke_session_kills_the_grant_for(false).await;
}

#[tokio::test]
async fn revoke_session_kills_a_skip_consent_grant() {
    revoke_session_kills_the_grant_for(true).await;
}

/// A password change ends the other browsers' app sessions and grants and
/// keeps the current one (RFC 9700 §4.14.2, ASVS V3.3.3).
#[tokio::test]
async fn password_change_signs_out_other_browsers_and_kills_grants() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let (user, a, b, (id, secret, redirect)) =
        two_browsers_authorized("bc-password-change", &sink).await;
    let (_sid_a, refresh_a) = authorize(&a, &id, &secret, &redirect).await;
    let (sid_b, refresh_b) = authorize(&b, &id, &secret, &redirect).await;
    #[cfg(feature = "oauth-native")]
    assert!(oauth_login_session_exists(&sid_b).await);

    kratos_change_password(
        &a.client,
        &user.password,
        &format!("{}-changed", user.password),
    )
    .await;

    assert_eq!(sink.sids_after(1, 15).await, vec![sid_b.clone()]);
    #[cfg(feature = "oauth-native")]
    assert!(
        login_session_ends(&sid_b, 15).await,
        "the other browser's OAuth login session must end"
    );
    // On Ory the Kratos webhook revokes asynchronously.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while whoami_is_active(&b.client).await && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(
        !whoami_is_active(&b.client).await,
        "the other browser's identity session must end"
    );
    assert!(
        whoami_is_active(&a.client).await,
        "the browser that changed the password stays signed in"
    );
    assert!(
        !refresh_succeeds(&id, &secret, &refresh_b).await,
        "the other browser's grant must die"
    );
    assert!(
        refresh_succeeds(&id, &secret, &refresh_a).await,
        "the browser that changed the password keeps its grant"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// Plain logout ends the browser's app sessions but keeps offline grants
/// (Back-Channel Logout 1.0 §2.7).
#[tokio::test]
async fn logout_keeps_offline_grants() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let (user, a, _b, (id, secret, redirect)) =
        two_browsers_authorized("bc-logout-keeps", &sink).await;
    let (sid_a, refresh_a) = authorize(&a, &id, &secret, &redirect).await;
    #[cfg(feature = "oauth-native")]
    assert!(oauth_login_session_exists(&sid_a).await);

    let body = a
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    let csrf = extract_csrf_form_token(&body).expect("_csrf on /settings");
    a.client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST /logout");

    assert_eq!(sink.sids_after(1, 10).await, vec![sid_a.clone()]);
    #[cfg(feature = "oauth-native")]
    assert!(
        login_session_ends(&sid_a, 10).await,
        "logout must end the browser's OAuth login session"
    );
    assert!(
        refresh_succeeds(&id, &secret, &refresh_a).await,
        "an offline grant survives plain logout"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

// --- `prompt=none` and errors back to the RP (goals 2, 4) -------------------

/// Assert `callback` is the client's redirect carrying `error` and our `state`.
pub(crate) fn assert_rp_error(callback: Option<String>, error: &str) {
    let loc = callback.unwrap_or_else(|| panic!("expected a redirect to the client with {error}"));
    assert_eq!(
        extract_query_param(&loc, "error").as_deref(),
        Some(error),
        "{loc}"
    );
    assert_eq!(
        extract_query_param(&loc, "state").as_deref(),
        Some("forseti-test-state"),
        "{loc}"
    );
}

/// Authorize once interactively so Hydra remembers the login; returns the code.
async fn first_authorize(
    user: &RegisteredUser,
    client_id: &str,
    redirect: &str,
    scope: &str,
) -> String {
    let auth_url = oauth_auth_url(client_id, redirect, scope, "");
    let (challenge, csrf, _) = drive_to_consent(&user.client, &auth_url).await;
    let scopes: Vec<&str> = scope.split(' ').collect();
    consent_accept_chase_code(&user.manual_client, &csrf, &challenge, &scopes, false)
        .await
        .expect("authorization code")
}

#[tokio::test]
async fn prompt_none_without_kratos_session_returns_login_required() {
    assert!(portal_reachable().await);
    let user = register_test_user("prompt-none-signed-out").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    first_authorize(&user, &id, &redirect, "openid").await;

    kratos_admin_end_sessions(&user.identity_id).await;
    let url = oauth_auth_url(&id, &redirect, "openid", "&prompt=none");
    assert_rp_error(
        authorize_chase_callback(&user.manual_client, &url).await,
        "login_required",
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn prompt_none_needing_step_up_returns_login_required() {
    assert!(portal_reachable().await);
    let user = register_test_user("prompt-none-step-up").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    first_authorize(&user, &id, &redirect, "openid").await;

    let url = oauth_auth_url(&id, &redirect, "openid", "&prompt=none&acr_values=aal2");
    assert_rp_error(
        authorize_chase_callback(&user.manual_client, &url).await,
        "login_required",
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn prompt_none_with_username_step_returns_interaction_required() {
    assert!(portal_reachable().await);
    // A fresh account without a username would see the username step on a
    // `profile` request; the first authorize asks for `openid` only.
    let user = register_test_user_with_username_step("prompt-none-username").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid", "profile"]).await;
    first_authorize(&user, &id, &redirect, "openid").await;

    let url = oauth_auth_url(&id, &redirect, "openid profile", "&prompt=none");
    assert_rp_error(
        authorize_chase_callback(&user.manual_client, &url).await,
        "interaction_required",
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn a_client_can_skip_the_username_step() {
    assert!(portal_reachable().await);
    let user = register_test_user_with_username_step("skip-username").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid", "profile"]).await;
    let url = oauth_auth_url(&id, &redirect, "openid profile", "");

    let (visited, _) = chase_all(&user.manual_client, &url).await;
    assert_eq!(
        visited.last().unwrap().path(),
        "/onboarding/username",
        "{visited:?}"
    );

    oauth_set_client_skip_username_prompt(&id, true).await;
    let (visited, _) = chase_all(&user.manual_client, &url).await;
    assert_eq!(
        visited.last().unwrap().path(),
        "/oauth/consent",
        "{visited:?}"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// `organization_id`, an id or a slug, dresses the sign-in pages in the org's branding, but only
/// for an org that opted in.
#[tokio::test]
async fn sign_in_pages_wear_the_requested_orgs_branding() {
    assert!(portal_reachable().await);
    const COLOUR: &str = "#c2185b";
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("brand-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "Brand Org", "all");
    let branded = async |extra: &str, path: &str| {
        let (visited, body) =
            chase_all(&manual_redirect_client(), &shim_url(&id, &redirect, extra)).await;
        assert_eq!(visited.last().unwrap().path(), path, "{visited:?}");
        body.contains(COLOUR)
    };

    set_org_public_branding(&org_id, COLOUR, false);
    assert!(!branded(&format!("&organization_id={slug}"), "/login").await);

    set_org_public_branding(&org_id, COLOUR, true);
    for org in [&org_id, &slug] {
        let q = format!("&organization_id={org}");
        assert!(branded(&q, "/login").await, "{org}");
        assert!(
            branded(&format!("&prompt=create{q}"), "/registration").await,
            "{org}"
        );
    }
    assert!(!branded("", "/login").await);

    // The sign-in link of the org's landing page has no authorization request.
    let (_, landed) = chase_all(
        &manual_redirect_client(),
        &format!("{PORTAL}/login?organization_id={slug}"),
    )
    .await;
    assert!(landed.contains(COLOUR));

    delete_organization(&org_id);
    oauth_delete_client(&id).await;
}

#[tokio::test]
async fn prompt_none_unvouched_client_returns_consent_required() {
    assert!(portal_reachable().await);
    let user = register_test_user("prompt-none-consent").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    // Consent not remembered, so the next request needs the consent screen.
    first_authorize(&user, &id, &redirect, "openid").await;

    let url = oauth_auth_url(&id, &redirect, "openid", "&prompt=none");
    assert_rp_error(
        authorize_chase_callback(&user.manual_client, &url).await,
        "consent_required",
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// `none` with another value (OIDC Core 3.1.2.1) never reaches Forseti: with
/// `login` in the value Hydra v26 disregards the remembered session and
/// answers `login_required` itself. Either way the client gets an error, not
/// a code.
#[tokio::test]
async fn prompt_none_with_another_value_is_an_error() {
    assert!(portal_reachable().await);
    let user = register_test_user("prompt-none-login").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    first_authorize(&user, &id, &redirect, "openid").await;

    let url = oauth_auth_url(&id, &redirect, "openid", "&prompt=none+login");
    // OIDC Core 3.1.2.1 prescribes no code; Hydra answers login_required.
    let expected = if is_native_oauth() {
        "invalid_request"
    } else {
        "login_required"
    };
    assert_rp_error(
        authorize_chase_callback(&user.manual_client, &url).await,
        expected,
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// A consent failure while the challenge is valid goes back to the client
/// as an OAuth error, not to Forseti's `/error`.
#[tokio::test]
async fn consent_failure_returns_server_error_to_client() {
    assert!(portal_reachable().await);
    let user = register_test_user("consent-server-error").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (challenge, csrf, _) = drive_to_consent(&user.client, &auth_url).await;

    let mut resp = user
        .manual_client
        .post(format!("{PORTAL}/oauth/consent"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("consent_challenge", challenge.as_str()),
            ("decision", "bogus"),
        ])
        .send()
        .await
        .expect("POST consent");
    let mut callback = None;
    for _ in 0..10 {
        let Some(next) = next_hop(resp).await else {
            break;
        };
        assert_ne!(next.path(), "/error", "must not land on Forseti's /error");
        if next.path().contains("/callback") {
            callback = Some(next.to_string());
            break;
        }
        resp = user.manual_client.get(next).send().await.expect("hop");
    }
    assert_rp_error(callback, "server_error");

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// The double sign-in: Hydra still remembers user A's login on this browser
/// after A's Kratos session ended elsewhere, and B signs in through an app.
/// Forseti ends A's Hydra session (back-channel logout for it) and restarts
/// the authorize request, so B signs in once.
#[tokio::test]
async fn stale_hydra_login_for_other_subject_signs_in_once() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-login-a").await;
    let b = register_test_user("stale-login-b").await;
    mark_identity_verified(&b.identity_id).await;
    let (id, secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;

    let code = first_authorize(&a, &id, &redirect, "openid").await;
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    let sid_a = decode_jwt_claims(tokens["id_token"].as_str().unwrap())["sid"]
        .as_str()
        .unwrap()
        .to_string();

    kratos_admin_end_sessions(&a.identity_id).await;
    password_login_aal1(&a.client, &b.email, &b.password).await;

    // Walk the chain by hand: two login challenges (the stale one, then a
    // fresh one), no sign-in page, and the consent screen for B.
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let mut resp = a
        .manual_client
        .get(&auth_url)
        .send()
        .await
        .expect("authorize");
    let mut challenges = Vec::new();
    let consent = loop {
        let next = next_hop(resp).await.expect("chain continues");
        assert_ne!(next.path(), "/login", "B is signed in; no sign-in page");
        if let Some(c) = extract_query_param(next.as_str(), "login_challenge") {
            challenges.push(c);
        }
        if next.path() == "/oauth/consent" {
            break next;
        }
        assert!(challenges.len() <= 2, "more than one restart");
        resp = a.manual_client.get(next).send().await.expect("hop");
    };
    assert_eq!(
        challenges.len(),
        2,
        "the stale challenge is abandoned for a fresh one"
    );
    assert_ne!(challenges[0], challenges[1]);

    let body = a
        .client
        .get(consent)
        .send()
        .await
        .expect("consent")
        .text()
        .await
        .unwrap();
    let challenge = extract_input_value(&body, "consent_challenge").expect("consent_challenge");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf");
    let code = consent_accept_chase_code(&a.manual_client, &csrf, &challenge, &["openid"], false)
        .await
        .expect("code for B");
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    assert_eq!(
        decode_jwt_claims(tokens["id_token"].as_str().unwrap())["sub"],
        serde_json::json!(b.identity_id)
    );
    assert_eq!(sink.sids_after(1, 10).await, vec![sid_a]);

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// B's browser, carrying A's remembered OP login while A's Kratos session
/// stays live; returns B's redirect-less client and A's authorization code.
pub(crate) async fn plant_foreign_remembered_login(
    a: &RegisteredUser,
    b: &RegisteredUser,
    auth_url: &str,
) -> (reqwest::Client, String) {
    mark_identity_verified(&a.identity_id).await;
    mark_identity_verified(&b.identity_id).await;

    // A authorizes in a browser whose cookie jar we can read.
    let (a_client, a_manual, a_jar) = paired_clients();
    password_login_aal1(&a_client, &a.email, &a.password).await;
    let (challenge, csrf, _) = drive_to_consent(&a_client, auth_url).await;
    let code = consent_accept_chase_code(&a_manual, &csrf, &challenge, &["openid"], false)
        .await
        .expect("code for A");

    let (b_client, b_manual, b_jar) = paired_clients();
    password_login_aal1(&b_client, &b.email, &b.password).await;
    // The native OP cookies are `Path=/oauth2` on the portal host, next to B's own session.
    let (op_url, op_path) = if is_native_oauth() {
        (format!("{}/oauth2/auth", oauth_public()), "/oauth2")
    } else {
        (oauth_public().to_string(), "/")
    };
    let hydra: reqwest::Url = op_url.parse().unwrap();
    let hydra_cookies = reqwest::cookie::CookieStore::cookies(a_jar.as_ref(), &hydra)
        .expect("A holds Hydra cookies")
        .to_str()
        .unwrap()
        .to_string();
    for c in hydra_cookies.split("; ") {
        if is_native_oauth() && !c.starts_with("forseti_op=") {
            continue;
        }
        b_jar.add_cookie_str(&format!("{c}; Path={op_path}"), &hydra);
    }
    (b_manual, code)
}

/// A remembered login of someone else whose session is still live restarts
/// the request with `prompt=login` (OIDC Core 3.1.2.3): B re-authenticates
/// instead of the client getting an error, and nothing is revoked.
#[tokio::test]
async fn foreign_remembered_login_with_live_session_restarts_with_prompt_login() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-live-a").await;
    let b = register_test_user("stale-live-b").await;
    let (id, _secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (b_manual, _) = plant_foreign_remembered_login(&a, &b, &auth_url).await;

    let mut resp = b_manual.get(&auth_url).send().await.expect("authorize");
    let mut challenges = Vec::new();
    let mut restarted_with_prompt_login = false;
    let landed = loop {
        let next = next_hop(resp).await.expect("chain continues");
        assert!(
            !next.path().contains("/callback"),
            "no answer to the client: {next}"
        );
        if (next.path().ends_with("/oauth2/auth") || next.path().ends_with("/oauth2/authorize"))
            && extract_query_param(next.as_str(), "prompt").is_some_and(|p| p.contains("login"))
        {
            restarted_with_prompt_login = true;
        }
        if let Some(c) = extract_query_param(next.as_str(), "login_challenge") {
            challenges.push(c);
        }
        if next.path() == "/login" {
            break next;
        }
        assert!(challenges.len() <= 2, "more than one restart");
        resp = b_manual.get(next).send().await.expect("hop");
    };
    assert!(restarted_with_prompt_login, "restart carries prompt=login");
    assert_eq!(challenges.len(), 2, "one restart: {challenges:?}");
    assert_eq!(
        extract_query_param(landed.as_str(), "refresh").as_deref(),
        Some("true"),
        "B re-authenticates: {landed}"
    );
    assert!(sink.sids_after(1, 3).await.is_empty(), "nothing is revoked");

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// `prompt=none` may show no page, so the same state ends in `login_required`.
#[tokio::test]
async fn foreign_remembered_login_under_prompt_none_is_login_required() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-live-none-a").await;
    let b = register_test_user("stale-live-none-b").await;
    let (id, _secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (b_manual, _) = plant_foreign_remembered_login(&a, &b, &auth_url).await;

    let silent = oauth_auth_url(&id, &redirect, "openid", "&prompt=none");
    assert_rp_error(
        authorize_chase_callback(&b_manual, &silent).await,
        "login_required",
    );
    assert!(sink.sids_after(1, 3).await.is_empty(), "nothing is revoked");

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// An `id_token_hint` naming the remembered user, who isn't the one signed
/// in, ends in `login_required` (OIDC Core 3.1.2.1).
#[tokio::test]
async fn foreign_remembered_login_with_id_token_hint_is_login_required() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-live-hint-a").await;
    let b = register_test_user("stale-live-hint-b").await;
    let (id, secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (b_manual, code) = plant_foreign_remembered_login(&a, &b, &auth_url).await;
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    let hint = tokens["id_token"].as_str().expect("A's id_token");

    let hinted = oauth_auth_url(&id, &redirect, "openid", &format!("&id_token_hint={hint}"));
    assert_rp_error(
        authorize_chase_callback(&b_manual, &hinted).await,
        "login_required",
    );
    assert!(sink.sids_after(1, 3).await.is_empty(), "nothing is revoked");

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// `user`'s ID token for the client, from a normal flow.
#[cfg(feature = "oauth-native")]
async fn id_token_of(user: &RegisteredUser, id: &str, secret: &str, redirect: &str) -> String {
    let code = first_authorize(user, id, redirect, "openid").await;
    let tokens = exchange_code_for_tokens(id, secret, redirect, &code).await;
    tokens["id_token"].as_str().expect("id_token").to_string()
}

/// Follows a hinted authorize request on `manual` to the re-authentication page, asserting one
/// restart with `prompt=login` that keeps the hint.
#[cfg(feature = "oauth-native")]
async fn hinted_restart_to_reauth(manual: &reqwest::Client, url: &str, hint: &str) -> reqwest::Url {
    let mut resp = manual.get(url).send().await.expect("authorize");
    let mut challenges = Vec::new();
    let mut restarts = 0;
    let landed = loop {
        let next = next_hop(resp).await.expect("chain continues");
        assert!(
            !next.path().contains("/callback"),
            "no answer to the client: {next}"
        );
        if next.path().ends_with("/oauth2/authorize")
            && extract_query_param(next.as_str(), "prompt").is_some_and(|p| p.contains("login"))
        {
            restarts += 1;
            assert_eq!(
                extract_query_param(next.as_str(), "id_token_hint").as_deref(),
                Some(hint),
                "the restart keeps the hint"
            );
        }
        if let Some(c) = extract_query_param(next.as_str(), "login_challenge") {
            challenges.push(c);
        }
        if next.path() == "/login" {
            break next;
        }
        assert!(challenges.len() <= 2, "more than one restart");
        resp = manual.get(next).send().await.expect("hop");
    };
    assert_eq!(restarts, 1, "one restart with prompt=login");
    assert_eq!(challenges.len(), 2, "one restart: {challenges:?}");
    assert_eq!(
        extract_query_param(landed.as_str(), "refresh").as_deref(),
        Some("true"),
        "re-authentication: {landed}"
    );
    landed
}

/// An `id_token_hint` naming the signed-in user restarts the request with
/// `prompt=login`, so the hinted user signs in as a result of it (OIDC Core
/// 3.1.2.1). Hydra answers such a hint itself, before Forseti's login handler.
#[cfg(feature = "oauth-native")]
#[tokio::test]
async fn foreign_remembered_login_with_own_id_token_hint_restarts() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-live-own-hint-a").await;
    let b = register_test_user("stale-live-own-hint-b").await;
    let (id, secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (b_manual, a_code) = plant_foreign_remembered_login(&a, &b, &auth_url).await;
    let a_claims = decode_jwt_claims(
        exchange_code_for_tokens(&id, &secret, &redirect, &a_code).await["id_token"]
            .as_str()
            .expect("A's id_token"),
    );
    assert_eq!(a_claims["sub"], serde_json::json!(a.identity_id));
    let hint = id_token_of(&b, &id, &secret, &redirect).await;

    let hinted = oauth_auth_url(&id, &redirect, "openid", &format!("&id_token_hint={hint}"));
    let landed = hinted_restart_to_reauth(&b_manual, &hinted, &hint).await;

    #[cfg(feature = "identity-native")]
    {
        let resp = password_reauth(&b_manual, landed.as_str(), &b.email, &b.password).await;
        let consent = chase_to_path(&b_manual, resp, "/oauth/consent")
            .await
            .expect("consent for B");
        let body = b_manual
            .get(consent)
            .send()
            .await
            .expect("consent")
            .text()
            .await
            .unwrap();
        let challenge = extract_input_value(&body, "consent_challenge").expect("consent_challenge");
        let csrf = extract_input_value(&body, "_csrf").expect("_csrf");
        let code = consent_accept_chase_code(&b_manual, &csrf, &challenge, &["openid"], false)
            .await
            .expect("code for B");
        let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
        let claims = decode_jwt_claims(tokens["id_token"].as_str().unwrap());
        assert_eq!(claims["sub"], serde_json::json!(b.identity_id));
        assert_ne!(claims["sid"], a_claims["sid"], "A's sid is not reused");
    }
    #[cfg(not(feature = "identity-native"))]
    let _ = landed;
    assert!(sink.sids_after(1, 3).await.is_empty(), "nothing is revoked");

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// An `id_token_hint` naming a third user restarts the request too, and the
/// signed-in user's sign-in then ends in `login_required` (OIDC Core 3.1.2.1).
#[cfg(feature = "oauth-native")]
#[tokio::test]
async fn foreign_remembered_login_with_third_users_id_token_hint_is_login_required() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let a = register_test_user("stale-live-third-hint-a").await;
    let b = register_test_user("stale-live-third-hint-b").await;
    let c = register_test_user("stale-live-third-hint-c").await;
    mark_identity_verified(&c.identity_id).await;
    let (id, secret, redirect) = oauth_create_backchannel_client(&["openid"], &sink.url).await;
    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (b_manual, _) = plant_foreign_remembered_login(&a, &b, &auth_url).await;
    let hint = id_token_of(&c, &id, &secret, &redirect).await;

    let hinted = oauth_auth_url(&id, &redirect, "openid", &format!("&id_token_hint={hint}"));
    let landed = hinted_restart_to_reauth(&b_manual, &hinted, &hint).await;

    #[cfg(feature = "identity-native")]
    {
        let mut resp = password_reauth(&b_manual, landed.as_str(), &b.email, &b.password).await;
        let callback = loop {
            let next = next_hop(resp).await.expect("chain continues");
            assert!(
                !next.path().ends_with("/oauth2/authorize"),
                "no second restart: {next}"
            );
            if next.path().contains("/callback") {
                break next;
            }
            resp = b_manual.get(next).send().await.expect("hop");
        };
        assert_eq!(extract_query_param(callback.as_str(), "code"), None);
        assert_rp_error(Some(callback.to_string()), "login_required");
    }
    #[cfg(not(feature = "identity-native"))]
    let _ = landed;
    assert!(sink.sids_after(1, 3).await.is_empty(), "nothing is revoked");

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
    c.cleanup().await;
}

/// Logout also ends the `sid`s of a Kratos session the browser rotated away
/// from.
#[tokio::test]
async fn logout_sweeps_a_rotated_browsers_dead_sid() {
    assert!(portal_reachable().await);
    let sink = BackchannelSink::start().await;
    let user = register_test_user("bc-sweep").await;
    mark_identity_verified(&user.identity_id).await;
    let (id, secret, redirect) =
        oauth_create_backchannel_client(&["openid", "offline_access"], &sink.url).await;
    let a = Browser {
        client: user.client.clone(),
        manual: user.manual_client.clone(),
    };
    let (sid, _) = authorize(&a, &id, &secret, &redirect).await;

    // The Kratos session the sid was recorded against ends; the browser
    // signs in again under a new one.
    kratos_admin_end_sessions(&user.identity_id).await;
    password_login_aal1(&a.client, &user.email, &user.password).await;

    let body = a
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    let csrf = extract_csrf_form_token(&body).expect("_csrf on /settings");
    a.client
        .post(format!("{PORTAL}/logout"))
        .form(&[("_csrf", csrf.as_str())])
        .send()
        .await
        .expect("POST /logout");

    assert_eq!(sink.sids_after(1, 10).await, vec![sid]);

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

/// Under `prompt=none` an `organization_id` the user would have to join is
/// ignored, so the response doesn't reveal whether they could join it.
#[tokio::test]
async fn prompt_none_ignores_an_org_the_user_would_have_to_join() {
    assert!(portal_reachable().await);
    let user = register_test_user("prompt-none-org").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&id);
    oauth_set_client_skip_consent(&id, true).await;
    let org_id = uuid::Uuid::new_v4().to_string();
    let slug = format!("pn-{}", &org_id[..8]);
    seed_organization(&org_id, &slug, "Prompt None Org", "all");
    open_org_signup(&org_id);

    let first = oauth_auth_url(&id, &redirect, "openid", "");
    authorize_chase_callback(&user.manual_client, &first)
        .await
        .expect("auto-granted first authorize");

    let silent = oauth_auth_url(
        &id,
        &redirect,
        "openid",
        &format!("&prompt=none&organization_id={org_id}"),
    );
    let loc = authorize_chase_callback(&user.manual_client, &silent)
        .await
        .expect("prompt=none reaches the client");
    assert!(
        extract_query_param(&loc, "code").is_some(),
        "the pin is ignored, not answered with interaction_required: {loc}"
    );

    delete_organization(&org_id);
    oauth_delete_client(&id).await;
    delete_client_metadata(&id);
    user.cleanup().await;
}

/// The consent screen is the challenge owner's: another account's browser
/// opening it lands on Forseti's `/error` instead of a page with the owner's
/// email and requested scopes, and the owner can still decide the request.
#[tokio::test]
async fn consent_page_from_another_session_is_rejected() {
    assert!(portal_reachable().await);
    let a = register_test_user("consent-view2-a").await;
    let b = register_test_user("consent-view2-b").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;

    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (challenge, csrf_a, _) = drive_to_consent(&a.client, &auth_url).await;

    let consent_url = format!(
        "{PORTAL}/oauth/consent?consent_challenge={}",
        form_urlencode(&challenge)
    );
    let resp = b
        .manual_client
        .get(&consent_url)
        .send()
        .await
        .expect("GET consent as B");
    assert_foreign_consent_ends_on_error(&b.manual_client, resp, &a, &id, &redirect).await;
    assert_owner_still_gets_a_code(&a, &csrf_a, &challenge).await;

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// Another session using `owner`'s consent challenge ends on Forseti's `/error`, and nothing
/// reaches the client.
async fn assert_foreign_consent_ends_on_error(
    client: &reqwest::Client,
    mut resp: reqwest::Response,
    owner: &RegisteredUser,
    client_id: &str,
    redirect: &str,
) {
    let mut seen = vec![resp.url().clone()];
    let body = loop {
        assert!(seen.len() <= 15, "hop chain too long: {seen:?}");
        let next = if resp.status().is_redirection() {
            next_hop(resp).await.expect("redirect with a Location")
        } else {
            let base = resp.url().clone();
            let body = resp.text().await.unwrap_or_default();
            match continue_target(&body, &base) {
                Some(next) => next,
                None => break body,
            }
        };
        seen.push(next.clone());
        resp = client.get(next).send().await.expect("follow hop");
    };
    let last = seen.last().expect("at least the first URL");
    assert_eq!(last.path(), "/error", "{seen:?}");
    assert!(
        !seen.iter().any(|u| u.as_str().starts_with(redirect)),
        "nothing may reach the client: {seen:?}"
    );
    assert!(
        !body.contains(&owner.email) && !body.contains("consent_challenge"),
        "the owner's consent page must not be shown"
    );
    #[cfg(feature = "oauth-native")]
    assert_eq!(
        oauth_grant_and_code_count(&owner.identity_id, client_id).await,
        (0, 0),
        "the owner's request must yield no grant or code"
    );
    #[cfg(not(feature = "oauth-native"))]
    let _ = client_id;
}

/// The request is still pending after a foreign browser touched it: the owner's
/// browser accepts consent on the same challenge and the client receives a code.
async fn assert_owner_still_gets_a_code(owner: &RegisteredUser, csrf: &str, challenge: &str) {
    let code =
        consent_accept_chase_code(&owner.manual_client, csrf, challenge, &["openid"], false).await;
    assert!(code.is_some(), "the owner's accept must still yield a code");
}

/// A deny posted from a browser signed in as someone else hits the subject
/// gate first, so it is never recorded as the challenge owner's decision and
/// the owner can still decide the request.
#[tokio::test]
async fn consent_deny_from_another_session_is_rejected() {
    assert!(portal_reachable().await);
    let a = register_test_user("consent-deny-a").await;
    let b = register_test_user("consent-deny-b").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;

    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (challenge, csrf_a, _) = drive_to_consent(&a.client, &auth_url).await;

    let csrf_b = settings_csrf(&b).await;
    let resp = b
        .manual_client
        .post(format!("{PORTAL}/oauth/consent"))
        .form(&[
            ("_csrf", csrf_b.as_str()),
            ("consent_challenge", challenge.as_str()),
            ("decision", "deny"),
        ])
        .send()
        .await
        .expect("POST consent deny as B");
    assert_foreign_consent_ends_on_error(&b.manual_client, resp, &a, &id, &redirect).await;
    assert_eq!(
        count_audit_events_for_target("oauth.consent.denied", &id),
        0,
        "B's deny must not be recorded as A's decision"
    );
    assert_owner_still_gets_a_code(&a, &csrf_a, &challenge).await;

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// An account switch posted from another session, through either entry point,
/// lands on `/error` without the owner's authorize URL, ends no session and
/// writes no audit row; the request stays in consent and the owner can still
/// accept it.
#[tokio::test]
async fn consent_switch_from_another_session_leaves_the_request_pending() {
    assert!(portal_reachable().await);
    let a = register_test_user("consent-switch-a").await;
    let b = register_test_user("consent-switch-b").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;

    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (challenge, csrf_a, _) = drive_to_consent(&a.client, &auth_url).await;

    let csrf_b = settings_csrf(&b).await;
    let resp = b
        .manual_client
        .post(format!("{PORTAL}/oauth/consent"))
        .form(&[
            ("_csrf", csrf_b.as_str()),
            ("consent_challenge", challenge.as_str()),
            ("decision", "switch_account"),
        ])
        .send()
        .await
        .expect("POST consent switch_account as B");
    assert_foreign_consent_ends_on_error(&b.manual_client, resp, &a, &id, &redirect).await;

    let resp = b
        .manual_client
        .post(format!("{PORTAL}/oauth/consent/switch"))
        .form(&[
            ("_csrf", csrf_b.as_str()),
            ("consent_challenge", challenge.as_str()),
            ("identity_id", a.identity_id.as_str()),
        ])
        .send()
        .await
        .expect("POST /oauth/consent/switch as B");
    assert_foreign_consent_ends_on_error(&b.manual_client, resp, &a, &id, &redirect).await;

    assert_eq!(
        count_audit_events_for_target("oauth.account.switch", &id),
        0,
        "B's switch must not be recorded as A's"
    );
    let settings = b
        .manual_client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings as B");
    assert_eq!(
        settings.status(),
        reqwest::StatusCode::OK,
        "B's own session is not torn down"
    );

    let consent_url = format!(
        "{PORTAL}/oauth/consent?consent_challenge={}",
        form_urlencode(&challenge)
    );
    let page = a
        .client
        .get(&consent_url)
        .send()
        .await
        .expect("GET consent as A")
        .text()
        .await
        .expect("consent body");
    assert!(
        page.contains("consent_challenge"),
        "the owner still sees the consent page"
    );
    assert_owner_still_gets_a_code(&a, &csrf_a, &challenge).await;

    oauth_delete_client(&id).await;
    a.cleanup().await;
    b.cleanup().await;
}

/// A `_csrf` token for `user`'s session, read off `/settings`.
async fn settings_csrf(user: &RegisteredUser) -> String {
    let body = user
        .client
        .get(format!("{PORTAL}/settings"))
        .send()
        .await
        .expect("GET /settings")
        .text()
        .await
        .expect("settings body");
    extract_csrf_form_token(&body).expect("_csrf on /settings")
}

// --- Remembered consent (goal 3) ---------------------------------------------

#[tokio::test]
async fn skip_consent_client_prompt_none_returns_code_on_second_authorize() {
    assert!(portal_reachable().await);
    let user = register_test_user("remember-skip-consent").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&id);
    oauth_set_client_skip_consent(&id, true).await;

    let first = oauth_auth_url(&id, &redirect, "openid", "");
    let loc = authorize_chase_callback(&user.manual_client, &first)
        .await
        .expect("auto-granted first authorize");
    assert!(extract_query_param(&loc, "code").is_some(), "{loc}");

    let silent = oauth_auth_url(&id, &redirect, "openid", "&prompt=none");
    let loc = authorize_chase_callback(&user.manual_client, &silent)
        .await
        .expect("prompt=none reaches the client");
    assert!(
        extract_query_param(&loc, "code").is_some(),
        "silent sign-in: {loc}"
    );

    oauth_delete_client(&id).await;
    delete_client_metadata(&id);
    user.cleanup().await;
}

#[tokio::test]
async fn org_vouched_remembered_consent_is_not_shown_again() {
    assert!(portal_reachable().await);
    let user = register_test_user("remember-org-vouched").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    mark_client_org_verified(&id);

    let auth_url = oauth_auth_url(&id, &redirect, "openid", "");
    let (challenge, csrf, body) = drive_to_consent(&user.client, &auth_url).await;
    assert!(
        body.contains("name=\"remember\""),
        "org-vouched clients offer remember"
    );
    consent_accept_chase_code(&user.manual_client, &csrf, &challenge, &["openid"], true)
        .await
        .expect("first code");

    let loc = authorize_chase_callback(&user.manual_client, &auth_url)
        .await
        .expect("second authorize skips the consent page");
    assert!(extract_query_param(&loc, "code").is_some(), "{loc}");

    oauth_delete_client(&id).await;
    delete_client_metadata(&id);
    user.cleanup().await;
}

// --- The authorize endpoint (goals 5, 7) -------------------------------------

/// The origin of Forseti's authorization endpoint as discovery advertises it.
/// Hydra's CSRF cookie and the native flow cookie are host-scoped, and a flow
/// resumed on another host fails.
fn authorize_origin() -> &'static str {
    if is_native_oauth() {
        oauth_issuer()
    } else {
        "http://host.containers.internal:3000"
    }
}

/// `/oauth2/authorize` on the issuer's origin (Forseti's authorization endpoint).
fn shim_url(client_id: &str, redirect: &str, extra: &str) -> String {
    format!(
        "{}/oauth2/authorize?client_id={}&response_type=code&scope=openid\
         &redirect_uri={}&state=forseti-test-state{extra}",
        authorize_origin(),
        form_urlencode(client_id),
        form_urlencode(redirect),
    )
}

/// Follow `resp` hop by hop on `client` until a hop's path is `path`.
async fn chase_to_path(
    client: &reqwest::Client,
    mut resp: reqwest::Response,
    path: &str,
) -> Option<reqwest::Url> {
    for _ in 0..15 {
        let next = next_hop(resp).await?;
        if next.path() == path {
            return Some(next);
        }
        resp = client.get(next).send().await.ok()?;
    }
    None
}

#[tokio::test]
async fn authorize_via_post_completes_with_a_code() {
    assert!(portal_reachable().await);
    let user = register_test_user("post-authorize").await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let form = [
        ("client_id", id.as_str()),
        ("response_type", "code"),
        ("scope", "openid"),
        ("redirect_uri", redirect.as_str()),
        ("state", "forseti-test-state"),
    ];
    let resp = user
        .manual_client
        .post(format!("{}/oauth2/authorize", authorize_origin()))
        .form(&form)
        .send()
        .await
        .expect("POST authorize");
    assert_eq!(resp.status().as_u16(), 303);
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .expect("Location")
        .to_string();
    let hydra_auth = resp.url().join(&location).expect("Location resolves");
    let get_form = if is_native_oauth() {
        "/oauth2/authorize"
    } else {
        "/oauth2/auth"
    };
    assert!(hydra_auth.path().ends_with(get_form), "{hydra_auth}");
    assert_eq!(
        extract_query_param(hydra_auth.as_str(), "client_id").as_deref(),
        Some(id.as_str())
    );

    // Login and consent resume from Hydra's stored request URL, so the
    // parameters must survive into it.
    let (challenge, csrf, _) = drive_to_consent(&user.client, hydra_auth.as_str()).await;
    let code =
        consent_accept_chase_code(&user.manual_client, &csrf, &challenge, &["openid"], false).await;
    assert!(
        code.is_some(),
        "a POSTed authorization request ends in a code"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}

#[tokio::test]
async fn authorize_post_reencodes_a_raw_hash_in_a_value() {
    assert!(portal_reachable().await);
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let (_client, manual, _jar) = paired_clients();
    let body = format!(
        "client_id={}&response_type=code&state=a#b&scope=openid&redirect_uri={}",
        form_urlencode(&id),
        form_urlencode(&redirect)
    );
    let resp = manual
        .post(format!("{}/oauth2/authorize", authorize_origin()))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(body)
        .send()
        .await
        .expect("POST authorize");
    assert_eq!(resp.status().as_u16(), 303);
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|h| h.to_str().ok())
        .expect("Location")
        .to_string();
    assert!(location.contains("state=a%23b"), "{location}");
    assert_eq!(
        extract_query_param(&location, "scope").as_deref(),
        Some("openid")
    );
    assert_eq!(
        extract_query_param(&location, "redirect_uri").as_deref(),
        Some(redirect.as_str())
    );

    oauth_delete_client(&id).await;
}

#[tokio::test]
async fn prompt_create_lands_on_registration_with_challenge() {
    assert!(portal_reachable().await);
    let (id, secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let (client, manual, _jar) = paired_clients();
    let resp = manual
        .get(shim_url(&id, &redirect, "&prompt=create"))
        .send()
        .await
        .expect("authorize");
    let reg = chase_to_path(&manual, resp, "/registration")
        .await
        .expect("prompt=create lands on sign-up");
    let return_to = extract_query_param(reg.as_str(), "return_to").expect("return_to");
    assert!(
        return_to.contains("/oauth/login?login_challenge="),
        "{return_to}"
    );

    // Sign up in the same browser, then pick the flow back up where sign-up's
    // Continue would: the challenge is still good and ends in a code.
    let (identity_id, _email, _pw) = register_test_user_with_client(&client, "prompt-create").await;
    let resp = manual.get(&return_to).send().await.expect("resume login");
    let consent = chase_to_path(&manual, resp, "/oauth/consent")
        .await
        .expect("consent after sign-up");
    let body = client
        .get(consent)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let challenge = extract_input_value(&body, "consent_challenge").expect("consent_challenge");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf");
    let code = consent_accept_chase_code(&manual, &csrf, &challenge, &["openid"], false)
        .await
        .expect("code for the new account");
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    assert_eq!(
        decode_jwt_claims(tokens["id_token"].as_str().unwrap())["sub"],
        serde_json::json!(identity_id)
    );

    oauth_delete_client(&id).await;
    let _ = delete_test_identity(&identity_id).await;
}

#[tokio::test]
async fn login_hint_prefills_identifier() {
    assert!(portal_reachable().await);
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let client = browser_client();
    let body = client
        .get(shim_url(&id, &redirect, "&login_hint=hinted%40example.com"))
        .send()
        .await
        .expect("authorize")
        .text()
        .await
        .unwrap();
    assert!(
        body.contains("value=\"hinted@example.com\""),
        "the sign-in identifier is prefilled from login_hint"
    );
    oauth_delete_client(&id).await;
}

/// The CIMD limiter guards URL-shaped client_ids only: a busy first-party app
/// behind one NAT never sees a 429.
#[tokio::test]
async fn non_cimd_authorize_is_not_rate_limited() {
    assert!(portal_reachable().await);
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let client = manual_redirect_client();
    for _ in 0..60 {
        let res = client
            .get(shim_url(&id, &redirect, ""))
            .send()
            .await
            .expect("authorize");
        assert_ne!(
            res.status().as_u16(),
            429,
            "non-CIMD authorize must not be limited"
        );
    }
    // The CIMD half isn't asserted here: the test configs raise
    // `[oauth.cimd]` limits to 1000/min so the CIMD suite can run.
    oauth_delete_client(&id).await;
}

// --- `idp_hint`: hand off to an upstream provider ----------------------------

/// The `playground` provider's mock upstream (infra/kratos/kratos.idp-test.yml).
const MOCK_IDP_ORIGIN: &str = "http://host.containers.internal:8092";

/// Follow `url` hop by hop on a redirect-less `client`, returning every URL
/// visited and the final response's body.
async fn chase_all(client: &reqwest::Client, url: &str) -> (Vec<reqwest::Url>, String) {
    let mut resp = client.get(url).send().await.expect("first hop");
    let mut visited = vec![resp.url().clone()];
    for _ in 0..20 {
        let next = if resp.status().is_redirection() {
            next_hop(resp).await
        } else {
            let base = resp.url().clone();
            let body = resp.text().await.unwrap_or_default();
            match continue_target(&body, &base) {
                Some(next) => Some(next),
                None => return (visited, body),
            }
        };
        let Some(next) = next else {
            return (visited, String::new());
        };
        visited.push(next.clone());
        resp = client.get(next).send().await.expect("hop");
    }
    panic!("redirect chain too long: {visited:?}");
}

/// The hand-off form's `action` and fields, unescaped.
fn handoff_form(body: &str) -> (String, Vec<(String, String)>) {
    let form = body
        .split_once("id=\"idp-handoff\"")
        .expect("hand-off form")
        .1;
    let unescape = |s: &str| s.replace("&#38;", "&").replace("&amp;", "&");
    let action = extract_attr(form, "action")
        .map(|a| unescape(&a))
        .expect("action");
    let fields = ["csrf_token", "method", "provider"]
        .into_iter()
        .map(|name| {
            let value = extract_input_value(form, name).unwrap_or_else(|| panic!("{name} input"));
            (name.to_string(), unescape(&value))
        })
        .collect();
    (action, fields)
}

fn extract_attr(html: &str, attr: &str) -> Option<String> {
    let rest = html.split_once(&format!("{attr}=\""))?.1;
    Some(rest[..rest.find('"')?].to_string())
}

/// POST the hand-off form on the page at `page` like its script would; returns the 303's target.
async fn submit_handoff(manual: &reqwest::Client, page: &reqwest::Url, body: &str) -> reqwest::Url {
    let (action, fields) = handoff_form(body);
    let action = page.join(&action).expect("hand-off action");
    let resp = manual
        .post(action)
        .form(&fields)
        .send()
        .await
        .expect("POST hand-off form");
    assert_eq!(
        resp.status().as_u16(),
        303,
        "Kratos answers the OIDC POST with a 303"
    );
    next_hop(resp).await.expect("Location")
}

#[tokio::test]
async fn discovery_lists_idp_hints_supported() {
    assert!(portal_reachable().await);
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
    let mut advertised: Vec<String> = doc["idp_hints_supported"]
        .as_array()
        .expect("idp_hints_supported")
        .iter()
        .map(|h| h["id"].as_str().expect("id").to_string())
        .collect();

    let login = browser_client()
        .get(format!("{PORTAL}/login"))
        .send()
        .await
        .expect("login page")
        .text()
        .await
        .unwrap();
    let mut on_page: Vec<String> = Vec::new();
    let mut rest = login.as_str();
    while let Some((_, after)) = rest.split_once("name=\"provider\"") {
        let elem = &after[..after.find('>').unwrap_or(after.len())];
        if let Some(v) = extract_attr(elem, "value")
            && !on_page.contains(&v)
        {
            on_page.push(v);
        }
        rest = after;
    }
    advertised.sort();
    on_page.sort();
    assert_eq!(
        advertised, on_page,
        "discovery matches the login page's provider buttons"
    );
    assert!(
        advertised.iter().any(|p| p == "playground"),
        "{advertised:?}"
    );
}

/// Follow an `idp_hint` request to the upstream's sign-in: native redirects there, the Ory build
/// goes through the hand-off page at `page`.
async fn reach_upstream(manual: &reqwest::Client, url: &str, page: &str) -> reqwest::Url {
    let (visited, body) = chase_all(manual, url).await;
    let last = visited.last().unwrap();
    let upstream = if is_native() {
        assert!(
            !visited
                .iter()
                .any(|u| u.query_pairs().any(|(k, _)| k == "flow")),
            "no Forseti page in between: {visited:?}"
        );
        last.clone()
    } else {
        assert_eq!(last.path(), page, "{visited:?}");
        // The form-action allowlist must admit the upstream, or the browser drops the hop.
        let csp = manual
            .get(last.clone())
            .send()
            .await
            .expect("re-render")
            .headers()
            .get("content-security-policy")
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
            .expect("CSP");
        let form_action = csp
            .split(';')
            .find(|d| d.trim_start().starts_with("form-action"))
            .expect("form-action directive");
        assert!(form_action.contains(MOCK_IDP_ORIGIN), "{form_action}");
        submit_handoff(manual, last, &body).await
    };
    assert!(
        upstream
            .as_str()
            .starts_with(&format!("{MOCK_IDP_ORIGIN}/default/authorize")),
        "{upstream}"
    );
    upstream
}

#[tokio::test]
async fn idp_hint_full_round_trip() {
    assert!(portal_reachable().await);
    let (id, secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let manual = manual_redirect_client();

    let upstream = reach_upstream(
        &manual,
        &shim_url(&id, &redirect, "&idp_hint=playground"),
        "/login",
    )
    .await;

    // Sign in at the mock as a fresh subject; the identity is registered on the way back.
    let email = unique_email("idp-hint");
    let username = email.replace('@', "-at-");
    // Native takes an upstream address only when the provider asserts it verified.
    let (claims, callback) = if is_native() {
        (
            serde_json::json!({ "email": email, "email_verified": true }).to_string(),
            format!("{PORTAL}/self-service/methods/oidc/callback/playground"),
        )
    } else {
        (
            "{}".to_string(),
            format!("{KRATOS_PUBLIC}/self-service/methods/oidc/callback/playground"),
        )
    };
    let resp = manual
        .post(upstream.clone())
        .form(&[("username", username.as_str()), ("claims", claims.as_str())])
        .send()
        .await
        .expect("mock sign-in");
    let back = next_hop(resp).await.expect("mock redirects back");
    assert!(back.as_str().starts_with(&callback), "{back}");

    let (visited, body) = chase_all(&manual, back.as_str()).await;
    assert!(
        visited.iter().any(|u| u.path() == "/oauth/login"),
        "the callback returns to Forseti's /oauth/login: {visited:?}"
    );
    let last = visited.last().unwrap().clone();
    let code = if last.path() == "/oauth/consent" {
        let challenge = extract_input_value(&body, "consent_challenge").expect("consent_challenge");
        let csrf = extract_input_value(&body, "_csrf").expect("_csrf");
        consent_accept_chase_code(&manual, &csrf, &challenge, &["openid"], false)
            .await
            .expect("code after consent")
    } else {
        assert!(
            last.as_str().starts_with(&redirect),
            "ends at consent or the client: {visited:?}"
        );
        extract_query_param(last.as_str(), "code").expect("code")
    };
    let tokens = exchange_code_for_tokens(&id, &secret, &redirect, &code).await;
    let sub = decode_jwt_claims(tokens["id_token"].as_str().expect("id_token"))["sub"]
        .as_str()
        .expect("sub")
        .to_string();

    oauth_delete_client(&id).await;
    let _ = delete_test_identity(&sub).await;
}

#[tokio::test]
async fn idp_hint_with_prompt_create_hands_off_from_registration() {
    assert!(portal_reachable().await);
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;
    let manual = manual_redirect_client();

    reach_upstream(
        &manual,
        &shim_url(&id, &redirect, "&prompt=create&idp_hint=playground"),
        "/registration",
    )
    .await;

    oauth_delete_client(&id).await;
}

#[tokio::test]
async fn unknown_idp_hint_shows_normal_login() {
    assert!(portal_reachable().await);
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;

    // Positive control: a known hint goes to the provider.
    reach_upstream(
        &manual_redirect_client(),
        &shim_url(&id, &redirect, "&idp_hint=playground"),
        "/login",
    )
    .await;

    let (visited, unknown) = chase_all(
        &manual_redirect_client(),
        &shim_url(&id, &redirect, "&idp_hint=nope"),
    )
    .await;
    assert_eq!(visited.last().unwrap().path(), "/login", "{visited:?}");
    assert!(
        !unknown.contains("idp-handoff"),
        "an unknown hint shows the normal page"
    );
    assert!(
        unknown.contains("name=\"identifier\""),
        "the normal sign-in form renders"
    );

    oauth_delete_client(&id).await;
}

#[tokio::test]
async fn idp_hint_ignored_with_session() {
    assert!(portal_reachable().await);
    let user = register_test_user("idp-hint-session").await;
    mark_identity_verified(&user.identity_id).await;
    let (id, _secret, redirect) = oauth_create_test_client(&["openid"]).await;

    let (visited, body) = chase_all(
        &user.manual_client,
        &shim_url(&id, &redirect, "&idp_hint=playground"),
    )
    .await;
    assert_eq!(
        visited.last().unwrap().path(),
        "/oauth/consent",
        "{visited:?}"
    );
    assert!(!body.contains("idp-handoff"));
    assert!(
        !visited
            .iter()
            .any(|u| u.as_str().starts_with(MOCK_IDP_ORIGIN)),
        "a signed-in user never reaches the upstream: {visited:?}"
    );
    assert!(
        !visited.iter().any(|u| u.path() == "/login"),
        "no sign-in page in the chain: {visited:?}"
    );

    oauth_delete_client(&id).await;
    user.cleanup().await;
}
