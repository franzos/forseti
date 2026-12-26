//! Integration tests for the multi-account chooser (Phase 1).
//!
//! # Intentionally omitted
//!
//! The security gate inside `accounts::handlers::switch` re-checks `/sessions/whoami`
//! after teardown and aborts to `/error` when the session is still live. That abort
//! path is not testable via integration tests without forcing Kratos to refuse to
//! delete the session (which would require mocking the Kratos side). It is covered
//! by code review, not by a running-stack integration test.

use crate::common::*;

// ---------------------------------------------------------------------------
// CSRF gate tests — no session needed, portal just needs to be reachable.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn accounts_switch_requires_csrf() {
    let client = browser_client();
    let res = client
        .post(format!("{PORTAL}/accounts/switch"))
        .form(&[("_csrf", "wrong-token"), ("identity_id", "some-uuid")])
        .send()
        .await
        .expect("POST /accounts/switch (bad csrf)");
    assert_eq!(
        res.status().as_u16(),
        403,
        "bad CSRF token should yield 403 on /accounts/switch"
    );
}

#[tokio::test]
async fn accounts_forget_requires_csrf() {
    let client = browser_client();
    let res = client
        .post(format!("{PORTAL}/accounts/forget"))
        .form(&[("_csrf", "wrong-token"), ("identity_id", "some-uuid")])
        .send()
        .await
        .expect("POST /accounts/forget (bad csrf)");
    assert_eq!(
        res.status().as_u16(),
        403,
        "bad CSRF token should yield 403 on /accounts/forget"
    );
}

#[tokio::test]
async fn consent_switch_requires_csrf() {
    let client = browser_client();
    let res = client
        .post(format!("{PORTAL}/oauth/consent/switch"))
        .form(&[
            ("_csrf", "wrong-token"),
            ("consent_challenge", "fake-challenge"),
            ("identity_id", "some-uuid"),
        ])
        .send()
        .await
        .expect("POST /oauth/consent/switch (bad csrf)");
    assert_eq!(
        res.status().as_u16(),
        403,
        "bad CSRF token should yield 403 on /oauth/consent/switch"
    );
}

// ---------------------------------------------------------------------------
// Switch tears down session and redirects to /login with login_hint.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn accounts_switch_tears_down_and_redirects() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL} — bring up the playground first"
    );

    let user = register_test_user("acct-switch").await;
    let target_uuid = uuid::Uuid::new_v4().to_string();

    // Fetch the CSRF token from /settings (same pattern as logout.rs).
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

    // POST /accounts/switch with redirects disabled so we can inspect the 303.
    let res = user
        .manual_client
        .post(format!("{PORTAL}/accounts/switch"))
        .form(&[
            ("_csrf", csrf.as_str()),
            ("identity_id", target_uuid.as_str()),
            ("return_to", "/settings"),
        ])
        .send()
        .await
        .expect("POST /accounts/switch");

    assert_eq!(
        res.status().as_u16(),
        303,
        "switch should 303-redirect; got {}",
        res.status()
    );

    let location = res
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // The redirect should go to /login and carry login_hint=<target_uuid>.
    assert!(
        location.contains("/login"),
        "Location should point to /login; got {location}"
    );
    assert!(
        location.contains(&target_uuid),
        "Location should carry login_hint={target_uuid}; got {location}"
    );

    // At least one Set-Cookie should clear forseti_active_org.
    let clears_active_org = res
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .any(|v| {
            v.to_str()
                .map(|s| {
                    s.contains("forseti_active_org")
                        && (s.contains("Max-Age=0") || s.to_ascii_lowercase().contains("expires"))
                })
                .unwrap_or(false)
        });
    assert!(
        clears_active_org,
        "switch should emit a Set-Cookie clearing forseti_active_org"
    );

    // Session should be gone after the switch (the auto-redirect client shares
    // the same cookie jar and the session cookie was cleared server-side).
    let alive = whoami_is_active(&user.client).await;
    assert!(
        !alive,
        "Kratos session should be gone after /accounts/switch"
    );

    user.cleanup().await;
}

/// The invite page's "Sign out and continue" ends on the same invite, signed in as the invitee.
#[tokio::test]
async fn sign_out_and_continue_from_an_invite_completes() {
    assert!(portal_reachable().await);
    let other = register_test_user("inv-signed-in").await;
    let email = unique_email("inv-switch");
    let password = "correct-horse-battery-staple-9";
    let invitee_id = kratos_admin_create_verified_password_identity(&email, password).await;
    let token = uuid::Uuid::new_v4().simple().to_string();
    seed_org_invite(&sha256_hex(&token), &email, None);

    let accept_path = format!("/invite/accept?token={token}");
    let page = other
        .client
        .get(format!("{PORTAL}{accept_path}"))
        .send()
        .await
        .expect("GET /invite/accept")
        .text()
        .await
        .expect("accept page");
    let form = page
        .split("<form")
        .find(|f| f.contains("action=\"/accounts/switch\""))
        .unwrap_or_else(|| panic!("no switch form: {page}"));
    let field = |name: &str| extract_input_value(form, name).unwrap_or_else(|| panic!("{name}"));
    let (csrf, identity_id, return_to) = (field("_csrf"), field("identity_id"), field("return_to"));
    assert_eq!(identity_id, "");
    assert_eq!(return_to, accept_path);

    let res = other
        .client
        .post(format!("{PORTAL}/accounts/switch"))
        .form(&[
            ("_csrf", csrf),
            ("identity_id", identity_id),
            ("return_to", return_to),
        ])
        .send()
        .await
        .expect("POST /accounts/switch");
    assert!(!whoami_is_active(&other.client).await);
    let flow_id = extract_flow_id_from_url(res.url().as_str())
        .unwrap_or_else(|| panic!("no login flow on {}", res.url()));
    let flow = fetch_flow(&other.client, "login", &flow_id).await;
    let csrf = flow_csrf_token(&flow).expect("csrf_token on the login flow");
    let res = other
        .client
        .post(flow["ui"]["action"].as_str().expect("ui.action"))
        .form(&[
            ("identifier", email.as_str()),
            ("password", password),
            ("method", "password"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit the invitee's password");
    let landed = res.url().to_string();
    let page = res.text().await.expect("page after sign-in");
    delete_invites_for_email(&email);
    let _ = delete_test_identity(&invitee_id).await;
    other.cleanup().await;
    assert!(landed.ends_with(&accept_path), "landed on {landed}");
    assert!(page.contains("action=\"/invite/accept\""), "{page}");
}

// ---------------------------------------------------------------------------
// Consent accept with remember_account sets forseti_known_accounts cookie.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn consent_remember_appends_known_account() {
    assert!(
        portal_reachable().await,
        "portal not reachable at {PORTAL} — bring up the playground first"
    );

    let user = register_test_user("acct-consent-remember").await;
    let (client_id, _secret, redirect_uri) = oauth_create_test_client(&["openid", "profile"]).await;

    let auth_url = oauth_auth_url(&client_id, &redirect_uri, "openid profile", "");
    let (consent_challenge, csrf, _body) = drive_to_consent(&user.client, &auth_url).await;

    // POST consent via the manual client (shared cookie jar, redirects off) so
    // we can inspect Set-Cookie on the response before following the chain.
    let fields: &[(&str, &str)] = &[
        ("_csrf", &csrf),
        ("consent_challenge", &consent_challenge),
        ("decision", "accept"),
        ("grant_scope", "openid"),
        ("grant_scope", "profile"),
        ("remember_account", "true"),
    ];
    let encoded: String = fields
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let res = user
        .manual_client
        .post(format!("{PORTAL}/oauth/consent"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(encoded)
        .send()
        .await
        .expect("POST /oauth/consent (remember_account)");

    // The handler answers with the handoff document (not a 303, so the
    // browser's `form-action` check stops here); the cookie must be on it.
    assert_eq!(
        res.status(),
        reqwest::StatusCode::OK,
        "consent submit should answer with the handoff document; got {}",
        res.status()
    );

    let sets_known_accounts = res
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .any(|v| {
            v.to_str()
                .map(|s| s.contains("forseti_known_accounts"))
                .unwrap_or(false)
        });
    assert!(
        sets_known_accounts,
        "consent accept with remember_account=true should set forseti_known_accounts cookie"
    );

    oauth_delete_client(&client_id).await;
    user.cleanup().await;
}
