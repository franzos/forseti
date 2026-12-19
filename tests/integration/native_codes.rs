//! Sign-in by emailed code and flow hooks against a native Forseti started with
//! `config.ci.native-oauth-codes.toml` (`make test-integration-native-codes`). Every test skips
//! on a server whose login page offers no code.

use std::time::Duration;

use reqwest::Client;

use crate::common::{
    PORTAL, authorize_chase_callback, browser_client, client_cookie, decode_jwt_claims,
    exchange_code_for_tokens, extract_code_from_email, extract_query_param, forseti_db_path,
    hook_call, hook_calls, mailcrab_ids, mark_client_verified, oauth_auth_url,
    oauth_create_test_client, oauth_delete_client, oauth_set_client_skip_consent, paired_clients,
    unique_email, wait_for_code_mail,
};
use crate::native::{
    HtmlForm, html_forms, password_login_aal1, register_test_user_with_client, session_auth,
};
use crate::native_seed;

const PASSWORD: &str = "Code-Mfa-Test-Password-41!";

/// Without sign-in by code on the server, note `SKIPPED-NATIVE-CODES: <test>: <reason>` and
/// return from the test.
macro_rules! skip_without_code_sign_in {
    ($client:expr) => {
        if !offers_code_sign_in($client).await {
            fn here() {}
            let name = crate::common::test_name(std::any::type_name_of_val(&here));
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED-NATIVE-CODES: {name}: the server does not offer sign-in by code; start it with config.ci.native-oauth-codes.toml"
            );
            return;
        }
    };
}

/// The login form of the page `res` landed on.
async fn login_form(res: reqwest::Response) -> (HtmlForm, String) {
    let at = res.url().clone();
    let html = res.text().await.expect("page body");
    let form = html_forms(&html, &at)
        .into_iter()
        .find(|f| f.action.contains("/self-service/login"))
        .unwrap_or_else(|| {
            panic!(
                "no login form on {at}: {}",
                html.chars().take(1500).collect::<String>()
            )
        });
    (form, html)
}

async fn fresh_login_form(client: &Client) -> HtmlForm {
    let res = client
        .get(format!("{PORTAL}/self-service/login/browser"))
        .send()
        .await
        .expect("GET login init");
    login_form(res).await.0
}

async fn offers_code_sign_in(client: &Client) -> bool {
    fresh_login_form(client)
        .await
        .inputs
        .iter()
        .any(|(name, value, kind)| name == "method" && value == "code" && kind == "submit")
}

/// POST the form's own values, buttons left out, with `fields` over them; redirects followed.
async fn post(client: &Client, form: &HtmlForm, fields: &[(&str, &str)]) -> reqwest::Response {
    let mut body: Vec<(String, String)> = form
        .inputs
        .iter()
        .filter(|(_, _, kind)| kind != "submit" && kind != "button")
        .filter(|(name, _, _)| !fields.iter().any(|(f, _)| f == name))
        .map(|(n, v, _)| (n.clone(), v.clone()))
        .collect();
    body.extend(fields.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let res = client
        .post(&form.action)
        .form(&body)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST {}: {e}", form.action));
    assert!(
        res.status().is_success(),
        "POST {}: {}",
        form.action,
        res.status()
    );
    res
}

fn has_input(form: &HtmlForm, name: &str) -> bool {
    form.inputs.iter().any(|(n, _, _)| n == name)
}

/// Ask for a sign-in code for `email` on a fresh login flow; the code-entry form.
async fn request_code(client: &Client, email: &str) -> HtmlForm {
    let form = fresh_login_form(client).await;
    let res = post(client, &form, &[("identifier", email), ("method", "code")]).await;
    let (entry, html) = login_form(res).await;
    assert!(
        has_input(&entry, "code") && has_input(&entry, "resend"),
        "no code entry after the request for {email}: {}",
        html.chars().take(1500).collect::<String>()
    );
    entry
}

#[tokio::test]
async fn a_mailed_code_signs_in_at_aal1_with_method_code() {
    let client = browser_client();
    skip_without_code_sign_in!(&client);
    hook_calls();
    let email = unique_email("code-login");
    let conn = native_seed::open(&forseti_db_path());
    let identity = native_seed::create_identity(&conn, &email, Some("Code"), Some("User"), true);
    let seen = mailcrab_ids(&email).await;

    let entry = request_code(&client, &email).await;
    let mail = wait_for_code_mail(&email, &seen, Duration::from_secs(20))
        .await
        .expect("a sign-in code mail");
    assert!(!mail.body.contains("http"), "the mail carries no link");
    let code = extract_code_from_email(&mail.body).expect("a code in the text part");
    post(&client, &entry, &[("code", &code), ("method", "code")]).await;

    let token = client_cookie(&client, "forseti_session")
        .await
        .expect("a session cookie");
    let session = native_seed::session_by_token(&conn, &token).expect("a session row");
    assert!(session.live);
    assert_eq!(session.identity_id, identity);
    assert_eq!(session.aal, "aal1");
    let (methods, _) = session_auth(&client).await.expect("the session's methods");
    let methods: Vec<(&str, &str)> = methods
        .as_array()
        .expect("a method list")
        .iter()
        .map(|m| (m["method"].as_str().unwrap(), m["aal"].as_str().unwrap()))
        .collect();
    assert_eq!(methods, [("code", "aal1")]);
}

#[tokio::test]
async fn an_unknown_address_gets_the_same_page_and_no_mail() {
    let client = browser_client();
    skip_without_code_sign_in!(&client);
    let email = unique_email("code-login-ghost");
    let seen = mailcrab_ids(&email).await;
    request_code(&client, &email).await;
    let mail = wait_for_code_mail(&email, &seen, Duration::from_secs(5)).await;
    assert!(mail.is_none(), "no mail to an unknown address: {mail:?}");
}

#[tokio::test]
async fn a_password_sign_in_steps_up_by_a_mailed_code_and_the_id_token_says_mfa() {
    let (client, manual, _jar) = paired_clients();
    skip_without_code_sign_in!(&client);
    hook_calls();
    let email = unique_email("code-mfa");
    let conn = native_seed::open(&forseti_db_path());
    let identity = native_seed::create_identity(&conn, &email, Some("Code"), Some("Mfa"), true);
    native_seed::set_password(&conn, &identity, PASSWORD);
    password_login_aal1(&client, &email, PASSWORD).await;

    let res = client
        .get(format!("{PORTAL}/self-service/login/browser?aal=aal2"))
        .send()
        .await
        .expect("GET step-up init");
    let (step_up, html) = login_form(res).await;
    assert!(
        step_up
            .inputs
            .iter()
            .any(|(name, value, kind)| name == "address" && value == &email && kind == "submit"),
        "no code offer on the step-up: {}",
        html.chars().take(1500).collect::<String>()
    );
    assert!(!has_input(&step_up, "lookup_secret"));
    let seen = mailcrab_ids(&email).await;
    let res = post(&client, &step_up, &[("address", &email)]).await;
    let (entry, _) = login_form(res).await;
    assert!(has_input(&entry, "code") && has_input(&entry, "resend"));
    let mail = wait_for_code_mail(&email, &seen, Duration::from_secs(20))
        .await
        .expect("a step-up code mail");
    let code = extract_code_from_email(&mail.body).expect("a code in the text part");
    post(&client, &entry, &[("code", &code), ("method", "code")]).await;

    let (methods, _) = session_auth(&client).await.expect("the session's methods");
    let methods: Vec<(&str, &str)> = methods
        .as_array()
        .expect("a method list")
        .iter()
        .map(|m| (m["method"].as_str().unwrap(), m["aal"].as_str().unwrap()))
        .collect();
    assert_eq!(methods, [("password", "aal1"), ("code", "aal2")]);

    let (client_id, secret, redirect) = oauth_create_test_client(&["openid"]).await;
    mark_client_verified(&client_id);
    oauth_set_client_skip_consent(&client_id, true).await;
    let callback = authorize_chase_callback(
        &manual,
        &oauth_auth_url(&client_id, &redirect, "openid", "&nonce=code-mfa-nonce"),
    )
    .await
    .expect("the authorize chain reaches the client");
    let auth_code = extract_query_param(&callback, "code").expect("an authorization code");
    let tokens = exchange_code_for_tokens(&client_id, &secret, &redirect, &auth_code).await;
    let claims = decode_jwt_claims(tokens["id_token"].as_str().expect("an id_token"));
    assert_eq!(claims["sub"], identity.as_str());
    assert_eq!(claims["amr"], serde_json::json!(["pwd", "otp", "mfa"]));
    oauth_delete_client(&client_id).await;
}

#[tokio::test]
async fn a_sign_up_queues_the_async_hook_and_a_code_sign_in_calls_the_blocking_one() {
    let client = browser_client();
    skip_without_code_sign_in!(&client);
    hook_calls();

    let (identity, email, _) = register_test_user_with_client(&client, "code-hooks").await;
    let registered = hook_call(
        "/hooks/async",
        |c| c.body["identity"]["id"] == identity.as_str(),
        Duration::from_secs(40),
    )
    .await
    .expect("the worker delivers the registration hook");
    assert_eq!(registered.method, "POST");
    assert_eq!(registered.headers["content-type"], "application/json");
    assert!(registered.headers.contains_key("ory-webhook-trigger-id"));
    assert_eq!(
        registered.body["identity"]["traits"]["email"],
        email.as_str()
    );
    assert_eq!(registered.body["flow"]["type"], "browser");
    assert!(registered.body.get("session").is_none());
    assert!(registered.body["identity"].get("metadata_admin").is_none());

    let client = browser_client();
    let email = unique_email("code-hooks-login");
    let conn = native_seed::open(&forseti_db_path());
    let identity = native_seed::create_identity(&conn, &email, Some("Code"), Some("Hook"), true);
    let seen = mailcrab_ids(&email).await;
    let entry = request_code(&client, &email).await;
    let mail = wait_for_code_mail(&email, &seen, Duration::from_secs(20))
        .await
        .expect("a sign-in code mail");
    let code = extract_code_from_email(&mail.body).expect("a code in the text part");
    post(&client, &entry, &[("code", &code), ("method", "code")]).await;
    let token = client_cookie(&client, "forseti_session")
        .await
        .expect("a session cookie");
    let session = native_seed::session_by_token(&conn, &token).expect("a session row");

    let called = hook_call(
        "/hooks/blocking",
        |c| c.body["identity_id"] == identity.as_str(),
        Duration::ZERO,
    )
    .await
    .expect("the blocking hook ran before the sign-in answered");
    assert_eq!(called.method, "POST");
    assert_eq!(called.headers["x-hook-key"], "ci-hook-key");
    assert_eq!(called.headers["x-forseti-test"], "blocking");
    assert_eq!(called.headers["content-type"], "application/json");
    assert_eq!(called.body["session_id"], session.id.as_str());
    assert!(
        called.body["flow_id"]
            .as_str()
            .is_some_and(|f| !f.is_empty())
    );
    assert!(
        hook_calls()
            .iter()
            .all(|c| c.path != "/hooks/async" || c.body["identity"]["id"] != identity.as_str()),
        "a sign-in fires no registration hook"
    );
}
