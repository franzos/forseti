//! SAML sign-ins with flow hooks against a native Forseti started with
//! `config.ci.native-saml-hooks.toml` (`make test-integration-native-saml-hooks`) on `make
//! stack-up-native-saml`, with a `saml` license. Every test skips when the config named by
//! `FORSETI_CONFIG_PATH` has no `saml` hooks.

use base64::Engine as _;
use reqwest::{Client, Url};
use rusqlite::params;
use serde_json::Value;

use crate::common::{
    HookCall, PORTAL, forseti_db_path, hook_calls, paired_clients, seed_allowed_domain,
    unique_email,
};

const JACKSON: &str = "http://127.0.0.1:5225";
const JACKSON_API_KEY: &str = "dev-jackson-api-key";
const MOCK_SAML_METADATA: &str = "http://127.0.0.1:4480/api/saml/metadata";
const REGISTRATION_HOOK: &str = "/hooks/saml-registration";
const LOGIN_HOOK: &str = "/hooks/saml-login";

/// Whether the config the server runs with has a `saml` hook for both registration and login.
fn config_has_saml_hooks() -> bool {
    let path = std::env::var("FORSETI_CONFIG_PATH").unwrap_or_else(|_| "config.toml".into());
    let Some(doc) = std::fs::read_to_string(&path)
        .ok()
        .and_then(|t| t.parse::<toml_edit::DocumentMut>().ok())
    else {
        return false;
    };
    let Some(hooks) = doc
        .get("identity")
        .and_then(|i| i.get("hooks"))
        .and_then(|h| h.as_array_of_tables())
    else {
        return false;
    };
    let saml_hook = |flow: &str| {
        hooks.iter().any(|h| {
            h.get("flow").and_then(|f| f.as_str()) == Some(flow)
                && h.get("methods")
                    .and_then(|m| m.as_array())
                    .is_some_and(|m| m.iter().any(|v| v.as_str() == Some("saml")))
        })
    };
    saml_hook("registration") && saml_hook("login")
}

/// Without `saml` hooks in the server's config, note `SKIPPED-NATIVE-SAML-HOOKS: <test>: <reason>`
/// and return from the test.
macro_rules! skip_without_saml_hooks {
    () => {
        if !config_has_saml_hooks() {
            fn here() {}
            let name = crate::common::test_name(std::any::type_name_of_val(&here));
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED-NATIVE-SAML-HOOKS: {name}: FORSETI_CONFIG_PATH has no saml hooks; start the server with config.ci.native-saml-hooks.toml"
            );
            return;
        }
    };
}

fn db() -> rusqlite::Connection {
    rusqlite::Connection::open(forseti_db_path()).expect("open forseti.db")
}

/// The Default org's connection to mock-saml, in Jackson and in Forseti, and `example.com`
/// proven for it, so a new address is created just in time.
async fn mock_saml_connection() {
    let licensed: i64 = db()
        .query_row("SELECT COUNT(*) FROM forseti_license", [], |r| r.get(0))
        .expect("count licenses");
    assert_eq!(
        licensed, 1,
        "SAML needs a license with the saml feature (see brain tests/licensing.md)"
    );
    let http = Client::new();
    let metadata = http
        .get(MOCK_SAML_METADATA)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .expect("mock-saml metadata; is make stack-up-native-saml up?")
        .text()
        .await
        .expect("metadata body");
    let auth = format!("Api-Key {JACKSON_API_KEY}");
    http.delete(format!(
        "{JACKSON}/api/v1/connections?tenant=default&product=forseti"
    ))
    .header("Authorization", &auth)
    .send()
    .await
    .expect("delete the earlier Jackson connection");
    let callback = format!("{PORTAL}/sso/callback");
    let created = http
        .post(format!("{JACKSON}/api/v1/connections"))
        .header("Authorization", &auth)
        .json(&serde_json::json!({
            "tenant": "default",
            "product": "forseti",
            "name": "Mock SAML",
            "defaultRedirectUrl": callback,
            "redirectUrl": [callback],
            "encodedRawMetadata": base64::engine::general_purpose::STANDARD.encode(metadata),
        }))
        .send()
        .await
        .expect("create the Jackson connection");
    assert!(
        created.status().is_success(),
        "Jackson connection: {}",
        created.status()
    );
    let now = chrono::Utc::now().to_rfc3339();
    db().execute(
        "INSERT OR REPLACE INTO saml_connections \
            (org_id, enabled, display_name, created_by, created_at, updated_at) \
         VALUES ('default', 1, 'Mock SAML', 'integration', ?1, ?1)",
        params![now],
    )
    .expect("enable the Default org's connection");
    seed_allowed_domain("default", "example.com", "integration");
}

/// `url` with its query parameter `name`.
fn param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

/// The value of the hidden input `name` in an HTML form.
fn hidden(html: &str, name: &str) -> String {
    let re = regex::Regex::new(&format!(r#"name="{name}"\s+value="([^"]*)""#)).expect("regex");
    let value = re
        .captures(html)
        .unwrap_or_else(|| panic!("no {name} input in {}", &html[..html.len().min(400)]))[1]
        .to_string();
    value
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Sign `email` in at mock-saml from a fresh browser: `/sso/default`, Jackson, mock-saml's login,
/// its SAMLResponse to Jackson's ACS, and the answer of Forseti's callback.
async fn saml_sign_in(email: &str) -> reqwest::Response {
    let (_auto, manual, _jar) = paired_clients();
    let mut url: Url = format!("{PORTAL}/sso/default").parse().expect("start URL");
    // `/sso/default`, Jackson's authorize and mock-saml's SSO redirect to the login page.
    for _ in 0..5 {
        if url.path().ends_with("/saml/login") {
            break;
        }
        let resp = manual
            .get(url.clone())
            .send()
            .await
            .expect("follow the hop");
        assert!(
            resp.status().is_redirection(),
            "{url} answered {}",
            resp.status()
        );
        let to = resp.headers()["location"].to_str().expect("location");
        url = url.join(to).expect("redirect target");
    }
    assert!(url.path().ends_with("/saml/login"), "reached {url}");
    let (local, domain) = email.split_once('@').expect("an address");
    let mut form = vec![
        ("username", local.to_string()),
        ("domain", domain.to_string()),
    ];
    for name in ["id", "audience", "acsUrl", "relayState", "providerName"] {
        if let Some(v) = param(&url, name) {
            form.push((name, v));
        }
    }
    let auth = url.join("/api/saml/auth").expect("auth URL");
    let post = manual
        .post(auth)
        .form(&form)
        .send()
        .await
        .expect("mock-saml sign-in");
    assert!(post.status().is_success(), "mock-saml: {}", post.status());
    let html = post.text().await.expect("the SAMLResponse form");
    let acs = param(&url, "acsUrl").expect("acsUrl");
    let mut acs_form = vec![("SAMLResponse", hidden(&html, "SAMLResponse"))];
    if html.contains(r#"name="RelayState""#) {
        acs_form.push(("RelayState", hidden(&html, "RelayState")));
    }
    let resp = manual
        .post(&acs)
        .form(&acs_form)
        .send()
        .await
        .expect("Jackson ACS");
    let callback = resp.headers()["location"]
        .to_str()
        .expect("ACS redirect")
        .to_string();
    assert!(
        callback.starts_with(&format!("{PORTAL}/sso/callback?")),
        "ACS sent the browser to {callback}"
    );
    manual
        .get(&callback)
        .send()
        .await
        .expect("Forseti callback")
}

fn identity_of(email: &str) -> String {
    db().query_row(
        "SELECT id FROM identities WHERE email = ?1",
        params![email],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("identity of {email}: {e}"))
}

fn session_cookie(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix("forseti_session="))
        .map(|c| c.split(';').next().unwrap_or_default().to_string())
        .filter(|c| !c.is_empty())
}

/// The calls for `email`, in the order they arrived.
fn calls_for(email: &str) -> Vec<HookCall> {
    hook_calls()
        .into_iter()
        .filter(|c| c.body["identity"]["traits"]["email"] == email)
        .collect()
}

fn signed_in_to_the_dashboard(resp: &reqwest::Response) {
    assert!(
        resp.status().is_redirection(),
        "callback answered {}",
        resp.status()
    );
    assert_eq!(resp.headers()["location"], "/");
    assert!(session_cookie(resp).is_some(), "a session cookie");
}

#[tokio::test]
async fn a_saml_jit_sign_up_calls_the_registration_hook_then_the_login_hook() {
    skip_without_saml_hooks!();
    hook_calls();
    mock_saml_connection().await;
    let email = unique_email("samlhookjit");
    let resp = saml_sign_in(&email).await;
    signed_in_to_the_dashboard(&resp);
    let identity = identity_of(&email);
    let calls = calls_for(&email);
    let paths: Vec<&str> = calls.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(paths, [REGISTRATION_HOOK, LOGIN_HOOK]);
    let (registration, login): (&Value, &Value) = (&calls[0].body, &calls[1].body);
    assert_eq!(registration["identity"]["id"], identity.as_str());
    assert!(registration.get("session").is_none());
    assert_eq!(login["identity"]["id"], identity.as_str());
    assert_eq!(
        login["session"]["authentication_methods"][0]["method"],
        "saml"
    );
    assert_eq!(registration["flow"]["id"], login["flow"]["id"]);
    let url = login["request_url"].as_str().expect("request_url");
    assert!(url.starts_with(&format!("{PORTAL}/sso/callback?")), "{url}");
    assert!(!url.contains("code="), "{url}");
}

#[tokio::test]
async fn a_saml_sign_in_calls_only_the_login_hook() {
    skip_without_saml_hooks!();
    hook_calls();
    mock_saml_connection().await;
    let email = unique_email("samlhookback");
    signed_in_to_the_dashboard(&saml_sign_in(&email).await);
    let first = calls_for(&email).len();
    let resp = saml_sign_in(&email).await;
    signed_in_to_the_dashboard(&resp);
    let calls = calls_for(&email);
    let again: Vec<&str> = calls[first..].iter().map(|c| c.path.as_str()).collect();
    assert_eq!(again, [LOGIN_HOOK]);
    let login = &calls[first].body;
    assert_eq!(login["identity"]["id"], identity_of(&email).as_str());
    assert_eq!(
        login["session"]["authentication_methods"][0]["method"],
        "saml"
    );
    assert_ne!(
        login["flow"]["id"], calls[0].body["flow"]["id"],
        "each round trip is its own flow"
    );
}
