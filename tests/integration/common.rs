//! Shared test helpers: HTTP client setup, identity factories, Mailcrab
//! polling, OAuth helpers.
//!
//! Every helper here is intentionally synchronous-shaped from the test's POV —
//! they take a `&reqwest::Client` and `await` internally. The client is
//! configured with a cookie jar so end-to-end flow tests can chain redirects
//! and the resulting `ory_kratos_session` cookie sticks.

#![allow(dead_code)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode};
use rusqlite::params;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(feature = "identity-native")]
pub use crate::native::*;

#[cfg(feature = "oauth-ory")]
pub use crate::oauth_ory::*;

#[cfg(feature = "oauth-native")]
pub use crate::oauth_native::*;

/// Whether this test binary drives the native identity backend.
pub fn is_native() -> bool {
    cfg!(feature = "identity-native")
}

/// Whether this test binary drives the native OAuth backend.
pub fn is_native_oauth() -> bool {
    cfg!(feature = "oauth-native")
}

/// The running test's path, `module::test`, for skip notes.
pub fn test_name(here: &str) -> String {
    here.trim_start_matches("integration::")
        .replace("::{{closure}}", "")
        .trim_end_matches("::here")
        .to_string()
}

/// On the native backend, note `SKIPPED-NATIVE: <test>: <reason>` and return from the test. The
/// note goes straight to stderr so libtest's output capture does not swallow it.
macro_rules! skip_on_native {
    ($reason:expr) => {
        if $crate::common::is_native() {
            fn here() {}
            let name = $crate::common::test_name(std::any::type_name_of_val(&here));
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "SKIPPED-NATIVE: {name}: {}", $reason);
            return;
        }
    };
}

/// On the native OAuth backend, note `SKIPPED-NATIVE-OAUTH: <test>: <reason>` and return from
/// the test, as [`skip_on_native`] does.
macro_rules! skip_on_native_oauth {
    ($reason:expr) => {
        if $crate::common::is_native_oauth() {
            fn here() {}
            let name = $crate::common::test_name(std::any::type_name_of_val(&here));
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "SKIPPED-NATIVE-OAUTH: {name}: {}",
                $reason
            );
            return;
        }
    };
}

// --- Endpoints -------------------------------------------------------------

// Must match the host used in `config.toml` and Kratos's config — they all
// resolve to `localhost`. When the test client follows a 303 from
// localhost:4433 → localhost:3000 (or vice versa), reqwest's cookie jar
// scopes the CSRF cookie to `localhost`; if the constants were `127.0.0.1`
// the subsequent same-port request goes to a different host and the cookie
// is dropped, sending the portal into an infinite re-init loop.
pub const PORTAL: &str = "http://localhost:3000";
// Internal listener (M2M: audit webhook + posix resolver). Matches
// `[internal].bind` in config.ci.toml (default 0.0.0.0:8081); reached over
// loopback from the test host.
pub const INTERNAL: &str = "http://127.0.0.1:8081";
pub const KRATOS_PUBLIC: &str = "http://localhost:4433";
pub const KRATOS_ADMIN: &str = "http://localhost:4434";
/// Mailcrab base URL — the user-prompt-mandated replacement for the
/// older Mailslurper container. Different API shape (`/api/messages`
/// returns `[{ to: [{ email }], subject, ... }]`); use
/// [`read_mailcrab_inbox`] / [`wait_for_mailcrab`] for the helpers.
pub const MAILCRAB: &str = "http://localhost:4436";
/// The stack's mock-oauth2-server issuer (`infra/docker-compose.yml`), allowed
/// as an outbound target by `config.ci.toml`.
pub const MOCK_OIDC_ISSUER: &str = "http://host.containers.internal:8092/default";

// --- Client builders -------------------------------------------------------

/// A `reqwest` client with cookie store enabled and redirect following on.
/// Use this for the "drive the portal like a browser" tests.
pub fn browser_client() -> Client {
    Client::builder()
        .cookie_store(true)
        .redirect(Policy::limited(20))
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build browser client")
}

/// A `reqwest` client with cookies but redirects DISABLED. Use this when the
/// test needs to assert on the redirect chain itself (e.g. "303 → Kratos init
/// URL with `aal=aal2` preserved").
pub fn manual_redirect_client() -> Client {
    Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build manual-redirect client")
}

/// Build a paired (auto-redirect, manual-redirect) client tuple that shares
/// the same cookie jar. Useful when a test mostly wants browser-style
/// behaviour but needs one specific step where the redirect chain must be
/// inspected hop by hop (e.g. OAuth code grab from a 303 to an unreachable
/// callback URL).
pub fn paired_clients() -> (Client, Client, std::sync::Arc<reqwest::cookie::Jar>) {
    let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
    let auto = Client::builder()
        .cookie_provider(jar.clone())
        .redirect(Policy::limited(20))
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build auto-redirect client");
    let manual = Client::builder()
        .cookie_provider(jar.clone())
        .redirect(Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("build manual-redirect client");
    (auto, manual, jar)
}

/// The value of cookie `name` that `client` sends to `localhost`: the client calls a one-shot
/// listener on a loopback port, and cookies are not port-scoped.
pub async fn client_cookie(client: &Client, name: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind cookie probe");
    let port = listener.local_addr().expect("probe addr").port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let _ = sock
            .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await;
        Some(String::from_utf8_lossy(&buf).into_owned())
    });
    let _ = client
        .get(format!("http://localhost:{port}/"))
        .timeout(Duration::from_secs(5))
        .send()
        .await;
    let request = server.await.ok().flatten()?;
    request
        .lines()
        .filter_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
        })
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

// --- Email / identity factories -------------------------------------------

/// Generate a unique test email. `prefix` lets the caller embed a per-test
/// marker so they're easy to spot in Mailcrab / Kratos admin.
pub fn unique_email(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{nanos}@example.com")
}

/// Drive the portal's two-step registration flow using a caller-supplied
/// client (and its existing cookie jar). Returns the identity ID + email.
/// Used by regression tests that need to reuse a single cookie jar across
/// successive registrations to reproduce cross-principal cookie leaks.
#[cfg(feature = "identity-ory")]
pub async fn register_test_user_with_client(
    client: &Client,
    prefix: &str,
) -> (String, String, String) {
    let email = unique_email(prefix);
    let password = "Sup3rSecret-Test-Password!";

    let res = client
        .get(format!("{PORTAL}/registration"))
        .send()
        .await
        .expect("init registration");
    assert!(
        res.status().is_success(),
        "registration init: status {}",
        res.status()
    );
    let flow_id = extract_flow_id_from_url(res.url().as_str())
        .expect("flow id in /registration URL after init");

    let flow = fetch_flow(client, "registration", &flow_id).await;
    let csrf = flow_csrf_token(&flow).expect("csrf_token in flow");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("ui.action")
        .to_string();

    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("traits.email", email.as_str()),
            ("traits.name.first", "Test"),
            ("traits.name.last", "User"),
            ("method", "profile"),
            ("screen", "credential-selection"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit profile step");
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    let advanced =
        body["state"].as_str() == Some("choose_method") || flow_has_group(&body, "password");
    assert!(
        status.is_success() || status.is_redirection() || advanced,
        "profile step unexpected status {status} body {body}"
    );
    let flow = fetch_flow(client, "registration", &flow_id).await;
    let csrf = flow_csrf_token(&flow).expect("csrf_token in flow (step 2)");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("ui.action (step 2)")
        .to_string();

    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("password", password),
            ("method", "password"),
            ("traits.email", email.as_str()),
            ("traits.name.first", "Test"),
            ("traits.name.last", "User"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit password step");
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "password step status {status}: {body}");

    let identity_id = match body["identity"]["id"]
        .as_str()
        .or_else(|| body["session"]["identity"]["id"].as_str())
        .map(str::to_string)
    {
        Some(id) => id,
        None => identity_id_by_email(&email)
            .await
            .unwrap_or_else(|| panic!("identity id after registration (not in response body and Kratos admin lookup failed for {email})")),
    };

    (identity_id, email, password.to_string())
}

/// Drive the portal's two-step registration flow end-to-end, returning the
/// authenticated `Client` (its cookie jar carries `ory_kratos_session`) and
/// the identity ID + the email used.
///
/// Kratos's identity schema in this playground requires `traits.email`,
/// `traits.name.first`, `traits.name.last`. Step 1 submits profile fields with
/// `screen=credential-selection`; step 2 submits a password.
///
/// The user is signed in immediately after step 2 (session hook in
/// `kratos.yml`'s `selfservice.flows.registration.after.password.hooks`).
pub async fn register_test_user(prefix: &str) -> RegisteredUser {
    register_test_user_with_email(&unique_email(prefix)).await
}

/// [`register_test_user`] with the address left unverified, as registration
/// leaves it: for tests of what an unproven address may not do. `/oauth/login`
/// sends such a session to `/verification` when the client asks for `email`.
pub async fn register_test_user_unverified(prefix: &str) -> RegisteredUser {
    register_inner(&unique_email(prefix), true, false).await
}

/// [`register_test_user_with_email`] with the address left unverified.
pub async fn register_test_user_with_email_unverified(email: &str) -> RegisteredUser {
    register_inner(email, true, false).await
}

/// [`register_test_user`] without skipping the new-account username step.
pub async fn register_test_user_with_username_step(prefix: &str) -> RegisteredUser {
    register_inner(&unique_email(prefix), false, true).await
}

/// [`register_test_user`] at a caller-chosen address, for tests that need a
/// specific email (e.g. one the running Forseti has in `[admin].allowed_emails`).
/// The address must not already be a Kratos identifier.
pub async fn register_test_user_with_email(email: &str) -> RegisteredUser {
    register_inner(email, true, true).await
}

/// `verified` marks the address verified afterwards, as a user who followed
/// the verification mail would be.
#[cfg(feature = "identity-ory")]
async fn register_inner(email: &str, skip_username: bool, verified: bool) -> RegisteredUser {
    let (client, manual_client, jar) = paired_clients();
    let email = email.to_string();
    let password = "Sup3rSecret-Test-Password!";

    // 1. Init flow via the portal. Kratos sets its CSRF cookie + the flow
    //    cookie, the portal lands us on /registration?flow=<id>.
    let res = client
        .get(format!("{PORTAL}/registration"))
        .send()
        .await
        .expect("init registration");
    assert!(
        res.status().is_success(),
        "registration init: status {}",
        res.status()
    );
    let flow_id = extract_flow_id_from_url(res.url().as_str())
        .expect("flow id in /registration URL after init");

    // 2. Fetch the flow JSON for the action URL + csrf_token.
    let flow = fetch_flow(&client, "registration", &flow_id).await;
    let csrf = flow_csrf_token(&flow).expect("csrf_token in flow");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("ui.action")
        .to_string();

    // 3. Submit profile step. Kratos returns 400 (+ the advanced flow JSON
    //    in the body) when the flow needs more user input — that's the
    //    "now show the password step" signal, not a failure. We accept any
    //    response whose body parses as a flow with `state == choose_method`
    //    or that exposes the `password` group.
    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("traits.email", email.as_str()),
            ("traits.name.first", "Test"),
            ("traits.name.last", "User"),
            ("method", "profile"),
            ("screen", "credential-selection"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit profile step");
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    let advanced =
        body["state"].as_str() == Some("choose_method") || flow_has_group(&body, "password");
    assert!(
        status.is_success() || status.is_redirection() || advanced,
        "profile step unexpected status {status} body {body}"
    );
    // Refetch the flow — it has been advanced to the password step. We could
    // also parse the response body but refetching keeps the data shape
    // identical to the GET path.
    let flow = fetch_flow(&client, "registration", &flow_id).await;
    let csrf = flow_csrf_token(&flow).expect("csrf_token in flow (step 2)");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("ui.action (step 2)")
        .to_string();

    // 4. Submit password step. Kratos's two-step flow keeps the `traits.*`
    //    fields as hidden inputs in the password screen; they must be
    //    re-submitted or Kratos rejects with "Property email is missing".
    //    Kratos's session hook signs the user in on success.
    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("password", password),
            ("method", "password"),
            ("traits.email", email.as_str()),
            ("traits.name.first", "Test"),
            ("traits.name.last", "User"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit password step");
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "password step status {status}: {body}");

    let identity_id = match body["identity"]["id"]
        .as_str()
        .or_else(|| body["session"]["identity"]["id"].as_str())
        .map(str::to_string)
    {
        Some(id) => id,
        None => identity_id_by_email(&email)
            .await
            .unwrap_or_else(|| panic!("identity id after registration (not in response body and Kratos admin lookup failed for {email})")),
    };
    if skip_username {
        skip_username_step(&jar, &identity_id);
    }

    if verified {
        mark_identity_verified(&identity_id).await;
    }
    RegisteredUser {
        client,
        manual_client,
        identity_id,
        email,
        password: password.to_string(),
    }
}

/// Mark the new-account username step as skipped for `identity_id` in this
/// browser, as its "Skip for now" does, so OAuth tests asking for `profile`
/// reach consent instead of `/onboarding/username`.
pub fn skip_username_step(jar: &reqwest::cookie::Jar, identity_id: &str) {
    for origin in [PORTAL, "http://host.containers.internal:3000"] {
        let url: reqwest::Url = origin.parse().expect("portal origin");
        jar.add_cookie_str(
            &format!("forseti_username_skipped={identity_id}; Path=/oauth/login"),
            &url,
        );
    }
}

/// Look up an identity ID by email via the Kratos admin API. Used as a
/// fallback when the registration response shape doesn't carry the identity.
#[cfg(feature = "identity-ory")]
pub async fn identity_id_by_email(email: &str) -> Option<String> {
    let client = browser_client();
    let url = format!("{KRATOS_ADMIN}/admin/identities?credentials_identifier={email}");
    let res = client.get(&url).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    let body: Value = res.json().await.ok()?;
    let arr = body.as_array()?;
    // Kratos returns a list; the credentials_identifier filter should pin it
    // to one row, but be defensive and accept the first.
    arr.iter()
        .find_map(|v| v["id"].as_str().map(str::to_string))
}

/// Materialized state of a freshly-registered user. Owns the client whose
/// cookie jar carries `ory_kratos_session`, so subsequent calls on it are
/// authenticated.
pub struct RegisteredUser {
    /// Browser-style client: cookies + auto-follow redirects.
    pub client: Client,
    /// Sibling client sharing the same cookie jar with redirects disabled —
    /// for tests that need to inspect each hop (e.g. OAuth code capture).
    pub manual_client: Client,
    pub identity_id: String,
    pub email: String,
    pub password: String,
}

impl RegisteredUser {
    /// Best-effort cleanup. Called from test teardown — failures are logged
    /// (via stderr) but not propagated, since a flaky delete shouldn't fail
    /// an otherwise-green test.
    pub async fn cleanup(&self) {
        // Drop any POSIX rows first. Deleting the Kratos identity alone leaves
        // them orphaned until `posix-reconcile` runs, and they keep counting
        // against the free-tier seat cap — enough runs of this suite and every
        // provisioning test starts failing on a playground nobody changed.
        delete_posix_account(&self.identity_id);
        let _ = delete_test_identity(&self.identity_id).await;
    }
}

/// Delete an identity via the Kratos admin API. No-op when the ID is empty.
#[cfg(feature = "identity-ory")]
pub async fn delete_test_identity(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Ok(());
    }
    let client = browser_client();
    let res = client
        .delete(format!("{KRATOS_ADMIN}/admin/identities/{id}"))
        .send()
        .await
        .map_err(|e| format!("delete identity transport: {e}"))?;
    if !res.status().is_success() && res.status() != StatusCode::NOT_FOUND {
        return Err(format!(
            "delete identity {id}: status {} body {}",
            res.status(),
            res.text().await.unwrap_or_default()
        ));
    }
    Ok(())
}

/// Create an identity directly via the admin API, skipping the UI. Faster
/// than `register_test_user` for tests that don't need the portal to be
/// exercised end-to-end (e.g. logout / settings nav). Returns the new
/// identity ID.
#[cfg(feature = "identity-ory")]
pub async fn kratos_admin_create_identity(email: &str) -> String {
    let client = browser_client();
    let body = serde_json::json!({
        "schema_id": "default",
        "traits": {
            "email": email,
            "name": { "first": "Admin", "last": "Test" }
        },
        "verifiable_addresses": [],
    });
    let res = client
        .post(format!("{KRATOS_ADMIN}/admin/identities"))
        .json(&body)
        .send()
        .await
        .expect("create identity transport");
    assert!(
        res.status().is_success(),
        "create identity status {}: {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    let v: Value = res.json().await.expect("create identity body");
    v["id"].as_str().expect("identity id").to_string()
}

/// Like [`kratos_admin_create_password_identity`] but with the address
/// pre-verified, the way `seed-admin.sh` does it. Flows that refuse to act on
/// an unverified address (accepting an org invite, for one) need this.
#[cfg(feature = "identity-ory")]
pub async fn kratos_admin_create_verified_password_identity(email: &str, password: &str) -> String {
    let client = browser_client();
    let body = serde_json::json!({
        "schema_id": "default",
        "traits": {
            "email": email,
            "name": { "first": "Verified", "last": "User" }
        },
        "verifiable_addresses": [{
            "value": email, "verified": true, "via": "email", "status": "completed"
        }],
        "credentials": {
            "password": { "config": { "password": password } }
        },
    });
    let res = client
        .post(format!("{KRATOS_ADMIN}/admin/identities"))
        .json(&body)
        .send()
        .await
        .expect("create verified identity transport");
    assert!(
        res.status().is_success(),
        "create verified identity status {}: {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    let v: Value = res.json().await.expect("create verified identity body");
    v["id"].as_str().expect("identity id").to_string()
}

/// Backdate every second-factor `completed_at` on an identity's Kratos
/// sessions by `secs`, straight in Kratos's Postgres (the admin API exposes no
/// writer for it). Returns how many session rows were rewritten.
///
/// This is how the PAM `force_mfa` freshness window gets exercised without
/// waiting it out: the window reads the second factor's `completed_at` off
/// Kratos, so ageing that value is the whole test.
#[cfg(feature = "identity-ory")]
pub fn backdate_second_factor(identity_id: &str, secs: i64) -> u64 {
    let sql = format!(
        "UPDATE sessions SET authentication_methods = ( \
           SELECT jsonb_agg( \
             CASE WHEN m->>'method' IN ('totp','webauthn','lookup_secret') \
                  THEN jsonb_set(m, '{{completed_at}}', \
                       to_jsonb(to_char((m->>'completed_at')::timestamptz - interval '{secs} seconds', \
                                        'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'))) \
                  ELSE m END) \
           FROM jsonb_array_elements(authentication_methods) m) \
         WHERE identity_id = '{identity_id}'::uuid \
           AND authentication_methods @> '[{{\"method\":\"totp\"}}]'"
    );
    kratos_psql(&sql)
}

/// Run `sql` against Kratos's Postgres through `$COMPOSE exec postgres`, the
/// same path as [`plant_totp`]. Returns the row count reported by psql.
#[cfg(feature = "identity-ory")]
pub fn kratos_psql(sql: &str) -> u64 {
    let compose = compose_engine();
    let compose_file =
        std::env::var("COMPOSE_FILE").unwrap_or_else(|_| "infra/docker-compose.yml".to_string());
    let mut parts = compose.split_whitespace();
    let program = parts.next().expect("compose engine must name a program");
    let out = std::process::Command::new(program)
        .args(parts)
        .args(["-f", &compose_file])
        .args([
            "exec", "-T", "postgres", "psql", "-U", "kratos", "-d", "kratos", "-t", "-A", "-c", sql,
        ])
        .output()
        .expect("psql against the Kratos database");
    assert!(
        out.status.success(),
        "psql failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| {
            l.strip_prefix("UPDATE ")
                .and_then(|n| n.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// End the lifespan of login flow `id`, straight in the identity store.
pub fn expire_login_flow(id: &str) {
    #[cfg(feature = "identity-ory")]
    let expired = kratos_psql(&format!(
        "UPDATE selfservice_login_flows \
         SET expires_at = (now() AT TIME ZONE 'utc') - interval '1 hour' WHERE id = '{id}'::uuid"
    ));
    #[cfg(feature = "identity-native")]
    let expired = forseti_db_conn()
        .execute(
            "UPDATE identity_flows SET expires_at = '2020-01-01T00:00:00.000000+00:00' WHERE id = ?1",
            params![id],
        )
        .expect("expire the login flow");
    assert_eq!(expired, 1, "login flow {id} not found");
}

/// Mark every verifiable address on an existing identity verified, via the
/// Kratos admin PATCH API. Fixtures that register through the self-service
/// flow start unverified; the login flow's `require_verified_address` hook
/// refuses to re-authenticate them, so tests that sign the same identity in a
/// second time call this first.
#[cfg(feature = "identity-ory")]
pub async fn mark_identity_verified(identity_id: &str) {
    let client = browser_client();
    let res = client
        .get(format!("{KRATOS_ADMIN}/admin/identities/{identity_id}"))
        .send()
        .await
        .expect("fetch identity for verification patch");
    assert!(
        res.status().is_success(),
        "fetch identity {identity_id}: {}",
        res.status()
    );
    let identity: Value = res.json().await.expect("identity body");
    let count = identity["verifiable_addresses"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);
    if count == 0 {
        return;
    }
    let patch: Vec<Value> = (0..count)
        .flat_map(|i| {
            [
                serde_json::json!({
                    "op": "replace",
                    "path": format!("/verifiable_addresses/{i}/verified"),
                    "value": true,
                }),
                serde_json::json!({
                    "op": "replace",
                    "path": format!("/verifiable_addresses/{i}/status"),
                    "value": "completed",
                }),
            ]
        })
        .collect();
    let res = client
        .patch(format!("{KRATOS_ADMIN}/admin/identities/{identity_id}"))
        .json(&patch)
        .send()
        .await
        .expect("patch identity verification");
    assert!(
        res.status().is_success(),
        "patch identity {identity_id} verified: {} {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
}

/// Create an identity *with* a password credential directly via the admin
/// API (Kratos hashes the supplied plaintext). Unlike
/// [`kratos_admin_create_identity`], the returned identity can password-login
/// — used by the AAL2-enforcement test that needs a second-factor-less user
/// to prove enforcement doesn't bounce password-only sessions. Returns the
/// new identity ID.
#[cfg(feature = "identity-ory")]
pub async fn kratos_admin_create_password_identity(email: &str, password: &str) -> String {
    let client = browser_client();
    let body = serde_json::json!({
        "schema_id": "default",
        "traits": {
            "email": email,
            "name": { "first": "NoMfa", "last": "User" }
        },
        "credentials": {
            "password": { "config": { "password": password } }
        },
    });
    let res = client
        .post(format!("{KRATOS_ADMIN}/admin/identities"))
        .json(&body)
        .send()
        .await
        .expect("create password identity transport");
    assert!(
        res.status().is_success(),
        "create password identity status {}: {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    let v: Value = res.json().await.expect("create password identity body");
    v["id"].as_str().expect("identity id").to_string()
}

// --- Flow helpers ----------------------------------------------------------

/// Fetch a Kratos self-service flow's JSON shape. The client must carry the
/// flow's continuity cookie (Kratos refuses without it; see CSRF docs).
#[cfg(feature = "identity-ory")]
pub async fn fetch_flow(client: &Client, kind: &str, flow_id: &str) -> Value {
    let url = format!("{KRATOS_PUBLIC}/self-service/{kind}/flows?id={flow_id}");
    let res = client
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .expect("fetch flow transport");
    assert!(
        res.status().is_success(),
        "fetch flow ({kind}): status {} body {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    res.json().await.expect("flow json")
}

/// Does the flow's `ui.nodes` contain any node in the given `group`? Used
/// to detect that a registration flow has advanced past the profile step
/// (which adds the `password` group).
pub fn flow_has_group(flow: &Value, group: &str) -> bool {
    flow["ui"]["nodes"]
        .as_array()
        .map(|arr| arr.iter().any(|n| n["group"].as_str() == Some(group)))
        .unwrap_or(false)
}

/// Pull `csrf_token`'s value out of a flow's `ui.nodes`. Returns `None` if
/// the flow has no CSRF token (e.g. an already-completed flow Kratos returns
/// for inspection only).
pub fn flow_csrf_token(flow: &Value) -> Option<String> {
    let nodes = flow["ui"]["nodes"].as_array()?;
    for n in nodes {
        if n["attributes"]["name"].as_str() == Some("csrf_token") {
            return n["attributes"]["value"].as_str().map(str::to_string);
        }
    }
    None
}

/// Extract the `?flow=<id>` query value from a URL. Handles raw URL strings
/// — no `url` crate needed.
pub fn extract_flow_id_from_url(url: &str) -> Option<String> {
    extract_query_param(url, "flow")
}

/// Generic single-value query parameter extractor. Returns the decoded value
/// or `None` if the parameter isn't present.
pub fn extract_query_param(url: &str, name: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == name {
            return Some(urldecode(v));
        }
    }
    None
}

/// Minimal percent-decoder for `+ → ' '` and `%HH` octets. Enough for the
/// query strings these tests inspect; we explicitly avoid pulling in `url`
/// crate just to decode a single value.
pub fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = hex_digit(bytes[i + 1]);
                let lo = hex_digit(bytes[i + 2]);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// --- Mailcrab ---------------------------------------------------------------

/// One email captured by Mailcrab.
#[derive(Debug, Clone)]
pub struct MailItem {
    pub id: String,
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    pub body: String,
    pub date_sent: String,
}

/// Read the Mailcrab inbox via its `/api/messages` endpoint, filtering
/// down to messages addressed to `to_address`. Mailcrab's shape differs
/// from the older Mailslurper container: items are `{ id, to: [{ email
/// }], subject, time, ... }`. Returns newest-first by `time`.
///
/// Mailcrab returns only the metadata on `/api/messages` — the full
/// body comes from `/api/message/{id}`. We fetch the body lazily for
/// each item we keep so the test path stays single-purpose.
pub async fn read_mailcrab_inbox(to_address: &str) -> Vec<MailItem> {
    let client = browser_client();
    let res = client.get(format!("{MAILCRAB}/api/messages")).send().await;
    let res = match res {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let v: Value = match res.json().await {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let arr = v.as_array().cloned().unwrap_or_default();
    let needle = to_address.to_lowercase();
    let mut matches: Vec<(String, MailItem)> = Vec::new();
    for m in arr.into_iter() {
        let to: Vec<String> = m["to"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v["email"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if !to.iter().any(|a| a.to_lowercase().contains(&needle)) {
            continue;
        }
        let id = m["id"].as_str().unwrap_or_default().to_string();
        let from = m["from"]["email"].as_str().unwrap_or_default().to_string();
        let subject = m["subject"].as_str().unwrap_or_default().to_string();
        let date_sent = m["date"].as_str().unwrap_or_default().to_string();
        matches.push((
            id.clone(),
            MailItem {
                id,
                from,
                to,
                subject,
                body: String::new(), // filled below
                date_sent,
            },
        ));
    }
    // Fetch bodies in parallel-ish (small N; sequential is fine).
    let mut out = Vec::with_capacity(matches.len());
    for (id, mut item) in matches {
        let body_res = client
            .get(format!("{MAILCRAB}/api/message/{id}"))
            .send()
            .await;
        if let Ok(r) = body_res
            && let Ok(v) = r.json::<Value>().await
        {
            // Mailcrab returns the text/plain and text/html parts separately; codes are read from
            // the text part only.
            let body = v["text"].as_str().unwrap_or_default().to_string();
            item.body = body;
        }
        out.push(item);
    }
    out.sort_by(|a, b| b.date_sent.cmp(&a.date_sent));
    out
}

/// Poll Mailcrab for an email matching `to_address` and
/// `subject_contains`, returning the first match within `timeout`.
/// Returns `None` on timeout.
pub async fn wait_for_mailcrab(
    to_address: &str,
    subject_contains: &str,
    timeout: Duration,
) -> Option<MailItem> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let inbox = read_mailcrab_inbox(to_address).await;
        if let Some(m) = inbox
            .into_iter()
            .find(|m| m.subject.contains(subject_contains))
        {
            return Some(m);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Ids of the mail to `to_address` so far, for [`wait_for_code_mail`] to skip.
pub async fn mailcrab_ids(to_address: &str) -> Vec<String> {
    read_mailcrab_inbox(to_address)
        .await
        .into_iter()
        .map(|m| m.id)
        .collect()
}

/// Poll Mailcrab for the newest mail to `to_address` that is not in `seen` and has a code in its
/// text part, in any language. Returns `None` on timeout.
pub async fn wait_for_code_mail(
    to_address: &str,
    seen: &[String],
    timeout: Duration,
) -> Option<MailItem> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let inbox = read_mailcrab_inbox(to_address).await;
        if let Some(m) = inbox
            .into_iter()
            .find(|m| !seen.contains(&m.id) && extract_code_from_email(&m.body).is_some())
        {
            return Some(m);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Extract the first one-time code from an email body: six digits (Kratos) or
/// 8 Crockford base32 characters (native backend, claim-email).
pub fn extract_code_from_email(body: &str) -> Option<String> {
    let re = regex::Regex::new(r"\b(\d{6}|[0-9A-HJKMNP-TV-Z]{8})\b").ok()?;
    re.captures(body)?.get(1).map(|m| m.as_str().to_string())
}

// --- Status / sanity ------------------------------------------------------

// --- Admin happy-path test fixtures ---------------------------------------

/// Environment-gated admin fixture. The happy-path admin tests need an
/// authenticated, AAL2, allow-listed admin session — TOTP enrollment
/// isn't programmatically reliable through Kratos's flow API, so we rely
/// on the operator wiring up a real admin identity out-of-band and
/// exposing its credentials via these env vars.
///
/// Required:
///   * `FORSETI_ADMIN_TEST_EMAIL` — admin's session email (must be in the
///     portal's `[admin].allowed_emails` config)
///   * `FORSETI_ADMIN_TEST_PASSWORD` — admin's password
///   * Exactly one of:
///       * `FORSETI_ADMIN_TEST_TOTP_SECRET` — base32 TOTP secret. The
///         helper derives a fresh RFC 6238 code per call (SHA1 / 30s /
///         6 digits). Use this for the integration suite — Kratos
///         rejects code reuse, so a single `_CODE` only works for one
///         test in a multi-test run.
///       * `FORSETI_ADMIN_TEST_TOTP_CODE` — a single 6-digit code. Fine
///         for one-shot invocations; supported for backwards compat.
///
/// Returns `None` when *all three* env vars are unset/empty (legitimate
/// "skip the admin-gated tests" signal). When env vars are present but
/// any step fails, **panics** with the offending step + status — a
/// misconfigured admin credential is a loud test failure, not a silent
/// skip.
#[cfg(feature = "identity-ory")]
pub async fn try_admin_signed_in_client() -> Option<Client> {
    let creds = admin_test_credentials()?;
    let client = browser_client();
    password_login_aal1(&client, &creds.email, &creds.password).await;
    totp_step_up(&client, &creds.totp_code()).await;
    Some(client)
}

/// Signed-in admin as a pair of clients sharing one cookie jar: the browser
/// one follows redirects, the manual one doesn't. Needed whenever a redirect
/// is itself the thing under test - a `?reveal=` token, say, which the show
/// page consumes the moment the browser client follows it.
#[cfg(feature = "identity-ory")]
pub async fn try_admin_paired_clients() -> Option<(Client, Client)> {
    let creds = admin_test_credentials()?;
    let (browser, manual, _jar) = paired_clients();
    password_login_aal1(&browser, &creds.email, &creds.password).await;
    totp_step_up(&browser, &creds.totp_code()).await;
    Some((browser, manual))
}

/// AAL1-only sibling of [`try_admin_signed_in_client`]: signs the seeded
/// admin in with password alone and stops there. The returned client's jar
/// carries an `ory_kratos_session` at AAL1 — exactly the "user has a second
/// factor but only authenticated with the first" state the AAL2-enforcement
/// tests need to provoke a step-up bounce. Env-gated identically; returns
/// `None` when the admin fixtures aren't wired up.
pub async fn try_admin_aal1_client() -> Option<Client> {
    let creds = admin_test_credentials()?;
    let client = browser_client();
    password_login_aal1(&client, &creds.email, &creds.password).await;
    Some(client)
}

/// Resolved admin test credentials from `FORSETI_ADMIN_TEST_*`. `None` is
/// the legitimate "skip the admin-gated tests" signal (all vars unset, or a
/// partial config with no usable TOTP source).
pub struct AdminTestCredentials {
    pub email: String,
    pub password: String,
    totp_secret: Option<String>,
    totp_code: Option<String>,
}

impl AdminTestCredentials {
    /// A fresh RFC 6238 code from the base32 secret, or the verbatim
    /// single-shot code when only `_CODE` is configured.
    pub fn totp_code(&self) -> String {
        match self.totp_secret.as_deref() {
            Some(secret_b32) => compute_totp_now(secret_b32),
            None => self
                .totp_code
                .clone()
                .expect("at least one TOTP source guaranteed by admin_test_credentials"),
        }
    }
}

/// Parse the `FORSETI_ADMIN_TEST_*` env vars into [`AdminTestCredentials`].
/// Returns `None` when nothing is configured or the config is too partial to
/// drive an AAL2 sign-in (mirrors the old guard in
/// `try_admin_signed_in_client`).
pub fn admin_test_credentials() -> Option<AdminTestCredentials> {
    let email = std::env::var("FORSETI_ADMIN_TEST_EMAIL")
        .ok()
        .filter(|s| !s.is_empty());
    let password = std::env::var("FORSETI_ADMIN_TEST_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty());
    let totp_secret = std::env::var("FORSETI_ADMIN_TEST_TOTP_SECRET")
        .ok()
        .filter(|s| !s.is_empty());
    let totp_code = std::env::var("FORSETI_ADMIN_TEST_TOTP_CODE")
        .ok()
        .filter(|s| !s.is_empty());

    match (&email, &password, &totp_secret, &totp_code) {
        (Some(_), Some(_), Some(_), _) | (Some(_), Some(_), _, Some(_)) => {}
        _ => return None,
    }
    Some(AdminTestCredentials {
        email: email.expect("checked above"),
        password: password.expect("checked above"),
        totp_secret,
        totp_code,
    })
}

/// Drive a password-only (AAL1) Kratos login on `client`'s cookie jar.
/// After this returns the jar carries `ory_kratos_session` at AAL1. Used as
/// the first leg of every admin sign-in and by the AAL2-enforcement tests
/// that need an under-elevated session.
///
/// Kratos refuses to init an AAL2 step-up flow without a pre-existing AAL1
/// session (`Ory-Error-Id: session_aal1_required`), so AAL1 must come first.
#[cfg(feature = "identity-ory")]
pub async fn password_login_aal1(client: &Client, email: &str, password: &str) {
    let res = client
        .get(format!("{KRATOS_PUBLIC}/self-service/login/browser"))
        .header("Accept", "application/json")
        .send()
        .await
        .expect("init AAL1 login flow: transport");
    assert!(
        res.status().is_success(),
        "init AAL1 login flow: status {}",
        res.status()
    );
    let flow: Value = res.json().await.expect("init AAL1 login flow: parse json");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("AAL1 flow has ui.action")
        .to_string();
    let csrf = flow_csrf_token(&flow).expect("AAL1 flow has csrf_token");
    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("identifier", email),
            ("password", password),
            ("method", "password"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit AAL1 password: transport");
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    // Kratos returns 200 (when AAL2 required) or 422 with a browser redirect
    // hint; either way the AAL1 session cookie is set on the jar.
    assert!(
        status.is_success() || status == StatusCode::UNPROCESSABLE_ENTITY,
        "submit AAL1 password: status {status} body {body}"
    );
}

/// Step `client`'s AAL1 session up to AAL2 by submitting `totp_code` against
/// a fresh Kratos `aal=aal2` login flow. Precondition: the jar already
/// carries an AAL1 `ory_kratos_session` (see [`password_login_aal1`]) and the
/// identity has TOTP enrolled.
#[cfg(feature = "identity-ory")]
pub async fn totp_step_up(client: &Client, totp_code: &str) {
    let res = client
        .get(format!(
            "{KRATOS_PUBLIC}/self-service/login/browser?aal=aal2"
        ))
        .header("Accept", "application/json")
        .send()
        .await
        .expect("init AAL2 step-up flow: transport");
    assert!(
        res.status().is_success(),
        "init AAL2 step-up flow: status {} — check that the identity has TOTP enrolled",
        res.status()
    );
    let flow: Value = res
        .json()
        .await
        .expect("init AAL2 step-up flow: parse json");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("AAL2 flow has ui.action")
        .to_string();
    let csrf = flow_csrf_token(&flow).expect("AAL2 flow has csrf_token");
    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("totp_code", totp_code),
            ("method", "totp"),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit TOTP: transport");
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "submit TOTP: status {status} body {} \
         — TOTP rejected; secret may be wrong or clock-skewed",
        body.chars().take(400).collect::<String>()
    );
}

/// Base32 TOTP secret used by [`plant_totp`] when the caller doesn't care
/// which one it is. Same shape as the seeded admin's.
pub const TEST_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

/// The compose engine that actually works here: `$COMPOSE` is tried first but
/// still has to run, then the known engines in turn. `$COMPOSE` carries the
/// Makefile's *default* as readily as an operator's choice - CI overrides it
/// per-target, so a plain `make test-integration` hands down `podman-compose`
/// on a runner that only has `docker compose`. Trusting it unverified is what
/// broke the v0.2.9 CI run.
#[cfg(feature = "identity-ory")]
fn compose_engine() -> String {
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(explicit) = std::env::var("COMPOSE")
        && !explicit.trim().is_empty()
    {
        candidates.push(explicit.trim().to_string());
    }
    for known in ["docker compose", "podman-compose", "docker-compose"] {
        if !candidates.iter().any(|c| c == known) {
            candidates.push(known.to_string());
        }
    }
    for candidate in &candidates {
        let mut parts = candidate.split_whitespace();
        let Some(program) = parts.next() else {
            continue;
        };
        let works = std::process::Command::new(program)
            .args(parts)
            .arg("version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if works {
            return candidate.clone();
        }
    }
    panic!("no working compose engine found (tried: {candidates:?})");
}

/// Plant a TOTP credential with a known base32 secret straight into Kratos's
/// Postgres, the way `infra/seed-admin.sh` does. Kratos's import API can't
/// carry TOTP and self-service enrolment isn't reliable from a test, so this
/// is the only way to get a *second* AAL2-capable identity - one that isn't
/// on `[admin].allowed_emails` - for the admin-tier tests.
///
/// Goes through `$COMPOSE exec postgres`, so it works under podman-compose
/// and `docker compose` alike.
#[cfg(feature = "identity-ory")]
pub fn plant_totp(identity_id: &str, secret_b32: &str) {
    const SQL: &str = "\
WITH t AS (SELECT id FROM identity_credential_types WHERE name = 'totp'),
     n AS (SELECT nid FROM identities WHERE id = :'iid'),
     ins AS (
       INSERT INTO identity_credentials
         (id, config, identity_credential_type_id, identity_id, created_at, updated_at, nid, version)
       SELECT gen_random_uuid(),
              jsonb_build_object('totp_url',
                'otpauth://totp/forseti:' || :'iid' ||
                '?algorithm=SHA1&digits=6&issuer=forseti&period=30&secret=' || :'secret'),
              t.id, :'iid', now(), now(), n.nid, 0
       FROM t, n
       RETURNING id, identity_credential_type_id, nid
     )
INSERT INTO identity_credential_identifiers
  (id, identifier, identity_credential_id, created_at, updated_at, nid, identity_credential_type_id, identity_id)
SELECT gen_random_uuid(), :'iid', ins.id, now(), now(), ins.nid, ins.identity_credential_type_id, :'iid'
FROM ins;";

    let compose = compose_engine();
    let compose_file =
        std::env::var("COMPOSE_FILE").unwrap_or_else(|_| "infra/docker-compose.yml".to_string());
    let mut parts = compose.split_whitespace();
    let program = parts.next().expect("compose engine must name a program");
    let mut cmd = std::process::Command::new(program);
    cmd.args(parts)
        .args(["-f", &compose_file])
        .args([
            "exec", "-T", "postgres", "psql", "-U", "kratos", "-d", "kratos",
        ])
        .args(["-v", "ON_ERROR_STOP=1"])
        .arg("-v")
        .arg(format!("iid={identity_id}"))
        .arg("-v")
        .arg(format!("secret={secret_b32}"))
        // psql only interpolates `:'var'` for input it reads as a script, not
        // for `-c`, so the statement goes in on stdin.
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("plant_totp: spawn `{compose}`: {e}"));
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().expect("psql stdin");
        stdin
            .write_all(SQL.as_bytes())
            .unwrap_or_else(|e| panic!("plant_totp: write sql: {e}"));
    }
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("plant_totp: wait: {e}"));
    assert!(
        out.status.success(),
        "plant_totp: psql failed ({}): {}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Public form of [`compute_totp_now`] for tests driving an identity whose
/// secret didn't come from `FORSETI_ADMIN_TEST_TOTP_SECRET`.
pub fn totp_code_for(secret_b32: &str) -> String {
    compute_totp_now(secret_b32)
}

/// Derive the current RFC 6238 TOTP code (SHA1, 30 s period, 6 digits)
/// from a base32-encoded shared secret. Panics on bad base32 — caller
/// already filters out the empty/missing case.
fn compute_totp_now(secret_b32: &str) -> String {
    let secret_bytes = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret_b32)
        .or_else(|| base32::decode(base32::Alphabet::Rfc4648 { padding: true }, secret_b32))
        .unwrap_or_else(|| {
            panic!(
                "FORSETI_ADMIN_TEST_TOTP_SECRET is not valid base32 (length {})",
                secret_b32.len()
            )
        });
    #[cfg(feature = "identity-ory")]
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs();
    #[cfg(feature = "identity-native")]
    let seconds = crate::native::fresh_totp_step(secret_b32) * 30;
    totp_lite::totp_custom::<totp_lite::Sha1>(30, 6, &secret_bytes, seconds)
}

// --- Portal DB helpers -----------------------------------------------------
//
// The portal owns the verification / registry tables; the admin UI is the
// production knob for them, but the integration tests reach into the
// sqlite file directly so a fresh suite run doesn't depend on an admin
// session being wired up. Postgres mode is panic-on-use (sqlite is the
// playground default — TODO: postgres path).

/// Resolve the portal's sqlite database path. The portal binds the file
/// next to the binary (`./forseti.db`) by default; the operator can override
/// via `FORSETI_DATABASE_URL` if their playground points somewhere else.
///
/// Panics with a clear message when the URL points at postgres — the DB
/// helpers speak sqlite only for now.
pub fn forseti_db_path() -> PathBuf {
    let raw = std::env::var("FORSETI_DATABASE_URL")
        .unwrap_or_else(|_| "sqlite://./forseti.db".to_string());
    if raw.starts_with("postgres://") || raw.starts_with("postgresql://") {
        panic!(
            "the DB helpers only support the sqlite playground; got `{raw}`. \
             Point FORSETI_DATABASE_URL at the sqlite file or unset it."
        );
    }
    let path = raw
        .strip_prefix("sqlite://")
        .or_else(|| raw.strip_prefix("sqlite:"))
        .unwrap_or(raw.as_str());
    PathBuf::from(path)
}

/// Open a direct sqlite connection to the portal DB. Used by the DB
/// helpers below; tests don't open this themselves.
fn forseti_db_conn() -> rusqlite::Connection {
    let p = forseti_db_path();
    rusqlite::Connection::open(&p).unwrap_or_else(|e| panic!("open portal db at {p:?}: {e}"))
}

/// Seed a POSIX account + one SSH key for `identity_id` directly via the
/// portal DB. Mirrors what the resolver/provisioning path would write, so
/// the identity-delete cascade has something to purge. `uid`/`gid` must be
/// unique across the suite — callers derive them from a timestamp.
pub fn seed_posix_account(identity_id: &str, username: &str, uid: i64, gid: i64) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO posix_accounts (\
            identity_id, username, uid, gid, gecos, shell, home_dir, enabled, created_at, updated_at\
         ) VALUES (?1, ?2, ?3, ?4, '', '/bin/bash', ?5, 1, ?6, ?6)",
        params![
            identity_id,
            username,
            uid,
            gid,
            format!("/home/{username}"),
            now
        ],
    )
    .unwrap_or_else(|e| panic!("seed posix_accounts: {e}"));
    conn.execute(
        "INSERT INTO posix_groups (gid, name, kind, created_at) \
         VALUES (?1, ?2, 'user', ?3)",
        params![gid, username, now],
    )
    .unwrap_or_else(|e| panic!("seed posix_groups: {e}"));
    conn.execute(
        "INSERT INTO posix_group_members (gid, identity_id, added_at) VALUES (?1, ?2, ?3)",
        params![gid, identity_id, now],
    )
    .unwrap_or_else(|e| panic!("seed posix_group_members: {e}"));
    conn.execute(
        "INSERT INTO ssh_authorized_keys (id, identity_id, public_key, comment, created_at, expires_at) \
         VALUES (?1, ?2, 'ssh-ed25519 AAAATEST test@fixture', '', ?3, NULL)",
        params![uuid::Uuid::new_v4().to_string(), identity_id, now],
    )
    .unwrap_or_else(|e| panic!("seed ssh_authorized_keys: {e}"));
}

/// Seed a `host_enrollments` row for the resolver tests. `secret` is hashed
/// the same way the server compares it (SHA-256 hex). `org_id` is the host's
/// org; with no `host_allowed_groups` rows the host is whole-org scoped.
/// Returns nothing — the caller already knows `id`/`secret`.
pub fn seed_host_enrollment(id: &str, hostname: &str, secret: &str, org_id: &str) {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    let secret_hash = hex::encode(h.finalize());
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO host_enrollments (\
            id, hostname, secret_hash, org_id, force_mfa, created_by, created_at, last_seen_at\
         ) VALUES (?1, ?2, ?3, ?4, 0, 'test-fixture', ?5, NULL)",
        params![id, hostname, secret_hash, org_id, now],
    )
    .unwrap_or_else(|e| panic!("seed host_enrollments: {e}"));
}

/// Scope an already-seeded host to a set of teams by inserting directly into
/// `host_allowed_groups(host_id, team_id)` (the table the resolver reads).
/// Mirrors `posix::db::set_host_allowed_team_ids` for the team-scope tests.
pub fn set_host_allowed_team_ids(host_id: &str, team_ids: &[&str]) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM host_allowed_groups WHERE host_id = ?1",
        params![host_id],
    )
    .unwrap_or_else(|e| panic!("clear host_allowed_groups: {e}"));
    for tid in team_ids {
        conn.execute(
            "INSERT INTO host_allowed_groups (host_id, team_id) VALUES (?1, ?2)",
            params![host_id, tid],
        )
        .unwrap_or_else(|e| panic!("seed host_allowed_groups: {e}"));
    }
}

/// Delete a `host_enrollments` row (test cleanup).
pub fn delete_host_enrollment(id: &str) {
    let conn = forseti_db_conn();
    conn.execute("DELETE FROM host_enrollments WHERE id = ?1", params![id])
        .unwrap_or_else(|e| panic!("delete host_enrollments: {e}"));
}

/// Seed an `organization_members` row tying `identity_id` to `org_id` with the
/// given `role`. Team-scope and whole-org host resolution both require an org
/// membership in the host's org, so the team/org resolver tests seed this
/// directly (registration only auto-joins the seeded `default` org).
pub fn seed_org_membership(org_id: &str, identity_id: &str, role: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR IGNORE INTO organization_members (org_id, identity_id, role, added_at, added_by) \
         VALUES (?1, ?2, ?3, ?4, NULL)",
        params![org_id, identity_id, role, now],
    )
    .unwrap_or_else(|e| panic!("seed organization_members: {e}"));
}

/// Seed an `org_teams` row. `gid` is `None` to leave the team un-allocated
/// (the admin enroll handler allocates one via `find_or_create_team_gid`), or
/// `Some(gid)` to pin it for the resolver group/gid lookup tests.
pub fn seed_team(id: &str, org_id: &str, name: &str, slug: &str, gid: Option<i64>) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO org_teams (id, org_id, name, slug, gid, parent_id, created_at, created_by) \
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, NULL)",
        params![id, org_id, name, slug, gid, now],
    )
    .unwrap_or_else(|e| panic!("seed org_teams: {e}"));
}

/// Add an `org_team_members` row (source = 'manual') tying `identity_id` to a team.
pub fn add_team_member(team_id: &str, identity_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR IGNORE INTO org_team_members (team_id, identity_id, source, added_at) \
         VALUES (?1, ?2, 'manual', ?3)",
        params![team_id, identity_id, now],
    )
    .unwrap_or_else(|e| panic!("add org_team_members: {e}"));
}

/// Remove a single `org_team_members` row — mirrors `teams::remove_member`'s
/// net effect for the access-revocation test.
pub fn remove_team_member(team_id: &str, identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM org_team_members WHERE team_id = ?1 AND identity_id = ?2",
        params![team_id, identity_id],
    )
    .unwrap_or_else(|e| panic!("delete org_team_members: {e}"));
}

/// Run `body` with an active Orgs license, then put the playground back the
/// way it was. Teams and named orgs are license-gated everywhere, so a test
/// that drives them has nothing to exercise without one.
///
/// The license is process-wide state the rest of the suite reads, so the
/// restore has to survive a failing assertion - hence the `catch_unwind` and
/// the re-panic afterwards. Returns `false` (having run nothing) when the
/// admin fixture or the license blob isn't available, so the caller can skip.
pub async fn with_orgs_license<F, Fut>(body: F) -> bool
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let Some(admin) = try_admin_signed_in_client().await else {
        return false;
    };
    let Ok(blob) = std::fs::read_to_string("tests/fixtures/license/active.blob") else {
        return false;
    };
    let was_licensed = license_is_active();
    if !was_licensed {
        post_license(&admin, "activate", Some(blob.trim())).await;
        assert!(
            license_is_active(),
            "activating tests/fixtures/license/active.blob did not take; \
             re-mint it against the current pubkey (see brain tests/licensing.md)"
        );
    }

    let outcome = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(body())).await;

    if !was_licensed {
        post_license(&admin, "deactivate", None).await;
    }
    if let Err(p) = outcome {
        std::panic::resume_unwind(p);
    }
    true
}

fn license_is_active() -> bool {
    let conn = forseti_db_conn();
    conn.query_row("SELECT COUNT(*) FROM forseti_license", [], |r| {
        r.get::<_, i64>(0)
    })
    .unwrap_or(0)
        > 0
}

async fn post_license(admin: &Client, action: &str, blob: Option<&str>) {
    let body = admin
        .get(format!("{PORTAL}/admin/license"))
        .send()
        .await
        .expect("GET /admin/license")
        .text()
        .await
        .expect("license page body");
    let re = regex::Regex::new(r#"name="_csrf"\s+value="([^"]+)""#).expect("csrf regex");
    let csrf = re
        .captures(&body)
        .map(|c| c[1].to_string())
        .expect("_csrf on /admin/license");
    let mut form = vec![("_csrf", csrf.as_str())];
    if let Some(b) = blob {
        form.push(("blob", b));
    }
    let res = admin
        .post(format!("{PORTAL}/admin/license/{action}"))
        .form(&form)
        .send()
        .await
        .unwrap_or_else(|e| panic!("POST /admin/license/{action}: {e}"));
    assert!(
        res.status().is_success(),
        "POST /admin/license/{action}: status {}",
        res.status()
    );
}

/// A team's current name and its roster, for asserting a refused mutation
/// changed nothing. `None` name means the team row is gone.
pub fn read_team_state(team_id: &str) -> (Option<String>, Vec<String>) {
    let conn = forseti_db_conn();
    let name = conn
        .query_row(
            "SELECT name FROM org_teams WHERE id = ?1",
            params![team_id],
            |r| r.get::<_, String>(0),
        )
        .ok();
    let mut stmt = conn
        .prepare("SELECT identity_id FROM org_team_members WHERE team_id = ?1 ORDER BY identity_id")
        .unwrap_or_else(|e| panic!("prepare org_team_members select: {e}"));
    let members = stmt
        .query_map(params![team_id], |r| r.get::<_, String>(0))
        .unwrap_or_else(|e| panic!("query org_team_members: {e}"))
        .filter_map(Result::ok)
        .collect();
    (name, members)
}

/// Delete an `organization_members` row (test cleanup / member removal).
pub fn delete_org_membership(org_id: &str, identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM organization_members WHERE org_id = ?1 AND identity_id = ?2",
        params![org_id, identity_id],
    )
    .unwrap_or_else(|e| panic!("delete organization_members: {e}"));
}

/// Seed an `organizations` row with an explicit `member_visibility`
/// ("all"/"same_group"/"admins_only"). Registration only seeds the `default`
/// org, so the visibility tests create their own NON-default orgs here (the
/// `/users/{id}` predicate reads the row via `org_by_id`, and
/// `list_memberships` joins it for name + slug).
pub fn seed_organization(id: &str, slug: &str, name: &str, visibility: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO organizations (id, slug, name, created_at, member_visibility) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, slug, name, now, visibility],
    )
    .unwrap_or_else(|e| panic!("seed organizations: {e}"));
}

/// Open an org to external self-serve signup (`/join/confirm`).
pub fn open_org_signup(org_id: &str) {
    forseti_db_conn()
        .execute(
            "UPDATE organizations SET access_mode = 'external', public_login_enabled = 1 \
             WHERE id = ?1",
            params![org_id],
        )
        .unwrap_or_else(|e| panic!("open org signup: {e}"));
}

/// Set an org's primary colour and whether its branding is public.
pub fn set_org_public_branding(org_id: &str, primary: &str, public: bool) {
    forseti_db_conn()
        .execute(
            "UPDATE organizations SET brand_primary = ?2, public_login_enabled = ?3 WHERE id = ?1",
            params![org_id, primary, i32::from(public)],
        )
        .unwrap_or_else(|e| panic!("set org branding: {e}"));
}

/// Delete an org plus its membership rows (test cleanup for [`seed_organization`]).
pub fn delete_organization(id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM organization_members WHERE org_id = ?1",
        params![id],
    )
    .unwrap_or_else(|e| panic!("delete organization_members for org: {e}"));
    conn.execute("DELETE FROM organizations WHERE id = ?1", params![id])
        .unwrap_or_else(|e| panic!("delete organizations: {e}"));
}

/// Set `organizations.member_visibility` for `org_id` directly. Mirrors
/// `orgs::set_member_visibility`'s net effect for the directory-policy tests.
pub fn set_member_visibility(org_id: &str, v: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE organizations SET member_visibility = ?1 WHERE id = ?2",
        params![v, org_id],
    )
    .unwrap_or_else(|e| panic!("set member_visibility: {e}"));
}

/// Flip `organization_members.hidden_from_directory` (the per-member directory
/// opt-out) for `(org_id, identity_id)`. Mirrors `orgs::set_member_hidden`.
pub fn set_member_hidden(org_id: &str, identity_id: &str, hidden: bool) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE organization_members SET hidden_from_directory = ?1 \
         WHERE org_id = ?2 AND identity_id = ?3",
        params![i32::from(hidden), org_id, identity_id],
    )
    .unwrap_or_else(|e| panic!("set hidden_from_directory: {e}"));
}

/// Set an existing member's `role` (INSERT-OR-IGNORE seeds can't promote, so
/// the owner-override tests flip the role mid-test through this).
pub fn set_org_member_role(org_id: &str, identity_id: &str, role: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE organization_members SET role = ?1 WHERE org_id = ?2 AND identity_id = ?3",
        params![role, org_id, identity_id],
    )
    .unwrap_or_else(|e| panic!("set organization_members.role: {e}"));
}

/// Read `organization_members.role` for `(org_id, identity_id)`; `None` when
/// there is no membership row.
pub fn org_member_role(org_id: &str, identity_id: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT role FROM organization_members WHERE org_id = ?1 AND identity_id = ?2",
        params![org_id, identity_id],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Read `organization_members.hidden_from_directory` for `(org_id, identity_id)`.
/// `None` when no such membership row. Used to assert the opt-out toggle routes
/// actually flipped the flag.
pub fn member_hidden_flag(org_id: &str, identity_id: &str) -> Option<i64> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT hidden_from_directory FROM organization_members \
         WHERE org_id = ?1 AND identity_id = ?2",
        params![org_id, identity_id],
        |r| r.get(0),
    )
    .ok()
}

/// Delete whatever team holds `(org_id, slug)`, if any. For fixtures that
/// seed a fixed slug and must survive a previous run's missed teardown.
pub fn delete_team_by_slug(org_id: &str, slug: &str) {
    let conn = forseti_db_conn();
    let existing: Option<String> = conn
        .query_row(
            "SELECT id FROM org_teams WHERE org_id = ?1 AND slug = ?2",
            params![org_id, slug],
            |r| r.get(0),
        )
        .ok();
    if let Some(id) = existing {
        delete_team(&id);
    }
}

/// Delete a team plus its members and any host scopes referencing it (test
/// cleanup).
pub fn delete_team(team_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM host_allowed_groups WHERE team_id = ?1",
        params![team_id],
    )
    .unwrap_or_else(|e| panic!("delete host_allowed_groups for team: {e}"));
    conn.execute(
        "DELETE FROM org_team_members WHERE team_id = ?1",
        params![team_id],
    )
    .unwrap_or_else(|e| panic!("delete org_team_members for team: {e}"));
    conn.execute("DELETE FROM org_teams WHERE id = ?1", params![team_id])
        .unwrap_or_else(|e| panic!("delete org_teams: {e}"));
}

/// Add a `posix_group_members` row tying `identity_id` to `gid`.
pub fn add_posix_group_member(gid: i64, identity_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO posix_group_members (gid, identity_id, added_at) VALUES (?1, ?2, ?3)",
        params![gid, identity_id, now],
    )
    .unwrap_or_else(|e| panic!("add posix_group_member: {e}"));
}

/// Delete the `posix_group_members` row tying `identity_id` to `gid` — the
/// net effect of `posix::db::remove_identity_from_org_group`.
pub fn delete_org_group_member(gid: i64, identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM posix_group_members WHERE gid = ?1 AND identity_id = ?2",
        params![gid, identity_id],
    )
    .unwrap_or_else(|e| panic!("delete org posix_group_member: {e}"));
}

/// Delete a `posix_groups` row by gid (test cleanup).
pub fn delete_posix_group(gid: i64) {
    let conn = forseti_db_conn();
    conn.execute("DELETE FROM posix_groups WHERE gid = ?1", params![gid])
        .unwrap_or_else(|e| panic!("delete posix_groups: {e}"));
}

/// Delete all `posix_group_members` rows for a gid (test cleanup).
pub fn delete_posix_group_members(gid: i64) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM posix_group_members WHERE gid = ?1",
        params![gid],
    )
    .unwrap_or_else(|e| panic!("delete posix_group_members: {e}"));
}

/// Count the POSIX rows tied to `identity_id` across all four tables
/// (accounts + the user-kind primary group + memberships + ssh keys). Used
/// to assert the delete cascade purged everything. `gid` is the account's
/// primary gid — passed explicitly because posix_groups is keyed by gid and
/// the account row (the only identity_id link) is gone after a cascade delete.
pub fn count_posix_rows(identity_id: &str, gid: i64) -> i64 {
    let conn = forseti_db_conn();
    let accounts: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM posix_accounts WHERE identity_id = ?1",
            params![identity_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count posix_accounts: {e}"));
    let groups: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM posix_groups WHERE gid = ?1 AND kind = 'user'",
            params![gid],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count posix_groups: {e}"));
    let members: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM posix_group_members WHERE identity_id = ?1",
            params![identity_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count posix_group_members: {e}"));
    let keys: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM ssh_authorized_keys WHERE identity_id = ?1",
            params![identity_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count ssh_authorized_keys: {e}"));
    accounts + groups + members + keys
}

/// Total enabled `posix_accounts` rows. Mirrors `posix::db::count_accounts`
/// (enabled-only — a disabled account frees its seat) so the seat-cap test
/// can fill the free tier directly via the DB.
pub fn count_enabled_posix_accounts() -> i64 {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT COUNT(*) FROM posix_accounts WHERE enabled = 1",
        [],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("count enabled posix_accounts: {e}"))
}

/// Seed a `host_enrollments` row with `force_mfa = 1`. Mirrors
/// [`seed_host_enrollment`] but flips the MFA flag so the device-auth
/// `force_mfa` binding path can be exercised.
pub fn seed_host_enrollment_mfa(id: &str, hostname: &str, secret: &str, org_id: &str) {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    let secret_hash = hex::encode(h.finalize());
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO host_enrollments (\
            id, hostname, secret_hash, org_id, force_mfa, created_by, created_at, last_seen_at\
         ) VALUES (?1, ?2, ?3, ?4, 1, 'test-fixture', ?5, NULL)",
        params![id, hostname, secret_hash, org_id, now],
    )
    .unwrap_or_else(|e| panic!("seed host_enrollments (mfa): {e}"));
}

/// Read a `device_sessions.status` by `user_code`. `None` when no such row
/// (e.g. pruned on expiry). Used to assert the atomic single-use transitions.
pub fn device_session_status_by_user_code(user_code: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT status FROM device_sessions WHERE user_code = ?1",
        params![user_code],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Force a device session to `denied` without driving a browser. Lets a test
/// observe the denied wire shape directly instead of waiting out an expiry.
pub fn deny_device_session_by_user_code(user_code: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE device_sessions SET status = 'denied' WHERE user_code = ?1",
        params![user_code],
    )
    .unwrap_or_else(|e| panic!("deny device_session: {e}"));
}

/// Read a `device_sessions.device_code` (the PK) by `user_code`. The init
/// response never carries the device_code (it's the Hydra bearer secret); a
/// test driving the daemon's poll leg pulls it from the DB.
/// Hydra's `device_code` for a flow. This is the credential that must NEVER
/// reach the daemon — tests read it straight from the DB precisely so they can
/// assert it is not redeemable over the wire.
pub fn device_code_for_user_code(user_code: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT device_code FROM device_sessions WHERE user_code = ?1",
        params![user_code],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Flip `posix_accounts.enabled` for an identity (test fixture for the
/// disabled-account negative path).
pub fn set_posix_account_enabled(identity_id: &str, enabled: bool) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE posix_accounts SET enabled = ?1 WHERE identity_id = ?2",
        params![i32::from(enabled), identity_id],
    )
    .unwrap_or_else(|e| panic!("set posix_accounts.enabled: {e}"));
}

/// Seed an `offline_secrets` row for an identity (M3a offline-auth). The
/// `verifier` is opaque to these tests — they only assert presence/absence in
/// the projection, never re-verify it.
pub fn seed_offline_secret(identity_id: &str, verifier: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO offline_secrets \
            (identity_id, verifier, algo_version, created_at, updated_at) \
         VALUES (?1, ?2, 1, ?3, ?3)",
        params![identity_id, verifier, now],
    )
    .unwrap_or_else(|e| panic!("seed offline_secrets: {e}"));
}

/// Delete an `offline_secrets` row (test cleanup).
pub fn delete_offline_secret(identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM offline_secrets WHERE identity_id = ?1",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete offline_secrets: {e}"));
}

/// Record that `identity_id` has completed an online auth on `host_id` —
/// mirrors the `host_account_logins` row `posix::db::approve_device_session`
/// writes when a device-flow approval wins. `/posix/v1/offline_verifiers`
/// serves an account's verifier only to hosts that have such a row.
pub fn seed_host_account_login(host_id: &str, identity_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO host_account_logins (host_id, identity_id, last_login_at) \
         VALUES (?1, ?2, ?3)",
        params![host_id, identity_id, now],
    )
    .unwrap_or_else(|e| panic!("seed host_account_logins: {e}"));
}

/// Delete every `host_account_logins` row for a host (test cleanup).
pub fn delete_host_account_logins(host_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM host_account_logins WHERE host_id = ?1",
        params![host_id],
    )
    .unwrap_or_else(|e| panic!("delete host_account_logins: {e}"));
}

/// Count `audit_events` rows matching `action` whose metadata mentions `host_id`.
/// Used by the offline-audit ingest test to assert a batch landed as rows.
pub fn count_audit_events_for_host(action: &str, host_id: &str) -> i64 {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT COUNT(*) FROM audit_events WHERE action = ?1 AND metadata LIKE ?2",
        params![action, format!("%{host_id}%")],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("count audit_events: {e}"))
}

/// Ids of the SSH keys an identity holds.
pub fn ssh_key_ids(identity_id: &str) -> Vec<String> {
    let conn = forseti_db_conn();
    let mut stmt = conn
        .prepare("SELECT id FROM ssh_authorized_keys WHERE identity_id = ?1")
        .expect("prepare ssh key ids");
    stmt.query_map(params![identity_id], |r| r.get(0))
        .expect("query ssh key ids")
        .map(|r| r.expect("ssh key id"))
        .collect()
}

/// Count `audit_events` rows for `action` naming `target_id`.
pub fn count_audit_events_for_target(action: &str, target_id: &str) -> i64 {
    forseti_db_conn()
        .query_row(
            "SELECT COUNT(*) FROM audit_events WHERE action = ?1 AND target_id = ?2",
            params![action, target_id],
            |r| r.get(0),
        )
        .unwrap_or_else(|e| panic!("count audit_events: {e}"))
}

/// Delete every `device_sessions` row for a host (test cleanup).
pub fn delete_device_sessions_for_host(host_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM device_sessions WHERE host_id = ?1",
        params![host_id],
    )
    .unwrap_or_else(|e| panic!("delete device_sessions: {e}"));
}

/// Insert a bare `posix_accounts` row (no group / membership / key) for
/// `identity_id`. Used by the seat-cap test to consume seats cheaply
/// without registering a Kratos identity per seat. `uid`/`gid` must be
/// unique across the suite.
pub fn seed_bare_posix_account(identity_id: &str, username: &str, uid: i64, gid: i64) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO posix_accounts (\
            identity_id, username, uid, gid, gecos, shell, home_dir, enabled, created_at, updated_at\
         ) VALUES (?1, ?2, ?3, ?4, '', '/bin/sh', ?5, 1, ?6, ?6)",
        params![identity_id, username, uid, gid, format!("/home/{username}"), now],
    )
    .unwrap_or_else(|e| panic!("seed bare posix_accounts: {e}"));
}

/// Delete every POSIX row tied to `identity_id` plus its primary group
/// (test cleanup for the seat-cap fixtures).
pub fn delete_posix_account(identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM posix_groups WHERE gid IN \
         (SELECT gid FROM posix_accounts WHERE identity_id = ?1) AND kind = 'user'",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete posix_groups for account: {e}"));
    conn.execute(
        "DELETE FROM ssh_authorized_keys WHERE identity_id = ?1",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete ssh_authorized_keys for account: {e}"));
    conn.execute(
        "DELETE FROM posix_group_members WHERE identity_id = ?1",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete posix_group_members for account: {e}"));
    conn.execute(
        "DELETE FROM posix_accounts WHERE identity_id = ?1",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete posix_accounts: {e}"));
}

/// Read `oauth_client_metadata.source` for a client. `None` when there's no
/// row - the legacy "treat as admin-created" case.
pub fn client_metadata_source(client_id: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT source FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// UPSERT `oauth_client_metadata` so the row records `verification =
/// 'verified'`, `source = 'admin'`, `verified_by = 'test-fixture'`. Works
/// whether or not a row already exists.
pub fn mark_client_verified(client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    // Try UPDATE first; if no row matched, INSERT a fresh one.
    let updated = conn
        .execute(
            "UPDATE oauth_client_metadata SET \
                verification = 'verified', \
                verified_by = 'test-fixture', \
                verified_at = ?1, \
                source = 'admin', \
                verification_revoked_by = NULL, \
                verification_revoked_at = NULL \
             WHERE client_id = ?2",
            params![now, client_id],
        )
        .unwrap_or_else(|e| panic!("update oauth_client_metadata: {e}"));
    if updated == 0 {
        conn.execute(
            "INSERT INTO oauth_client_metadata (\
                client_id, verification, verified_by, verified_at, source, created_at\
             ) VALUES (?1, 'verified', 'test-fixture', ?2, 'admin', ?2)",
            params![client_id, now],
        )
        .unwrap_or_else(|e| panic!("insert oauth_client_metadata: {e}"));
    }
}

/// Flip an existing CIMD row to `verification = 'verified'` the way an
/// operator's Verify does, leaving `source = 'cimd'` in place.
pub fn mark_cimd_client_verified(client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let updated = forseti_db_conn()
        .execute(
            "UPDATE oauth_client_metadata SET \
                verification = 'verified', verified_by = 'test-fixture', verified_at = ?1, \
                verification_revoked_by = NULL, verification_revoked_at = NULL \
             WHERE client_id = ?2 AND source = 'cimd'",
            params![now, client_id],
        )
        .unwrap_or_else(|e| panic!("verify cimd oauth_client_metadata: {e}"));
    assert_eq!(updated, 1, "no cimd row for {client_id}");
}

/// Plant an `oauth_client_metadata` row with the given `source` and owning org,
/// unverified - the shape an org owner's create leaves behind.
pub fn set_client_metadata_owner(client_id: &str, source: &str, org_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    forseti_db_conn()
        .execute(
            "INSERT OR REPLACE INTO oauth_client_metadata \
                (client_id, verification, source, org_id, created_at) \
             VALUES (?1, 'unverified', ?2, ?3, ?4)",
            params![client_id, source, org_id, now],
        )
        .unwrap_or_else(|e| panic!("plant oauth_client_metadata: {e}"));
}

/// Bind the `org` and `groups` claims of a client planted as an operator's to `claim_org`.
pub fn set_client_claim_org(client_id: &str, claim_org: &str) {
    let updated = forseti_db_conn()
        .execute(
            "UPDATE oauth_client_metadata SET claim_org = ?1 WHERE client_id = ?2",
            params![claim_org, client_id],
        )
        .unwrap_or_else(|e| panic!("bind claim org: {e}"));
    assert_eq!(updated, 1, "the client has a metadata row");
}

/// UPSERT `oauth_client_metadata` as an ORG-created client: verified, but
/// `source = 'org'`, so the consent badge, auto-grant and handoff banner must
/// all treat it as vouched-by-the-org rather than reviewed-by-an-operator.
pub fn mark_client_org_verified(client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    let updated = conn
        .execute(
            "UPDATE oauth_client_metadata SET \
                verification = 'verified', source = 'org', \
                verified_by = 'test-fixture', verified_at = ?1, \
                verification_revoked_by = NULL, verification_revoked_at = NULL \
             WHERE client_id = ?2",
            params![now, client_id],
        )
        .unwrap_or_else(|e| panic!("update oauth_client_metadata (org): {e}"));
    if updated == 0 {
        conn.execute(
            "INSERT INTO oauth_client_metadata (\
                client_id, verification, verified_by, verified_at, source, created_at\
             ) VALUES (?1, 'verified', 'test-fixture', ?2, 'org', ?2)",
            params![client_id, now],
        )
        .unwrap_or_else(|e| panic!("insert oauth_client_metadata (org): {e}"));
    }
}

/// UPSERT `oauth_client_metadata` so the row records `verification =
/// 'unverified'`. Symmetric to [`mark_client_verified`].
pub fn mark_client_unverified(client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    let updated = conn
        .execute(
            "UPDATE oauth_client_metadata SET \
                verification = 'unverified', \
                verification_revoked_by = 'test-fixture', \
                verification_revoked_at = ?1 \
             WHERE client_id = ?2",
            params![now, client_id],
        )
        .unwrap_or_else(|e| panic!("update oauth_client_metadata: {e}"));
    if updated == 0 {
        conn.execute(
            "INSERT INTO oauth_client_metadata (\
                client_id, verification, source, verification_revoked_by, \
                verification_revoked_at, created_at\
             ) VALUES (?1, 'unverified', 'admin', 'test-fixture', ?2, ?2)",
            params![client_id, now],
        )
        .unwrap_or_else(|e| panic!("insert oauth_client_metadata: {e}"));
    }
}

/// Read a single column out of `oauth_client_metadata` for the given
/// `client_id`. Returns `None` when no row exists.
pub fn read_client_verification(client_id: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT verification FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
        |row| row.get::<_, String>(0),
    )
    .ok()
}

/// Read the `oauth_client_metadata` provenance columns
/// (`audience`, `resource_url`). Returns `None` when no row exists.
pub fn read_client_provenance(client_id: &str) -> Option<(Option<String>, Option<String>)> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT audience, resource_url FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
        |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
            ))
        },
    )
    .ok()
}

/// SHA-256 hex of `s`, for asserting what a token column actually holds.
pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// How many `organization_invites` rows carry exactly this token value.
pub fn count_invites_with_token(token: &str) -> i64 {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT COUNT(*) FROM organization_invites WHERE token = ?1",
        params![token],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("count organization_invites: {e}"))
}

/// Drop every invite row for an email (test cleanup).
pub fn delete_invites_for_email(email: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM organization_invites WHERE email = ?1",
        params![email],
    )
    .unwrap_or_else(|e| panic!("delete organization_invites: {e}"));
}

/// INSERT a bare `source = 'cimd'` metadata row, standing in for a client the
/// shim registered earlier. Used to fill the CIMD client ceiling without
/// driving hundreds of real authorize flows.
pub fn seed_cimd_metadata_row(client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR IGNORE INTO oauth_client_metadata \
         (client_id, verification, source, created_at, org_id) \
         VALUES (?1, 'unverified', 'cimd', ?2, 'default')",
        params![client_id, now],
    )
    .unwrap_or_else(|e| panic!("insert cimd oauth_client_metadata: {e}"));
}

/// Drop an `oauth_client_metadata` row (cleanup for the seeders above).
pub fn delete_client_metadata(client_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
    )
    .unwrap_or_else(|e| panic!("delete oauth_client_metadata: {e}"));
}

/// Read the full `oauth_client_metadata` row for the given `client_id` —
/// (`verification`, `source`, `dcr_iat_id`). Returns `None` when no row
/// exists.
pub fn read_client_metadata_row(client_id: &str) -> Option<(String, String, Option<String>)> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT verification, source, dcr_iat_id FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        },
    )
    .ok()
}

/// Read `oauth_client_metadata.cimd_doc_hash` for the given `client_id`.
/// `None` when no row exists or the hash was never stored.
pub fn read_client_cimd_doc_hash(client_id: &str) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT cimd_doc_hash FROM oauth_client_metadata WHERE client_id = ?1",
        params![client_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .ok()
    .flatten()
}

/// Seed a `resource_registry` row directly (enabled, column defaults),
/// mirroring `resource_registry::insert`. INSERT OR IGNORE so a leftover row
/// from an earlier run doesn't trip the UNIQUE constraint — callers that need
/// a known `enabled` state set it explicitly afterwards.
pub fn seed_registry_resource(resource: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR IGNORE INTO resource_registry (resource, display_name, org_id, created_by) \
         VALUES (?1, ?1, 'default', 'test-fixture')",
        params![resource],
    )
    .unwrap_or_else(|e| panic!("seed resource_registry: {e}"));
}

/// Flip `resource_registry.enabled` for `resource`. Mirrors
/// `resource_registry::set_enabled`.
pub fn set_registry_resource_enabled(resource: &str, enabled: bool) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE resource_registry SET enabled = ?1 WHERE resource = ?2",
        params![i32::from(enabled), resource],
    )
    .unwrap_or_else(|e| panic!("set resource_registry.enabled: {e}"));
}

/// Set `resource_registry.access_token_claims` (space-separated) for `resource`.
pub fn set_registry_resource_claims(resource: &str, claims: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE resource_registry SET access_token_claims = ?1 WHERE resource = ?2",
        params![claims, resource],
    )
    .unwrap_or_else(|e| panic!("set resource_registry.access_token_claims: {e}"));
}

/// Set the four `resource_registry.self_service_*` columns for `resource`;
/// an empty `claim` turns self-service off.
pub fn set_registry_resource_self_service(
    resource: &str,
    claim: &str,
    issuer: &str,
    client_id: &str,
    template: &str,
) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE resource_registry SET self_service_claim = ?1, self_service_issuer = ?2, \
         self_service_client_id = ?3, self_service_template = ?4 WHERE resource = ?5",
        params![claim, issuer, client_id, template, resource],
    )
    .unwrap_or_else(|e| panic!("set resource_registry.self_service_*: {e}"));
}

/// Move a `resource_registry` row into `org_id`.
pub fn set_registry_resource_org(resource: &str, org_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE resource_registry SET org_id = ?1 WHERE resource = ?2",
        params![org_id, resource],
    )
    .unwrap_or_else(|e| panic!("set resource_registry.org_id: {e}"));
}

/// `[claim, issuer, client_id, template]` of a `resource_registry` row.
pub fn read_registry_resource_self_service(resource: &str) -> Option<[String; 4]> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT self_service_claim, self_service_issuer, self_service_client_id, \
         self_service_template FROM resource_registry WHERE resource = ?1",
        params![resource],
        |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
    )
    .ok()
}

/// `(id, access_token_claims)` of a `resource_registry` row.
pub fn read_registry_resource_claims(resource: &str) -> Option<(i64, String)> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT id, access_token_claims FROM resource_registry WHERE resource = ?1",
        params![resource],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .ok()
}

/// An identity's `metadata_admin` as the Kratos admin API returns it.
#[cfg(feature = "identity-ory")]
pub async fn identity_metadata_admin(identity_id: &str) -> Value {
    let res = browser_client()
        .get(format!("{KRATOS_ADMIN}/admin/identities/{identity_id}"))
        .send()
        .await
        .expect("GET identity");
    assert!(res.status().is_success(), "GET identity: {}", res.status());
    let identity: Value = res.json().await.expect("identity body");
    identity["metadata_admin"].clone()
}

/// Replace an identity's `metadata_admin` through the Kratos admin API.
#[cfg(feature = "identity-ory")]
pub async fn kratos_set_metadata_admin(identity_id: &str, metadata: Value) {
    let res = browser_client()
        .patch(format!("{KRATOS_ADMIN}/admin/identities/{identity_id}"))
        .json(&serde_json::json!([
            {"op": "add", "path": "/metadata_admin", "value": metadata}
        ]))
        .send()
        .await
        .expect("PATCH metadata_admin: transport");
    assert!(
        res.status().is_success(),
        "PATCH metadata_admin: status {}",
        res.status()
    );
}

/// Sign in at the mock issuer as `sub` on `authorize_url` (the Location
/// Forseti redirected to) and return the mock's redirect back to Forseti's
/// callback, unfollowed.
pub async fn mock_oidc_login(authorize_url: &str, sub: &str) -> String {
    mock_oidc_login_with(authorize_url, sub, "").await
}

/// [`mock_oidc_login`] with `claims`, a JSON object the mock merges into the ID token.
pub async fn mock_oidc_login_with(authorize_url: &str, sub: &str, claims: &str) -> String {
    let client = manual_redirect_client();
    let res = client
        .get(authorize_url)
        .send()
        .await
        .expect("GET mock authorize");
    assert!(
        res.status().is_success(),
        "mock login page: {}",
        res.status()
    );
    let res = client
        .post(authorize_url)
        .form(&[("username", sub), ("claims", claims)])
        .send()
        .await
        .expect("POST mock login");
    assert!(
        res.status().is_redirection(),
        "mock login redirects back: {}",
        res.status()
    );
    res.headers()
        .get("location")
        .and_then(|h| h.to_str().ok())
        .expect("mock login Location")
        .to_string()
}

/// `(corroboration, scopes_supported)` of a `resource_registry` row.
pub fn read_registry_resource_scopes(resource: &str) -> Option<(String, String)> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT corroboration, scopes_supported FROM resource_registry WHERE resource = ?1",
        params![resource],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .ok()
}

/// Set `resource_registry.scopes_supported` (space-separated) for `resource`.
pub fn set_registry_resource_scopes(resource: &str, scopes: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "UPDATE resource_registry SET scopes_supported = ?1 WHERE resource = ?2",
        params![scopes, resource],
    )
    .unwrap_or_else(|e| panic!("set resource_registry.scopes_supported: {e}"));
}

/// Delete a `resource_registry` row (test cleanup).
pub fn delete_registry_resource(resource: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM resource_registry WHERE resource = ?1",
        params![resource],
    )
    .unwrap_or_else(|e| panic!("delete resource_registry: {e}"));
}

/// Read `(enabled, created_by)` of a `resource_registry` row; `None` when no
/// row exists for `resource`.
pub fn read_registry_resource(resource: &str) -> Option<(bool, String)> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT enabled, created_by FROM resource_registry WHERE resource = ?1",
        params![resource],
        |row| Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?)),
    )
    .ok()
}

// --- OAuth/OIDC flow helpers ----------------------------------------------
//
// Shared by the contract tests that need to drive a full authorization-code
// grant through the portal's `/oauth/consent` bridge (consent accept/deny,
// id_token claim shape, authorized-apps grants). Lifted out of `oauth.rs` so
// every OAuth-shaped test reuses the same hop-walking logic.

/// Bearer token configured in the playground's `[audit].kratos_webhook_token`
/// (and `[internal]`). The Kratos webhook + internal endpoints authenticate
/// with it.
pub const WEBHOOK_TOKEN: &str = "dev-playground-token-change-me";

/// Build the Hydra `/oauth2/auth` URL for an authorization-code grant.
/// `extra` is appended verbatim (already `&key=value`-shaped, or empty).
pub fn oauth_auth_url(client_id: &str, redirect_uri: &str, scope: &str, extra: &str) -> String {
    let scope_plus = scope.replace(' ', "+");
    format!(
        "{}/oauth2/auth?client_id={client_id}\
         &response_type=code\
         &scope={scope_plus}\
         &redirect_uri={redirect_uri}\
         &state=forseti-test-state{extra}",
        oauth_public()
    )
}

/// Follow an `/oauth2/auth` chain on `client` (auto-redirect) until the
/// portal's consent page renders, then pull out `(consent_challenge, _csrf,
/// body)`. Panics if the chain doesn't land on `/oauth/consent` (e.g. an
/// unexpected auto-grant), since the consent contract tests can't proceed
/// without the form.
pub async fn drive_to_consent(client: &Client, auth_url: &str) -> (String, String, String) {
    let res = client
        .get(auth_url)
        .send()
        .await
        .expect("follow auth chain to consent");
    let final_url = res.url().to_string();
    assert!(
        final_url.contains("/oauth/consent"),
        "expected to land on /oauth/consent; got {final_url}"
    );
    let body = res.text().await.expect("consent body");
    let consent_challenge =
        extract_input_value(&body, "consent_challenge").expect("consent_challenge hidden input");
    let csrf = extract_input_value(&body, "_csrf").expect("_csrf hidden input");
    (consent_challenge, csrf, body)
}

/// POST `/oauth/consent` with `decision=accept` carrying the given
/// `grant_scope` set (and optional `remember`), then chase the resulting
/// 303s on `client` (redirects disabled) until the callback URL surfaces;
/// return its `code`. `None` if the chain ends somewhere unexpected.
pub async fn consent_accept_chase_code(
    client: &Client,
    csrf: &str,
    consent_challenge: &str,
    grant_scopes: &[&str],
    remember: bool,
) -> Option<String> {
    let loc = consent_submit_chase_callback(
        client,
        csrf,
        consent_challenge,
        "accept",
        grant_scopes,
        remember,
        &[],
    )
    .await?;
    extract_query_param(&loc, "code")
}

/// POST `/oauth/consent` with `decision=deny`, then chase the 303s and return
/// the final callback `Location` (which should carry `error=access_denied`).
pub async fn consent_deny_chase_location(
    client: &Client,
    csrf: &str,
    consent_challenge: &str,
) -> Option<String> {
    consent_submit_chase_callback(client, csrf, consent_challenge, "deny", &[], false, &[]).await
}

/// The next URL in a flow chain, from either a 3xx `Location` or the
/// declarative refresh of an `oauth/continue.html` interstitial.
///
/// Forseti hands back to Hydra with a document rather than a 303 so the
/// browser's `form-action` check stops at Forseti's own origin, so a walker
/// that only follows `Location` stalls on the first handoff.
pub async fn next_hop(resp: reqwest::Response) -> Option<reqwest::Url> {
    let base = resp.url().clone();
    if resp.status().is_redirection() {
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)?
            .to_str()
            .ok()?
            .to_string();
        return reqwest::Url::parse(&loc).or_else(|_| base.join(&loc)).ok();
    }
    continue_target(&resp.text().await.ok()?, &base)
}

/// Start an `/oauth2/auth` chain on the redirect-less client and return the
/// first `login_challenge` Hydra hands out.
pub async fn fresh_login_challenge(client: &reqwest::Client, auth_url: &str) -> String {
    let mut resp = client.get(auth_url).send().await.expect("authorize");
    for _ in 0..10 {
        let next = next_hop(resp).await.expect("authorize chain continues");
        if let Some(c) = extract_query_param(next.as_str(), "login_challenge") {
            return c;
        }
        resp = client.get(next).send().await.expect("follow hop");
    }
    panic!("no login_challenge in the authorize chain");
}

/// The declarative-refresh target of an `oauth/continue.html` body, or `None`
/// if this isn't a handoff document. For callers that already hold the body,
/// or that drive a redirect-following client and only need the one extra hop.
pub fn continue_target(body: &str, base: &reqwest::Url) -> Option<reqwest::Url> {
    let raw = body
        .split_once("http-equiv=\"refresh\"")?
        .1
        .split_once("url=")?
        .1
        .split_once('"')?
        .0;
    // askama escapes with numeric entities; only these two can appear in a URL.
    let target = raw.replace("&#38;", "&").replace("&#34;", "\"");
    reqwest::Url::parse(&target)
        .or_else(|_| base.join(&target))
        .ok()
}

/// Shared worker behind [`consent_accept_chase_code`] /
/// [`consent_deny_chase_location`]. POSTs the consent form plus the `extra`
/// fields, then walks each hop (the `client` must have redirects disabled)
/// until one pointing at `/callback` surfaces, returning that URL verbatim.
pub async fn consent_submit_chase_callback(
    client: &Client,
    csrf: &str,
    consent_challenge: &str,
    decision: &str,
    grant_scopes: &[&str],
    remember: bool,
    extra: &[(&str, &str)],
) -> Option<String> {
    let mut body = vec![
        ("_csrf", csrf.to_string()),
        ("consent_challenge", consent_challenge.to_string()),
        ("decision", decision.to_string()),
    ];
    if remember {
        body.push(("remember", "true".to_string()));
    }
    for s in grant_scopes {
        body.push(("grant_scope", (*s).to_string()));
    }
    for (k, v) in extra {
        body.push((*k, (*v).to_string()));
    }
    let body_str: String = body
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&");

    let mut resp = client
        .post(format!("{PORTAL}/oauth/consent"))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body_str)
        .send()
        .await
        .ok()?;
    for _ in 0..20 {
        let next = next_hop(resp).await?;
        if next.path().contains("/callback") {
            return Some(next.to_string());
        }
        resp = client.get(next).send().await.ok()?;
    }
    None
}

/// Exchange an authorization `code` at Hydra's token endpoint. Returns the
/// parsed token response JSON (`access_token`, `id_token`, `scope`, …).
pub async fn exchange_code_for_tokens(
    client_id: &str,
    client_secret: &str,
    redirect_uri: &str,
    code: &str,
) -> Value {
    let client = browser_client();
    let res = client
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("redirect_uri", redirect_uri),
            ("code", code),
        ])
        .send()
        .await
        .expect("token exchange transport");
    assert!(
        res.status().is_success(),
        "token exchange: {} body {}",
        res.status(),
        res.text().await.unwrap_or_default()
    );
    res.json().await.expect("token body")
}

/// Decode the (unverified) claim set out of a JWT's payload segment. Tests
/// only inspect claim *shape*; signature verification is Hydra's job and is
/// covered separately by the device-grant `verify_id_token` path.
pub fn decode_jwt_claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).expect("jwt has a payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("jwt payload is base64url");
    serde_json::from_slice(&bytes).expect("jwt payload is json")
}

/// Pull `value="..."` out of the `<input name="<name>">` element in an HTML
/// blob. Scans to the next `>` so it won't grab a value from a sibling input.
pub fn extract_input_value(html: &str, name: &str) -> Option<String> {
    let needle = format!("name=\"{name}\"");
    let mut start = 0usize;
    while let Some(idx) = html[start..].find(&needle) {
        let abs = start + idx;
        let after = &html[abs + needle.len()..];
        let elem_end = after.find('>').unwrap_or(after.len());
        let elem = &after[..elem_end];
        if let Some(vi) = elem.find("value=\"") {
            let val = &elem[vi + "value=\"".len()..];
            if let Some(end) = val.find('"') {
                return Some(val[..end].to_string());
            }
        }
        start = abs + needle.len();
    }
    None
}

/// `application/x-www-form-urlencoded` value encoder, kept self-contained so
/// the test surface doesn't pull in an encoding crate.
pub fn form_urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// --- Kratos / Hydra admin-side assertions ---------------------------------

/// List a Kratos identity's active session IDs via the admin API
/// (`GET /admin/identities/{id}/sessions`). Used to grab a victim session ID
/// to feed the self-service / admin revoke endpoints, and to assert a session
/// is gone afterwards.
#[cfg(feature = "identity-ory")]
pub async fn kratos_identity_session_ids(identity_id: &str) -> Vec<String> {
    let client = browser_client();
    let res = client
        .get(format!(
            "{KRATOS_ADMIN}/admin/identities/{identity_id}/sessions?per_page=50"
        ))
        .send()
        .await
        .expect("list identity sessions transport");
    if res.status() == StatusCode::NO_CONTENT || !res.status().is_success() {
        return Vec::new();
    }
    let body: Value = res.json().await.unwrap_or(Value::Null);
    body.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s["id"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether `client`'s cookie jar still resolves to an active Kratos session
/// (`/sessions/whoami` → 200). Used to assert a revoke actually killed a
/// session.
#[cfg(feature = "identity-ory")]
pub async fn whoami_is_active(client: &Client) -> bool {
    let res = client
        .get(format!("{KRATOS_PUBLIC}/sessions/whoami"))
        .header("Accept", "application/json")
        .send()
        .await;
    matches!(res, Ok(r) if r.status().is_success())
}

/// Start a browser flow of `kind` (`query` is appended to the init URL, e.g. `?refresh=true`)
/// on `client`; its id.
#[cfg(feature = "identity-ory")]
pub async fn browser_flow_id(client: &Client, kind: &str, query: &str) -> String {
    let res = client
        .get(format!(
            "{KRATOS_PUBLIC}/self-service/{kind}/browser{query}"
        ))
        .header("Accept", "application/json")
        .send()
        .await
        .expect("flow init transport");
    assert!(res.status().is_success(), "flow init: {}", res.status());
    let flow: Value = res.json().await.expect("flow json");
    flow["id"].as_str().expect("flow id").to_string()
}

/// The id of some identity the backend holds.
#[cfg(feature = "identity-ory")]
pub async fn first_identity_id() -> Option<String> {
    let body: Value = browser_client()
        .get(format!("{KRATOS_ADMIN}/admin/identities?page_size=1"))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    body.as_array()?
        .first()?
        .get("id")?
        .as_str()
        .map(str::to_string)
}

/// Whether the backend still holds identity `id`.
#[cfg(feature = "identity-ory")]
pub async fn identity_exists(id: &str) -> bool {
    browser_client()
        .get(format!("{KRATOS_ADMIN}/admin/identities/{id}"))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// The backend's `state` of identity `id` (`active` / `inactive`).
#[cfg(feature = "identity-ory")]
pub async fn identity_state(identity_id: &str) -> Option<String> {
    let res = browser_client()
        .get(format!("{KRATOS_ADMIN}/admin/identities/{identity_id}"))
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    let v: Value = res.json().await.ok()?;
    v["state"].as_str().map(String::from)
}

/// Whether identity `id` has `email` as a verified address.
#[cfg(feature = "identity-ory")]
pub async fn address_verified(id: &str, email: &str) -> bool {
    let Ok(res) = browser_client()
        .get(format!("{KRATOS_ADMIN}/admin/identities/{id}"))
        .send()
        .await
    else {
        return false;
    };
    let identity: Value = res.json().await.unwrap_or(Value::Null);
    identity["verifiable_addresses"]
        .as_array()
        .and_then(|arr| arr.iter().find(|a| a["value"].as_str() == Some(email)))
        .and_then(|a| a["verified"].as_bool())
        .unwrap_or(false)
}

/// The config file the running Forseti was started with in CI.
pub fn ci_config_path() -> &'static str {
    match (is_native(), is_native_oauth()) {
        (false, false) => "config.ci.toml",
        (true, false) => "config.ci.native.toml",
        (false, true) => "config.ci.kratos-native-oauth.toml",
        (true, true) => "config.ci.native-oauth.toml",
    }
}

/// `(identity id, email trait)` of the session `client`'s `/sessions/whoami` answers with.
#[cfg(feature = "identity-ory")]
pub async fn whoami_identity(client: &Client) -> Option<(String, String)> {
    let res = client
        .get(format!("{KRATOS_PUBLIC}/sessions/whoami"))
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    let body: Value = res.json().await.ok()?;
    Some((
        body["identity"]["id"].as_str()?.to_string(),
        body["identity"]["traits"]["email"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    ))
}

/// Read the current session ID off a client's `/sessions/whoami`. `None` when
/// the jar carries no active session. Used to target a specific (non-current)
/// session for the self-service revoke tests.
#[cfg(feature = "identity-ory")]
pub async fn whoami_session_id(client: &Client) -> Option<String> {
    let res = client
        .get(format!("{KRATOS_PUBLIC}/sessions/whoami"))
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    let body: Value = res.json().await.ok()?;
    body["id"].as_str().map(str::to_string)
}

/// POST a synthetic Kratos webhook event to the portal's internal ingest
/// endpoint (`/internal/audit/kratos?action=...`) with the playground bearer.
/// Returns the response status. Mirrors what Kratos's webhook hook posts.
pub async fn post_kratos_webhook(action: &str, actor_id: &str, actor_email: &str) -> StatusCode {
    let client = browser_client();
    let now = chrono::Utc::now().to_rfc3339();
    let payload = serde_json::json!({
        "actor_id": actor_id,
        "actor_email": actor_email,
        "target_id": actor_id,
        "issued_at": now,
        "metadata": {},
    });
    client
        .post(format!("{INTERNAL}/internal/audit/kratos?action={action}"))
        .bearer_auth(WEBHOOK_TOKEN)
        .json(&payload)
        .send()
        .await
        .expect("POST internal/audit/kratos")
        .status()
}

/// Whether an `audit_events` row exists for `(action, target_id)`. Polls
/// briefly to absorb insert latency on the diesel pool (audit writes are
/// fire-and-forget from the request path). Shared by the webhook +
/// admin-action contract tests.
pub fn audit_row_exists(action: &str, target_id: &str) -> bool {
    let conn = forseti_db_conn();
    for _ in 0..20 {
        let ok: bool = conn
            .query_row(
                "SELECT 1 FROM audit_events WHERE action = ?1 AND target_id = ?2 LIMIT 1",
                params![action, target_id],
                |_| Ok(true),
            )
            .unwrap_or(false);
        if ok {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// Seed a `member_profiles` row so the `profile` / `extended_profile`
/// id_token claims (picture, website, bio, pronouns, links) have something to
/// project. `links` is `(label, url)` pairs serialised to the `links_json`
/// shape `profiles::fetch` expects. Requires `[profiles].enabled = true`.
pub fn seed_member_profile(
    identity_id: &str,
    avatar_url: &str,
    website: &str,
    bio: &str,
    pronouns: &str,
    links: &[(&str, &str)],
) {
    let now = chrono::Utc::now().to_rfc3339();
    let links_json = serde_json::Value::Array(
        links
            .iter()
            .map(|(label, url)| serde_json::json!({"label": label, "url": url}))
            .collect(),
    )
    .to_string();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO member_profiles \
            (identity_id, bio, location, pronouns, website, avatar_url, links_json, updated_at) \
         VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7)",
        params![
            identity_id,
            bio,
            pronouns,
            website,
            avatar_url,
            links_json,
            now
        ],
    )
    .unwrap_or_else(|e| panic!("seed member_profiles: {e}"));
}

/// Delete a `member_profiles` row (test cleanup).
pub fn delete_member_profile(identity_id: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        "DELETE FROM member_profiles WHERE identity_id = ?1",
        params![identity_id],
    )
    .unwrap_or_else(|e| panic!("delete member_profiles: {e}"));
}

/// Skip the test if the portal isn't reachable. Returns `true` when the
/// suite should proceed; prints a helpful message and returns `false`
/// otherwise.
///
/// We don't auto-skip via `#[ignore]` because the user wants tests that don't
/// run when the stack is down to FAIL loudly. This helper is for the smoke
/// preamble — call it from the *first* test only and let cascading failures
/// surface the rest.
pub async fn portal_reachable() -> bool {
    let client = browser_client();
    client
        .get(format!("{PORTAL}/healthz"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Guard for tests that drive the RFC 8628 device grant.
///
/// Skips (returns `false`) only when there is no stack at all, matching how the
/// rest of the suite behaves. When the portal *is* up but the
/// `forseti-linux-pam` client is missing it panics instead, because the flows
/// below would otherwise return green having exercised nothing — the state this
/// suite sat in until the client was provisioned by hand. The stack being up
/// means the gap is one command away, so say which one.
pub async fn device_stack_ready() -> bool {
    if !portal_reachable().await {
        return false;
    }
    assert!(
        pam_device_client_ready().await,
        "the portal is up but the 'forseti-linux-pam' OAuth client is missing from Hydra. \
         Run `forseti posix-init-client` (CI: `make seed-posix-client`) and re-run. \
         Skipping here would report a pass for a device flow that never ran."
    );
    true
}

pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// RFC 8628 3.1 device authorization request for a public client; the 3.2 response.
pub async fn oauth_device_authorization(client_id: &str, scope: &str) -> Value {
    let res = browser_client()
        .post(format!("{}/oauth2/device/auth", oauth_public()))
        .form(&[("client_id", client_id), ("scope", scope)])
        .send()
        .await
        .expect("POST /oauth2/device/auth");
    let status = res.status();
    let body: Value = res.json().await.unwrap_or(Value::Null);
    assert!(status.is_success(), "device authorization: {status} {body}");
    body
}

/// One RFC 8628 3.4 token request for a public client: `(status, body)`.
pub async fn oauth_device_token(client_id: &str, device_code: &str) -> (StatusCode, Value) {
    let res = browser_client()
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", DEVICE_CODE_GRANT),
            ("device_code", device_code),
            ("client_id", client_id),
        ])
        .send()
        .await
        .expect("POST /oauth2/token");
    let status = res.status();
    (status, res.json().await.unwrap_or(Value::Null))
}

/// Whether the `forseti-linux-pam` OAuth client `forseti posix-init-client`
/// creates is present in Hydra. `make stack-up` / `seed-admin` don't provision
/// it; prefer [`device_stack_ready`] over calling this directly.
#[cfg(feature = "oauth-ory")]
pub async fn pam_device_client_ready() -> bool {
    let client = browser_client();
    client
        .get(format!("{HYDRA_ADMIN}/admin/clients/forseti-linux-pam"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Whether the `forseti-linux-pam` OAuth client is registered with the native server.
#[cfg(feature = "oauth-native")]
pub async fn pam_device_client_ready() -> bool {
    oauth_client_field("forseti-linux-pam", "client_id")
        .await
        .is_some()
}

/// Pull the `value` of a hidden `_csrf` input from an HTML form body.
pub fn extract_csrf_form_token(html: &str) -> Option<String> {
    let idx = html.find("name=\"_csrf\"")?;
    let rest = &html[idx..];
    let val_idx = rest.find("value=\"")?;
    let after = &rest[val_idx + "value=\"".len()..];
    let end = after.find('"')?;
    Some(after[..end].to_string())
}

/// Has the invite with this stored token value been accepted?
pub fn invite_is_accepted(stored_token: &str) -> bool {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT accepted_at IS NOT NULL FROM organization_invites WHERE token = ?1",
        params![stored_token],
        |r| r.get::<_, bool>(0),
    )
    .unwrap_or(false)
}

/// How many `secret_reveals` rows carry exactly this token value.
pub fn count_reveals_with_token(token: &str) -> i64 {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT COUNT(*) FROM secret_reveals WHERE token = ?1",
        params![token],
        |r| r.get(0),
    )
    .unwrap_or_else(|e| panic!("count secret_reveals: {e}"))
}

// --- Back-channel logout capture ------------------------------------------

/// A local HTTP listener standing in for an RP's `backchannel_logout_uri`.
/// Hydra runs in a container, so it reaches the listener through
/// `host.containers.internal`; the native server runs on this host and posts
/// to loopback.
pub struct BackchannelSink {
    pub url: String,
    tokens: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl BackchannelSink {
    pub async fn start() -> Self {
        let tokens = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = tokens.clone();
        let app = axum::Router::new().route(
            "/bc",
            axum::routing::post(
                move |axum::extract::Form(form): axum::extract::Form<
                    std::collections::HashMap<String, String>,
                >| {
                    let sink = sink.clone();
                    async move {
                        if let Some(t) = form.get("logout_token") {
                            sink.lock().unwrap().push(t.clone());
                        }
                        StatusCode::OK
                    }
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0")
            .await
            .expect("bind back-channel sink");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let host = if is_native_oauth() {
            "127.0.0.1"
        } else {
            "host.containers.internal"
        };
        BackchannelSink {
            url: format!("http://{host}:{port}/bc"),
            tokens,
        }
    }

    /// The `sid` of every logout token received so far, after waiting up to
    /// `secs` for at least `min` of them (and a short grace for stragglers).
    pub async fn sids_after(&self, min: usize, secs: u64) -> Vec<String> {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while self.tokens.lock().unwrap().len() < min && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .map(|t| {
                decode_jwt_claims(t)["sid"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect()
    }
}

/// Refresh at Hydra's token endpoint; `true` when Hydra issues new tokens.
pub async fn refresh_succeeds(client_id: &str, client_secret: &str, refresh_token: &str) -> bool {
    browser_client()
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("refresh_token", refresh_token),
        ])
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Walk an authorize chain on a redirect-less client until a hop reaches the
/// client's `/callback`; returns that URL. `None` if the chain stops on a
/// Forseti page instead (login, consent, error).
pub async fn authorize_chase_callback(client: &Client, auth_url: &str) -> Option<String> {
    let mut resp = client.get(auth_url).send().await.ok()?;
    for _ in 0..20 {
        let next = next_hop(resp).await?;
        if next.path().contains("/callback") {
            return Some(next.to_string());
        }
        resp = client.get(next).send().await.ok()?;
    }
    None
}

/// End every Kratos session of an identity through Kratos's admin API,
/// bypassing Forseti: the "Kratos session gone, Hydra still remembers the
/// login" state a session ended by another route leaves behind.
#[cfg(feature = "identity-ory")]
pub async fn kratos_admin_end_sessions(identity_id: &str) {
    let res = Client::new()
        .delete(format!(
            "{KRATOS_ADMIN}/admin/identities/{identity_id}/sessions"
        ))
        .send()
        .await
        .expect("kratos delete sessions transport");
    assert!(
        res.status().is_success() || res.status() == StatusCode::NOT_FOUND,
        "kratos delete sessions: {}",
        res.status()
    );
}

/// Refresh at Hydra's token endpoint; the new token response, or `None` when
/// Hydra refuses.
pub async fn refresh_tokens(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Option<Value> {
    let res = browser_client()
        .post(format!("{}/oauth2/token", oauth_public()))
        .form(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("refresh_token", refresh_token),
        ])
        .send()
        .await
        .ok()?;
    if !res.status().is_success() {
        return None;
    }
    res.json().await.ok()
}

/// Change the signed-in user's password through a Kratos settings flow in
/// `client`'s browser. Kratos asks for no current password, so `_current` is
/// not sent.
#[cfg(feature = "identity-ory")]
pub async fn kratos_change_password(client: &Client, _current: &str, new_password: &str) {
    let res = client
        .get(format!("{KRATOS_PUBLIC}/self-service/settings/browser"))
        .header("Accept", "application/json")
        .send()
        .await
        .expect("init settings flow: transport");
    assert!(
        res.status().is_success(),
        "init settings flow: status {}",
        res.status()
    );
    let flow: Value = res.json().await.expect("init settings flow: parse json");
    let action = flow["ui"]["action"]
        .as_str()
        .expect("settings flow has ui.action")
        .to_string();
    let csrf = flow_csrf_token(&flow).expect("settings flow has csrf_token");
    let res = client
        .post(&action)
        .header("Accept", "application/json")
        .form(&[
            ("method", "password"),
            ("password", new_password),
            ("csrf_token", csrf.as_str()),
        ])
        .send()
        .await
        .expect("submit password change: transport");
    let status = res.status();
    let body = res.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "submit password change: status {status} body {body}"
    );
}

/// Rows that still point at a deleted identity: a count per table the Kratos
/// cascade never reaches, invites addressed to `email`, and reference columns
/// that should have been set to NULL. Empty when nothing is left.
pub fn rows_referencing(identity_id: &str, email: &str) -> Vec<String> {
    let conn = forseti_db_conn();
    let email_lc = email.to_lowercase();
    let mut left = Vec::new();
    let count = |sql: &str, arg: &str| -> i64 {
        conn.query_row(sql, params![arg], |r| r.get(0))
            .unwrap_or_else(|e| panic!("`{sql}`: {e}"))
    };
    for (table, column) in [
        ("member_profiles", "identity_id"),
        ("member_username_history", "identity_id"),
        ("oidc_links", "identity_id"),
        ("offline_secrets", "identity_id"),
        ("device_sessions", "identity_id"),
        ("posix_accounts", "identity_id"),
        ("ssh_authorized_keys", "identity_id"),
        ("posix_group_members", "identity_id"),
        ("host_account_logins", "identity_id"),
        ("organization_members", "identity_id"),
        ("org_team_members", "identity_id"),
        ("saml_links", "identity_id"),
        ("hydra_login_sessions", "subject"),
        ("hydra_consent_grants", "subject"),
        ("app_authorizations", "subject"),
    ] {
        let n = count(
            &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
            identity_id,
        );
        if n > 0 {
            left.push(format!("{table}: {n} row(s)"));
        }
    }
    if !email_lc.is_empty() {
        let n = count(
            "SELECT COUNT(*) FROM organization_invites WHERE LOWER(email) = ?1",
            &email_lc,
        );
        if n > 0 {
            left.push(format!("organization_invites: {n} row(s)"));
        }
    }
    for (table, column) in [
        ("organizations", "created_by"),
        ("org_teams", "created_by"),
        ("organization_members", "added_by"),
        ("org_allowed_domains", "added_by"),
        ("organization_invites", "invited_by"),
        ("organization_invites", "accepted_by"),
        ("saml_connections", "created_by"),
        ("host_enrollments", "created_by"),
        ("resource_registry", "created_by"),
        ("oauth_client_metadata", "verified_by"),
        ("oauth_client_metadata", "verification_revoked_by"),
    ] {
        let mut n = count(
            &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1"),
            identity_id,
        );
        if !email_lc.is_empty() {
            n += count(
                &format!("SELECT COUNT(*) FROM {table} WHERE LOWER({column}) = ?1"),
                &email_lc,
            );
        }
        if n > 0 {
            left.push(format!("{table}.{column}: {n} reference(s)"));
        }
    }
    left
}

/// A profile row with a username plus one released-username tombstone.
pub fn seed_profile_username(identity_id: &str, username: &str, released_username: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO member_profiles \
            (identity_id, bio, updated_at, username, username_lc) \
         VALUES (?1, 'seeded', ?2, ?3, ?4)",
        params![identity_id, now, username, username.to_lowercase()],
    )
    .unwrap_or_else(|e| panic!("seed member_profiles: {e}"));
    conn.execute(
        "INSERT OR REPLACE INTO member_username_history (username_lc, identity_id, released_at) \
         VALUES (?1, ?2, ?3)",
        params![released_username.to_lowercase(), identity_id, now],
    )
    .unwrap_or_else(|e| panic!("seed member_username_history: {e}"));
}

pub fn seed_oidc_link(identity_id: &str, provider: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO oidc_links (identity_id, provider, first_seen_at) VALUES (?1, ?2, ?3)",
        params![identity_id, provider, now],
    )
    .unwrap_or_else(|e| panic!("seed oidc_links: {e}"));
}

/// A pending invite to `email` into the default org.
pub fn seed_org_invite(token: &str, email: &str, invited_by: Option<&str>) {
    let now = chrono::Utc::now();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO organization_invites \
            (token, org_id, email, role, invited_by, created_at, expires_at, accepted_at, accepted_by) \
         VALUES (?1, 'default', ?2, 'member', ?3, ?4, ?5, NULL, NULL)",
        params![
            token,
            email,
            invited_by,
            now.to_rfc3339(),
            (now + chrono::Duration::days(7)).to_rfc3339()
        ],
    )
    .unwrap_or_else(|e| panic!("seed organization_invites: {e}"));
}

/// Stamp an identity id or email into a reference column so a deletion has
/// something to pseudonymise. `key_column = key` selects the row.
pub fn set_reference_column(table: &str, column: &str, key_column: &str, key: &str, value: &str) {
    let conn = forseti_db_conn();
    conn.execute(
        &format!("UPDATE {table} SET {column} = ?1 WHERE {key_column} = ?2"),
        params![value, key],
    )
    .unwrap_or_else(|e| panic!("set {table}.{column}: {e}"));
}

/// Read one reference column; `None` when the row is missing or the value is NULL.
pub fn reference_column_value(
    table: &str,
    column: &str,
    key_column: &str,
    key: &str,
) -> Option<String> {
    let conn = forseti_db_conn();
    conn.query_row(
        &format!("SELECT {column} FROM {table} WHERE {key_column} = ?1"),
        params![key],
        |r| r.get::<_, Option<String>>(0),
    )
    .ok()
    .flatten()
}

pub fn seed_saml_link(org_id: &str, email: &str, identity_id: &str, idp_subject: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO saml_links (org_id, email, identity_id, created_at, idp_subject) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![org_id, email.to_lowercase(), identity_id, now, idp_subject],
    )
    .unwrap_or_else(|e| panic!("seed saml_links: {e}"));
}

/// An approved device session for `identity_id` on `host_id`.
pub fn seed_device_session(
    device_code: &str,
    user_code: &str,
    host_id: &str,
    requested_username: &str,
    identity_id: &str,
    client_code_hash: &str,
) {
    let now = chrono::Utc::now();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT INTO device_sessions \
            (device_code, user_code, host_id, requested_username, status, identity_id, \
             created_at, expires_at, client_code_hash) \
         VALUES (?1, ?2, ?3, ?4, 'approved', ?5, ?6, ?7, ?8)",
        params![
            device_code,
            user_code,
            host_id,
            requested_username,
            identity_id,
            now.to_rfc3339(),
            (now + chrono::Duration::minutes(10)).to_rfc3339(),
            client_code_hash
        ],
    )
    .unwrap_or_else(|e| panic!("seed device_sessions: {e}"));
}

/// One recorded Hydra login session plus one consent grant for `subject`.
pub fn seed_hydra_op_rows(subject: &str, sid: &str, client_id: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO hydra_login_sessions (sid, subject, kratos_session_id, created_at) \
         VALUES (?1, ?2, NULL, ?3)",
        params![sid, subject, now],
    )
    .unwrap_or_else(|e| panic!("seed hydra_login_sessions: {e}"));
    conn.execute(
        "INSERT OR REPLACE INTO hydra_consent_grants \
            (consent_request_id, sid, subject, client_id, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![format!("cr-{sid}"), sid, subject, client_id, now],
    )
    .unwrap_or_else(|e| panic!("seed hydra_consent_grants: {e}"));
}

pub fn seed_allowed_domain(org_id: &str, domain: &str, added_by: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO org_allowed_domains \
            (org_id, domain, method, verification_token, verified_at, added_by, added_at) \
         VALUES (?1, ?2, 'dns_txt', ?3, ?4, ?5, ?4)",
        params![org_id, domain, format!("tok-{domain}"), now, added_by],
    )
    .unwrap_or_else(|e| panic!("seed org_allowed_domains: {e}"));
}

pub fn seed_saml_connection(org_id: &str, created_by: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let conn = forseti_db_conn();
    conn.execute(
        "INSERT OR REPLACE INTO saml_connections \
            (org_id, enabled, display_name, created_by, created_at, updated_at) \
         VALUES (?1, 0, 'Seeded IdP', ?2, ?3, ?3)",
        params![org_id, created_by, now],
    )
    .unwrap_or_else(|e| panic!("seed saml_connections: {e}"));
}

/// Remove a seeded org with its memberships, domains, SAML connection and
/// SAML links (test cleanup). Teams and hosts are deleted by their own helpers.
pub fn delete_org_rows(org_id: &str) {
    let conn = forseti_db_conn();
    for table in [
        "organization_members",
        "org_allowed_domains",
        "saml_connections",
        "saml_links",
        "organizations",
    ] {
        let key = if table == "organizations" {
            "id"
        } else {
            "org_id"
        };
        conn.execute(
            &format!("DELETE FROM {table} WHERE {key} = ?1"),
            params![org_id],
        )
        .unwrap_or_else(|e| panic!("delete {table}: {e}"));
    }
}

/// The newest audit row for `(action, target_id)`.
pub struct AuditEventLite {
    pub severity: String,
    pub actor_kind: String,
    pub metadata: Value,
}

pub fn latest_audit_event(action: &str, target_id: &str) -> Option<AuditEventLite> {
    let conn = forseti_db_conn();
    conn.query_row(
        "SELECT severity, actor_kind, metadata FROM audit_events \
         WHERE action = ?1 AND target_id = ?2 ORDER BY created_at DESC, id DESC LIMIT 1",
        params![action, target_id],
        |r| {
            Ok(AuditEventLite {
                severity: r.get(0)?,
                actor_kind: r.get(1)?,
                metadata: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null),
            })
        },
    )
    .ok()
}

/// The flow hook receiver of the native CI configs that carry hooks.
#[cfg(feature = "identity-native")]
mod hook_receiver {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use serde_json::Value;

    /// Where the hooks of the native CI configs with flow hooks call.
    const HOOK_RECEIVER: &str = "127.0.0.1:4460";

    /// One request the hook receiver got.
    #[derive(Clone, Debug)]
    pub struct HookCall {
        pub path: String,
        pub method: String,
        pub headers: HashMap<String, String>,
        pub body: Value,
    }

    /// The calls the hook receiver got so far. The receiver starts on first use, once per test
    /// process, on its own thread: a test's runtime ends with the test. A blocking hook fails
    /// without it, so every test that reaches one starts it first.
    pub fn hook_calls() -> Vec<HookCall> {
        static CALLS: OnceLock<Arc<Mutex<Vec<HookCall>>>> = OnceLock::new();
        let calls = CALLS.get_or_init(|| {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let listener = std::net::TcpListener::bind(HOOK_RECEIVER)
                .unwrap_or_else(|e| panic!("bind the hook receiver on {HOOK_RECEIVER}: {e}"));
            listener
                .set_nonblocking(true)
                .expect("non-blocking listener");
            let sink = calls.clone();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("receiver runtime");
                runtime.block_on(async move {
                    let record = move |method: axum::http::Method,
                                       uri: axum::http::Uri,
                                       headers: axum::http::HeaderMap,
                                       body: axum::body::Bytes| {
                        let sink = sink.clone();
                        async move {
                            let call = HookCall {
                                path: uri.path().to_string(),
                                method: method.to_string(),
                                headers: headers
                                    .iter()
                                    .map(|(k, v)| {
                                        (k.to_string(), v.to_str().unwrap_or_default().to_string())
                                    })
                                    .collect(),
                                body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                            };
                            sink.lock().expect("receiver lock").push(call);
                            axum::http::StatusCode::OK
                        }
                    };
                    let listener =
                        tokio::net::TcpListener::from_std(listener).expect("receiver listener");
                    axum::serve(listener, axum::Router::new().fallback(record))
                        .await
                        .expect("hook receiver");
                });
            });
            calls
        });
        calls.lock().expect("receiver lock").clone()
    }

    /// The first call to `path` that `matches`, polled until `timeout`.
    pub async fn hook_call(
        path: &str,
        matches: impl Fn(&HookCall) -> bool,
        timeout: Duration,
    ) -> Option<HookCall> {
        let until = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(call) = hook_calls()
                .into_iter()
                .find(|c| c.path == path && matches(c))
            {
                return Some(call);
            }
            if tokio::time::Instant::now() >= until {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[cfg(feature = "identity-native")]
pub use hook_receiver::{HookCall, hook_call, hook_calls};
