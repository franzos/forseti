//! Seed the OpenID conformance fixtures into a native Forseti's sqlite file: the verified test
//! identity and the six clients of `tests/conformance/forseti-native.json` and
//! `forseti-native-nobc.json`, with the ids, secrets and public key those files hold. The database
//! from `FORSETI_DATABASE_URL` (default `./forseti.db`) must exist: start Forseti once so it runs
//! its migrations. Running it again replaces what it wrote.

#[path = "../tests/support/native_clients.rs"]
mod native_clients;
#[path = "../tests/support/native_seed.rs"]
mod native_seed;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use native_clients::NewClient;

const EMAIL: &str = "conformance@example.com";
const PASSWORD: &str = "Conformance-Pass-2026!";
const SCOPE: &str = "openid profile email address phone offline_access";
const SUITE: &str = "http://host.containers.internal:8089/test/a";
const PRIVATE_MEMBERS: [&str; 6] = ["d", "p", "q", "dp", "dq", "qi"];

/// The suite config entries that name a client, with the method each authenticates with.
const ENTRIES: [(&str, &str); 3] = [
    ("client", "client_secret_basic"),
    ("client2", "client_secret_basic"),
    ("client_secret_post", "client_secret_post"),
];

fn suite_config(name: &str) -> Result<Value> {
    let path = format!("{}/tests/conformance/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
    serde_json::from_str(&text).with_context(|| format!("parse {path}"))
}

fn str_at<'a>(v: &'a Value, pointer: &str) -> Result<&'a str> {
    v.pointer(pointer)
        .and_then(Value::as_str)
        .with_context(|| format!("no string at {pointer}"))
}

/// The entry's `jwks` without the private members of its keys.
fn public_jwks(entry: &Value) -> Option<Value> {
    let keys = entry.pointer("/jwks/keys")?.as_array()?;
    let keys: Vec<Value> = keys
        .iter()
        .map(|k| {
            let mut k = k.as_object().cloned().unwrap_or_default();
            k.retain(|m, _| !PRIVATE_MEMBERS.contains(&m.as_str()));
            Value::Object(k)
        })
        .collect();
    Some(json!({ "keys": keys }))
}

/// Writes the three clients of one suite config, as the admin form creates them.
fn seed_clients(conn: &rusqlite::Connection, file: &str, backchannel: bool) -> Result<()> {
    let config = suite_config(file)?;
    let base = format!("{SUITE}/{}", str_at(&config, "/alias")?);
    let redirect = format!("{base}/callback");
    let post_logout = format!("{base}/post_logout_redirect");
    let backchannel_uri = backchannel.then(|| format!("{base}/backchannel_logout"));
    for (key, method) in ENTRIES {
        let entry = &config[key];
        let id = str_at(entry, "/client_id")?;
        let secret = str_at(entry, "/client_secret")?;
        let mut extra = Map::new();
        extra.insert("id_token_signed_response_alg".into(), "RS256".into());
        if let Some(jwks) = public_jwks(entry) {
            extra.insert("jwks".into(), jwks);
        }
        native_clients::delete_client(conn, id).with_context(|| format!("delete client {id}"))?;
        native_clients::insert_client(
            conn,
            &NewClient {
                client_id: Some(id),
                secret: Some(secret),
                name: id,
                auth_method: method,
                grant_types: &["authorization_code", "refresh_token"],
                response_types: &["code"],
                scope: SCOPE,
                redirect_uris: &[redirect.as_str()],
                post_logout_redirect_uris: Some(&[post_logout.as_str()]),
                audience: Some(&[]),
                skip_consent: Some(false),
                backchannel_logout_uri: backchannel_uri.as_deref(),
                backchannel_logout_session_required: Some(backchannel),
                frontchannel_logout_session_required: Some(false),
                metadata: Some(
                    json!({ "forseti": { "require_pkce": false, "client_type": "custom" } }),
                ),
                extra: Value::Object(extra),
            },
        );
        native_clients::mark_client_verified(conn, id, "seed_conformance_native");
        println!("seed-conformance-native: client {id} ({method})");
    }
    Ok(())
}

fn main() -> Result<()> {
    let path = native_seed::db_path();
    if !path.exists() {
        bail!(
            "{} does not exist; start Forseti once so it creates the schema",
            path.display()
        );
    }
    let conn = native_seed::open(&path);

    if let Some(id) = native_seed::identity_id_by_email(&conn, EMAIL) {
        native_seed::delete_identity(&conn, &id);
    }
    let id = native_seed::create_identity(&conn, EMAIL, Some("Conformance"), Some("Tester"), true);
    native_seed::set_password(&conn, &id, PASSWORD);
    println!("seed-conformance-native: identity {id} ({EMAIL})");

    seed_clients(&conn, "forseti-native.json", true)?;
    seed_clients(&conn, "forseti-native-nobc.json", false)?;
    Ok(())
}
