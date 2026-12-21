//! OAuth client rows for a native Forseti, straight into its sqlite file. Shared by the
//! integration suite and `examples/seed_conformance_native.rs`.

#![allow(dead_code)]

use chrono::{SecondsFormat, Utc};
use rusqlite::{Connection, params};
use serde_json::Value;

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false)
}

pub fn strings(v: &[&str]) -> String {
    serde_json::to_string(v).expect("encode a string list")
}

/// The fields a client fixture writes; everything else stays NULL.
#[derive(Default)]
pub struct NewClient<'a> {
    /// Generated when unset.
    pub client_id: Option<&'a str>,
    /// Generated when unset; ignored for `none`.
    pub secret: Option<&'a str>,
    pub name: &'a str,
    pub auth_method: &'a str,
    pub grant_types: &'a [&'a str],
    pub response_types: &'a [&'a str],
    pub scope: &'a str,
    pub redirect_uris: &'a [&'a str],
    pub post_logout_redirect_uris: Option<&'a [&'a str]>,
    pub audience: Option<&'a [&'a str]>,
    pub skip_consent: Option<bool>,
    pub backchannel_logout_uri: Option<&'a str>,
    pub backchannel_logout_session_required: Option<bool>,
    pub frontchannel_logout_session_required: Option<bool>,
    pub metadata: Option<Value>,
    pub extra: Value,
}

/// Inserts the client; returns its id and, unless it authenticates with `none`, its secret.
pub fn insert_client(conn: &Connection, c: &NewClient<'_>) -> (String, Option<String>) {
    let id = c
        .client_id
        .map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
    let secret = (c.auth_method != "none").then(|| {
        c.secret
            .map_or_else(|| uuid::Uuid::new_v4().simple().to_string(), str::to_string)
    });
    let hash = secret
        .as_deref()
        .map(|s| forseti::native_test_support::hash_secret(s).expect("hash the client secret"));
    let now = now();
    conn.execute(
        "INSERT INTO oauth_clients (client_id, client_name, secret_hash, \
         token_endpoint_auth_method, redirect_uris, post_logout_redirect_uris, grant_types, \
         response_types, audience, scope, skip_consent, backchannel_logout_uri, \
         backchannel_logout_session_required, frontchannel_logout_session_required, metadata, \
         extra, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)",
        params![
            id,
            c.name,
            hash,
            c.auth_method,
            strings(c.redirect_uris),
            c.post_logout_redirect_uris.map(strings),
            strings(c.grant_types),
            strings(c.response_types),
            c.audience.map(strings),
            c.scope,
            c.skip_consent.map(i32::from),
            c.backchannel_logout_uri,
            c.backchannel_logout_session_required.map(i32::from),
            c.frontchannel_logout_session_required.map(i32::from),
            c.metadata.as_ref().map(Value::to_string),
            c.extra.to_string(),
            now
        ],
    )
    .unwrap_or_else(|e| panic!("insert OAuth client {}: {e}", c.name));
    (id, secret)
}

/// Delete a client; its flows and grants cascade.
pub fn delete_client(conn: &Connection, client_id: &str) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM oauth_clients WHERE client_id = ?1",
        params![client_id],
    )
}

/// The `oauth_client_metadata` row the admin form writes for a client it creates, replacing any.
pub fn mark_client_verified(conn: &Connection, client_id: &str, verified_by: &str) {
    let now = now();
    conn.execute(
        "INSERT OR REPLACE INTO oauth_client_metadata (client_id, verification, verified_by, \
         verified_at, source, created_at, org_id) \
         VALUES (?1, 'verified', ?2, ?3, 'admin', ?3, 'default')",
        params![client_id, verified_by, now],
    )
    .unwrap_or_else(|e| panic!("mark OAuth client {client_id} verified: {e}"));
}
