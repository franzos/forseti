//! Server-side flash storage for one-shot reveals and short-lived redirect banners.
//!
//! 1. Secret reveal store ([`store_secret_reveal`] / [`take_secret_reveal`]): a Forseti-owned DB table keyed
//!    by an opaque token so secrets never ride the redirect URL (history/logs/CDN). Single-use; DB-backed so
//!    a multi-instance deployment can mint on one node and reveal on another.
//! 2. Flash cookie ([`store_flash`] / [`take_flash`]): a one-shot, HMAC-signed, path-scoped cookie the next
//!    render reads and clears. Tampering invalidates the HMAC and the cookie is dropped.
//!
//! The cookie HMAC key derives from `[security].cookie_secret` plus a per-cookie salt (see [`crate::signed_cookie`]).

use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{DateTime, TimeDelta, Utc};
use diesel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::db::DbPool;
use crate::schema::secret_reveals;
use crate::secrets::Secrets;
use crate::signed_cookie::{SignedCookie, unix_seconds_now};
use crate::{db_interact, serialized_txn};

/// Revealed-secret payload, serialised as a `"kind"`-tagged JSON object in `secret_reveals.payload`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretReveal {
    /// `/admin/clients` create: Hydra returns both the client secret AND
    /// a registration access token in one response. Either field may be
    /// empty when Hydra didn't mint one (e.g. public clients have no
    /// secret).
    ClientCreated {
        secret: String,
        registration_access_token: String,
        #[serde(default)]
        setup_note: String,
    },
    /// `/admin/clients/{id}/rotate-secret`: fresh client secret.
    ClientSecretRotated { secret: String },
    /// `/admin/identities/{id}/recovery`: Kratos recovery code + the matching recovery URL.
    RecoveryCode { code: String, link: String },
    /// `/admin/hosts` enroll / rotate: `host_id` plus the raw host secret (shown once; only the hash is persisted).
    HostSecret { host_id: String, secret: String },
    /// `/claim-email` mint: 8-character code + the target identity id the confirm step deletes on match.
    ClaimEmailCode { code: String, identity_id: String },
}

#[derive(Insertable)]
#[diesel(table_name = secret_reveals)]
struct NewReveal {
    token: String,
    payload: String,
    created_at: String,
}

// `Selectable` selects all columns; only `payload` is read back.
#[allow(dead_code)]
#[derive(Queryable, Selectable)]
#[diesel(table_name = secret_reveals)]
struct RevealRow {
    token: String,
    payload: String,
    created_at: String,
}

/// How long an emailed claim code is accepted; the mail and the confirm page name the 15 minutes.
pub const CLAIM_CODE_TTL_SECONDS: u64 = 15 * 60;

/// Rows don't say which TTL they have, so both kinds stay for the longer one.
fn retention_cutoff(reveal_ttl_seconds: u64) -> String {
    ttl_cutoff(reveal_ttl_seconds.max(CLAIM_CODE_TTL_SECONDS))
}

/// Delete the reveals no reader accepts any more; returns how many. `reveal_ttl_seconds` is
/// `[flash].reveal_ttl_seconds`.
pub async fn prune_secret_reveals(db: &DbPool, reveal_ttl_seconds: u64) -> anyhow::Result<usize> {
    let prune = retention_cutoff(reveal_ttl_seconds);
    Ok(db_interact!(db, |conn| {
        diesel::delete(secret_reveals::table.filter(secret_reveals::created_at.lt(&prune)))
            .execute(conn)
    })?)
}

fn ttl_cutoff(ttl_seconds: u64) -> String {
    let secs = i64::try_from(ttl_seconds).unwrap_or(i64::MAX);
    let ttl = TimeDelta::try_seconds(secs).unwrap_or(TimeDelta::MAX);
    let cutoff = Utc::now()
        .checked_sub_signed(ttl)
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    crate::db::rfc3339(cutoff)
}

/// Store a reveal payload and return an opaque token to embed in the redirect URL (treat like a session id).
/// `reveal_ttl_seconds` is `[flash].reveal_ttl_seconds`; rows [`prune_secret_reveals`] would delete go on the same call.
pub async fn store_secret_reveal(
    db: &DbPool,
    reveal_ttl_seconds: u64,
    reveal: SecretReveal,
) -> anyhow::Result<String> {
    let token = random_token();
    let payload = serde_json::to_string(&reveal).map_err(|e| {
        tracing::error!(error = ?e, "secret_reveal: serialise failed");
        anyhow::anyhow!("serialise reveal payload: {e}")
    })?;
    let row = NewReveal {
        token: token_hash(&token),
        payload,
        created_at: crate::db::now_rfc3339(),
    };
    let prune = retention_cutoff(reveal_ttl_seconds);
    let result: anyhow::Result<()> = async {
        db_interact!(db, |conn| {
            conn.transaction::<_, diesel::result::Error, _>(|c| {
                diesel::delete(secret_reveals::table.filter(secret_reveals::created_at.lt(&prune)))
                    .execute(c)?;
                diesel::insert_into(secret_reveals::table)
                    .values(&row)
                    .execute(c)?;
                Ok(())
            })
        })?;
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::error!(error = ?e, "secret_reveal: insert failed");
        return Err(e);
    }
    Ok(token)
}

/// What one counted attempt at a one-time-code reveal found.
#[derive(Debug)]
pub enum ClaimAttempt {
    /// The attempt was within budget and counted.
    Payload(SecretReveal),
    /// The row exists and its attempts are at the cap.
    Exhausted,
    /// No row: unknown, expired, consumed, or unreadable.
    Missing,
}

/// Counts one attempt at the reveal for `token` and returns its payload while fewer than `max`
/// attempts were counted before. The conditional increment is the only gate, so concurrent callers
/// get at most `max` payloads between them. The row is not consumed; see [`take_secret_reveal`].
pub async fn claim_attempt(
    db: &DbPool,
    ttl_seconds: u64,
    token: &str,
    max: i32,
) -> anyhow::Result<ClaimAttempt> {
    let token = token_hash(token);
    let oldest = ttl_cutoff(ttl_seconds);
    let found: Option<Option<String>> =
        serialized_txn!(db, Option<Option<String>>, diesel::result::Error, |c| {
            let counted = diesel::update(
                secret_reveals::table
                    .filter(secret_reveals::token.eq(&token))
                    .filter(secret_reveals::created_at.ge(&oldest))
                    .filter(secret_reveals::attempts.lt(max)),
            )
            .set(secret_reveals::attempts.eq(secret_reveals::attempts + 1))
            .execute(c)?;
            secret_reveals::table
                .filter(secret_reveals::token.eq(&token))
                .filter(secret_reveals::created_at.ge(&oldest))
                .select(secret_reveals::payload)
                .first::<String>(c)
                .optional()
                .map(|payload| payload.map(|p| (counted == 1).then_some(p)))
        })?;
    Ok(match found {
        None => ClaimAttempt::Missing,
        Some(None) => ClaimAttempt::Exhausted,
        Some(Some(payload)) => match serde_json::from_str::<SecretReveal>(&payload) {
            Ok(r) => ClaimAttempt::Payload(r),
            Err(e) => {
                tracing::error!(error = ?e, "secret_reveal: deserialise failed");
                ClaimAttempt::Missing
            }
        },
    })
}

/// Take the reveal for `token`, deleting it on success (single-use, enforced by SELECT + DELETE in one transaction).
/// `None` for unknown / expired / failed tokens.
pub async fn take_secret_reveal(
    db: &DbPool,
    ttl_seconds: u64,
    token: &str,
) -> Option<SecretReveal> {
    let payload = match take_secret_reveal_inner(db, ttl_seconds, token).await {
        Ok(p) => p?,
        Err(e) => {
            tracing::error!(error = ?e, "secret_reveal: take failed");
            return None;
        }
    };
    match serde_json::from_str::<SecretReveal>(&payload) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!(error = ?e, "secret_reveal: deserialise failed");
            None
        }
    }
}

async fn take_secret_reveal_inner(
    db: &DbPool,
    ttl_seconds: u64,
    token: &str,
) -> anyhow::Result<Option<String>> {
    let token = token_hash(token);
    let oldest = ttl_cutoff(ttl_seconds);
    let payload: Option<String> =
        serialized_txn!(db, Option<String>, diesel::result::Error, |c| {
            let row: Option<RevealRow> = secret_reveals::table
                .filter(secret_reveals::token.eq(&token))
                .filter(secret_reveals::created_at.ge(&oldest))
                .select(RevealRow::as_select())
                .first(c)
                .optional()?;
            if row.is_none() {
                return Ok(None);
            }
            // Under READ COMMITTED a concurrent take sees the row too; only one delete removes it.
            let removed =
                diesel::delete(secret_reveals::table.filter(secret_reveals::token.eq(&token)))
                    .execute(c)?;
            Ok(row.filter(|_| removed == 1).map(|r| r.payload))
        })?;
    Ok(payload)
}

fn random_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 16] = rand::rng().random();
    hex::encode(bytes)
}

/// What goes in the `token` column. The raw token is a bearer credential -
/// whoever holds it gets the client secret or recovery code behind it - so it
/// lives only in the redirect that carries it, never at rest. Same shape as
/// the claim-email and DCR token columns.
fn token_hash(raw: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(raw.as_bytes()))
}

// --- Flash cookie ---------------------------------------------------------

const FLASH_COOKIE_NAME: &str = "forseti_flash";
const FLASH_SALT: &[u8] = b"forseti::flash::v1";

fn flash_codec<'a>(path: &'a str, ttl_secs: u64, secure: bool) -> SignedCookie<'a> {
    SignedCookie {
        name: FLASH_COOKIE_NAME,
        salt: FLASH_SALT,
        ttl_secs,
        secure,
        path,
    }
}

/// Store a flash message to be displayed on the next page-load matching
/// `path`. Returns the `Set-Cookie` header value to append to the
/// redirect response.
pub fn store_flash(
    secret: &Secrets,
    cookie_ttl_seconds: u64,
    path: &str,
    msg: &str,
    secure: bool,
) -> String {
    let codec = flash_codec(path, cookie_ttl_seconds, secure);
    let encoded = codec.encode(secret, msg.as_bytes(), unix_seconds_now());
    codec.set_header(&encoded)
}

/// Read and validate the flash cookie. Returns `(msg, clear_cookie_header)`:
///   * `msg` is the previously-stored flash text, if present and valid.
///   * `clear_cookie_header` is a `Set-Cookie: ...; Max-Age=0` directive
///     the caller should append to the response so the cookie is consumed
///     (one-shot semantics).
pub fn take_flash(
    headers: &HeaderMap,
    secret: &Secrets,
    cookie_ttl_seconds: u64,
    path: &str,
    secure: bool,
) -> (String, Option<String>) {
    let codec = flash_codec(path, cookie_ttl_seconds, secure);
    let raw = crate::cookies::read_cookie(headers, FLASH_COOKIE_NAME);
    let Some(payload) = codec.decode(secret, headers, unix_seconds_now()) else {
        return (String::new(), raw.map(|_| codec.clear_header()));
    };
    let msg = String::from_utf8(payload).unwrap_or_default();
    (msg, Some(codec.clear_header()))
}

// --- Response helpers ----------------------------------------------------

/// 303 redirect to `target` carrying one `Set-Cookie` (typically from [`store_flash`]). A malformed cookie is dropped.
pub(crate) fn redirect_with_cookie(target: &str, cookie: &str) -> Response {
    let mut resp = Redirect::to(target).into_response();
    if let Ok(hv) = axum::http::HeaderValue::from_str(cookie) {
        resp.headers_mut()
            .append(axum::http::header::SET_COOKIE, hv);
    }
    resp
}

/// Append an optional `Set-Cookie` (e.g. the flash-clear from [`take_flash`]) to a response. No-op on `None`.
pub(crate) fn attach_set_cookie(mut resp: Response, cookie: Option<String>) -> Response {
    crate::web::append_set_cookie(&mut resp, cookie);
    resp
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use axum::http::header::COOKIE;

    fn secret() -> crate::secrets::Secrets {
        crate::secrets::Secrets::single(b"flash-test-secret")
    }
    const TTL: u64 = 60;

    fn cookie_value_from_set_cookie(sc: &str) -> String {
        let after_eq = sc.split_once('=').unwrap().1;
        after_eq.split(';').next().unwrap().to_string()
    }

    fn headers_with_flash(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            COOKIE,
            format!("{}={}", FLASH_COOKIE_NAME, value).parse().unwrap(),
        );
        h
    }

    #[test]
    fn flash_round_trip_returns_message() {
        let sc = store_flash(&secret(), TTL, "/admin", "Saved.", false);
        let value = cookie_value_from_set_cookie(&sc);
        let headers = headers_with_flash(&value);
        let (msg, clear) = take_flash(&headers, &secret(), TTL, "/admin", false);
        assert_eq!(msg, "Saved.");
        assert!(clear.is_some());
        assert!(clear.unwrap().contains("Expires=Thu, 01 Jan 1970"));
    }

    #[test]
    fn flash_round_trip_survives_dots_in_payload() {
        let payload = "Saved profile. Welcome back.";
        let sc = store_flash(&secret(), TTL, "/admin", payload, false);
        let value = cookie_value_from_set_cookie(&sc);
        let headers = headers_with_flash(&value);
        let (msg, _) = take_flash(&headers, &secret(), TTL, "/admin", false);
        assert_eq!(msg, payload);
    }

    #[test]
    fn flash_tampered_mac_fails() {
        let sc = store_flash(&secret(), TTL, "/admin", "Saved.", false);
        let value = cookie_value_from_set_cookie(&sc);
        let mut bytes: Vec<u8> = value.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
        let tampered = String::from_utf8(bytes).unwrap();
        let headers = headers_with_flash(&tampered);
        let (msg, clear) = take_flash(&headers, &secret(), TTL, "/admin", false);
        assert_eq!(msg, "");
        assert!(clear.is_some());
    }

    #[test]
    fn flash_missing_cookie_returns_empty() {
        let headers = HeaderMap::new();
        let (result, clear) = take_flash(&headers, &secret(), TTL, "/admin", false);
        assert_eq!(result, "");
        assert!(clear.is_none());
    }

    #[test]
    fn flash_cookie_secure_flag_respected() {
        let sc = store_flash(&secret(), TTL, "/admin", "Saved.", true);
        assert!(sc.contains("Secure"));
        let sc_plain = store_flash(&secret(), TTL, "/admin", "Saved.", false);
        assert!(!sc_plain.contains("Secure"));
    }

    /// Moves the reveal behind `token` to `secs` seconds ago.
    pub(crate) async fn age(db: &DbPool, token: &str, secs: u64) {
        let (token, then) = (token_hash(token), ttl_cutoff(secs));
        let update = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                diesel::update(secret_reveals::table.find(&token))
                    .set(secret_reveals::created_at.eq(&then))
                    .execute(c)
            })?)
        };
        assert_eq!(update.await.unwrap(), 1);
    }

    pub(crate) async fn stored(db: &DbPool, token: &str) -> bool {
        let token = token_hash(token);
        let count = async {
            Ok::<i64, anyhow::Error>(db_interact!(db, |c| {
                secret_reveals::table.find(&token).count().get_result(c)
            })?)
        };
        count.await.unwrap() == 1
    }

    #[tokio::test]
    async fn a_read_goes_by_its_own_ttl_and_leaves_other_rows() {
        let db = crate::db::test_pool().await;
        let claim = claim_token(&db).await;
        let secret = SecretReveal::ClientSecretRotated { secret: "s".into() };
        let secret = store_secret_reveal(&db, TTL, secret).await.unwrap();
        age(&db, &claim, 5 * 60).await;
        age(&db, &secret, TTL + 1).await;

        assert!(take_secret_reveal(&db, TTL, &secret).await.is_none());
        claim_token(&db).await;
        assert!(stored(&db, &claim).await);
        assert!(matches!(
            claim_attempt(&db, CLAIM_CODE_TTL_SECONDS, &claim, 5).await,
            Ok(ClaimAttempt::Payload(_))
        ));
        age(&db, &claim, CLAIM_CODE_TTL_SECONDS + 1).await;
        assert!(matches!(
            claim_attempt(&db, CLAIM_CODE_TTL_SECONDS, &claim, 5).await,
            Ok(ClaimAttempt::Missing)
        ));
    }

    async fn claim_token(db: &DbPool) -> String {
        let reveal = SecretReveal::ClaimEmailCode {
            code: "123456".to_string(),
            identity_id: "id".to_string(),
        };
        store_secret_reveal(db, TTL, reveal).await.unwrap()
    }

    #[tokio::test]
    async fn concurrent_claim_attempts_stop_at_the_cap() {
        let db = crate::db::test_pool().await;
        let token = claim_token(&db).await;
        let attempts = (0..20).map(|_| claim_attempt(&db, TTL, &token, 5));
        let results = futures_util::future::join_all(attempts).await;
        let payloads = results
            .iter()
            .filter(|r| matches!(r, Ok(ClaimAttempt::Payload(_))))
            .count();
        let exhausted = results
            .iter()
            .filter(|r| matches!(r, Ok(ClaimAttempt::Exhausted)))
            .count();
        assert_eq!((payloads, exhausted), (5, 15));
    }

    #[tokio::test]
    async fn exhausted_and_missing_are_told_apart() {
        let db = crate::db::test_pool().await;
        let token = claim_token(&db).await;
        assert!(matches!(
            claim_attempt(&db, TTL, &token, 1).await,
            Ok(ClaimAttempt::Payload(SecretReveal::ClaimEmailCode { .. }))
        ));
        assert!(matches!(
            claim_attempt(&db, TTL, &token, 1).await,
            Ok(ClaimAttempt::Exhausted)
        ));
        assert!(matches!(
            claim_attempt(&db, TTL, "unknown", 1).await,
            Ok(ClaimAttempt::Missing)
        ));
        assert!(take_secret_reveal(&db, TTL, &token).await.is_some());
        assert!(matches!(
            claim_attempt(&db, TTL, &token, 1).await,
            Ok(ClaimAttempt::Missing)
        ));
    }

    #[test]
    fn flash_different_secret_rejects_signature() {
        let sc = store_flash(
            &crate::secrets::Secrets::single(b"secret-a"),
            TTL,
            "/admin",
            "Saved.",
            false,
        );
        let value = cookie_value_from_set_cookie(&sc);
        let headers = headers_with_flash(&value);
        let (msg, _) = take_flash(
            &headers,
            &crate::secrets::Secrets::single(b"secret-b"),
            TTL,
            "/admin",
            false,
        );
        assert_eq!(msg, "");
    }

    #[test]
    fn ttl_cutoff_clamps_oversized_ttls_into_the_past() {
        let now = crate::db::rfc3339(Utc::now());
        for ttl in [u64::MAX, i64::MAX as u64, i64::MAX as u64 / 1000 + 1] {
            assert!(ttl_cutoff(ttl) < now, "ttl {ttl}");
        }
        assert!(ttl_cutoff(TTL) < now);
    }
}
