//! HTTP Basic auth for enrolled hosts on the `/posix/v1/*` resolver API.
//! Credentials are `host_id:secret`; the secret is compared against the stored
//! SHA-256 hash in constant time so a probe can't time its way to a valid secret.

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use subtle::ConstantTimeEq;

use crate::posix::db;
use crate::posix::hash_token;
use crate::state::AppState;

/// An authenticated host enrollment, handed to resolver handlers as a typed
/// argument once HTTP Basic has validated the `host_id:secret` pair.
pub struct RequirePosixHost {
    pub host_id: String,
    pub org_id: String,
    pub force_mfa: bool,
}

/// Parse a `Basic <base64(host_id:secret)>` header into its credential pair.
/// Any deviation (wrong scheme, bad base64, non-utf8, no `:`) yields `None`.
fn parse_basic(header: &str) -> Option<(String, String)> {
    let encoded = header.strip_prefix("Basic ")?;
    let decoded = BASE64.decode(encoded).ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (id, secret) = creds.split_once(':')?;
    Some((id.to_string(), secret.to_string()))
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic")],
        "",
    )
        .into_response()
}

impl<S> FromRequestParts<S> for RequirePosixHost
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = crate::extractors::app_state(parts, state).await;

        let Some((host_id, secret)) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_basic)
        else {
            return Err(unauthorized());
        };

        let row = match db::host_by_id(&app_state.db, &host_id).await {
            Ok(Some(row)) => row,
            // Unknown host and bad secret both 401: never leak which.
            Ok(None) => return Err(unauthorized()),
            // 503, not 401: the daemon reads 401/403 as a refusal and drops its offline path.
            Err(e) => {
                tracing::error!(error = ?e, host_id, "posix host auth: db lookup failed");
                return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
        };

        // Constant-time compare; ct_eq is false on length mismatch.
        let computed = hash_token(&secret);
        if !bool::from(row.secret_hash.as_bytes().ct_eq(computed.as_bytes())) {
            return Err(unauthorized());
        }

        // Skip the last_seen write unless the row is stale (>60s) so a busy
        // resolver doesn't write per lookup. Best-effort: never fails the request.
        let now = Utc::now();
        let stale = row
            .last_seen_at
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|seen| (now - seen.with_timezone(&Utc)).num_seconds() > 60)
            .unwrap_or(true);
        if stale
            && let Err(e) =
                db::touch_last_seen(&app_state.db, &host_id, &crate::db::rfc3339(now)).await
        {
            tracing::warn!(error = ?e, host_id, "posix host auth: last_seen touch failed");
        }

        Ok(RequirePosixHost {
            host_id,
            org_id: row.org_id.clone(),
            force_mfa: row.force_mfa != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_basic_header() {
        // base64("host-1:s3cret") = "aG9zdC0xOnMzY3JldA=="
        assert_eq!(
            parse_basic("Basic aG9zdC0xOnMzY3JldA=="),
            Some(("host-1".to_string(), "s3cret".to_string()))
        );
        assert_eq!(parse_basic("Bearer aG9zdC0xOnMzY3JldA=="), None);
        assert_eq!(parse_basic("Basic !!!notbase64"), None);
        assert_eq!(parse_basic("garbage"), None);
        // base64("host-1") = "aG9zdC0x", no colon, so no credential pair.
        assert_eq!(parse_basic("Basic aG9zdC0x"), None);
        // base64("host-1:a:b") = "aG9zdC0xOmE6Yg==", split on the first colon.
        assert_eq!(
            parse_basic("Basic aG9zdC0xOmE6Yg=="),
            Some(("host-1".to_string(), "a:b".to_string()))
        );
    }

    #[tokio::test]
    async fn a_db_error_in_host_auth_is_503_not_401() {
        let h = crate::posix::test_harness::ResolverHarness::new().await;
        let dropped: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(h.db(), |conn| {
                use diesel::RunQueryDsl;
                diesel::sql_query("DROP TABLE host_enrollments").execute(conn)
            })?)
        }
        .await;
        dropped.unwrap();

        let resp = h.get("/posix/v1/passwd").await;
        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.body
        );
        assert!(resp.body.is_empty(), "{}", resp.body);
        assert!(!resp.headers.contains_key(header::WWW_AUTHENTICATE));
    }
}
