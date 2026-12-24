//! Router harness for resolver handler tests: the real `/posix/v1/*` router on
//! a fresh test DB with one enrolled host, and requests sent as that host from
//! a chosen peer address.

use std::net::{IpAddr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use tower::ServiceExt as _;

use crate::config::AppConfig;
use crate::db::DbPool;
use crate::state::AppState;

const COOKIE_SECRET: &[u8] = &[0x42; 32];

pub(crate) const HOST_ID: &str = "host-1";
pub(crate) const HOST_SECRET: &str = "host-1-secret";
pub(crate) const ORG_ID: &str = "org-1";
/// Peer address of requests that don't name one.
pub(crate) const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));

pub(crate) struct ResolverHarness {
    pub(crate) state: AppState,
    router: Router,
}

pub(crate) struct TestResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

impl TestResponse {
    pub(crate) fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).expect("JSON body")
    }
}

/// `Authorization` value for HTTP Basic `host_id:secret`.
pub(crate) fn basic_auth(host_id: &str, secret: &str) -> String {
    format!("Basic {}", BASE64.encode(format!("{host_id}:{secret}")))
}

impl ResolverHarness {
    pub(crate) async fn new() -> Self {
        Self::with_config(AppConfig::test_fixture()).await
    }

    /// The resolver router built from `cfg`, with host [`HOST_ID`] enrolled in [`ORG_ID`].
    pub(crate) async fn with_config(cfg: AppConfig) -> Self {
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(COOKIE_SECRET),
        );
        Self::with_state(AppState::for_test(cfg, db, identity, COOKIE_SECRET)).await
    }

    /// [`with_config`](Self::with_config) on an existing state.
    pub(crate) async fn with_state(state: AppState) -> Self {
        crate::posix::db::insert_host(
            &state.db,
            HOST_ID,
            "host-1.example",
            &crate::posix::hash_token(HOST_SECRET),
            ORG_ID,
            false,
            None,
        )
        .await
        .expect("enroll host");
        let router = super::resolver::router(state.clone()).with_state(state.clone());
        Self { state, router }
    }

    pub(crate) fn db(&self) -> &DbPool {
        &self.state.db
    }

    /// GET as the enrolled host from [`PEER`].
    pub(crate) async fn get(&self, uri: &str) -> TestResponse {
        self.get_from(PEER, uri).await
    }

    /// GET as the enrolled host from `peer`.
    pub(crate) async fn get_from(&self, peer: IpAddr, uri: &str) -> TestResponse {
        let req = Request::get(uri)
            .header(header::AUTHORIZATION, basic_auth(HOST_ID, HOST_SECRET))
            .body(Body::empty())
            .expect("valid test request");
        self.send(req, peer).await
    }

    /// JSON POST as the enrolled host from [`PEER`].
    pub(crate) async fn post_json(&self, uri: &str, body: &serde_json::Value) -> TestResponse {
        let req = Request::post(uri)
            .header(header::AUTHORIZATION, basic_auth(HOST_ID, HOST_SECRET))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .expect("valid test request");
        self.send(req, PEER).await
    }

    /// Sends `req` unchanged from `peer`; the caller sets any credential.
    pub(crate) async fn send(&self, mut req: Request<Body>, peer: IpAddr) -> TestResponse {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(peer, 40_000)));
        let resp = self
            .router
            .clone()
            .oneshot(req)
            .await
            .expect("router is infallible");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        TestResponse {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_enrolled_host_is_served_and_a_wrong_secret_is_not() {
        let h = ResolverHarness::new().await;
        let ok = h.get("/posix/v1/passwd").await;
        assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
        assert_eq!(ok.json(), serde_json::json!([]));
        let host = crate::posix::db::host_by_id(h.db(), HOST_ID)
            .await
            .unwrap()
            .unwrap();
        assert!(host.last_seen_at.is_some());

        let req = Request::get("/posix/v1/passwd")
            .header(header::AUTHORIZATION, basic_auth(HOST_ID, "wrong"))
            .body(Body::empty())
            .unwrap();
        let refused = h.send(req, PEER).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert!(refused.headers.contains_key(header::WWW_AUTHENTICATE));

        let posted = h
            .post_json(
                "/posix/v1/offline_audit",
                &serde_json::json!({ "events": [] }),
            )
            .await;
        assert!(posted.status.is_success(), "{}", posted.status);
    }
}
