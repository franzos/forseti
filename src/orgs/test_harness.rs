//! Router harness for org page handler tests: a licensed test state behind
//! the real CSRF middleware, a signed-in identity injected as the cached
//! whoami, and same-origin form POSTs carrying a Forseti-signed CSRF token.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use tower::ServiceExt as _;

use crate::audit::{AuditFilter, AuditRow};
use crate::backend::identity::{Aal, Identity, Session, VerifiableAddress, WhoamiOutcome};
use crate::commercial::license::{Feature, License, LicenseStatus};
use crate::commercial::{GRACE_DAYS, LicenseHandle};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::orgs::middleware::CachedWhoami;
use crate::state::AppState;

const COOKIE_SECRET: &[u8] = &[0x42; 32];

pub(crate) struct OrgHarness {
    pub(crate) state: AppState,
    router: Router,
    csrf_token: String,
}

/// A signed-in identity, its email verified unless `verified` is cleared.
pub(crate) struct Actor {
    pub(crate) identity_id: String,
    pub(crate) email: String,
    /// Org id sent in the signed active-org cookie.
    pub(crate) active_org: Option<String>,
    pub(crate) aal2: bool,
    pub(crate) verified: bool,
}

impl Actor {
    pub(crate) fn new(identity_id: &str, email: &str) -> Self {
        Self {
            identity_id: identity_id.to_string(),
            email: email.to_string(),
            active_org: None,
            aal2: false,
            verified: true,
        }
    }

    fn session(&self) -> Session {
        Session {
            id: format!("sess-{}", self.identity_id),
            active: Some(true),
            authenticated_at: Some(crate::db::now_rfc3339()),
            authenticator_assurance_level: self.aal2.then_some(Aal::Aal2),
            identity: Some(Box::new(Identity {
                id: self.identity_id.clone(),
                traits: Some(serde_json::json!({ "email": self.email })),
                verifiable_addresses: Some(vec![VerifiableAddress {
                    value: self.email.clone(),
                    via: "email".into(),
                    status: "completed".into(),
                    verified: self.verified,
                    ..Default::default()
                }]),
                ..Default::default()
            })),
            ..Default::default()
        }
    }
}

/// Adds members `bulk-0000`.. to `org_id` in one statement, all with an
/// `added_at` older than any row the app writes.
pub(crate) async fn insert_bulk_members(db: &DbPool, org_id: &str, n: usize) {
    use crate::schema::organization_members as om;
    use diesel::prelude::*;
    let org = org_id.to_string();
    let inserted: anyhow::Result<usize> = async {
        Ok(crate::db_interact!(db, |conn| {
            let rows: Vec<_> = (0..n)
                .map(|i| {
                    (
                        om::org_id.eq(org.clone()),
                        om::identity_id.eq(format!("bulk-{i:04}")),
                        om::role.eq("member"),
                        om::added_at.eq("2000-01-01T00:00:00Z"),
                    )
                })
                .collect();
            diesel::insert_into(om::table).values(&rows).execute(conn)
        })?)
    }
    .await;
    assert_eq!(inserted.expect("bulk insert members"), n);
}

pub(crate) struct TestResponse {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: String,
}

impl TestResponse {
    pub(crate) fn location(&self) -> Option<&str> {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
    }
}

impl OrgHarness {
    /// Org routers on a fresh in-memory DB, licensed for the Orgs feature.
    pub(crate) async fn new() -> Self {
        Self::with_config(AppConfig::test_fixture()).await
    }

    pub(crate) async fn with_config(cfg: AppConfig) -> Self {
        let license = LicenseHandle::new(
            LicenseStatus::Active(License {
                license_id: "test".into(),
                customer: "Test Co".into(),
                email: "t@example.com".into(),
                issued_at: chrono::Utc::now(),
                expires_at: None,
                features: vec![Feature::Orgs],
                max_orgs: None,
                max_seats: None,
            }),
            GRACE_DAYS,
        );
        Self::with_license(cfg, license).await
    }

    /// The identity store holds exactly these `(id, email, verified)`.
    pub(crate) async fn with_identities(known: &[(&'static str, &'static str, bool)]) -> Self {
        let known = known.to_vec();
        #[cfg(feature = "identity-ory")]
        {
            use axum::extract::Path;
            use axum::response::IntoResponse as _;
            let app = Router::new().route(
                "/admin/identities/{id}",
                axum::routing::get(move |Path(id): Path<String>| async move {
                    let Some((id, email, verified)) = known.iter().find(|k| k.0 == id) else {
                        const GONE: &str =
                            include_str!("../ory/fixtures/kratos/error_identity_not_found.json");
                        return (StatusCode::NOT_FOUND, GONE).into_response();
                    };
                    axum::Json(serde_json::json!({
                        "id": id,
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": email },
                        "verifiable_addresses": [{
                            "value": email,
                            "verified": verified,
                            "via": "email",
                            "status": "completed",
                        }],
                    }))
                    .into_response()
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut cfg = AppConfig::test_fixture();
            cfg.kratos.admin_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self::with_config(cfg).await
        }
        #[cfg(feature = "identity-native")]
        {
            use crate::schema::identities;
            use diesel::prelude::*;
            let h = Self::new().await;
            let now = crate::db::now_rfc3339();
            let planted: anyhow::Result<()> = async {
                Ok(crate::db_interact!(h.db(), |conn| {
                    for (id, email, verified) in known {
                        let verified_at = verified.then_some(&now);
                        diesel::insert_into(identities::table)
                            .values((
                                identities::id.eq(id),
                                identities::email.eq(email),
                                identities::email_norm.eq(email.to_lowercase()),
                                identities::email_verified_at.eq(verified_at),
                                identities::first_verified_at.eq(verified_at),
                                identities::state.eq("active"),
                                identities::state_changed_at.eq(&now),
                                identities::created_at.eq(&now),
                                identities::updated_at.eq(&now),
                            ))
                            .execute(conn)?;
                    }
                    diesel::QueryResult::Ok(())
                })?)
            }
            .await;
            planted.unwrap();
            h
        }
    }

    pub(crate) async fn with_license(cfg: AppConfig, license: LicenseHandle) -> Self {
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(COOKIE_SECRET),
        );
        let mut state = AppState::for_test(cfg, db, identity, COOKIE_SECRET);
        state.license = license;
        let (csrf_token, _) = crate::csrf::ensure_csrf_cookie(
            &HeaderMap::new(),
            &crate::secrets::Secrets::single(COOKIE_SECRET),
            state.cfg.self_.is_https(),
        );
        let router = Router::new()
            .merge(super::settings_page::router())
            .merge(super::invite::router())
            .merge(super::join::router())
            .merge(super::domain_prompt::router())
            .merge(crate::accounts::router())
            .merge(crate::admin::router())
            .merge(crate::settings::router(&state.cfg));
        #[cfg(feature = "identity-native")]
        let router = router.merge(crate::identity_native::routes::router(&state.cfg));
        let router = router
            .route_layer(axum::middleware::from_fn_with_state(
                state.clone(),
                crate::csrf::middleware,
            ))
            .with_state(state.clone());
        Self {
            state,
            router,
            csrf_token,
        }
    }

    pub(crate) fn db(&self) -> &DbPool {
        &self.state.db
    }

    pub(crate) async fn sql(&self, statement: &'static str) {
        let ran: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(self.db(), |conn| {
                use diesel::RunQueryDsl;
                diesel::sql_query(statement).execute(conn)
            })?)
        }
        .await;
        ran.expect("test statement");
    }

    /// Every UPDATE of an org row hits zero rows, as if the org went after the handler's lookup.
    pub(crate) async fn lose_orgs_at_the_lock(&self) {
        self.sql(
            "CREATE TRIGGER orgs_gone BEFORE UPDATE ON organizations \
             BEGIN SELECT RAISE(IGNORE); END",
        )
        .await;
    }

    pub(crate) async fn get(&self, uri: &str, actor: &Actor) -> TestResponse {
        self.send(
            Request::get(uri),
            Some(actor),
            &self.csrf_token,
            "",
            Body::empty(),
        )
        .await
    }

    /// GET without a session.
    pub(crate) async fn get_anonymous(&self, uri: &str) -> TestResponse {
        self.send(Request::get(uri), None, &self.csrf_token, "", Body::empty())
            .await
    }

    /// GET the redirect target of `resp`, carrying the cookies it set.
    pub(crate) async fn follow(&self, resp: &TestResponse, actor: &Actor) -> TestResponse {
        let uri = resp.location().expect("redirect has a Location");
        let set: Vec<&str> = resp
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()?.split(';').next())
            .collect();
        self.send(
            Request::get(uri),
            Some(actor),
            &self.csrf_token,
            &set.join("; "),
            Body::empty(),
        )
        .await
    }

    /// Same-origin form POST with the signed CSRF cookie and a matching `_csrf` field.
    pub(crate) async fn post_form(
        &self,
        uri: &str,
        actor: &Actor,
        fields: &[(&str, &str)],
    ) -> TestResponse {
        self.post_form_with_csrf(uri, actor, &self.csrf_token, &self.csrf_token, fields)
            .await
    }

    async fn post_form_with_csrf(
        &self,
        uri: &str,
        actor: &Actor,
        cookie_token: &str,
        form_token: &str,
        fields: &[(&str, &str)],
    ) -> TestResponse {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        body.append_pair("_csrf", form_token);
        body.extend_pairs(fields);
        // What a browser sends for a form POST from a Forseti page under `Referrer-Policy: no-referrer`.
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ORIGIN, "null")
            .header("sec-fetch-site", "same-origin");
        self.send(
            req,
            Some(actor),
            cookie_token,
            "",
            Body::from(body.finish()),
        )
        .await
    }

    /// Same-origin multipart POST with the signed CSRF cookie and a matching `_csrf` part.
    pub(crate) async fn post_multipart(
        &self,
        uri: &str,
        actor: &Actor,
        parts: &[(&str, &[u8])],
    ) -> TestResponse {
        const BOUNDARY: &str = "XbndY";
        let mut body = Vec::new();
        for (name, value) in [("_csrf", self.csrf_token.as_bytes())].iter().chain(parts) {
            body.extend_from_slice(
                format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                    .as_bytes(),
            );
            body.extend_from_slice(value);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        let req = Request::post(uri)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .header(header::ORIGIN, "null")
            .header("sec-fetch-site", "same-origin");
        self.send(req, Some(actor), &self.csrf_token, "", Body::from(body))
            .await
    }

    /// Audit rows with `action`, up to 200.
    pub(crate) async fn audit(&self, action: &str) -> Vec<AuditRow> {
        crate::audit::query(
            self.db(),
            AuditFilter {
                action_exact: Some(action.to_string()),
                limit: 200,
                ..Default::default()
            },
        )
        .await
        .expect("audit query")
        .0
    }

    async fn send(
        &self,
        req: axum::http::request::Builder,
        actor: Option<&Actor>,
        csrf_cookie: &str,
        extra_cookies: &str,
        body: Body,
    ) -> TestResponse {
        let secure = self.state.cfg.self_.is_https();
        let mut cookies = format!("{}={csrf_cookie}", crate::csrf::csrf_cookie_name(secure));
        if !extra_cookies.is_empty() {
            cookies.push_str("; ");
            cookies.push_str(extra_cookies);
        }
        if let Some(org) = actor.and_then(|a| a.active_org.as_ref()) {
            let set = super::cookie::set_active_org_cookie(
                &crate::secrets::Secrets::single(COOKIE_SECRET),
                self.state.cfg.orgs.active_org_cookie_ttl_seconds,
                org,
                secure,
            );
            let pair = set
                .split(';')
                .next()
                .expect("Set-Cookie has a name=value pair");
            cookies.push_str("; ");
            cookies.push_str(pair);
        }
        let mut req = req
            .header(header::COOKIE, cookies)
            .body(body)
            .expect("valid test request");
        let whoami = match actor {
            Some(actor) => WhoamiOutcome::Ok(Box::new(actor.session())),
            None => WhoamiOutcome::None,
        };
        req.extensions_mut()
            .insert(CachedWhoami(std::sync::Arc::new(whoami)));
        // The per-IP rate limits key on it.
        let peer: std::net::SocketAddr = "192.0.2.7:443".parse().expect("an address");
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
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
    async fn csrf_layer_refuses_unsigned_and_mismatched_tokens() {
        let h = OrgHarness::new().await;
        let actor = Actor::new("ident-1", "u@acme.test");
        let fields = [("token", "missing")];

        let ok = h.post_form("/invite/accept", &actor, &fields).await;
        assert_ne!(ok.status, StatusCode::FORBIDDEN, "{}", ok.body);

        let unsigned = h
            .post_form_with_csrf("/invite/accept", &actor, "unsigned", "unsigned", &fields)
            .await;
        assert_eq!(unsigned.status, StatusCode::FORBIDDEN);

        let (other, _) = crate::csrf::ensure_csrf_cookie(
            &HeaderMap::new(),
            &crate::secrets::Secrets::single(COOKIE_SECRET),
            false,
        );
        let mismatched = h
            .post_form_with_csrf("/invite/accept", &actor, &h.csrf_token, &other, &fields)
            .await;
        assert_eq!(mismatched.status, StatusCode::FORBIDDEN);
    }
}
