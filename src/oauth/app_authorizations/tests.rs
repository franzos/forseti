use axum::http::StatusCode;

use crate::audit::action;
use crate::backend::OAuthBackend as _;
use crate::db::DbPool;
use crate::identity::delete::{
    DeleteActor, DeleteEnv, DeleteError, DeleteReason, DeleteRequest, DeletionReport,
    delete_identity,
};
use crate::oauth_client_metadata as ocm;
use crate::orgs::test_harness::{Actor, OrgHarness, TestResponse};
use crate::orgs::{self, DEFAULT_ORG_ID, Role, teams};

/// Not the Default org; the user is in its team "Staff" and in Default's team "Old".
const ACME: &str = "acme-id";
const DELETION_URL: &str = "https://app.example/deleted";
const APP: &str = "app";
const SECRET: &str = "app-secret-0123456789";
const REDIRECT: &str = "https://app.example/cb";
const OPERATOR: &str = "op@example.com";
const SCOPE: &[&str] = &["openid", "offline_access", "groups"];

/// Kratos and Hydra behind one address.
#[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
mod stub {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::{IntoResponse as _, Response};
    use serde_json::json;

    use super::{APP, SCOPE};

    pub(super) struct Script {
        /// What Kratos lists, the fixture's user first.
        pub(super) identities: Vec<String>,
        /// Kratos's answer to a listing.
        pub(super) listing: StatusCode,
        /// Hydra's answer to a lookup of the client.
        pub(super) client: StatusCode,
        /// Hydra's answer to a consent revoke.
        pub(super) revoke: StatusCode,
        /// How many consent revokes Hydra refuses first.
        pub(super) conflicts: usize,
        /// Hydra's answer to a listing of consents.
        pub(super) consents: StatusCode,
        /// Whether Hydra lists the consent.
        pub(super) live: bool,
        /// `METHOD path?query` of every call.
        pub(super) log: Vec<String>,
    }

    pub(super) type Ory = Arc<Mutex<Script>>;

    fn answer(ory: &Ory, method: &Method, uri: &Uri, body: &[u8]) -> Response {
        const OAUTH: &str = "/admin/oauth2/auth";
        let mut ory = ory.lock().unwrap();
        ory.log.push(format!("{method} {uri}"));
        let client = json!({
            "client_id": APP,
            "metadata": {"forseti": {"account_deletion_url": super::DELETION_URL}},
        });
        let user = ory.identities[0].clone();
        let identity = |id: &str| {
            json!({
                "id": id,
                "schema_id": "default",
                "schema_url": "",
                "state": if id == user { "active" } else { "inactive" },
                "traits": {"email": "t@x.test"},
            })
        };
        let path = uri.path();
        if path == format!("/admin/identities/{user}") && method != Method::DELETE {
            return Json(identity(&user)).into_response();
        }
        if path == "/admin/identities" {
            if ory.listing != StatusCode::OK {
                return ory.listing.into_response();
            }
            let query: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(uri.query().unwrap().as_bytes())
                    .into_owned()
                    .collect();
            let after = query.get("page_token");
            let start = after.map_or(0, |t| {
                ory.identities.iter().position(|i| i == t).unwrap() + 1
            });
            let size = query["page_size"].parse().unwrap();
            let page = ory.identities.iter().skip(start).take(size);
            return Json(page.map(|i| identity(i)).collect::<Vec<_>>()).into_response();
        }
        if path == "/self-service/settings/flows" {
            return Json(json!({
                "id": "f",
                "type": "browser",
                "issued_at": "2026-12-01T00:00:00Z",
                "expires_at": "2999-01-01T00:00:00Z",
                "request_url": "http://localhost/",
                "state": "show_form",
                "identity": identity(&user),
                "ui": {"action": "http://localhost/", "method": "POST", "nodes": []},
            }))
            .into_response();
        }
        if path == "/admin/clients" && method == Method::POST {
            let mut created: serde_json::Value = serde_json::from_slice(body).unwrap();
            created["client_id"] = json!("created");
            return Json(created).into_response();
        }
        if path == format!("/admin/clients/{APP}") {
            return match *method {
                Method::GET if ory.client != StatusCode::OK => ory.client.into_response(),
                Method::GET => Json(client).into_response(),
                _ => Json(serde_json::from_slice::<serde_json::Value>(body).unwrap_or(client))
                    .into_response(),
            };
        }
        if path == format!("{OAUTH}/requests/consent") {
            return Json(json!({
                "subject": user,
                "request_url": "https://hydra.example.com/oauth2/auth?client_id=app",
                "requested_scope": SCOPE,
                "client": client,
                "login_session_id": "sid-1",
                "consent_request_id": "cr-1",
            }))
            .into_response();
        }
        if path == format!("{OAUTH}/requests/consent/accept") {
            ory.live = true;
            return Json(json!({"redirect_to": "https://hydra.example.com/next"})).into_response();
        }
        if path == format!("{OAUTH}/sessions/consent") {
            if method == Method::DELETE {
                if ory.conflicts > 0 {
                    ory.conflicts -= 1;
                    return StatusCode::BAD_REQUEST.into_response();
                }
                ory.live &= ory.revoke != StatusCode::NO_CONTENT;
                return ory.revoke.into_response();
            }
            if ory.consents != StatusCode::OK {
                return ory.consents.into_response();
            }
            if ory.live {
                return Json(json!([{"consent_request": {"client": client}}])).into_response();
            }
        }
        if method == Method::DELETE {
            return StatusCode::NO_CONTENT.into_response();
        }
        Json(json!([])).into_response()
    }

    pub(super) async fn start() -> (Ory, String) {
        let ory = Arc::new(Mutex::new(Script {
            identities: vec!["00000000-0000-0000-0000-000000000001".to_string()],
            listing: StatusCode::OK,
            client: StatusCode::OK,
            revoke: StatusCode::NO_CONTENT,
            conflicts: 0,
            consents: StatusCode::OK,
            live: false,
            log: Vec::new(),
        }));
        let shared = ory.clone();
        let app = axum::Router::new().fallback(
            move |method: Method, uri: Uri, body: axum::body::Bytes| {
                let answer = answer(&shared, &method, &uri, &body);
                async move { answer }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (ory, base)
    }
}

/// A user and the operator's client `app`, which registered a deletion URL.
struct Fixture {
    h: OrgHarness,
    operator: Actor,
    user: String,
    app: String,
    #[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
    ory: stub::Ory,
    /// The public URL of a real Hydra; empty on the stub.
    #[cfg(feature = "oauth-ory")]
    hydra: String,
}

impl Fixture {
    async fn new() -> Self {
        Self::on(None).await
    }

    /// With Hydra's `(admin, public)`, a new client there instead of the stub's.
    async fn on(hydra: Option<(String, String)>) -> Self {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec![OPERATOR.to_string()];
        #[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
        let (ory, base) = stub::start().await;
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.admin_url.clone_from(&base);
            cfg.kratos.public_url.clone_from(&base);
        }
        let real = hydra.is_some();
        let app = if real {
            format!("{APP}-{}", uuid::Uuid::new_v4())
        } else {
            APP.to_string()
        };
        #[cfg(feature = "oauth-ory")]
        let hydra = {
            let (admin, public) = hydra.unwrap_or((base, String::new()));
            cfg.hydra.admin_url = admin;
            public
        };
        let h = OrgHarness::with_config(cfg).await;
        #[cfg(feature = "oauth-native")]
        h.state.oauth.init().await.unwrap();
        #[cfg(feature = "identity-ory")]
        let user = ory.lock().unwrap().identities[0].clone();
        #[cfg(feature = "identity-native")]
        let user = {
            use crate::backend::IdentityBackend as _;
            let identity = &h.state.identity;
            let created = identity
                .admin_create_identity_verified("default", "t@x.test", "T", "X")
                .await;
            created.unwrap().unwrap().id
        };
        #[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
        {
            ory.lock().unwrap().identities = vec![user.clone()];
        }
        let now = chrono::Utc::now();
        let source = ocm::source::ADMIN;
        ocm::insert_form_created(h.db(), &app, OPERATOR, DEFAULT_ORG_ID, None, source, now)
            .await
            .unwrap();
        orgs::create_org(h.db(), ACME, "acme", "Acme", None)
            .await
            .unwrap();
        for (org, name) in [(DEFAULT_ORG_ID, "Old"), (ACME, "Staff")] {
            orgs::db::add_member_race_safe(h.db(), &user, org, Role::Member)
                .await
                .unwrap();
            let team = teams::create_team(h.db(), org, name, None).await.unwrap();
            teams::add_member(h.db(), org, &team.id, &user)
                .await
                .unwrap();
        }
        let mut operator = Actor::new("ident-op", OPERATOR);
        operator.aal2 = true;
        let f = Self {
            h,
            operator,
            user,
            app,
            #[cfg(any(feature = "identity-ory", feature = "oauth-ory"))]
            ory,
            #[cfg(feature = "oauth-ory")]
            hydra,
        };
        if real || cfg!(feature = "oauth-native") {
            f.create_client().await;
        }
        f
    }

    /// Identities `bulk-000` to `bulk-259`, disabled, listed after the user's page is full.
    async fn add_disabled_identities(&self) {
        #[cfg(feature = "identity-ory")]
        {
            let ids = (0..260).map(|i| format!("bulk-{i:03}"));
            self.ory.lock().unwrap().identities.extend(ids);
        }
        #[cfg(feature = "identity-native")]
        self.h
            .sql(
                "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < 259) \
                 INSERT INTO identities (id, email, email_norm, state, state_changed_at, \
                 created_at, updated_at) SELECT printf('bulk-%03d', i), \
                 printf('b%03d@x.test', i), printf('b%03d@x.test', i), 'inactive', \
                 '2026-01-01', '2026-01-01', '2026-01-01' FROM n",
            )
            .await;
    }

    #[cfg(feature = "oauth-ory")]
    async fn fail_identity_listing(&self, fail: bool) {
        #[cfg(feature = "identity-ory")]
        {
            self.ory.lock().unwrap().listing = if fail {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::OK
            };
        }
        #[cfg(feature = "identity-native")]
        self.h
            .sql(if fail {
                "ALTER TABLE identities RENAME TO identities_gone"
            } else {
                "ALTER TABLE identities_gone RENAME TO identities"
            })
            .await;
    }

    /// The subjects Hydra was asked to revoke the app's grants of.
    #[cfg(feature = "oauth-ory")]
    fn revoked(&self) -> Vec<String> {
        let sent = self.ory.lock().unwrap().log.clone();
        let mut subjects: Vec<String> = sent
            .iter()
            .filter_map(|e| e.strip_prefix("DELETE /admin/oauth2/auth/sessions/consent?subject="))
            .filter_map(|e| e.strip_suffix("&client=app"))
            .map(str::to_string)
            .collect();
        subjects.sort_unstable();
        subjects
    }

    async fn create_client(&self) {
        let strings = |v: &[&str]| Some(v.iter().map(ToString::to_string).collect());
        let client = crate::backend::oauth::OAuthClient {
            client_id: Some(self.app.clone()),
            client_name: Some("App".to_string()),
            client_secret: Some(SECRET.to_string()),
            grant_types: strings(&["authorization_code", "refresh_token"]),
            response_types: strings(&["code"]),
            redirect_uris: strings(&[REDIRECT]),
            scope: Some(SCOPE.join(" ")),
            token_endpoint_auth_method: Some("client_secret_basic".to_string()),
            metadata: Some(serde_json::json!({"forseti": {
                "client_type": "web_app",
                "account_deletion_url": DELETION_URL,
            }})),
            ..Default::default()
        };
        self.h.state.oauth.create_client(client).await.unwrap();
    }

    /// The user signs in to the app and clicks Allow.
    async fn authorize(&self) -> axum::response::Response {
        #[cfg(feature = "oauth-ory")]
        let challenge = "ch";
        #[cfg(feature = "oauth-native")]
        let challenge = &self.consent_challenge(&self.user).await.1;
        self.allow(challenge, &self.user).await
    }

    async fn allow(&self, challenge: &str, who: &str) -> axum::response::Response {
        crate::oauth::consent::allow(&self.h.state, challenge, who, SCOPE).await
    }

    #[cfg(feature = "oauth-native")]
    async fn consent_challenge(
        &self,
        who: &str,
    ) -> (crate::oauth_native::test_support::Started, String) {
        let oauth = &self.h.state.oauth;
        crate::oauth_native::test_support::consent_for(oauth, &self.app, SCOPE, who).await
    }

    /// Signs `who` in, redeems the code and returns the token response.
    async fn sign_in(&self, who: &str) -> serde_json::Value {
        #[cfg(feature = "oauth-ory")]
        let code = {
            let browser = reqwest::Client::builder()
                .cookie_store(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let next = async |url: &str, param: &str| -> String {
                let resp = browser.get(url).send().await.unwrap();
                let to = resp.headers()["location"].to_str().unwrap().to_string();
                let to = url::Url::parse(&to).unwrap();
                let value = to.query_pairs().find(|(k, _)| k == param);
                value.unwrap_or_else(|| panic!("{to}")).1.into_owned()
            };
            let start = format!(
                "{}/oauth2/auth?client_id={}&response_type=code&redirect_uri={REDIRECT}\
                 &scope={}&state=0123456789",
                self.hydra,
                self.app,
                SCOPE.join("+"),
            );
            let login = next(&start, "login_challenge").await;
            let accept = crate::backend::oauth::LoginAccept {
                subject: who.to_string(),
                remember: true,
                remember_for: 0,
                amr: Vec::new(),
                acr: None,
                auth_time: chrono::Utc::now(),
            };
            let oauth = &self.h.state.oauth;
            let accepted = oauth.accept_login_request(&login, accept).await.unwrap();
            let consent = next(&accepted.redirect_to, "consent_challenge").await;
            let target = continue_target(self.allow(&consent, who).await).await;
            next(&target, "code").await
        };
        #[cfg(feature = "oauth-native")]
        let code = {
            let (started, consent) = self.consent_challenge(who).await;
            let target = continue_target(self.allow(&consent, who).await).await;
            let oauth = &self.h.state.oauth;
            crate::oauth_native::test_support::code_at(oauth, &started, &target).await
        };
        let grant = [
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
        ];
        let (status, body) = self.token(&grant).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    async fn refresh(&self, tokens: &serde_json::Value) -> (u16, serde_json::Value) {
        let refresh_token = tokens["refresh_token"].as_str().unwrap();
        self.token(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
        .await
    }

    async fn token(&self, form: &[(&str, &str)]) -> (u16, serde_json::Value) {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let req = axum::http::Request::post("/oauth2/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("authorization", basic(&self.app, SECRET));
        self.oauth(req.body(body).unwrap()).await
    }

    async fn userinfo(&self, tokens: &serde_json::Value) -> u16 {
        let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
        let req = axum::http::Request::get("/userinfo").header("authorization", bearer);
        self.oauth(req.body(String::new()).unwrap()).await.0
    }

    /// `req` at the OAuth server's public side.
    async fn oauth(&self, req: axum::http::Request<String>) -> (u16, serde_json::Value) {
        #[cfg(feature = "oauth-ory")]
        {
            let url = format!("{}{}", self.hydra, req.uri());
            let sent = reqwest::Client::new()
                .request(req.method().clone(), url)
                .headers(req.headers().clone())
                .body(req.into_body());
            let resp = sent.send().await.unwrap();
            let status = resp.status().as_u16();
            (status, resp.json().await.unwrap_or_default())
        }
        #[cfg(feature = "oauth-native")]
        {
            use tower::ServiceExt as _;
            let state = &self.h.state;
            let app = crate::oauth_native::routes::router(&state.cfg).with_state(state.clone());
            let req = crate::oauth_native::test_support::with_peer(req.map(Into::into));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status().as_u16();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await;
            let body = serde_json::from_slice(&body.unwrap()).unwrap_or_default();
            (status, body)
        }
    }

    async fn confirm(&self, uri: &str) -> TestResponse {
        let resp = self
            .h
            .post_form(uri, &self.operator, &[("confirm", "yes")])
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{uri}: {}", resp.body);
        resp
    }

    /// As if every consent dated from before the upgrade, with the migration run since.
    async fn forget_records(&self) {
        for table in [
            "DELETE FROM app_authorizations",
            "DELETE FROM hydra_consent_grants",
        ] {
            self.h.sql(table).await;
        }
        #[cfg(feature = "oauth-native")]
        {
            const UP: &str =
                include_str!("../../../migrations/sqlite/20261228000002_app_authorizations/up.sql");
            let start = UP.find("INSERT INTO app_authorizations").unwrap();
            let end = start + UP[start..].find(';').unwrap();
            self.h.sql(&UP[start..end]).await;
        }
    }

    /// The apps a deletion of `who` would tell.
    async fn would_tell(&self, who: &str) -> Vec<String> {
        let clients =
            crate::identity::delete::notified_clients(self.h.db(), &self.h.state.oauth, who).await;
        clients.unwrap().into_iter().map(|c| c.client_id).collect()
    }

    async fn disable(&self) {
        self.confirm(&format!("/admin/identities/{}/disable", self.user))
            .await;
        assert_eq!(self.live().await, 0);
    }

    /// The user's grants the OAuth server lists.
    async fn live(&self) -> usize {
        let oauth = &self.h.state.oauth;
        let consents = oauth.list_consent_sessions_by_subject(&self.user).await;
        consents.unwrap().len()
    }

    async fn authorized(&self) -> Vec<String> {
        let rows = super::for_subject(self.h.db(), &self.user).await.unwrap();
        rows.into_iter().map(|r| r.client_id).collect()
    }

    /// The operator saves the client form with this claim org.
    async fn save(&self, claim_org: &str) -> TestResponse {
        let uri = format!("/admin/clients/{}", self.app);
        self.post_client(&uri, claim_org).await
    }

    async fn post_client(&self, uri: &str, claim_org: &str) -> TestResponse {
        let form = [
            ("name", "Renamed"),
            ("grant_types", "authorization_code"),
            ("grant_types", "refresh_token"),
            ("response_types", "code"),
            ("scope", &SCOPE.join(" ")),
            ("redirect_uris", REDIRECT),
            ("post_logout_redirect_uris", ""),
            ("token_endpoint_auth_method", "client_secret_basic"),
            ("client_type", "web_app"),
            ("account_deletion_url", DELETION_URL),
            ("claim_org", claim_org),
        ];
        self.h.post_form(uri, &self.operator, &form).await
    }

    /// The account deletion page as `user`, through a settings flow.
    async fn deletion_page(&self, user: &Actor) -> String {
        const PAGE: &str = "/settings/account/delete";
        #[cfg(feature = "identity-ory")]
        let resp = self.h.get(&format!("{PAGE}?flow=f"), user).await;
        #[cfg(feature = "identity-native")]
        let resp = {
            use crate::backend::IdentityBackend as _;
            let origin = crate::backend::identity::SessionOrigin {
                method: "password",
                ip: None,
                user_agent: None,
            };
            let identity = &self.h.state.identity;
            let browser = identity.establish_browser_session(&self.user, "/", origin);
            let mut at = TestResponse {
                status: StatusCode::SEE_OTHER,
                headers: Default::default(),
                body: String::new(),
            };
            for cookie in browser.await.unwrap().set_cookies {
                at.headers.append("set-cookie", cookie.parse().unwrap());
            }
            let init = "/self-service/settings/browser";
            at.headers.insert("location", init.parse().unwrap());
            let started = self.h.follow(&at, user).await;
            let to = started
                .location()
                .unwrap_or_else(|| panic!("{}", started.body));
            let flow = to.split_once("flow=").unwrap_or_else(|| panic!("{to}")).1;
            let page = format!("{PAGE}?flow={flow}");
            at.headers.insert("location", page.parse().unwrap());
            self.h.follow(&at, user).await
        };
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
        resp.body
    }

    async fn claim_org(&self) -> Option<String> {
        let row = ocm::get(self.h.db(), &self.app).await.unwrap();
        row.unwrap().claim_org
    }

    /// Deletes the client past Forseti.
    async fn lose_client(&self) {
        #[cfg(feature = "oauth-ory")]
        {
            self.ory.lock().unwrap().client = StatusCode::NOT_FOUND;
        }
        #[cfg(feature = "oauth-native")]
        self.h.state.oauth.delete_client(&self.app).await.unwrap();
    }

    async fn fail_client_lookups(&self, fail: bool) {
        #[cfg(feature = "oauth-ory")]
        {
            self.ory.lock().unwrap().client = if fail {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::OK
            };
        }
        #[cfg(feature = "oauth-native")]
        self.h
            .sql(if fail {
                "ALTER TABLE oauth_clients RENAME TO oauth_clients_gone"
            } else {
                "ALTER TABLE oauth_clients_gone RENAME TO oauth_clients"
            })
            .await;
    }

    async fn fail_revokes(&self, fail: bool) {
        #[cfg(feature = "oauth-ory")]
        {
            self.ory.lock().unwrap().revoke = if fail {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::NO_CONTENT
            };
        }
        #[cfg(feature = "oauth-native")]
        self.h
            .sql(if fail {
                "CREATE TRIGGER block_grant_delete BEFORE DELETE ON oauth_consent_grants \
                 BEGIN SELECT RAISE(ABORT, 'blocked'); END"
            } else {
                "DROP TRIGGER block_grant_delete"
            })
            .await;
    }

    async fn delete(&self) -> Result<DeletionReport, DeleteError> {
        let req = DeleteRequest {
            identity_id: self.user.clone(),
            reason: DeleteReason::Admin,
            actor: DeleteActor::System {
                source: "test".to_string(),
            },
            force: false,
            ctx: None,
            metadata: crate::audit::SafeMetadata::empty(),
        };
        delete_identity(&DeleteEnv::from_state(&self.h.state), req).await
    }

    /// The clients of the outbox rows.
    async fn told(&self) -> Vec<Option<String>> {
        use crate::schema::webhook_outbox;
        use diesel::prelude::*;
        let rows: anyhow::Result<Vec<Option<String>>> = async {
            Ok(crate::db_interact!(self.h.db(), |c| {
                webhook_outbox::table
                    .select(webhook_outbox::client_id)
                    .load(c)
            })?)
        }
        .await;
        rows.unwrap()
    }
}

fn basic(id: &str, secret: &str) -> String {
    use base64::Engine as _;
    let pair = format!("{id}:{secret}");
    let encoded = base64::engine::general_purpose::STANDARD.encode(pair);
    format!("Basic {encoded}")
}

/// Where the page after Allow continues to.
async fn continue_target(page: axum::response::Response) -> String {
    let body = axum::body::to_bytes(page.into_body(), usize::MAX).await;
    let html = String::from_utf8(body.unwrap().to_vec()).unwrap();
    let href = html
        .split_once("href=\"http")
        .unwrap_or_else(|| panic!("{html}"));
    let target = href.1.split_once('"').unwrap().0;
    format!("http{}", target.replace("&#38;", "&").replace("&amp;", "&"))
}

/// The `groups` of a token response's ID token.
fn groups(tokens: &serde_json::Value) -> serde_json::Value {
    use base64::Engine as _;
    let payload = tokens["id_token"].as_str().unwrap().split('.').nth(1);
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.unwrap())
        .unwrap();
    let mut claims: serde_json::Value = serde_json::from_slice(&json).unwrap();
    claims["groups"].take()
}

#[tokio::test]
async fn deleting_a_disabled_user_tells_the_apps_they_authorized() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.disable().await;
    assert_eq!(f.authorized().await, [APP]);
    let export = crate::settings::export::build_export(&f.h.state, &f.user).await;
    let exported = &export.unwrap()["data"]["app_authorizations"];
    assert_eq!(exported[0]["client_id"], APP, "{exported}");

    let report = f.delete().await.unwrap();
    assert!(report.orphans.is_empty(), "{:?}", report.orphans);
    assert_eq!(report.removed.app_authorizations, 1);
    assert_eq!(f.told().await, [Some(APP.to_string())]);
    assert!(f.authorized().await.is_empty());
}

#[tokio::test]
async fn a_disable_keeps_the_apps_from_before_the_upgrade() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.forget_records().await;
    f.disable().await;
    f.delete().await.unwrap();
    assert_eq!(f.told().await, [Some(APP.to_string())]);
}

#[cfg(feature = "oauth-ory")]
#[tokio::test]
async fn every_sign_out_that_ends_grants_records_their_apps_first() {
    use crate::oauth::op_sessions::{self, GrantRevocation::Revoke};
    for except in [None, Some("ks-2")] {
        let f = Fixture::new().await;
        f.authorize().await;
        f.forget_records().await;
        let (db, oauth) = (f.h.db(), &f.h.state.oauth);
        op_sessions::record(db, "sid-1", &f.user, "ks-1", 86400)
            .await
            .unwrap();
        let ended = match except {
            None => {
                op_sessions::end_op_sessions_for_browser(db, oauth, &f.user, "ks-1", Revoke).await
            }
            Some(_) => {
                op_sessions::end_op_sessions_for_subject(db, oauth, &f.user, except, Revoke).await
            }
        };
        assert!(ended, "{except:?}");
        assert_eq!(f.authorized().await, [APP], "{except:?}");
    }
}

#[cfg(feature = "oauth-ory")]
#[tokio::test]
async fn a_failed_consent_listing_stops_the_save_but_no_disable() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.ory.lock().unwrap().consents = StatusCode::BAD_GATEWAY;
    let resp = f.save(ACME).await;
    assert!(resp.body.contains("not all of its users"), "{}", resp.body);
    assert!(f.revoked().is_empty());
    let row = ocm::get(f.h.db(), APP).await.unwrap().unwrap();
    assert!(row.grants_outdated.is_some());

    f.confirm(&format!("/admin/identities/{}/disable", f.user))
        .await;
    let sent = f.ory.lock().unwrap().log.clone();
    let all = format!(
        "DELETE /admin/oauth2/auth/sessions/consent?subject={}&all=true",
        f.user
    );
    assert!(sent.contains(&all), "{sent:?}");
}

#[tokio::test]
async fn an_app_the_user_revoked_hears_nothing() {
    let f = Fixture::new().await;
    f.authorize().await;
    let user = Actor::new(&f.user, "t@x.test");
    let uri = format!("/settings/authorized-apps/{APP}/revoke");
    let resp = f.h.post_form(&uri, &user, &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(f.live().await, 0);
    f.delete().await.unwrap();
    assert!(f.told().await.is_empty());
}

#[tokio::test]
async fn deleting_a_client_drops_its_authorizations() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.confirm(&format!("/admin/clients/{APP}/delete")).await;
    assert!(f.authorized().await.is_empty());
}

#[tokio::test]
async fn a_client_deleted_out_of_band_does_not_block_a_deletion() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.disable().await;
    f.lose_client().await;
    assert_eq!(f.authorized().await, [APP]);
    f.delete().await.unwrap();
    assert!(f.told().await.is_empty());
}

#[tokio::test]
async fn a_failed_client_lookup_stops_the_deletion() {
    use crate::backend::IdentityBackend as _;
    let f = Fixture::new().await;
    f.authorize().await;
    f.disable().await;
    f.fail_client_lookups(true).await;
    let refused = f.delete().await;
    let step = crate::identity::delete::CollectStep::Consents;
    assert!(
        matches!(&refused, Err(DeleteError::Collect(s, _)) if *s == step),
        "{refused:?}"
    );
    let identity = &f.h.state.identity;
    let kept = identity.admin_get_identity_optional(&f.user).await;
    assert!(kept.unwrap().is_some());

    f.fail_client_lookups(false).await;
    f.delete().await.unwrap();
    assert_eq!(f.told().await, [Some(APP.to_string())]);
}

#[tokio::test]
async fn a_failed_grant_end_is_shown_and_a_second_save_finishes_it() {
    let f = Fixture::new().await;
    f.authorize().await;
    f.fail_revokes(true).await;
    let resp = f.save(ACME).await;
    assert!(resp.location().is_none());
    let message = "not all of its users were signed out";
    assert!(resp.body.contains(message), "{}", resp.body);
    assert_eq!(f.claim_org().await.as_deref(), Some(ACME));
    assert_eq!(f.live().await, 1);

    let show = format!("/admin/clients/{APP}");
    let page = f.h.get(&show, &f.operator).await.body;
    assert!(page.contains("access to all user accounts"), "{page}");
    let warning = "Save the client again to finish.";
    assert!(page.contains(warning), "{page}");
    let mut owner = Actor::new("ident-owner", "owner@acme.test");
    owner.aal2 = true;
    orgs::db::add_member_race_safe(f.h.db(), &owner.identity_id, ACME, Role::Owner)
        .await
        .unwrap();
    f.h.sql("UPDATE oauth_client_metadata SET org_id = 'acme-id'")
        .await;
    let scoped = format!("{show}?org=acme");
    let owners = f.h.get(&scoped, &owner).await;
    assert_eq!(owners.status, StatusCode::OK, "{}", owners.body);
    assert!(!owners.body.contains(warning), "{}", owners.body);
    f.h.sql("UPDATE oauth_client_metadata SET org_id = 'default'")
        .await;

    f.fail_revokes(false).await;
    let resp = f.save(ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
    assert_eq!(f.live().await, 0);
    let ended = f.h.audit(action::ADMIN_CLIENT_GRANTS_ENDED).await;
    let mut outcomes: Vec<bool> = ended.iter().map(|r| r.succeeded()).collect();
    outcomes.sort_unstable();
    assert_eq!(outcomes, [false, true]);
    let failed = ended.iter().find(|r| !r.succeeded()).unwrap();
    let failed: serde_json::Value = serde_json::from_str(&failed.metadata).unwrap();
    assert_eq!(failed["error"], "not every grant was ended");
    let page = f.h.get(&show, &f.operator).await.body;
    assert!(!page.contains(warning), "{page}");
    let changed = f.h.audit(action::ADMIN_CLIENT_CLAIM_ORG_CHANGED).await;
    assert_eq!(changed.len(), 1);

    f.authorize().await;
    f.h.sql("UPDATE oauth_client_metadata SET org_id = 'acme-id'")
        .await;
    let resp = f.save(ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
    assert_eq!(f.live().await, 1);
    let ended = f.h.audit(action::ADMIN_CLIENT_GRANTS_ENDED).await;
    assert_eq!(ended.len(), 2);
}

/// The trigger saves another claim org after the claims were read and before the accept.
#[tokio::test]
async fn a_consent_overtaken_by_a_new_claim_org_leaves_no_grant() {
    let f = Fixture::new().await;
    f.h.sql(
        "CREATE TRIGGER overtake AFTER INSERT ON app_authorizations BEGIN \
         UPDATE oauth_client_metadata SET claim_org = 'acme-id'; END",
    )
    .await;
    let resp = f.authorize().await;
    assert_eq!(resp.headers()["location"], "/error");
    assert_eq!(f.live().await, 0);
}

/// Hydra has no revoke by client: every identity gets its own, and so does a recorded subject
/// that is no longer listed.
#[cfg(feature = "oauth-ory")]
#[tokio::test]
async fn hydra_is_asked_once_per_identity_and_recorded_subject() {
    let f = Fixture::new().await;
    f.add_disabled_identities().await;
    f.authorize().await;
    for (request, subject, client) in [("cr-2", "gone", APP), ("cr-3", "other", "another-app")] {
        crate::oauth::op_sessions::record_consent(f.h.db(), request, "sid-2", subject, client)
            .await
            .unwrap();
    }
    f.fail_identity_listing(true).await;
    let resp = f.save("default").await;
    let message = "not all of its users were signed out";
    assert!(resp.body.contains(message), "{}", resp.body);
    assert!(f.revoked().is_empty());

    f.fail_identity_listing(false).await;
    let mut want: Vec<String> = (0..260).map(|i| format!("bulk-{i:03}")).collect();
    want.extend(["gone".to_string(), f.user.clone()]);
    want.sort_unstable();
    for fail in [true, false] {
        f.ory.lock().unwrap().log.clear();
        f.fail_revokes(fail).await;
        let resp = f.save("default").await;
        assert_eq!(resp.location().is_none(), fail, "{}", resp.body);
        let mut asked = f.revoked();
        if fail {
            asked.dedup();
        }
        assert_eq!(asked, want, "{fail}");
    }

    f.ory.lock().unwrap().conflicts = 40;
    let resp = f.save(ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
}

#[tokio::test]
async fn creating_a_client_ends_no_grants() {
    let f = Fixture::new().await;
    let resp = f.post_client("/admin/clients", ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
    let created = f.h.audit(action::ADMIN_CLIENT_CREATED).await;
    let id = created[0].target_id.clone().unwrap();
    let row = ocm::get(f.h.db(), &id).await.unwrap().unwrap();
    assert_eq!(row.claim_org.as_deref(), Some(ACME));
    assert_eq!(row.grants_outdated, None);
    let ended = f.h.audit(action::ADMIN_CLIENT_GRANTS_ENDED).await;
    assert!(ended.is_empty());
    #[cfg(feature = "oauth-ory")]
    assert!(f.revoked().is_empty());
}

/// Known from the table alone, the app is on both pages; revoking it there takes it off.
#[tokio::test]
async fn an_app_without_a_live_grant_is_listed_and_revocable() {
    let f = Fixture::new().await;
    let user = Actor::new(&f.user, "t@x.test");
    let name = if cfg!(feature = "oauth-native") {
        "<bdi>App</bdi>"
    } else {
        "<bdi>app</bdi>"
    };
    f.authorize().await;
    f.disable().await;
    f.confirm(&format!("/admin/identities/{}/enable", f.user))
        .await;
    let page = f.h.get("/settings/authorized-apps", &user).await.body;
    assert!(page.contains(name), "{page}");
    let page = f.deletion_page(&user).await;
    assert!(page.contains(name), "{page}");

    let uri = format!("/settings/authorized-apps/{APP}/revoke");
    let resp = f.h.post_form(&uri, &user, &[]).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    let page = f.h.get("/settings/authorized-apps", &user).await.body;
    assert!(!page.contains(name), "{page}");
    let page = f.deletion_page(&user).await;
    assert!(!page.contains(name), "{page}");
}

/// Ends the grants with the old groups, spares an unchanged save.
async fn assert_a_saved_claim_org_ends_the_refresh_tokens(f: &Fixture) {
    const UNRECORDED: &str = "bulk-259";
    f.add_disabled_identities().await;
    let unrecorded = f.sign_in(UNRECORDED).await;
    f.forget_records().await;
    let old = f.sign_in(&f.user).await;
    #[cfg(feature = "oauth-ory")]
    {
        let recorded = super::subjects_of_client(f.h.db(), &f.app).await.unwrap();
        assert_eq!(recorded, std::slice::from_ref(&f.user));
    }
    assert_eq!(groups(&old), serde_json::json!(["old"]));
    assert_eq!(f.userinfo(&old).await, 200);

    let resp = f.save(ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
    for tokens in [&old, &unrecorded] {
        let (status, body) = f.refresh(tokens).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "invalid_grant");
        assert_eq!(f.userinfo(tokens).await, 401);
    }
    for who in [f.user.as_str(), UNRECORDED] {
        // A shared Hydra may hold consents of an earlier run.
        assert!(f.would_tell(who).await.contains(&f.app), "{who}");
    }

    let new = f.sign_in(&f.user).await;
    assert_eq!(groups(&new), serde_json::json!(["staff"]));
    let resp = f.save(ACME).await;
    assert!(resp.location().is_some(), "{}", resp.body);
    let (status, body) = f.refresh(&new).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(groups(&body), serde_json::json!(["staff"]));
}

#[cfg(feature = "oauth-native")]
#[tokio::test]
async fn a_saved_claim_org_ends_the_refresh_tokens() {
    let f = Fixture::new().await;
    assert_a_saved_claim_org_ends_the_refresh_tokens(&f).await;
}

#[cfg(feature = "oauth-ory")]
#[tokio::test]
#[ignore = "needs FORSETI_TEST_HYDRA_ADMIN_URL and FORSETI_TEST_HYDRA_PUBLIC_URL"]
async fn a_saved_claim_org_ends_the_refresh_tokens_at_hydra() {
    let url = |name: &str| std::env::var(name).expect(name);
    let f = Fixture::on(Some((
        url("FORSETI_TEST_HYDRA_ADMIN_URL"),
        url("FORSETI_TEST_HYDRA_PUBLIC_URL"),
    )))
    .await;
    assert_a_saved_claim_org_ends_the_refresh_tokens(&f).await;
}

async fn assert_rows_round_trip(db: &DbPool) {
    let id = |what: &str| format!("{what}-{}", uuid::Uuid::new_v4());
    let (ann, bob, eve) = (id("ann"), id("bob"), id("eve"));
    let (app, other) = (id("app"), id("other"));
    for (subject, client) in [(&ann, &app), (&ann, &app), (&ann, &other), (&bob, &app)] {
        super::record(db, subject, client).await.unwrap();
    }
    for subject in [&ann, &eve] {
        crate::oauth::op_sessions::record_consent(db, &id("cr"), &id("sid"), subject, &app)
            .await
            .unwrap();
    }
    let apps = async |subject: &str| -> Vec<String> {
        let rows = super::for_subject(db, subject).await.unwrap();
        rows.into_iter().map(|r| r.client_id).collect()
    };
    assert_eq!(apps(&ann).await, [app.clone(), other.clone()]);
    let mut subjects = super::subjects_of_client(db, &app).await.unwrap();
    subjects.sort();
    assert_eq!(subjects, [ann.clone(), bob.clone(), eve]);

    super::forget(db, &ann, &app).await.unwrap();
    assert_eq!(apps(&ann).await, std::slice::from_ref(&other));
    assert_eq!(apps(&bob).await, std::slice::from_ref(&app));
    super::forget_client(db, &app).await.unwrap();
    assert!(apps(&bob).await.is_empty());
    assert_eq!(super::forget_subject(db, &ann).await.unwrap(), 1);
    assert!(apps(&ann).await.is_empty());
}

#[tokio::test]
async fn rows_round_trip() {
    assert_rows_round_trip(&crate::db::test_pool().await).await;
}

#[tokio::test]
#[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
async fn rows_round_trip_on_postgres() {
    assert_rows_round_trip(&crate::db::test_postgres_pool().await).await;
}
