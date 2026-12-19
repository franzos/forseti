//! Flow hooks at the registration and login completion points, through the router.

use serde_json::{Value, json};

use super::*;
use crate::config::{HookConfig, HookResponseConfig, HookWhen};
use crate::identity_native::failures::{self, Factor};
use crate::identity_native::store::keys::{self, Key};
use crate::identity_native::test_authenticator::Authenticator;
use crate::identity_native::test_support::{
    OidcStub, PASSWORD, identity_with_password, plant_lookup_codes, plant_totp, sql, totp_code,
};
use crate::schema::{
    identities, identity_credentials, identity_sessions, identity_webauthn_keys, webhook_outbox,
};
use crate::webhook::test_receiver::{Receiver, Reply};

mod account;
mod before;

const ORIGIN: &str = "http://localhost:3000";
const RP_ID: &str = "localhost";

fn hook(flow: FlowKind, url: String, methods: &[&str]) -> HookConfig {
    HookConfig {
        flow,
        when: HookWhen::After,
        methods: methods.iter().map(|m| (*m).to_string()).collect(),
        url,
        method: "POST".into(),
        headers: std::collections::BTreeMap::new(),
        body: None,
        auth: None,
        response: HookResponseConfig::default(),
        can_interrupt: false,
    }
}

fn async_hook(flow: FlowKind, url: String, methods: &[&str]) -> HookConfig {
    HookConfig {
        response: HookResponseConfig {
            ignore: true,
            parse: false,
        },
        ..hook(flow, url, methods)
    }
}

fn interrupting(flow: FlowKind, url: String, methods: &[&str]) -> HookConfig {
    HookConfig {
        can_interrupt: true,
        ..hook(flow, url, methods)
    }
}

/// Providers at `stub`, sign-in by code, the code second factor and `hooks`.
async fn hooked(stub: &OidcStub, hooks: Vec<HookConfig>) -> App {
    let mut cfg = stub_cfg(stub);
    cfg.identity.code_passwordless_enabled = true;
    cfg.identity.code_mfa_enabled = true;
    cfg.identity.hooks = hooks;
    app_with(cfg).await
}

/// One pass of the webhook worker.
async fn drain(app: &App) {
    let auth = app.backend.hook_auth();
    crate::webhook::drain_once(
        &app.db,
        crate::outbound::client(false),
        Some(&auth),
        &crate::config::WebhookConfig::default(),
    )
    .await
    .unwrap();
}

async fn outbox_rows(app: &App) -> i64 {
    sql(&app.db, |c| webhook_outbox::table.count().get_result(c)).await
}

/// The live session `token` holds, whatever AAL its identity needs.
async fn live_session(app: &App, token: &str) -> session::SessionRow {
    session::find_live_by_token(&app.db, token)
        .await
        .unwrap()
        .expect("a live session")
}

async fn sessions_of(app: &App, identity: &str) -> i64 {
    let identity = identity.to_string();
    sql(&app.db, move |c| {
        identity_sessions::table
            .filter(identity_sessions::identity_id.eq(&identity))
            .count()
            .get_result(c)
    })
    .await
}

fn paths(receiver: &Receiver) -> Vec<String> {
    receiver.received().into_iter().map(|r| r.path).collect()
}

fn bodies(receiver: &Receiver) -> Vec<Value> {
    receiver
        .received()
        .iter()
        .map(|r| serde_json::from_str(&r.body).unwrap())
        .collect()
}

fn form_value(value: &str) -> String {
    crate::web::urlencode(value)
}

/// Recover `email` from a fresh browser: the answer, the flow, the browser and the code.
async fn recover(app: &App, email: &str) -> (Response, String, String, String) {
    let (id, cookie, token) = app.start("recovery", "").await;
    let uri = format!("/self-service/recovery?flow={id}");
    let ask = format!("csrf_token={token}&method=code&email={}", form_value(email));
    app.post(&uri, &cookie, &ask).await;
    let code = app.backend.mailed(email).await.pop().expect("a code").code;
    let resp = app
        .post(
            &uri,
            &cookie,
            &format!("csrf_token={token}&method=code&code={code}"),
        )
        .await;
    (resp, id, cookie, code)
}

/// The JSON options the flow's node `name` shows; rendering mints them.
async fn shown(app: &App, kind: FlowKind, id: &str, cookie: &str, name: &str) -> Value {
    let flow = app.flow(kind, id, cookie).await;
    let value = flow
        .inputs
        .iter()
        .find(|(_, i)| i.name == name)
        .map(|(_, i)| i.value.clone())
        .unwrap_or_else(|| panic!("{name} shown"));
    serde_json::from_str(&value).unwrap()
}

/// A passkey for `identity`, whose id is the user handle.
async fn plant_passkey(app: &App, identity: &str) -> Authenticator {
    let rp = app.backend.webauthn.as_ref().unwrap();
    let user = uuid::Uuid::parse_str(identity).unwrap();
    let (options, state) = rp.start_passkey_registration(user, "p", "p", None).unwrap();
    let mut token = Authenticator::passkey();
    let response = token.register(
        RP_ID,
        ORIGIN,
        &crate::identity_native::webauthn::passkey_options(&options),
    );
    let passkey = rp
        .finish_passkey_registration(&serde_json::from_value(response).unwrap(), &state)
        .unwrap();
    keys::plant_key(&app.db, identity, &Key::Passkey(passkey)).await;
    token
}

async fn plant_security_key(app: &App, identity: &str) -> Authenticator {
    let rp = app.backend.webauthn.as_ref().unwrap();
    let mut token = Authenticator::security_key();
    let (options, state) = rp
        .start_securitykey_registration(uuid::Uuid::new_v4(), "k", "k", None, None, None)
        .unwrap();
    let response = token.register(RP_ID, ORIGIN, &serde_json::to_value(&options).unwrap());
    let key = rp
        .finish_securitykey_registration(&serde_json::from_value(response).unwrap(), &state)
        .unwrap();
    keys::plant_key(&app.db, identity, &Key::SecurityKey(key)).await;
    token.sign_count = 1;
    token
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum SignIn {
    Password,
    Passkey,
    Oidc,
    Code,
    Totp,
    Lookup,
    Webauthn,
    StepUpCode,
}

impl SignIn {
    const ALL: [Self; 8] = [
        Self::Password,
        Self::Passkey,
        Self::Oidc,
        Self::Code,
        Self::Totp,
        Self::Lookup,
        Self::Webauthn,
        Self::StepUpCode,
    ];

    fn method(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Oidc => "oidc",
            Self::Code | Self::StepUpCode => "code",
            Self::Totp => "totp",
            Self::Lookup => "lookup_secret",
            Self::Webauthn => "webauthn",
        }
    }

    /// Another login method, for a hook that must not fire.
    fn other(self) -> &'static str {
        if self == Self::Password {
            "passkey"
        } else {
            "password"
        }
    }

    fn step_up(self) -> bool {
        matches!(
            self,
            Self::Totp | Self::Lookup | Self::Webauthn | Self::StepUpCode
        )
    }
}

/// A completed credential check: the response, the identity, the flow and, for a step-up, the
/// AAL1 session it raises.
struct Attempt {
    resp: Response,
    identity: String,
    flow: String,
    raised: Option<String>,
    cookie: String,
}

impl Attempt {
    fn page(&self) -> String {
        format!("/login?flow={}", self.flow)
    }
}

/// Sign `email` in with `how`; a step-up starts from an AAL1 session issued without hooks.
async fn sign_in(app: &App, stub: &OidcStub, how: SignIn, email: &str) -> Attempt {
    if how.step_up() {
        let identity = identity_with_password(&app.db, email, true).await;
        let (session, cookie, token) = app.signed_in(&identity).await;
        let mut key = None;
        let mut secret = Vec::new();
        let mut lookup = Vec::new();
        match how {
            SignIn::Totp => secret = plant_totp(&app.backend, &identity).await,
            SignIn::Lookup => {
                plant_totp(&app.backend, &identity).await;
                lookup = plant_lookup_codes(&app.backend, &identity).await;
            }
            SignIn::Webauthn => key = Some(plant_security_key(app, &identity).await),
            _ => {}
        }
        let flow = step_up_flow(app, &cookie).await;
        let uri = format!("/self-service/login?flow={flow}");
        let body = match how {
            SignIn::Totp => {
                let code = totp_code(&secret, crate::identity_native::totp::unix_now());
                format!("csrf_token={token}&method=totp&totp_code={code}")
            }
            SignIn::Lookup => format!(
                "csrf_token={token}&method=lookup_secret&lookup_secret={}",
                lookup[0]
            ),
            SignIn::Webauthn => {
                let options = shown(
                    app,
                    FlowKind::Login,
                    &flow,
                    &cookie,
                    "webauthn_login_trigger",
                )
                .await;
                let response = key.unwrap().assert(RP_ID, ORIGIN, &options).to_string();
                format!(
                    "csrf_token={token}&lookup_secret=&webauthn_login={}",
                    form_value(&response)
                )
            }
            _ => {
                let asked = format!("csrf_token={token}&address={}", form_value(email));
                app.post(&uri, &cookie, &asked).await;
                let code = app.backend.mailed(email).await.pop().expect("a code").code;
                format!("csrf_token={token}&method=code&code={code}")
            }
        };
        let resp = app.post(&uri, &cookie, &body).await;
        return Attempt {
            resp,
            identity,
            flow,
            raised: Some(session),
            cookie,
        };
    }
    let (identity, flow, cookie, resp) = match how {
        SignIn::Oidc => {
            let identity = linked_user(app, email, true).await;
            let hop = start_hop(app, "login", "", "stub").await;
            let resp = stub_callback(app, stub, &hop, json!({})).await;
            (identity, hop.flow.clone(), hop.cookie.clone(), resp)
        }
        _ => {
            let identity = match how {
                SignIn::Password => identity_with_password(&app.db, email, true).await,
                _ => app.user(email).await,
            };
            let (flow, cookie, token) = app.start("login", "").await;
            let uri = format!("/self-service/login?flow={flow}");
            let body = match how {
                SignIn::Password => password_body(&token, email, PASSWORD),
                SignIn::Passkey => {
                    let mut passkey = plant_passkey(app, &identity).await;
                    let options =
                        shown(app, FlowKind::Login, &flow, &cookie, "passkey_challenge").await;
                    let response = passkey.assert(RP_ID, ORIGIN, &options).to_string();
                    format!(
                        "csrf_token={token}&identifier=&password=&passkey_login={}",
                        form_value(&response)
                    )
                }
                _ => {
                    app.post(&uri, &cookie, &code_request_body(&token, email))
                        .await;
                    let code = app.backend.mailed(email).await.pop().expect("a code").code;
                    format!("csrf_token={token}&method=code&code={code}")
                }
            };
            let resp = app.post(&uri, &cookie, &body).await;
            (identity, flow, cookie, resp)
        }
    };
    Attempt {
        resp,
        identity,
        flow,
        raised: None,
        cookie,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum SignUp {
    Password,
    Passkey,
    Oidc,
}

impl SignUp {
    const ALL: [Self; 3] = [Self::Password, Self::Passkey, Self::Oidc];

    fn method(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Oidc => "oidc",
        }
    }

    fn other(self) -> &'static str {
        if self == Self::Password {
            "oidc"
        } else {
            "password"
        }
    }
}

/// Sign `email` up with `how` from a fresh flow: the final response and the flow it was on.
async fn sign_up(app: &App, stub: &OidcStub, how: SignUp, email: &str) -> (Response, String) {
    if how == SignUp::Oidc {
        let hop = start_hop(app, "registration", "", "stub").await;
        let resp = stub_callback(app, stub, &hop, verified(email)).await;
        return (resp, hop.flow);
    }
    let (flow, cookie, token) = app.start("registration", "").await;
    let uri = format!("/self-service/registration?flow={flow}");
    let profile = format!(
        "csrf_token={token}&method=profile&traits.email={}&traits.name.first=Ada&traits.name.last=Lovelace",
        form_value(email)
    );
    app.post(&uri, &cookie, &profile).await;
    let body = match how {
        SignUp::Password => format!(
            "csrf_token={token}&method=password&password=violet+staircase+42&traits.email={}",
            form_value(email)
        ),
        _ => {
            let options = shown(
                app,
                FlowKind::Registration,
                &flow,
                &cookie,
                "passkey_create_data",
            )
            .await;
            let response = Authenticator::passkey()
                .register(RP_ID, ORIGIN, &options)
                .to_string();
            format!(
                "csrf_token={token}&traits.email={}&passkey_register={}",
                form_value(email),
                form_value(&response)
            )
        }
    };
    (app.post(&uri, &cookie, &body).await, flow)
}

/// What every hook ctx carries and never carries.
fn assert_ctx_shape(ctx: &Value, body: &str, identity: &str, flow: &str, label: &str) {
    assert_eq!(ctx["identity"]["id"], identity, "{label}");
    assert_eq!(ctx["flow"]["id"], flow, "{label}");
    assert_eq!(
        ctx["identity"]["traits"]["email"],
        ctx["identity"]["verifiable_addresses"][0]["value"]
    );
    let url = ctx["request_url"].as_str().unwrap();
    assert!(
        url.starts_with("http://localhost:3000/self-service/"),
        "{label}: {url}"
    );
    assert!(!url.contains("code="), "{label}: {url}");
    assert!(ctx["request_headers"].get("Cookie").is_none(), "{label}");
    assert!(!body.contains("metadata_admin"), "{label}");
    assert!(
        !body.contains("forseti_session") && !body.contains("token_hash"),
        "{label}"
    );
}

#[tokio::test]
async fn every_sign_in_calls_its_blocking_hook_before_the_redirect_and_queues_the_async_one_after()
{
    for how in SignIn::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let m = how.method();
        let app = hooked(
            &stub,
            vec![
                async_hook(FlowKind::Login, receiver.url("/async"), &[m]),
                hook(FlowKind::Login, receiver.url("/blocking"), &[m]),
                hook(FlowKind::Login, receiver.url("/other"), &[how.other()]),
                hook(FlowKind::Registration, receiver.url("/registration"), &[]),
            ],
        )
        .await;
        let a = sign_in(&app, &stub, how, "hook@x.test").await;
        let token = session_cookie(&a.resp).unwrap_or_else(|| panic!("{how:?} signs in"));
        assert_eq!(
            paths(&receiver),
            ["/blocking"],
            "{how:?}: called before the answer"
        );
        assert_eq!(
            outbox_rows(&app).await,
            1,
            "{how:?}: the async hook is queued"
        );

        let session = live_session(&app, &token).await;
        let received = receiver.received();
        let ctx: Value = serde_json::from_str(&received[0].body).unwrap();
        assert_ctx_shape(
            &ctx,
            &received[0].body,
            &a.identity,
            &a.flow,
            &format!("{how:?}"),
        );
        assert_eq!(ctx["session"]["id"], session.id.as_str(), "{how:?}");
        let aal = if how.step_up() { "aal2" } else { "aal1" };
        assert_eq!(
            ctx["session"]["authenticator_assurance_level"], aal,
            "{how:?}"
        );
        assert_eq!(session.aal, aal, "{how:?}");
        let methods = ctx["session"]["authentication_methods"].as_array().unwrap();
        assert_eq!(methods.last().unwrap()["method"], m, "{how:?}");
        assert_eq!(methods.last().unwrap()["aal"], aal, "{how:?}");
        if let Some(raised) = &a.raised {
            assert_eq!(
                &session.id, raised,
                "{how:?}: the step-up raises the same session"
            );
            assert_eq!(methods[0]["method"], "password", "{how:?}");
        }
        if how == SignIn::Oidc {
            assert_eq!(ctx["request_method"], "GET");
            assert_eq!(methods[0]["provider"], "stub");
        } else {
            assert_eq!(ctx["request_method"], "POST", "{how:?}");
            assert_eq!(
                ctx["request_headers"]["User-Agent"],
                json!(["Mozilla/5.0 test"])
            );
        }

        drain(&app).await;
        assert_eq!(paths(&receiver), ["/blocking", "/async"], "{how:?}");
        let received = receiver.received();
        assert_eq!(received[1].body, received[0].body, "{how:?}: the same ctx");
    }
}

#[tokio::test]
async fn every_sign_up_runs_interrupting_hooks_before_the_identity_and_the_rest_after() {
    for how in SignUp::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let m = how.method();
        let app = hooked(
            &stub,
            vec![
                async_hook(FlowKind::Registration, receiver.url("/async"), &[m]),
                hook(FlowKind::Registration, receiver.url("/blocking"), &[m]),
                interrupting(FlowKind::Registration, receiver.url("/first"), &[m]),
                hook(
                    FlowKind::Registration,
                    receiver.url("/other"),
                    &[how.other()],
                ),
                hook(FlowKind::Login, receiver.url("/login"), &[]),
            ],
        )
        .await;
        let (resp, flow) = sign_up(&app, &stub, how, "new@x.test").await;
        let token = session_cookie(&resp).unwrap_or_else(|| panic!("{how:?} signs in"));
        assert_eq!(paths(&receiver), ["/first", "/blocking"], "{how:?}");
        let identity = live_session(&app, &token).await.identity_id;

        let received = receiver.received();
        let [first, blocking] = &bodies(&receiver)[..] else {
            panic!("two calls");
        };
        assert_ctx_shape(
            first,
            &received[0].body,
            "00000000-0000-0000-0000-000000000000",
            &flow,
            &format!("{how:?} first"),
        );
        assert_eq!(first["identity"]["traits"]["email"], "new@x.test");
        assert_ctx_shape(
            blocking,
            &received[1].body,
            &identity,
            &flow,
            &format!("{how:?}"),
        );
        for ctx in [first, blocking] {
            assert!(
                ctx.get("session").is_none(),
                "{how:?}: no session in a registration ctx"
            );
        }
        let verified = how == SignUp::Oidc;
        assert_eq!(
            blocking["identity"]["verifiable_addresses"][0]["verified"],
            verified
        );

        drain(&app).await;
        assert_eq!(
            paths(&receiver),
            ["/first", "/blocking", "/async"],
            "{how:?}"
        );
        assert_eq!(receiver.received()[2].body, received[1].body, "{how:?}");
    }
}

const INTERRUPT: &str = r##"{"messages":[{"instance_ptr":"#/identifier","messages":[{"id":4000001,"text":"Not this address.","type":"error"}]},{"instance_ptr":"#/","messages":[{"id":4000006,"text":"Hooked <b>out</b>.","type":"error"}]}]}"##;

/// The rendered flow page shows both texts as sent, escaped.
async fn shows_the_messages(app: &App, page: &str, cookie: &str, label: &str) {
    let html = body(app.get(page, cookie).await).await;
    assert!(html.contains("Not this address."), "{label}");
    assert!(
        html.contains("Hooked &#60;b&#62;out&#60;/b&#62;."),
        "{label}"
    );
}

#[tokio::test]
async fn an_interrupted_sign_in_shows_the_messages_and_issues_no_session() {
    for how in SignIn::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(vec![Reply::status(422).body(INTERRUPT)]).await;
        let m = how.method();
        let app = hooked(
            &stub,
            vec![
                interrupting(FlowKind::Login, receiver.url("/no"), &[m]),
                async_hook(FlowKind::Login, receiver.url("/async"), &[m]),
            ],
        )
        .await;
        let a = sign_in(&app, &stub, how, "stop@x.test").await;
        assert_eq!(location(&a.resp), a.page(), "{how:?}");
        assert!(session_cookie(&a.resp).is_none(), "{how:?}");
        assert_eq!(paths(&receiver), ["/no"], "{how:?}");
        assert_eq!(outbox_rows(&app).await, 0, "{how:?}: nothing queued");
        match &a.raised {
            Some(raised) => {
                assert_eq!(sessions_of(&app, &a.identity).await, 1, "{how:?}");
                assert_eq!(session_state(&app, raised).await.0, "aal1", "{how:?}");
            }
            None => assert_eq!(sessions_of(&app, &a.identity).await, 0, "{how:?}"),
        }
        shows_the_messages(&app, &a.page(), &a.cookie, &format!("{how:?}")).await;
    }
}

#[tokio::test]
async fn an_interrupt_names_the_node_kratos_would_and_is_no_failed_password() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(vec![Reply::status(400).body(INTERRUPT)]).await;
    let app = hooked(
        &stub,
        vec![interrupting(
            FlowKind::Login,
            receiver.url("/no"),
            &["password"],
        )],
    )
    .await;
    let identity = identity_with_password(&app.db, "node@x.test", true).await;
    failures::plant(&app.db, &identity, Factor::Password, 1).await;
    let (id, cookie, token) = app.start("login", "").await;
    let uri = format!("/self-service/login?flow={id}");
    let resp = app
        .post(
            &uri,
            &cookie,
            &password_body(&token, "node@x.test", PASSWORD),
        )
        .await;
    assert_eq!(location(&resp), format!("/login?flow={id}"));
    assert!(session_cookie(&resp).is_none());
    let flow = app.flow(FlowKind::Login, &id, &cookie).await;
    let identifier = flow
        .inputs
        .iter()
        .find(|(_, i)| i.name == "identifier")
        .map(|(_, i)| i)
        .unwrap();
    assert_eq!(identifier.value, "node@x.test", "the identifier is echoed");
    let on_node: Vec<(u64, &str)> = identifier
        .messages
        .iter()
        .map(|m| (m.id, m.text.as_str()))
        .collect();
    assert_eq!(on_node, [(0, "Not this address.")]);
    let on_flow: Vec<(u64, &str)> = flow
        .messages
        .iter()
        .map(|m| (m.id, m.text.as_str()))
        .collect();
    assert_eq!(on_flow, [(0, "Hooked <b>out</b>.")], "not looked up by id");
    assert_eq!(
        failures::count_of(&app.db, &identity, Factor::Password).await,
        0,
        "the earlier failure is cleared, as a correct password clears it"
    );

    let resp = app
        .post(
            &uri,
            &cookie,
            &password_body(&token, "node@x.test", PASSWORD),
        )
        .await;
    assert!(
        session_cookie(&resp).is_some(),
        "the same flow signs in once the hook agrees"
    );
}

#[tokio::test]
async fn an_interrupted_sign_up_shows_the_messages_and_stores_nothing() {
    for how in SignUp::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(vec![Reply::status(501).body(INTERRUPT)]).await;
        let m = how.method();
        let app = hooked(
            &stub,
            vec![
                interrupting(FlowKind::Registration, receiver.url("/no"), &[m]),
                hook(FlowKind::Registration, receiver.url("/after"), &[m]),
                async_hook(FlowKind::Registration, receiver.url("/async"), &[m]),
            ],
        )
        .await;
        let (resp, flow) = sign_up(&app, &stub, how, "stop@x.test").await;
        assert_eq!(
            location(&resp),
            format!("/registration?flow={flow}"),
            "{how:?}"
        );
        assert!(session_cookie(&resp).is_none(), "{how:?}");
        assert_eq!(paths(&receiver), ["/no"], "{how:?}");
        assert!(
            store::row_by_email(&app.db, "stop@x.test")
                .await
                .unwrap()
                .is_none(),
            "{how:?}: no identity"
        );
        assert!(
            app.backend.mailed("stop@x.test").await.is_empty(),
            "{how:?}: no mail"
        );
        assert!(
            audit_rows(&app.db).await.unwrap().is_empty(),
            "{how:?}: no audit row"
        );
        assert_eq!(outbox_rows(&app).await, 0, "{how:?}");
    }
}

#[tokio::test]
async fn an_oidc_sign_up_from_a_login_flow_shows_the_interrupt_on_that_flow() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(vec![Reply::status(403).body(INTERRUPT)]).await;
    let app = hooked(
        &stub,
        vec![interrupting(
            FlowKind::Registration,
            receiver.url("/no"),
            &["oidc"],
        )],
    )
    .await;
    let hop = start_hop(&app, "login", "", "stub").await;
    let resp = stub_callback(&app, &stub, &hop, verified("oidc@x.test")).await;
    let page = format!("/login?flow={}", hop.flow);
    assert_eq!(location(&resp), page);
    assert!(session_cookie(&resp).is_none());
    shows_the_messages(&app, &page, &hop.cookie, "login").await;
    assert!(
        store::row_by_email(&app.db, "oidc@x.test")
            .await
            .unwrap()
            .is_none()
    );

    let hop = start_hop(&app, "login", "", "stub").await;
    let resp = stub_callback(&app, &stub, &hop, verified("oidc@x.test")).await;
    assert!(
        session_cookie(&resp).is_some(),
        "the hook agrees the second time"
    );
    assert_eq!(paths(&receiver), ["/no", "/no"]);
}

#[tokio::test]
async fn a_failed_blocking_hook_fails_the_sign_in_with_webhook_request_failed() {
    for how in SignIn::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(vec![Reply::status(400).body(INTERRUPT)]).await;
        let m = how.method();
        let app = hooked(
            &stub,
            vec![
                hook(FlowKind::Login, receiver.url("/fails"), &[m]),
                async_hook(FlowKind::Login, receiver.url("/async"), &[m]),
            ],
        )
        .await;
        let a = sign_in(&app, &stub, how, "fail@x.test").await;
        assert_eq!(
            location(&a.resp),
            "/error?id=webhook_request_failed",
            "{how:?}"
        );
        assert!(session_cookie(&a.resp).is_none(), "{how:?}");
        assert_eq!(outbox_rows(&app).await, 0, "{how:?}");
        match &a.raised {
            Some(raised) => assert_eq!(session_state(&app, raised).await.0, "aal1", "{how:?}"),
            None => assert_eq!(sessions_of(&app, &a.identity).await, 0, "{how:?}"),
        }
    }
    let app = app().await;
    let html = body(app.get("/error?id=webhook_request_failed", "").await).await;
    assert!(html.contains("A third-party upstream service responded improperly."));
}

#[tokio::test]
async fn a_failed_sign_up_hook_keeps_the_identity_only_after_it_was_stored() {
    for how in SignUp::ALL {
        for before in [true, false] {
            let stub = OidcStub::start().await;
            let receiver = Receiver::start(vec![Reply::status(400)]).await;
            let m = how.method();
            let failing = if before {
                interrupting(FlowKind::Registration, receiver.url("/fails"), &[m])
            } else {
                hook(FlowKind::Registration, receiver.url("/fails"), &[m])
            };
            let async_hook = async_hook(FlowKind::Registration, receiver.url("/async"), &[m]);
            let app = hooked(&stub, vec![failing, async_hook]).await;
            let label = format!("{how:?} before={before}");
            let (resp, _) = sign_up(&app, &stub, how, "fail@x.test").await;
            assert_eq!(
                location(&resp),
                "/error?id=webhook_request_failed",
                "{label}"
            );
            assert!(session_cookie(&resp).is_none(), "{label}");
            assert_eq!(outbox_rows(&app).await, 0, "{label}");
            let row = store::row_by_email(&app.db, "fail@x.test").await.unwrap();
            let actions: Vec<String> = audit_rows(&app.db)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.action)
                .collect();
            if before {
                assert!(row.is_none(), "{label}");
                assert!(actions.is_empty(), "{label}");
            } else {
                let row = row.unwrap_or_else(|| panic!("{label}: kept"));
                assert_eq!(sessions_of(&app, &row.id).await, 0, "{label}");
                assert_eq!(actions, ["identity.created"], "{label}");
                let mailed = app.backend.mailed("fail@x.test").await.len();
                assert_eq!(
                    mailed,
                    usize::from(how != SignUp::Oidc),
                    "{label}: verification"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_refresh_fires_no_login_hook() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(Vec::new()).await;
    let app = hooked(
        &stub,
        vec![
            hook(FlowKind::Login, receiver.url("/blocking"), &[]),
            async_hook(FlowKind::Login, receiver.url("/async"), &[]),
        ],
    )
    .await;

    let identity = identity_with_password(&app.db, "pw@x.test", true).await;
    let (_, cookie, token) = refresh_browser(&app, &identity, false).await;
    let flow = refresh_flow(&app, &cookie).await;
    let resp = app
        .post(
            &format!("/self-service/login?flow={flow}"),
            &cookie,
            &password_body(&token, "pw@x.test", PASSWORD),
        )
        .await;
    assert!(session_cookie(&resp).is_some(), "password refresh");

    let identity = app.user("pk@x.test").await;
    let mut passkey = plant_passkey(&app, &identity).await;
    let (_, cookie, token) = refresh_browser(&app, &identity, false).await;
    let flow = refresh_flow(&app, &cookie).await;
    let options = shown(&app, FlowKind::Login, &flow, &cookie, "passkey_challenge").await;
    let response = passkey.assert(RP_ID, ORIGIN, &options).to_string();
    let resp = app
        .post(
            &format!("/self-service/login?flow={flow}"),
            &cookie,
            &format!("csrf_token={token}&passkey_login={}", form_value(&response)),
        )
        .await;
    assert!(session_cookie(&resp).is_some(), "passkey refresh");

    let identity = linked_user(&app, "oidc@x.test", true).await;
    let (_, cookie, token) = refresh_browser(&app, &identity, false).await;
    let hop = refresh_hop(&app, &cookie, &token, "stub").await;
    let started = hop_started_at(&app, &hop).await;
    let resp = stub_callback(&app, &stub, &hop, json!({ "auth_time": started })).await;
    assert!(session_cookie(&resp).is_some(), "provider refresh");

    drain(&app).await;
    assert!(receiver.received().is_empty());
    assert_eq!(outbox_rows(&app).await, 0);
}

#[tokio::test]
async fn sign_in_to_link_fires_the_login_hooks_of_the_method_that_signed_in() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(Vec::new()).await;
    let app = hooked(
        &stub,
        vec![
            hook(FlowKind::Login, receiver.url("/oidc"), &["oidc"]),
            hook(FlowKind::Login, receiver.url("/password"), &["password"]),
            hook(FlowKind::Registration, receiver.url("/registration"), &[]),
        ],
    )
    .await;
    let identity = identity_with_password(&app.db, "taken@x.test", true).await;
    let (flow, cookie, token) =
        link_started(&app, &stub, "login", "", verified("taken@x.test")).await;
    assert!(
        receiver.received().is_empty(),
        "the provider leg completes nothing"
    );
    let (resp, _) = password_sign_in(&app, &flow, &cookie, &token, "taken@x.test").await;
    assert!(location(&resp).starts_with("/self-service/methods/oidc/link"));
    assert_eq!(paths(&receiver), ["/password"]);
    let ctx = &bodies(&receiver)[0];
    assert_eq!(ctx["identity"]["id"], identity.as_str());
    assert_eq!(ctx["flow"]["id"], flow.as_str());
}

#[tokio::test]
async fn a_provider_sign_up_by_typed_address_runs_the_registration_hooks_at_the_code() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(vec![Reply::status(400).body(INTERRUPT)]).await;
    let app = hooked(
        &stub,
        vec![
            interrupting(FlowKind::Registration, receiver.url("/first"), &["oidc"]),
            hook(FlowKind::Registration, receiver.url("/blocking"), &["oidc"]),
        ],
    )
    .await;
    let (hop, flow) = email_needed_flow(&app, &stub, json!({ "given_name": "Grace" })).await;
    let verification = signup_verification(&app, &hop, &flow, "typed@x.test").await;
    assert!(
        receiver.received().is_empty(),
        "nothing completes before the code"
    );
    let code = app.backend.mailed("typed@x.test").await.pop().unwrap().code;
    let resp = enter_code(&app, &hop.cookie, hop.csrf(), &verification, &code).await;
    let page = format!("/verification?flow={verification}");
    assert_eq!(location(&resp), page);
    assert!(session_cookie(&resp).is_none());
    shows_the_messages(&app, &page, &hop.cookie, "typed").await;
    assert!(
        store::row_by_email(&app.db, "typed@x.test")
            .await
            .unwrap()
            .is_none()
    );
    let first = &bodies(&receiver)[0];
    assert_eq!(
        first["identity"]["id"],
        "00000000-0000-0000-0000-000000000000"
    );
    assert_eq!(first["identity"]["traits"]["email"], "typed@x.test");
    assert_eq!(first["identity"]["traits"]["name"]["first"], "Grace");
    assert_eq!(first["flow"]["id"], verification.as_str());

    let resend = app
        .post(
            &format!("/self-service/verification?flow={verification}"),
            &hop.cookie,
            &format!("csrf_token={}&method=code&email=typed%40x.test", hop.csrf()),
        )
        .await;
    assert_eq!(location(&resend), page);
    let code = app.backend.mailed("typed@x.test").await.pop().unwrap().code;
    let resp = enter_code(&app, &hop.cookie, hop.csrf(), &verification, &code).await;
    let token = session_cookie(&resp).expect("signed up once the hook agrees");
    let identity = live_session(&app, &token).await.identity_id;
    assert_eq!(paths(&receiver), ["/first", "/first", "/blocking"]);
    assert_eq!(bodies(&receiver)[2]["identity"]["id"], identity.as_str());
}

/// What a test changes while the blocking hook is in flight.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    Deactivate,
    ChangeAddress,
    RemoveKeys,
    RemoveTotp,
}

async fn change(db: &crate::db::DbPool, email: &str, meanwhile: Meanwhile) {
    let id = store::row_by_email(db, email).await.unwrap().unwrap().id;
    match meanwhile {
        Meanwhile::Deactivate => {
            store::set_state(db, &id, crate::backend::identity::IdentityState::Inactive)
                .await
                .unwrap();
        }
        Meanwhile::ChangeAddress => {
            sql(db, move |c| {
                diesel::update(identities::table.find(&id))
                    .set((
                        identities::email.eq("moved@x.test"),
                        identities::email_norm.eq("moved@x.test"),
                    ))
                    .execute(c)
            })
            .await;
        }
        Meanwhile::RemoveKeys => {
            sql(db, move |c| {
                diesel::delete(
                    identity_webauthn_keys::table
                        .filter(identity_webauthn_keys::identity_id.eq(&id)),
                )
                .execute(c)
            })
            .await;
        }
        Meanwhile::RemoveTotp => {
            sql(db, move |c| {
                diesel::delete(
                    identity_credentials::table
                        .filter(identity_credentials::identity_id.eq(&id))
                        .filter(identity_credentials::kind.eq("totp")),
                )
                .execute(c)
            })
            .await;
        }
    }
}

#[tokio::test]
async fn what_changes_while_the_hook_runs_is_checked_before_the_session() {
    for (how, meanwhile) in [
        (SignIn::Code, Meanwhile::Deactivate),
        (SignIn::Code, Meanwhile::ChangeAddress),
        (SignIn::StepUpCode, Meanwhile::ChangeAddress),
        (SignIn::Passkey, Meanwhile::RemoveKeys),
        (SignIn::Webauthn, Meanwhile::RemoveKeys),
        (SignIn::Totp, Meanwhile::RemoveTotp),
    ] {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let app = hooked(
            &stub,
            vec![
                hook(FlowKind::Login, receiver.url("/blocking"), &[how.method()]),
                async_hook(FlowKind::Login, receiver.url("/async"), &[how.method()]),
            ],
        )
        .await;
        let db = app.db.clone();
        receiver.on_request(move || {
            let db = db.clone();
            Box::pin(async move { change(&db, "during@x.test", meanwhile).await })
        });
        let a = sign_in(&app, &stub, how, "during@x.test").await;
        let label = format!("{how:?} {meanwhile:?}");
        assert_eq!(paths(&receiver), ["/blocking"], "{label}");
        assert!(session_cookie(&a.resp).is_none(), "{label}");
        assert_eq!(outbox_rows(&app).await, 0, "{label}");
        match &a.raised {
            Some(raised) => {
                let aal = session::find_live(&app.db, raised)
                    .await
                    .unwrap()
                    .map(|s| s.aal);
                assert_ne!(aal.as_deref(), Some("aal2"), "{label}");
            }
            None => assert_eq!(sessions_of(&app, &a.identity).await, 0, "{label}"),
        }
    }
}
