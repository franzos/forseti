//! Flow hooks at the settings, recovery and verification completion points, and the admin actions
//! that fire none.

use std::sync::{Arc, Mutex};

use super::*;
use crate::backend::identity::IdentityState;
use crate::identity_native::mail::Notice;
use crate::schema::identity_webauthn_keys;

/// One settings change.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Profile,
    Password,
    TotpEnrol,
    TotpUnlink,
    LookupConfirm,
    LookupDisable,
    KeyAdd,
    KeyRemove,
    PasskeyAdd,
    PasskeyRemove,
    Link,
    Unlink,
}

impl Change {
    const ALL: [Self; 12] = [
        Self::Profile,
        Self::Password,
        Self::TotpEnrol,
        Self::TotpUnlink,
        Self::LookupConfirm,
        Self::LookupDisable,
        Self::KeyAdd,
        Self::KeyRemove,
        Self::PasskeyAdd,
        Self::PasskeyRemove,
        Self::Link,
        Self::Unlink,
    ];

    fn method(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Password => "password",
            Self::TotpEnrol | Self::TotpUnlink => "totp",
            Self::LookupConfirm | Self::LookupDisable => "lookup_secret",
            Self::KeyAdd | Self::KeyRemove => "webauthn",
            Self::PasskeyAdd | Self::PasskeyRemove => "passkey",
            Self::Link | Self::Unlink => "oidc",
        }
    }

    fn other(self) -> &'static str {
        if self == Self::Profile {
            "password"
        } else {
            "profile"
        }
    }

    /// The identity holds a second factor before the change, so its session is at AAL2.
    fn second_factor(self) -> bool {
        matches!(
            self,
            Self::TotpUnlink | Self::LookupConfirm | Self::LookupDisable | Self::KeyRemove
        )
    }
}

const NEW_PASSWORD: &str = "violet staircase 42";

/// A signed-in browser on a settings flow, ready to post `body`.
struct Prepared {
    identity: String,
    email: String,
    session: String,
    flow: String,
    cookie: String,
    body: String,
    /// What must never reach a hook.
    secrets: Vec<String>,
}

/// An app with the `stub` provider and `hooks`, without the code switches.
async fn plain(stub: &OidcStub, hooks: Vec<HookConfig>) -> App {
    let mut cfg = stub_cfg(stub);
    cfg.identity.hooks = hooks;
    app_with(cfg).await
}

async fn key_id(app: &App, identity: &str) -> String {
    keys::of_identity(&app.db, identity)
        .await
        .unwrap()
        .pop()
        .expect("a key")
        .id
}

async fn prepare(app: &App, change: Change, email: &str) -> Prepared {
    let identity = identity_with_password(&app.db, email, true).await;
    let mut secrets = vec![PASSWORD.to_string()];
    match change {
        Change::TotpUnlink | Change::LookupConfirm => {
            plant_totp(&app.backend, &identity).await;
        }
        Change::LookupDisable => {
            plant_totp(&app.backend, &identity).await;
            secrets.extend(plant_lookup_codes(&app.backend, &identity).await);
        }
        Change::KeyRemove => {
            plant_security_key(app, &identity).await;
        }
        Change::PasskeyRemove => {
            plant_passkey(app, &identity).await;
        }
        Change::Unlink => {
            store::insert_link(&app.db, &identity, "stub", "stub-subject")
                .await
                .unwrap();
        }
        _ => {}
    }
    let aal = if change.second_factor() {
        Aal::Aal2
    } else {
        Aal::Aal1
    };
    let issued = app
        .backend
        .issue_session(&identity, "password", None, aal, Device::default())
        .await
        .unwrap();
    let token = csrf_cookie(&app.get("/self-service/logout", "").await).unwrap();
    let cookie = format!("forseti_session={}; forseti_csrf={token}", issued.token);
    let flow = settings_flow(app, &cookie, "/settings").await;
    let fields = match change {
        Change::Profile => format!(
            "method=profile&traits.email={}&traits.name.first=Grace&traits.name.last=Hopper",
            form_value(email)
        ),
        Change::Password => {
            secrets.push(NEW_PASSWORD.to_string());
            format!(
                "method=password&current_password={}&password={}",
                form_value(PASSWORD),
                form_value(NEW_PASSWORD)
            )
        }
        Change::TotpEnrol => {
            let shown = app.flow(FlowKind::Settings, &flow, &cookie).await;
            let secret = shown.totp_secret.expect("a TOTP secret to enrol");
            let raw =
                base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &secret).unwrap();
            secrets.push(secret);
            let code = totp_code(&raw, crate::identity_native::totp::unix_now());
            format!("method=totp&totp_code={code}")
        }
        Change::TotpUnlink => "method=totp&totp_unlink=true".to_string(),
        Change::LookupConfirm => {
            let regenerate =
                format!("csrf_token={token}&method=lookup_secret&lookup_secret_regenerate=true");
            settings_post(app, &flow, &cookie, &regenerate).await;
            let codes = app
                .flow(FlowKind::Settings, &flow, &cookie)
                .await
                .lookup_codes;
            assert!(!codes.is_empty(), "codes shown");
            secrets.extend(codes);
            "method=lookup_secret&lookup_secret_confirm=true".to_string()
        }
        Change::LookupDisable => "method=lookup_secret&lookup_secret_disable=true".to_string(),
        Change::KeyAdd | Change::PasskeyAdd => {
            let (node, mut token_device) = if change == Change::KeyAdd {
                ("webauthn_register_trigger", Authenticator::security_key())
            } else {
                ("passkey_create_data", Authenticator::passkey())
            };
            let options = shown(app, FlowKind::Settings, &flow, &cookie, node).await;
            let response = token_device.register(RP_ID, ORIGIN, &options).to_string();
            let (key, passkey) = if change == Change::KeyAdd {
                (response.as_str(), "")
            } else {
                ("", response.as_str())
            };
            format!(
                "method=webauthn&webauthn_register_displayname=&webauthn_register={}&passkey_settings_register={}",
                form_value(key),
                form_value(passkey)
            )
        }
        Change::KeyRemove => format!(
            "method=webauthn&webauthn_remove={}",
            key_id(app, &identity).await
        ),
        Change::PasskeyRemove => format!(
            "method=webauthn&passkey_remove={}",
            key_id(app, &identity).await
        ),
        Change::Link => "link=stub".to_string(),
        Change::Unlink => "unlink=stub".to_string(),
    };
    Prepared {
        identity,
        email: email.to_string(),
        session: issued.id,
        flow,
        cookie,
        body: format!("csrf_token={token}&{fields}"),
        secrets,
    }
}

async fn submit(app: &App, stub: &OidcStub, change: Change, p: &Prepared) -> Response {
    if change == Change::Link {
        let hop = press(app, "settings", &p.flow, &p.cookie, &p.body, "stub").await;
        return stub_callback(app, stub, &hop, json!({})).await;
    }
    settings_post(app, &p.flow, &p.cookie, &p.body).await
}

/// Whether `change` is stored for `identity`.
async fn stored(db: &crate::db::DbPool, change: Change, identity: &str) -> bool {
    let credential = |kind: &'static str| {
        let (db, identity) = (db.clone(), identity.to_string());
        async move {
            store::credential(&db, &identity, kind)
                .await
                .unwrap()
                .map(|c| c.version)
        }
    };
    let keys = || {
        let id = identity.to_string();
        sql(db, move |c| {
            identity_webauthn_keys::table
                .filter(identity_webauthn_keys::identity_id.eq(&id))
                .count()
                .get_result::<i64>(c)
        })
    };
    let links = || async { store::links_of(db, identity).await.unwrap().len() };
    match change {
        Change::Profile => {
            let row = store::row_by_id(db, identity).await.unwrap().unwrap();
            row.first_name.as_deref() == Some("Grace")
        }
        Change::Password => credential("password").await > Some(0),
        Change::TotpEnrol => credential("totp").await.is_some(),
        Change::TotpUnlink => credential("totp").await.is_none(),
        Change::LookupConfirm => credential("lookup_secret").await.is_some(),
        Change::LookupDisable => credential("lookup_secret").await.is_none(),
        Change::KeyAdd | Change::PasskeyAdd => keys().await == 1,
        Change::KeyRemove | Change::PasskeyRemove => keys().await == 0,
        Change::Link => links().await == 1,
        Change::Unlink => links().await == 0,
    }
}

/// Every text the flow shows, on the flow and under its inputs.
async fn texts(app: &App, kind: FlowKind, id: &str, cookie: &str) -> Vec<String> {
    let flow = app.flow(kind, id, cookie).await;
    flow.messages
        .iter()
        .map(|m| m.text.clone())
        .chain(
            flow.inputs
                .iter()
                .flat_map(|(_, i)| i.messages.iter().map(|m| m.text.clone())),
        )
        .collect()
}

fn assert_interrupt_shown(texts: &[String], label: &str) {
    for text in ["Not this address.", "Hooked <b>out</b>."] {
        assert!(texts.iter().any(|t| t == text), "{label}: {texts:?}");
    }
}

fn assert_no_secret(body: &str, secrets: &[String], label: &str) {
    for secret in secrets {
        assert!(
            !body.contains(secret.as_str()),
            "{label}: {secret} in {body}"
        );
    }
}

/// `stored` at each hook call, in call order.
fn record_stored(
    receiver: &Receiver,
    db: &crate::db::DbPool,
    change: Change,
    identity: &str,
) -> Arc<Mutex<Vec<bool>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (db, identity, out) = (db.clone(), identity.to_string(), seen.clone());
    receiver.on_request(move || {
        let (db, identity, out) = (db.clone(), identity.clone(), out.clone());
        Box::pin(async move {
            let now = stored(&db, change, &identity).await;
            out.lock().unwrap().push(now);
        })
    });
    seen
}

#[tokio::test]
async fn every_settings_change_runs_interrupting_hooks_before_it_is_stored_and_the_rest_after() {
    for change in Change::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let m = change.method();
        let app = plain(
            &stub,
            vec![
                async_hook(FlowKind::Settings, receiver.url("/async"), &[m]),
                hook(FlowKind::Settings, receiver.url("/blocking"), &[m]),
                interrupting(FlowKind::Settings, receiver.url("/first"), &[m]),
                hook(
                    FlowKind::Settings,
                    receiver.url("/other"),
                    &[change.other()],
                ),
                hook(FlowKind::Login, receiver.url("/login"), &[]),
                hook(FlowKind::Verification, receiver.url("/verification"), &[]),
            ],
        )
        .await;
        let label = format!("{change:?}");
        let p = prepare(&app, change, "change@x.test").await;
        let seen = record_stored(&receiver, &app.db, change, &p.identity);
        let resp = submit(&app, &stub, change, &p).await;
        assert_eq!(location(&resp), "http://localhost:3000/settings", "{label}");
        assert_eq!(paths(&receiver), ["/first", "/blocking"], "{label}");
        assert_eq!(*seen.lock().unwrap(), [false, true], "{label}");
        assert!(stored(&app.db, change, &p.identity).await, "{label}");
        assert_eq!(
            outbox_rows(&app).await,
            1,
            "{label}: the async hook is queued"
        );

        let received = receiver.received();
        for (call, ctx) in bodies(&receiver).iter().enumerate() {
            let body = &received[call].body;
            assert_ctx_shape(ctx, body, &p.identity, &p.flow, &label);
            assert_eq!(ctx["session"]["id"], p.session.as_str(), "{label}");
            assert_eq!(
                ctx["identity"]["traits"]["email"],
                p.email.as_str(),
                "{label}"
            );
            assert_no_secret(body, &p.secrets, &label);
            if change == Change::Profile {
                assert_eq!(
                    ctx["identity"]["traits"]["name"]["first"], "Grace",
                    "{label}"
                );
            }
        }
        drain(&app).await;
        assert_eq!(
            paths(&receiver),
            ["/first", "/blocking", "/async"],
            "{label}"
        );
        let received = receiver.received();
        assert_eq!(received[2].body, received[1].body, "{label}: the same ctx");
    }
}

#[tokio::test]
async fn an_interrupted_settings_change_shows_the_messages_and_stores_nothing() {
    for change in Change::ALL {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(vec![Reply::status(422).body(INTERRUPT)]).await;
        let m = change.method();
        let app = plain(
            &stub,
            vec![
                interrupting(FlowKind::Settings, receiver.url("/no"), &[m]),
                hook(FlowKind::Settings, receiver.url("/after"), &[m]),
                async_hook(FlowKind::Settings, receiver.url("/async"), &[m]),
            ],
        )
        .await;
        let label = format!("{change:?}");
        let p = prepare(&app, change, "stop@x.test").await;
        let resp = submit(&app, &stub, change, &p).await;
        assert_eq!(
            location(&resp),
            format!("/settings?flow={}", p.flow),
            "{label}"
        );
        assert_eq!(paths(&receiver), ["/no"], "{label}");
        assert!(!stored(&app.db, change, &p.identity).await, "{label}");
        assert_eq!(outbox_rows(&app).await, 0, "{label}");
        assert!(
            app.backend.notices(&p.email).await.is_empty(),
            "{label}: no notice"
        );
        assert!(
            audit_rows(&app.db).await.unwrap().is_empty(),
            "{label}: no audit row"
        );
        let shown = texts(&app, FlowKind::Settings, &p.flow, &p.cookie).await;
        assert_interrupt_shown(&shown, &label);
    }
}

#[tokio::test]
async fn a_failed_settings_hook_answers_webhook_request_failed_and_keeps_only_a_stored_change() {
    for change in Change::ALL {
        for before in [true, false] {
            let stub = OidcStub::start().await;
            let receiver = Receiver::start(vec![Reply::status(400)]).await;
            let m = change.method();
            let failing = if before {
                interrupting(FlowKind::Settings, receiver.url("/fails"), &[m])
            } else {
                hook(FlowKind::Settings, receiver.url("/fails"), &[m])
            };
            let queued = async_hook(FlowKind::Settings, receiver.url("/async"), &[m]);
            let app = plain(&stub, vec![failing, queued]).await;
            let label = format!("{change:?} before={before}");
            let p = prepare(&app, change, "fail@x.test").await;
            let resp = submit(&app, &stub, change, &p).await;
            assert_eq!(
                location(&resp),
                "/error?id=webhook_request_failed",
                "{label}"
            );
            assert_eq!(
                stored(&app.db, change, &p.identity).await,
                !before,
                "{label}"
            );
            assert_eq!(outbox_rows(&app).await, 0, "{label}");
            let notified = !app.backend.notices(&p.email).await.is_empty();
            assert_eq!(notified, !before && change != Change::Profile, "{label}");
            let audited = !audit_rows(&app.db).await.unwrap().is_empty();
            assert_eq!(audited, !before, "{label}");
            if change == Change::TotpEnrol && !before {
                assert!(
                    session_cookie(&resp).is_some(),
                    "{label}: the raised session's cookie still goes out"
                );
            }
        }
    }
}

/// What a test changes while a settings hook is in flight.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    Revoke,
    Lapse,
}

#[tokio::test]
async fn a_session_that_ends_or_lapses_while_the_hook_runs_stores_nothing() {
    for (change, meanwhile) in [
        (Change::Profile, Meanwhile::Revoke),
        (Change::Password, Meanwhile::Revoke),
        (Change::TotpUnlink, Meanwhile::Revoke),
        (Change::LookupDisable, Meanwhile::Revoke),
        (Change::Unlink, Meanwhile::Revoke),
        (Change::Password, Meanwhile::Lapse),
        (Change::TotpUnlink, Meanwhile::Lapse),
        (Change::Link, Meanwhile::Lapse),
    ] {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let m = change.method();
        let app = plain(
            &stub,
            vec![
                interrupting(FlowKind::Settings, receiver.url("/first"), &[m]),
                async_hook(FlowKind::Settings, receiver.url("/async"), &[m]),
            ],
        )
        .await;
        let label = format!("{change:?} {meanwhile:?}");
        let p = prepare(&app, change, "during@x.test").await;
        let (db, session) = (app.db.clone(), p.session.clone());
        receiver.on_request(move || {
            let (db, id) = (db.clone(), session.clone());
            Box::pin(async move {
                sql(&db, move |c| {
                    let target = identity_sessions::table.find(&id);
                    match meanwhile {
                        Meanwhile::Revoke => diesel::update(target)
                            .set(identity_sessions::revoked_at.eq(crate::db::now_rfc3339()))
                            .execute(c),
                        Meanwhile::Lapse => diesel::update(target)
                            .set(
                                identity_sessions::authenticated_at
                                    .eq("2026-01-01T00:00:00.000000+00:00"),
                            )
                            .execute(c),
                    }
                })
                .await;
            })
        });
        let resp = submit(&app, &stub, change, &p).await;
        assert_eq!(paths(&receiver), ["/first"], "{label}");
        match meanwhile {
            Meanwhile::Revoke => assert!(
                location(&resp).starts_with("/login?return_to="),
                "{label}: {}",
                location(&resp)
            ),
            Meanwhile::Lapse => assert!(
                location(&resp).starts_with("/login?refresh=true"),
                "{label}: {}",
                location(&resp)
            ),
        }
        assert!(!stored(&app.db, change, &p.identity).await, "{label}");
        assert_eq!(outbox_rows(&app).await, 0, "{label}");
        assert!(app.backend.notices(&p.email).await.is_empty(), "{label}");
    }
}

#[tokio::test]
async fn generating_backup_codes_and_unknown_settings_submits_fire_nothing() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(Vec::new()).await;
    let app = plain(
        &stub,
        vec![
            hook(FlowKind::Settings, receiver.url("/blocking"), &[]),
            async_hook(FlowKind::Settings, receiver.url("/async"), &[]),
        ],
    )
    .await;
    let p = prepare(&app, Change::LookupConfirm, "regen@x.test").await;
    let token = p.body.split('&').next().unwrap();
    let resp = settings_post(&app, &p.flow, &p.cookie, &format!("{token}&method=nothing")).await;
    assert_eq!(location(&resp), format!("/settings?flow={}", p.flow));
    assert!(receiver.received().is_empty());
    assert_eq!(outbox_rows(&app).await, 0);
}

type MakeHook = fn(FlowKind, String, &[&str]) -> HookConfig;

/// An interrupting hook and its interrupt, or a blocking one and a failure.
fn blocking_reply(interrupt: bool) -> (Reply, MakeHook) {
    if interrupt {
        (Reply::status(422).body(INTERRUPT), interrupting)
    } else {
        (Reply::status(400), hook)
    }
}

async fn live_sessions(db: &crate::db::DbPool) -> i64 {
    sql(db, |c| {
        identity_sessions::table
            .filter(identity_sessions::revoked_at.is_null())
            .count()
            .get_result(c)
    })
    .await
}

#[tokio::test]
async fn a_recovery_runs_its_hooks_before_the_session_and_queues_the_async_one_after() {
    for verified in [true, false] {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let app = plain(
            &stub,
            vec![
                async_hook(FlowKind::Recovery, receiver.url("/async"), &["code"]),
                hook(FlowKind::Recovery, receiver.url("/blocking"), &["code"]),
                hook(FlowKind::Verification, receiver.url("/verification"), &[]),
                hook(FlowKind::Settings, receiver.url("/settings"), &[]),
                hook(FlowKind::Login, receiver.url("/login"), &[]),
            ],
        )
        .await;
        let label = format!("verified={verified}");
        let old = identity_with_password(&app.db, "lost@x.test", verified).await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (db, out) = (app.db.clone(), seen.clone());
        receiver.on_request(move || {
            let (db, out) = (db.clone(), out.clone());
            Box::pin(async move {
                let live = live_sessions(&db).await;
                out.lock().unwrap().push(live);
            })
        });
        let (resp, flow, _, code) = recover(&app, "lost@x.test").await;
        let token = session_cookie(&resp).unwrap_or_else(|| panic!("{label}: signed in"));
        assert!(location(&resp).starts_with("/settings?flow="), "{label}");
        assert_eq!(paths(&receiver), ["/blocking"], "{label}");
        assert_eq!(
            *seen.lock().unwrap(),
            [0],
            "{label}: no session during the hook"
        );
        assert_eq!(outbox_rows(&app).await, 1, "{label}");

        let identity = live_session(&app, &token).await.identity_id;
        assert_eq!(
            identity == old,
            verified,
            "{label}: a never-verified account is reset"
        );
        let received = receiver.received();
        let ctx = &bodies(&receiver)[0];
        assert_ctx_shape(ctx, &received[0].body, &identity, &flow, &label);
        assert!(
            ctx.get("session").is_none(),
            "{label}: no session, as in Kratos"
        );
        assert_eq!(
            ctx["identity"]["verifiable_addresses"][0]["verified"], true,
            "{label}"
        );
        assert_no_secret(&received[0].body, &[code], &label);
        assert_eq!(
            app.backend
                .notices("lost@x.test")
                .await
                .contains(&Notice::RecoveryCompleted),
            verified,
            "{label}"
        );

        drain(&app).await;
        assert_eq!(paths(&receiver), ["/blocking", "/async"], "{label}");
        assert_eq!(receiver.received()[1].body, received[0].body, "{label}");
    }
}

#[tokio::test]
async fn an_interrupted_or_failed_recovery_issues_no_session_but_the_address_stays_proven() {
    for verified in [true, false] {
        for interrupt in [true, false] {
            let stub = OidcStub::start().await;
            let (reply, make) = blocking_reply(interrupt);
            let receiver = Receiver::start(vec![reply]).await;
            let app = plain(
                &stub,
                vec![
                    make(FlowKind::Recovery, receiver.url("/no"), &["code"]),
                    async_hook(FlowKind::Recovery, receiver.url("/async"), &["code"]),
                ],
            )
            .await;
            let label = format!("verified={verified} interrupt={interrupt}");
            let old = identity_with_password(&app.db, "lost@x.test", verified).await;
            let (resp, flow, cookie, code) = recover(&app, "lost@x.test").await;
            assert!(session_cookie(&resp).is_none(), "{label}");
            assert_eq!(live_sessions(&app.db).await, 0, "{label}");
            assert_eq!(outbox_rows(&app).await, 0, "{label}");
            assert!(
                !app.backend
                    .notices("lost@x.test")
                    .await
                    .contains(&Notice::RecoveryCompleted),
                "{label}"
            );
            let row = store::row_by_email(&app.db, "lost@x.test")
                .await
                .unwrap()
                .unwrap();
            assert!(
                row.email_verified_at.is_some(),
                "{label}: the code proved the mailbox"
            );
            assert_eq!(row.id == old, verified, "{label}: a reset stands");
            if interrupt {
                assert_eq!(location(&resp), format!("/recovery?flow={flow}"), "{label}");
                let shown = texts(&app, FlowKind::Recovery, &flow, &cookie).await;
                assert_interrupt_shown(&shown, &label);
            } else {
                assert_eq!(
                    location(&resp),
                    "/error?id=webhook_request_failed",
                    "{label}"
                );
            }
            let row = failed_recovery(&app, &label).await;
            assert!(!row.metadata.contains(&code), "{label}");
            assert_eq!(
                row.metadata.contains("unverified_reset"),
                !verified,
                "{label}"
            );
        }
    }
}

/// The only `password.recovered` row, which is marked failed.
async fn failed_recovery(app: &App, label: &str) -> crate::audit::AuditRow {
    let mut rows = audit_rows(&app.db).await.unwrap();
    rows.retain(|r| r.action == "password.recovered");
    assert_eq!(rows.len(), 1, "{label}");
    let row = rows.remove(0);
    assert!(!row.succeeded(), "{label}");
    assert!(
        row.metadata
            .contains("recovery not completed after the code was accepted"),
        "{label}: {}",
        row.metadata
    );
    row
}

#[tokio::test]
async fn a_mailed_recovery_that_gets_no_session_writes_a_failed_row() {
    for verified in [true, false] {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let app = plain(
            &stub,
            vec![hook(FlowKind::Recovery, receiver.url("/ok"), &["code"])],
        )
        .await;
        let label = format!("verified={verified}");
        identity_with_password(&app.db, "lost@x.test", verified).await;
        let db = app.db.clone();
        receiver.on_request(move || {
            let db = db.clone();
            Box::pin(async move {
                sql(&db, |c| {
                    use crate::schema::identity_flows::dsl::{identity_flows, state};
                    diesel::update(identity_flows)
                        .set(state.eq("passed_challenge"))
                        .execute(c)
                })
                .await;
            })
        });
        let (resp, ..) = recover(&app, "lost@x.test").await;
        assert_eq!(
            location(&resp),
            "/error?id=self_service_flow_expired",
            "{label}"
        );
        assert!(session_cookie(&resp).is_none(), "{label}");
        failed_recovery(&app, &label).await;
        assert!(
            !app.backend
                .notices("lost@x.test")
                .await
                .contains(&Notice::RecoveryCompleted),
            "{label}"
        );
    }
}

#[tokio::test]
async fn a_stopped_admin_recovery_writes_no_row() {
    let stub = OidcStub::start().await;
    let (reply, make) = blocking_reply(true);
    let receiver = Receiver::start(vec![reply]).await;
    let app = plain(
        &stub,
        vec![make(FlowKind::Recovery, receiver.url("/no"), &["code"])],
    )
    .await;
    let id = identity_with_password(&app.db, "helped@x.test", true).await;
    let minted = app.backend.admin_create_recovery_code(&id).await.unwrap();
    let flow = minted.recovery_link.rsplit("flow=").next().unwrap();
    let (_, cookie, token) = app.start("login", "").await;
    let resp = app
        .post(
            &format!("/self-service/recovery?flow={flow}"),
            &cookie,
            &format!(
                "csrf_token={token}&method=code&code={}",
                minted.recovery_code
            ),
        )
        .await;
    assert_eq!(paths(&receiver), ["/no"]);
    assert_eq!(location(&resp), format!("/recovery?flow={flow}"));
    assert!(session_cookie(&resp).is_none());
    assert!(audit_rows(&app.db).await.unwrap().is_empty());
}

/// How a verification code completes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verify {
    /// Entered in a browser signed in as the identity.
    Own,
    /// Entered elsewhere for a never-verified identity, which is reset.
    Reset,
    /// The code of a settings address change.
    AddressChange,
}

/// The verification flow id in the newest mail to `email`.
async fn mailed_flow(app: &App, email: &str) -> String {
    let mail = app.backend.mailed(email).await.pop().expect("a mail");
    let at = mail.body.find("flow=").expect("a link") + "flow=".len();
    mail.body[at..]
        .chars()
        .take_while(|c| *c != '&' && !c.is_whitespace())
        .collect()
}

/// A completed code: the answer, the flow, the browser, the identity it was mailed for, the code
/// and the address it verified.
struct Verified {
    resp: Response,
    flow: String,
    cookie: String,
    identity: String,
    code: String,
    address: &'static str,
}

async fn verify(app: &App, how: Verify) -> Verified {
    let (identity, address) = match how {
        Verify::AddressChange => (
            identity_with_password(&app.db, "old@x.test", true).await,
            "new@x.test",
        ),
        _ => (
            identity_with_password(&app.db, "open@x.test", false).await,
            "open@x.test",
        ),
    };
    let (flow, cookie, token) = match how {
        Verify::AddressChange => {
            let (_, cookie, token) = app.signed_in(&identity).await;
            let settings = settings_flow(app, &cookie, "/settings").await;
            let profile = format!(
                "csrf_token={token}&method=profile&traits.email={}&traits.name.first=Ann&traits.name.last=Lee",
                form_value(address)
            );
            settings_post(app, &settings, &cookie, &profile).await;
            (mailed_flow(app, address).await, cookie, token)
        }
        _ => {
            let (flow, cookie, token) = app.start("verification", "").await;
            let cookie = if how == Verify::Own {
                app.with_session(&identity, &cookie).await
            } else {
                cookie
            };
            let ask = format!(
                "csrf_token={token}&method=code&email={}",
                form_value(address)
            );
            let uri = format!("/self-service/verification?flow={flow}");
            app.post(&uri, &cookie, &ask).await;
            (flow, cookie, token)
        }
    };
    let code = app
        .backend
        .mailed(address)
        .await
        .pop()
        .expect("a code")
        .code;
    let resp = app
        .post(
            &format!("/self-service/verification?flow={flow}"),
            &cookie,
            &format!("csrf_token={token}&method=code&code={code}"),
        )
        .await;
    Verified {
        resp,
        flow,
        cookie,
        identity,
        code,
        address,
    }
}

async fn address_verified(db: &crate::db::DbPool, address: &str) -> bool {
    store::row_by_email(db, address)
        .await
        .unwrap()
        .is_some_and(|r| r.email_verified_at.is_some())
}

#[tokio::test]
async fn every_verification_runs_its_hooks_once_the_address_is_verified() {
    for how in [Verify::Own, Verify::Reset, Verify::AddressChange] {
        let stub = OidcStub::start().await;
        let receiver = Receiver::start(Vec::new()).await;
        let app = plain(
            &stub,
            vec![
                async_hook(FlowKind::Verification, receiver.url("/async"), &["code"]),
                hook(FlowKind::Verification, receiver.url("/blocking"), &["code"]),
                hook(FlowKind::Recovery, receiver.url("/recovery"), &[]),
                hook(FlowKind::Login, receiver.url("/login"), &[]),
            ],
        )
        .await;
        let label = format!("{how:?}");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (db, out) = (app.db.clone(), seen.clone());
        let address = if how == Verify::AddressChange {
            "new@x.test"
        } else {
            "open@x.test"
        };
        receiver.on_request(move || {
            let (db, out) = (db.clone(), out.clone());
            Box::pin(async move {
                let verified = address_verified(&db, address).await;
                out.lock().unwrap().push(verified);
            })
        });
        let v = verify(&app, how).await;
        let expected = match how {
            Verify::Reset => "/recovery".to_string(),
            _ => format!("/verification?flow={}", v.flow),
        };
        assert_eq!(location(&v.resp), expected, "{label}");
        assert_eq!(paths(&receiver), ["/blocking"], "{label}");
        assert_eq!(
            *seen.lock().unwrap(),
            [true],
            "{label}: after the address is verified"
        );
        assert_eq!(outbox_rows(&app).await, 1, "{label}");

        let row = store::row_by_email(&app.db, v.address)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.id == v.identity, how != Verify::Reset, "{label}");
        let received = receiver.received();
        let ctx = &bodies(&receiver)[0];
        assert_ctx_shape(ctx, &received[0].body, &row.id, &v.flow, &label);
        assert_eq!(ctx["identity"]["traits"]["email"], v.address, "{label}");
        assert_eq!(
            ctx["identity"]["verifiable_addresses"][0]["verified"], true,
            "{label}"
        );
        assert!(
            ctx.get("session").is_none(),
            "{label}: no session, as in Kratos"
        );
        assert_no_secret(&received[0].body, std::slice::from_ref(&v.code), &label);
        if how == Verify::AddressChange {
            assert_eq!(
                app.backend.notices("old@x.test").await,
                [Notice::AddressChanged]
            );
        }

        drain(&app).await;
        assert_eq!(paths(&receiver), ["/blocking", "/async"], "{label}");
    }
}

#[tokio::test]
async fn an_interrupted_or_failed_verification_hook_leaves_the_address_verified() {
    for how in [Verify::Own, Verify::Reset, Verify::AddressChange] {
        for interrupt in [true, false] {
            let stub = OidcStub::start().await;
            let (reply, make) = blocking_reply(interrupt);
            let receiver = Receiver::start(vec![reply]).await;
            let app = plain(
                &stub,
                vec![
                    make(FlowKind::Verification, receiver.url("/no"), &["code"]),
                    async_hook(FlowKind::Verification, receiver.url("/async"), &["code"]),
                ],
            )
            .await;
            let label = format!("{how:?} interrupt={interrupt}");
            let v = verify(&app, how).await;
            assert!(address_verified(&app.db, v.address).await, "{label}");
            assert_eq!(outbox_rows(&app).await, 0, "{label}");
            let actions: Vec<String> = audit_rows(&app.db)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.action)
                .collect();
            assert!(
                actions.iter().any(|a| a == "verification.completed"),
                "{label}: {actions:?}"
            );
            if interrupt {
                assert_eq!(
                    location(&v.resp),
                    format!("/verification?flow={}", v.flow),
                    "{label}"
                );
                let shown = texts(&app, FlowKind::Verification, &v.flow, &v.cookie).await;
                assert_interrupt_shown(&shown, &label);
            } else {
                assert_eq!(
                    location(&v.resp),
                    "/error?id=webhook_request_failed",
                    "{label}"
                );
            }
        }
    }
}

#[tokio::test]
async fn admin_actions_and_known_address_mail_fire_no_hook() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(Vec::new()).await;
    let mut hooks = Vec::new();
    for flow in [
        FlowKind::Registration,
        FlowKind::Login,
        FlowKind::Settings,
        FlowKind::Recovery,
        FlowKind::Verification,
    ] {
        hooks.push(hook(flow, receiver.url("/blocking"), &[]));
        hooks.push(async_hook(flow, receiver.url("/async"), &[]));
    }
    let app = plain(&stub, hooks).await;
    let backend = &app.backend;

    let created = backend
        .admin_create_identity_verified("default", "made@x.test", "Ada", "Lovelace")
        .await
        .unwrap()
        .expect("created");
    let id = created.id.clone();
    plant_totp(backend, &id).await;
    backend
        .admin_set_identity_language(&id, "de")
        .await
        .unwrap();
    backend
        .admin_update_identity_state(&id, IdentityState::Inactive)
        .await
        .unwrap();
    backend
        .admin_update_identity_state(&id, IdentityState::Active)
        .await
        .unwrap();
    backend
        .admin_set_metadata_admin_key(&id, "k", "v")
        .await
        .unwrap();
    backend
        .admin_remove_metadata_admin_key(&id, "k")
        .await
        .unwrap();
    backend.admin_reset_second_factors(&id).await.unwrap();
    let pw = identity_with_password(&app.db, "pw@x.test", true).await;
    assert!(backend.admin_remove_password(&pw).await.unwrap().is_some());
    backend.admin_create_recovery_code(&id).await.unwrap();
    backend.admin_revoke_identity_sessions(&id).await.unwrap();

    let open = identity_with_password(&app.db, "open@x.test", false).await;
    let (_, cookie, _) = app.signed_in(&open).await;
    let flow = app.get("/self-service/verification/browser", &cookie).await;
    let flow = location(&flow)
        .strip_prefix("/verification?flow=")
        .expect("a verification flow")
        .to_string();
    let shown = app.flow(FlowKind::Verification, &flow, &cookie).await;
    backend
        .verify_known_email(&shown, "open@x.test", &cookie)
        .await
        .unwrap();
    backend.admin_delete_identity(&id).await.unwrap();

    drain(&app).await;
    assert!(receiver.received().is_empty(), "{:?}", paths(&receiver));
    assert_eq!(outbox_rows(&app).await, 0);
}
