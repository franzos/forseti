//! The flow hooks of a sign-in Forseti completes outside the native flows: SAML. The hooks see a
//! flow standing for the sign-in's round trip, with its id and the request's URL.

use anyhow::{Result, anyhow};
use tokio::time::Instant;

use super::completion::{self, Blocking};
use super::{Context, FlowRow, new_flow};
use crate::backend::identity::{
    BrowserSession, FlowHooks, FlowHooksOutcome, FlowKind, HookPoint, HookRequest,
};
use crate::identity_native::hooks::{self, Hook};
use crate::identity_native::session::{self, Device};
use crate::identity_native::store::{self, IdentityRow};
use crate::identity_native::{NativeBackend, RequestMeta};

/// The flow a hook sees for round trip `id` of `kind`.
fn round_trip(kind: FlowKind, id: &str, req: &RequestMeta) -> FlowRow {
    let mut row = new_flow(
        kind,
        None,
        None,
        None,
        false,
        None,
        req.url.clone(),
        Context::default(),
    )
    .row;
    row.id = id.to_string();
    row
}

fn signs_in(row: &IdentityRow) -> bool {
    store::is_active(row) && row.first_verified_at.is_some()
}

impl NativeBackend {
    pub(in crate::identity_native) async fn run_external_hooks(
        &self,
        run: FlowHooks<'_>,
    ) -> Result<FlowHooksOutcome> {
        let HookRequest {
            method,
            uri,
            headers,
        } = run.request;
        let req = RequestMeta::of(
            &self.self_url,
            &self.settings.hook_header_allowlist,
            crate::locale::default_locale(),
            method,
            uri,
            headers,
        );
        match run.point {
            HookPoint::Create { email, first, last } => {
                let interrupting: Vec<&Hook> = self
                    .hooks
                    .after(FlowKind::Registration, run.method)
                    .filter(|h| !h.ignore_response() && h.can_interrupt())
                    .collect();
                if interrupting.is_empty() {
                    return Ok(FlowHooksOutcome::Passed);
                }
                let unsaved = store::unsaved_row(email, Some(first), Some(last), true);
                let flow = round_trip(FlowKind::Registration, run.flow_id, &req);
                let ctx = hooks::ctx::unsaved_registration(&flow, &req, &unsaved);
                let budget = Blocking::Interrupting.budget();
                let outcome = completion::within(budget, self.run_hooks(interrupting, &ctx)).await;
                Ok(completion::refusal(outcome, run.flow_id)
                    .map_or(FlowHooksOutcome::Passed, FlowHooksOutcome::Refused))
            }
            HookPoint::SignIn {
                identity_id,
                created,
                origin,
                return_to,
            } => {
                let registration: Vec<&Hook> = if created {
                    self.hooks
                        .after(FlowKind::Registration, run.method)
                        .filter(|h| h.ignore_response() || !h.can_interrupt())
                        .collect()
                } else {
                    Vec::new()
                };
                let login: Vec<&Hook> = self.hooks.after(FlowKind::Login, run.method).collect();
                if registration.is_empty() && login.is_empty() {
                    return Ok(FlowHooksOutcome::Passed);
                }
                let missing =
                    || anyhow!("identity {identity_id} is missing, inactive or never verified");
                let row = store::row_by_id(&self.db, identity_id)
                    .await?
                    .filter(signs_in)
                    .ok_or_else(missing)?;
                let device = Device {
                    ip: origin.ip,
                    user_agent: origin.user_agent,
                };
                let (session, issued) =
                    self.new_session(identity_id, origin.method, None, device)?;
                let contexts = [
                    (
                        registration,
                        round_trip(FlowKind::Registration, run.flow_id, &req),
                        None,
                    ),
                    (
                        login,
                        round_trip(FlowKind::Login, run.flow_id, &req),
                        Some(&session),
                    ),
                ]
                .map(|(hooks, flow, session)| {
                    hooks::ctx::after(&flow, &req, &row, session).map(|ctx| (hooks, ctx))
                });
                let contexts = contexts.into_iter().collect::<Result<Vec<_>>>()?;
                // The hooks before the identity was created had the other half.
                let share = if created {
                    Blocking::Others
                } else {
                    Blocking::All
                };
                let deadline = Instant::now() + share.budget();
                let mut ran = false;
                for (hooks, ctx) in &contexts {
                    let blocking: Vec<&Hook> = hooks
                        .iter()
                        .copied()
                        .filter(|h| !h.ignore_response())
                        .collect();
                    if blocking.is_empty() {
                        continue;
                    }
                    ran = true;
                    let left = deadline.saturating_duration_since(Instant::now());
                    let outcome = completion::within(left, self.run_hooks(blocking, ctx)).await;
                    if let Some(refusal) = completion::refusal(outcome, run.flow_id) {
                        return Ok(FlowHooksOutcome::Refused(refusal));
                    }
                }
                if ran
                    && !store::row_by_id(&self.db, identity_id)
                        .await?
                        .is_some_and(|r| signs_in(&r))
                {
                    return Err(missing());
                }
                session::insert(&self.db, session).await?;
                for (hooks, ctx) in &contexts {
                    let queued: Vec<&Hook> = hooks
                        .iter()
                        .copied()
                        .filter(|h| h.ignore_response())
                        .collect();
                    if !queued.is_empty() {
                        let _ = self.run_hooks(queued, ctx).await;
                    }
                }
                Ok(FlowHooksOutcome::SignedIn(BrowserSession {
                    location: return_to.to_string(),
                    set_cookies: vec![self.session_set_cookie(&issued.token)],
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, Method, Uri, header};
    use diesel::prelude::*;
    use serde_json::Value;

    use super::*;
    use crate::backend::IdentityBackend;
    use crate::backend::identity::{HookRefusal, SessionOrigin};
    use crate::config::{AppConfig, HookConfig, HookResponseConfig, HookWhen};
    use crate::db::DbPool;
    use crate::identity_native::test_support::sql;
    use crate::schema::{identity_sessions, webhook_outbox};
    use crate::webhook::test_receiver::{Receiver, Reply};

    const INTERRUPT: &str = r##"{"messages":[{"instance_ptr":"#/traits/email","messages":[{"id":4000001,"text":"Not this address.","type":"error"}]},{"instance_ptr":"#/","messages":[{"id":4000006,"text":"Hooked <b>out</b>.","type":"error"}]}]}"##;

    fn hook(flow: FlowKind, url: String, method: &str) -> HookConfig {
        HookConfig {
            flow,
            when: HookWhen::After,
            methods: vec![method.to_string()],
            url,
            method: "POST".into(),
            headers: std::collections::BTreeMap::new(),
            body: None,
            auth: None,
            response: HookResponseConfig::default(),
            can_interrupt: false,
        }
    }

    fn interrupting(flow: FlowKind, url: String, method: &str) -> HookConfig {
        HookConfig {
            can_interrupt: true,
            ..hook(flow, url, method)
        }
    }

    fn queued(flow: FlowKind, url: String, method: &str) -> HookConfig {
        HookConfig {
            response: HookResponseConfig {
                ignore: true,
                parse: false,
            },
            ..hook(flow, url, method)
        }
    }

    async fn backend(hooks: Vec<HookConfig>) -> (DbPool, Arc<NativeBackend>) {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.hooks = hooks;
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
        (db, backend)
    }

    /// The SAML callback's request.
    struct Callback {
        method: Method,
        uri: Uri,
        headers: HeaderMap,
    }

    impl Callback {
        fn new() -> Self {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, "Mozilla/5.0 saml".parse().unwrap());
            headers.insert(header::COOKIE, "forseti_saml_state=secret".parse().unwrap());
            Self {
                method: Method::GET,
                uri: "/sso/callback?code=one-time&state=rt-1".parse().unwrap(),
                headers,
            }
        }

        fn hooks<'a>(&'a self, point: HookPoint<'a>) -> FlowHooks<'a> {
            FlowHooks {
                flow_id: "rt-1",
                method: "saml",
                request: HookRequest {
                    method: &self.method,
                    uri: &self.uri,
                    headers: &self.headers,
                },
                point,
            }
        }
    }

    const ORIGIN: SessionOrigin<'static> = SessionOrigin {
        method: "saml",
        ip: None,
        user_agent: Some("Mozilla/5.0 saml"),
    };

    fn create(email: &str) -> HookPoint<'_> {
        HookPoint::Create {
            email,
            first: "Ada",
            last: "Lovelace",
        }
    }

    fn sign_in(identity_id: &str, created: bool) -> HookPoint<'_> {
        HookPoint::SignIn {
            identity_id,
            created,
            origin: ORIGIN,
            return_to: "/",
        }
    }

    async fn sessions(db: &DbPool) -> i64 {
        sql(db, |c| identity_sessions::table.count().get_result(c)).await
    }

    async fn outbox(db: &DbPool) -> i64 {
        sql(db, |c| webhook_outbox::table.count().get_result(c)).await
    }

    async fn verified_identity(db: &DbPool, email: &str) -> String {
        store::create(db, email, Some("Ada"), Some("Lovelace"), true)
            .await
            .unwrap()
            .unwrap()
            .id
    }

    fn bodies(receiver: &Receiver) -> Vec<(String, Value)> {
        receiver
            .received()
            .into_iter()
            .map(|r| (r.path, serde_json::from_str(&r.body).unwrap()))
            .collect()
    }

    /// The token of the session cookie in `outcome`.
    fn signed_in_token(outcome: &FlowHooksOutcome) -> String {
        let FlowHooksOutcome::SignedIn(browser) = outcome else {
            panic!("signed in: {outcome:?}");
        };
        assert_eq!(browser.location, "/");
        browser.set_cookies[0]
            .strip_prefix("forseti_session=")
            .and_then(|c| c.split(';').next())
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn a_jit_sign_in_runs_registration_hooks_then_login_hooks_then_queues_the_async_ones() {
        let receiver = Receiver::start(Vec::new()).await;
        let (db, backend) = backend(vec![
            queued(FlowKind::Registration, receiver.url("/reg-async"), "saml"),
            interrupting(FlowKind::Registration, receiver.url("/create"), "saml"),
            hook(
                FlowKind::Registration,
                receiver.url("/registration"),
                "saml",
            ),
            hook(FlowKind::Login, receiver.url("/login"), "saml"),
            queued(FlowKind::Login, receiver.url("/login-async"), "saml"),
            hook(FlowKind::Login, receiver.url("/password"), "password"),
        ])
        .await;
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (watched, out) = (db.clone(), seen.clone());
        receiver.on_request(move || {
            let (db, out) = (watched.clone(), out.clone());
            Box::pin(async move {
                let n = sessions(&db).await;
                out.lock().unwrap().push(n);
            })
        });
        let cb = Callback::new();

        let outcome = backend
            .run_flow_hooks(cb.hooks(create("jit@example.com")))
            .await
            .unwrap();
        assert_eq!(outcome, FlowHooksOutcome::Passed);
        let identity = verified_identity(&db, "jit@example.com").await;
        let outcome = backend
            .run_flow_hooks(cb.hooks(sign_in(&identity, true)))
            .await
            .unwrap();
        let token = signed_in_token(&outcome);
        let session = session::find_live_by_token(&db, &token)
            .await
            .unwrap()
            .expect("the session the hooks saw");
        assert_eq!(*seen.lock().unwrap(), [0, 0, 0], "no session during a hook");
        assert_eq!(outbox(&db).await, 2, "both async hooks queued");

        let calls = bodies(&receiver);
        let paths: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, ["/create", "/registration", "/login"]);
        let (create_ctx, registration_ctx, login_ctx) = (&calls[0].1, &calls[1].1, &calls[2].1);
        assert_eq!(
            create_ctx["identity"]["id"],
            "00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(create_ctx["identity"]["traits"]["email"], "jit@example.com");
        assert_eq!(registration_ctx["identity"]["id"], identity.as_str());
        for ctx in [create_ctx, registration_ctx] {
            assert!(ctx.get("session").is_none());
        }
        assert_eq!(login_ctx["identity"]["id"], identity.as_str());
        assert_eq!(login_ctx["session"]["id"], session.id.as_str());
        assert_eq!(
            login_ctx["session"]["authentication_methods"][0]["method"],
            "saml"
        );
        for ctx in [create_ctx, registration_ctx, login_ctx] {
            assert_eq!(ctx["flow"]["id"], "rt-1");
            assert_eq!(ctx["flow"]["type"], "browser");
            assert_eq!(
                ctx["flow"]["request_url"],
                "http://localhost:3000/sso/callback?state=rt-1"
            );
            assert_eq!(ctx["request_url"], ctx["flow"]["request_url"]);
            assert_eq!(ctx["request_method"], "GET");
            assert_eq!(
                ctx["request_headers"],
                serde_json::json!({ "User-Agent": ["Mozilla/5.0 saml"] })
            );
        }
    }

    #[tokio::test]
    async fn an_interrupt_before_creation_refuses_it_with_the_messages() {
        let receiver = Receiver::start(vec![Reply::status(422).body(INTERRUPT)]).await;
        let (db, backend) = backend(vec![
            interrupting(FlowKind::Registration, receiver.url("/create"), "saml"),
            hook(
                FlowKind::Registration,
                receiver.url("/registration"),
                "saml",
            ),
            hook(FlowKind::Login, receiver.url("/login"), "saml"),
        ])
        .await;
        let cb = Callback::new();
        let outcome = backend
            .run_flow_hooks(cb.hooks(create("no@example.com")))
            .await
            .unwrap();
        assert_eq!(
            outcome,
            FlowHooksOutcome::Refused(HookRefusal::Interrupted(vec![
                "Not this address.".into(),
                "Hooked <b>out</b>.".into()
            ]))
        );
        assert!(
            store::row_by_email(&db, "no@example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(receiver.received().len(), 1);
    }

    #[tokio::test]
    async fn a_sign_in_runs_the_saml_login_hook_and_a_refusal_issues_no_session() {
        for (reply, interrupts) in [
            (Reply::status(422).body(INTERRUPT), true),
            (Reply::status(400), false),
        ] {
            let receiver = Receiver::start(vec![reply]).await;
            let make = if interrupts { interrupting } else { hook };
            let (db, backend) = backend(vec![
                make(FlowKind::Login, receiver.url("/login"), "saml"),
                queued(FlowKind::Login, receiver.url("/login-async"), "saml"),
                hook(
                    FlowKind::Registration,
                    receiver.url("/registration"),
                    "saml",
                ),
            ])
            .await;
            let identity = verified_identity(&db, "back@example.com").await;
            let cb = Callback::new();
            let outcome = backend
                .run_flow_hooks(cb.hooks(sign_in(&identity, false)))
                .await
                .unwrap();
            match (&outcome, interrupts) {
                (FlowHooksOutcome::Refused(HookRefusal::Interrupted(texts)), true) => {
                    assert_eq!(texts[0], "Not this address.");
                }
                (FlowHooksOutcome::Refused(HookRefusal::Failed(e)), false) => {
                    assert_eq!(e.id.as_deref(), Some("webhook_request_failed"));
                }
                other => panic!("refused: {other:?}"),
            }
            assert_eq!(sessions(&db).await, 0, "interrupts={interrupts}");
            assert_eq!(outbox(&db).await, 0, "interrupts={interrupts}");

            let outcome = backend
                .run_flow_hooks(cb.hooks(sign_in(&identity, false)))
                .await
                .unwrap();
            signed_in_token(&outcome);
            assert_eq!(sessions(&db).await, 1);
            let paths: Vec<String> = receiver.received().into_iter().map(|r| r.path).collect();
            assert_eq!(
                paths,
                ["/login", "/login"],
                "no registration hook on a sign-in"
            );
        }
    }

    #[tokio::test]
    async fn hanging_hooks_fail_inside_the_request_timeout() {
        let receiver = Receiver::start(Vec::new()).await;
        receiver.on_request(|| Box::pin(std::future::pending()));
        let (db, backend) = backend(vec![
            interrupting(FlowKind::Registration, receiver.url("/create"), "saml"),
            hook(FlowKind::Login, receiver.url("/login"), "saml"),
        ])
        .await;
        let identity = verified_identity(&db, "hang@example.com").await;
        let cb = Callback::new();
        let (create, sign_in) = tokio::time::timeout(std::time::Duration::from_secs(28), async {
            tokio::join!(
                backend.run_flow_hooks(cb.hooks(create("new@example.com"))),
                backend.run_flow_hooks(cb.hooks(sign_in(&identity, false))),
            )
        })
        .await
        .expect("answers before the request timeout");
        for outcome in [create.unwrap(), sign_in.unwrap()] {
            assert!(
                matches!(outcome, FlowHooksOutcome::Refused(HookRefusal::Failed(_))),
                "{outcome:?}"
            );
        }
        assert_eq!(sessions(&db).await, 0);
    }

    #[tokio::test]
    async fn a_created_identitys_registration_and_login_hooks_share_one_budget() {
        use std::time::Duration;
        let slow = Receiver::start(Vec::new()).await;
        slow.on_request(|| Box::pin(tokio::time::sleep(Duration::from_secs(7))));
        let hanging = Receiver::start(Vec::new()).await;
        hanging.on_request(|| Box::pin(std::future::pending()));
        let (db, backend) = backend(vec![
            hook(FlowKind::Registration, slow.url("/registration"), "saml"),
            hook(FlowKind::Login, hanging.url("/login"), "saml"),
        ])
        .await;
        let identity = verified_identity(&db, "slow@example.com").await;
        let cb = Callback::new();
        let started = Instant::now();
        let outcome = backend
            .run_flow_hooks(cb.hooks(sign_in(&identity, true)))
            .await
            .unwrap();
        let took = started.elapsed();
        assert!(
            matches!(outcome, FlowHooksOutcome::Refused(HookRefusal::Failed(_))),
            "{outcome:?}"
        );
        assert_eq!((slow.received().len(), hanging.received().len()), (1, 1));
        assert!(took < Duration::from_secs(15), "10 s for both: {took:?}");
        assert_eq!(sessions(&db).await, 0);
    }

    #[tokio::test]
    async fn without_saml_hooks_the_caller_signs_the_identity_in() {
        let receiver = Receiver::start(Vec::new()).await;
        let (db, backend) = backend(vec![
            hook(FlowKind::Login, receiver.url("/password"), "password"),
            interrupting(FlowKind::Registration, receiver.url("/oidc"), "oidc"),
        ])
        .await;
        let identity = verified_identity(&db, "plain@example.com").await;
        let cb = Callback::new();
        for point in [create("new@example.com"), sign_in(&identity, true)] {
            let outcome = backend.run_flow_hooks(cb.hooks(point)).await.unwrap();
            assert_eq!(outcome, FlowHooksOutcome::Passed);
        }
        assert_eq!(sessions(&db).await, 0);
        assert!(receiver.received().is_empty());
    }
}
