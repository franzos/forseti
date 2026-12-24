//! `before` hooks at flow creation: init, the recovery handoff and the provider callback.

use super::*;

fn before(flow: FlowKind, url: String, can_interrupt: bool) -> HookConfig {
    HookConfig {
        when: HookWhen::Before,
        can_interrupt,
        ..hook(flow, url, &[])
    }
}

async fn flow_rows(app: &App) -> Vec<(String, String)> {
    sql(&app.db, |c| {
        identity_flows::table
            .select((identity_flows::id, identity_flows::kind))
            .load(c)
    })
    .await
}

/// One way to create a flow through init.
#[derive(Clone, Copy, Debug)]
enum Init {
    Login,
    Refresh,
    StepUp,
    Registration,
    Recovery,
    Verification,
    Settings,
}

impl Init {
    const ALL: [Self; 7] = [
        Self::Login,
        Self::Refresh,
        Self::StepUp,
        Self::Registration,
        Self::Recovery,
        Self::Verification,
        Self::Settings,
    ];

    fn kind(self) -> FlowKind {
        match self {
            Self::Login | Self::Refresh | Self::StepUp => FlowKind::Login,
            Self::Registration => FlowKind::Registration,
            Self::Recovery => FlowKind::Recovery,
            Self::Verification => FlowKind::Verification,
            Self::Settings => FlowKind::Settings,
        }
    }

    fn query(self) -> &'static str {
        match self {
            Self::Refresh => "?refresh=true",
            Self::StepUp => "?aal=aal2",
            _ => "",
        }
    }

    fn signed_in(self) -> bool {
        matches!(self, Self::Refresh | Self::StepUp | Self::Settings)
    }
}

/// `GET` the init of `how` from a browser, signed in where `how` needs it.
async fn init(app: &App, how: Init) -> Response {
    let cookie = if how.signed_in() {
        let identity = app.user(&format!("{how:?}@x.test").to_lowercase()).await;
        app.signed_in(&identity).await.1
    } else {
        String::new()
    };
    let uri = format!(
        "/self-service/{}/browser{}",
        how.kind().path_segment(),
        how.query()
    );
    app.get(&uri, &cookie).await
}

#[tokio::test]
async fn an_interrupting_before_hook_refuses_the_flow_on_the_error_page_and_stores_none() {
    for how in Init::ALL {
        let receiver = Receiver::start(vec![Reply::status(400).body(INTERRUPT)]).await;
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.hooks = vec![before(how.kind(), receiver.url("/before"), true)];
        let app = app_with(cfg).await;
        let resp = init(&app, how).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{how:?}");
        assert!(resp.headers().get(header::LOCATION).is_none(), "{how:?}");
        assert!(session_cookie(&resp).is_none(), "{how:?}");
        let html = body(resp).await;
        assert!(html.contains("Not this address."), "{how:?}");
        assert!(
            html.contains("Hooked &#60;b&#62;out&#60;/b&#62;."),
            "{how:?}"
        );
        assert!(flow_rows(&app).await.is_empty(), "{how:?}");
        assert_eq!(paths(&receiver), ["/before"], "{how:?}");
    }
}

#[tokio::test]
async fn a_failed_before_hook_renders_webhook_request_failed_and_stores_no_flow() {
    for how in Init::ALL {
        let receiver = Receiver::start(vec![Reply::status(400)]).await;
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.hooks = vec![before(how.kind(), receiver.url("/fails"), false)];
        let app = app_with(cfg).await;
        let resp = init(&app, how).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{how:?}");
        assert!(resp.headers().get(header::LOCATION).is_none(), "{how:?}");
        let html = body(resp).await;
        assert!(
            html.contains("A third-party upstream service responded improperly."),
            "{how:?}"
        );
        assert!(html.contains("webhook_request_failed"), "{how:?}");
        assert!(flow_rows(&app).await.is_empty(), "{how:?}");
    }
}

#[tokio::test]
async fn a_hanging_before_hook_ends_in_the_error_page_inside_the_request_timeout() {
    let receiver = Receiver::start(Vec::new()).await;
    receiver.on_request(|| Box::pin(std::future::pending()));
    let mut cfg = AppConfig::test_fixture();
    cfg.identity.hooks = vec![before(FlowKind::Login, receiver.url("/hangs"), true)];
    let app = app_with(cfg).await;
    let answer = init(&app, Init::Login);
    let resp = tokio::time::timeout(std::time::Duration::from_secs(28), answer)
        .await
        .expect("an answer before the request timeout");
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(body(resp).await.contains("webhook_request_failed"));
    assert!(flow_rows(&app).await.is_empty());
}

#[tokio::test]
async fn slow_recovery_hooks_and_the_handoffs_hooks_share_one_budget() {
    let slow = Receiver::start(Vec::new()).await;
    slow.on_request(|| Box::pin(tokio::time::sleep(std::time::Duration::from_secs(15))));
    let hanging = Receiver::start(Vec::new()).await;
    hanging.on_request(|| Box::pin(std::future::pending()));
    let mut cfg = AppConfig::test_fixture();
    cfg.identity.hooks = vec![
        hook(FlowKind::Recovery, slow.url("/slow"), &["code"]),
        before(FlowKind::Settings, hanging.url("/hangs"), false),
    ];
    let app = app_with(cfg).await;
    identity_with_password(&app.db, "slow@x.test", true).await;
    let answer = recover(&app, "slow@x.test");
    let (resp, ..) = tokio::time::timeout(std::time::Duration::from_secs(28), answer)
        .await
        .expect("an answer before the request timeout");
    assert_eq!(location(&resp), "/settings/password");
    assert!(session_cookie(&resp).is_some());
    assert_eq!(paths(&hanging), ["/hangs"]);
}

#[tokio::test]
async fn a_passing_before_hook_lets_the_flow_be_stored_and_sees_no_identity_or_session() {
    for how in Init::ALL {
        let receiver = Receiver::start(Vec::new()).await;
        let mut cfg = AppConfig::test_fixture();
        let other = if how.kind() == FlowKind::Login {
            FlowKind::Registration
        } else {
            FlowKind::Login
        };
        cfg.identity.hooks = vec![
            before(how.kind(), receiver.url("/before"), true),
            before(other, receiver.url("/other"), true),
            hook(how.kind(), receiver.url("/after"), &[]),
        ];
        let app = app_with(cfg).await;
        let resp = init(&app, how).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{how:?}");
        let segment = how.kind().path_segment();
        let id = location(&resp)
            .strip_prefix(&format!("/{segment}?flow="))
            .unwrap_or_else(|| panic!("{how:?}: {}", location(&resp)))
            .to_string();
        let row = app.row(&id).await;
        assert_eq!(paths(&receiver), ["/before"], "{how:?}");
        let ctx = &bodies(&receiver)[0];
        let keys: Vec<_> = ctx.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            ["flow", "request_headers", "request_method", "request_url"],
            "{how:?}"
        );
        assert_eq!(ctx["flow"]["id"], id.as_str(), "{how:?}");
        assert_eq!(ctx["flow"]["type"], "browser", "{how:?}");
        assert_eq!(ctx["flow"]["issued_at"], row.issued_at.as_str(), "{how:?}");
        assert_eq!(
            ctx["flow"]["request_url"],
            row.request_url.as_str(),
            "{how:?}"
        );
        assert_eq!(ctx["request_method"], "GET", "{how:?}");
        assert_eq!(
            ctx["request_url"],
            format!(
                "http://localhost:3000/self-service/{segment}/browser{}",
                how.query()
            ),
            "{how:?}"
        );
    }
}

#[tokio::test]
async fn without_before_hooks_init_calls_nothing() {
    let receiver = Receiver::start(Vec::new()).await;
    let mut cfg = AppConfig::test_fixture();
    cfg.identity.hooks = vec![hook(FlowKind::Login, receiver.url("/after"), &[])];
    let app = app_with(cfg).await;
    for how in Init::ALL {
        assert_eq!(
            init(&app, how).await.status(),
            StatusCode::SEE_OTHER,
            "{how:?}"
        );
    }
    assert!(receiver.received().is_empty());
}

#[tokio::test]
async fn a_refused_recovery_handoff_keeps_the_session_and_sends_the_password_page() {
    let receiver = Receiver::start(vec![
        Reply::status(400).body(INTERRUPT),
        Reply::status(400).body(INTERRUPT),
    ])
    .await;
    let mut cfg = AppConfig::test_fixture();
    cfg.identity.hooks = vec![before(FlowKind::Settings, receiver.url("/settings"), true)];
    let app = app_with(cfg).await;
    identity_with_password(&app.db, "lost@x.test", true).await;
    let (resp, recovery, cookie, _) = recover(&app, "lost@x.test").await;
    assert_eq!(location(&resp), "/settings/password");
    let token = session_cookie(&resp).expect("the recovery session");
    assert_eq!(paths(&receiver), ["/settings"]);
    assert_eq!(
        flow_rows(&app).await,
        [(recovery, "recovery".to_string())],
        "no settings flow"
    );
    let cookie = format!("{cookie}; forseti_session={token}");
    let resp = app.get("/self-service/settings/browser", &cookie).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(body(resp).await.contains("Not this address."));
}

#[tokio::test]
async fn a_refused_sign_in_to_link_flow_renders_the_error_page_and_sets_no_link_cookie() {
    let stub = OidcStub::start().await;
    let receiver = Receiver::start(vec![Reply::status(400).body(INTERRUPT)]).await;
    let mut cfg = stub_cfg(&stub);
    cfg.identity.hooks = vec![before(FlowKind::Login, receiver.url("/login"), true)];
    let app = app_with(cfg).await;
    identity_with_password(&app.db, "taken@x.test", true).await;
    let hop = start_hop(&app, "registration", "", "stub").await;
    let resp = stub_callback(&app, &stub, &hop, verified("taken@x.test")).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(link_cookie_pair(&resp).is_none());
    assert!(clears_state_cookie(&resp));
    assert!(session_cookie(&resp).is_none());
    assert!(body(resp).await.contains("Not this address."));
    assert_eq!(paths(&receiver), ["/login"]);
    let kinds: Vec<String> = flow_rows(&app).await.into_iter().map(|(_, k)| k).collect();
    assert_eq!(kinds, ["registration"], "no login flow");
}
