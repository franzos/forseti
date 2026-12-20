//! Hook calls: inline with Kratos's `web_hook` retry policy, or queued in the webhook outbox.

use std::future::Future;
use std::time::Duration;

use axum::http::header::RETRY_AFTER;
use chrono::Utc;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{Hook, Rendered, auth_headers};
use crate::identity_native::NativeBackend;
use crate::identity_native::ui::Message;
use crate::webhook::{HookCall, NewHookRow, transport_error};

const ATTEMPTS: u32 = 3;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
/// Wait after the first failed attempt, doubled after each further one.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const MAX_WAIT: Duration = Duration::from_secs(30);
/// Largest error response read for its messages.
const MAX_RESPONSE: usize = 64 * 1024;

/// How a blocking hook call ended.
#[derive(Debug, PartialEq)]
pub(in crate::identity_native) enum HookOutcome {
    /// A 2xx answer.
    Done,
    /// The body template raised `error "cancel"`; nothing was sent.
    Cancelled,
    /// A `can_interrupt` hook refused the flow with these messages.
    Interrupt(Vec<HookMessage>),
    /// The reason, for the log; the user sees `webhook_request_failed`.
    Failed(String),
}

/// Messages a hook returned for the JSON pointer `instance_ptr`, as Kratos reads them.
#[derive(Debug, PartialEq)]
pub(in crate::identity_native) struct HookMessage {
    pub(in crate::identity_native) instance_ptr: String,
    /// `error` when the hook said so, else `info`.
    pub(in crate::identity_native) messages: Vec<Message>,
}

/// Render `hook`'s body and call it, holding no DB connection.
pub(in crate::identity_native) async fn run(hook: &Hook, ctx: Value) -> HookOutcome {
    let body = match hook.render(ctx).await {
        Ok(Rendered::Body(body)) => body,
        Ok(Rendered::Cancel) => return HookOutcome::Cancelled,
        Err(e) => return HookOutcome::Failed(format!("body: {e}")),
    };
    let auth = auth_headers(hook.auth());
    let trigger_id = Uuid::new_v4().to_string();
    let call = &HookCall {
        method: hook.method(),
        url: hook.url(),
        headers: hook.headers(),
        auth: &auth,
        trigger_id: &trigger_id,
        body: &body,
    };
    let client = crate::outbound::client(true);
    with_retries(
        hook.can_interrupt(),
        move |request_id| send(client, call, request_id),
        tokio::time::sleep,
    )
    .await
}

impl NativeBackend {
    /// Render an async hook's body and queue its call in the webhook outbox. A cancelled body
    /// queues nothing.
    pub(in crate::identity_native) async fn enqueue_hook(
        &self,
        hook: &Hook,
        ctx: Value,
    ) -> anyhow::Result<()> {
        let Rendered::Body(body) = hook.render(ctx).await? else {
            return Ok(());
        };
        let row = NewHookRow {
            trigger_id: Uuid::new_v4().to_string(),
            url: hook.url().to_string(),
            method: hook.method().to_string(),
            hook_ref: hook.hook_ref().to_string(),
            body,
        };
        crate::webhook::insert_hook(&self.db, row).await?;
        Ok(())
    }

    /// `hooks` in order, as Kratos runs them: an async hook is queued (a failure to queue is
    /// logged), a blocking one is called, and the first `Interrupt` or `Failed` stops the rest.
    pub(in crate::identity_native) async fn run_hooks<'a>(
        &self,
        hooks: impl IntoIterator<Item = &'a Hook>,
        ctx: &Value,
    ) -> HookOutcome {
        for hook in hooks {
            if hook.ignore_response() {
                if let Err(e) = self.enqueue_hook(hook, ctx.clone()).await {
                    tracing::warn!(error = %e, hook_ref = hook.hook_ref(), "flow hook not queued");
                }
                continue;
            }
            match run(hook, ctx.clone()).await {
                HookOutcome::Done | HookOutcome::Cancelled => {}
                stop => return stop,
            }
        }
        HookOutcome::Done
    }
}

/// What one attempt got back.
struct Reply {
    status: u16,
    retry_after: Option<String>,
    /// Read only for an error status, at most [`MAX_RESPONSE`] bytes.
    body: Vec<u8>,
}

async fn send(
    client: &reqwest::Client,
    call: &HookCall<'_>,
    request_id: Uuid,
) -> Result<Reply, String> {
    let resp = call
        .request(client, &request_id.to_string())?
        .timeout(ATTEMPT_TIMEOUT)
        .send()
        .await
        .map_err(transport_error)?;
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = if status >= 400 {
        crate::outbound::read_capped(resp, MAX_RESPONSE)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Ok(Reply {
        status,
        retry_after,
        body,
    })
}

/// Kratos's policy, with the transport and the sleep passed in. Each attempt gets a new request id.
async fn with_retries<S, SF, Z, ZF>(can_interrupt: bool, mut send: S, mut sleep: Z) -> HookOutcome
where
    S: FnMut(Uuid) -> SF,
    SF: Future<Output = Result<Reply, String>>,
    Z: FnMut(Duration) -> ZF,
    ZF: Future<Output = ()>,
{
    let mut failure = String::new();
    for attempt in 0..ATTEMPTS {
        let wait = match send(Uuid::new_v4()).await {
            Ok(reply) if (200..300).contains(&reply.status) => return HookOutcome::Done,
            Ok(reply) if retries(reply.status) => {
                failure = format!("HTTP {}", reply.status);
                retry_after(&reply).unwrap_or_else(|| backoff(attempt))
            }
            Ok(reply) => return settle(&reply, can_interrupt),
            Err(e) => {
                failure = e;
                backoff(attempt)
            }
        };
        if attempt + 1 < ATTEMPTS {
            sleep(wait).await;
        }
    }
    HookOutcome::Failed(failure)
}

/// go-retryablehttp's policy: 429 and every 5xx but 501.
fn retries(status: u16) -> bool {
    status == 429 || (status >= 500 && status != 501)
}

fn backoff(attempt: u32) -> Duration {
    FIRST_WAIT.saturating_mul(1 << attempt.min(5)).min(MAX_WAIT)
}

/// `Retry-After` on a 429 or 503, in seconds or as an HTTP date, capped at [`MAX_WAIT`].
fn retry_after(reply: &Reply) -> Option<Duration> {
    if !matches!(reply.status, 429 | 503) {
        return None;
    }
    let raw = reply.retry_after.as_deref()?.trim();
    let wait = match raw.parse::<u64>() {
        Ok(secs) => Duration::from_secs(secs),
        Err(_) => {
            let at = chrono::DateTime::parse_from_rfc2822(raw).ok()?;
            (at.with_timezone(&Utc) - Utc::now())
                .to_std()
                .unwrap_or(Duration::ZERO)
        }
    };
    Some(wait.min(MAX_WAIT))
}

/// A final answer that isn't a 2xx: an interrupt when the hook may interrupt, answered 4xx or 501
/// and sent at least one message.
fn settle(reply: &Reply, can_interrupt: bool) -> HookOutcome {
    let interrupts = can_interrupt && ((400..500).contains(&reply.status) || reply.status == 501);
    match interrupts.then(|| parse_messages(&reply.body)).flatten() {
        Some(messages) => HookOutcome::Interrupt(messages),
        None => HookOutcome::Failed(format!("HTTP {}", reply.status)),
    }
}

/// `{"messages": [{"instance_ptr": .., "messages": [{"id", "text", "type", "context"}]}]}`.
fn parse_messages(body: &[u8]) -> Option<Vec<HookMessage>> {
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        messages: Vec<Group>,
    }
    #[derive(Deserialize)]
    struct Group {
        #[serde(default)]
        instance_ptr: String,
        #[serde(default)]
        messages: Vec<Text>,
    }
    #[derive(Deserialize)]
    struct Text {
        #[serde(default)]
        id: u64,
        #[serde(default)]
        text: String,
        #[serde(default, rename = "type")]
        kind: String,
        #[serde(default)]
        context: Option<Value>,
    }
    let body: Body = serde_json::from_slice(body).ok()?;
    let message = |t: Text| {
        let m = if t.kind == "error" {
            Message::error(t.id, t.text)
        } else {
            Message::info(t.id, t.text)
        };
        match t.context {
            Some(context) => m.with_context(context),
            None => m,
        }
    };
    // Kratos interrupts on a group without messages and shows nothing; a failure is visible.
    let groups: Vec<HookMessage> = body
        .messages
        .into_iter()
        .filter(|g| !g.messages.is_empty())
        .map(|g| HookMessage {
            instance_ptr: g.instance_ptr,
            messages: g.messages.into_iter().map(message).collect(),
        })
        .collect();
    (!groups.is_empty()).then_some(groups)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use axum::http::header::{AUTHORIZATION, COOKIE};
    use base64::Engine as _;
    use diesel::prelude::*;
    use serde_json::json;

    use super::*;
    use crate::backend::identity::FlowKind;
    use crate::config::{
        ApiKeyConfig, ApiKeyIn, AppConfig, BasicAuthConfig, HookAuthConfig, HookConfig,
        HookResponseConfig, HookWhen,
    };
    use crate::db::DbPool;
    use crate::schema::webhook_outbox;
    use crate::secrets::Secrets;
    use crate::webhook::OutboxRow;
    use crate::webhook::test_receiver::{Receiver, Reply as Scripted};

    fn reply(status: u16) -> Result<Reply, String> {
        Ok(Reply {
            status,
            retry_after: None,
            body: Vec::new(),
        })
    }

    fn retry_after_reply(status: u16, retry_after: &str) -> Result<Reply, String> {
        Ok(Reply {
            status,
            retry_after: Some(retry_after.into()),
            body: Vec::new(),
        })
    }

    fn body_reply(status: u16, body: &str) -> Result<Reply, String> {
        Ok(Reply {
            status,
            retry_after: None,
            body: body.as_bytes().to_vec(),
        })
    }

    struct Ran {
        outcome: HookOutcome,
        request_ids: Vec<Uuid>,
        waits: Vec<Duration>,
    }

    /// The policy against a stub transport that plays `script` and a sleep that only records.
    async fn policy(can_interrupt: bool, script: Vec<Result<Reply, String>>) -> Ran {
        let mut script = VecDeque::from(script);
        let (mut request_ids, mut waits) = (Vec::new(), Vec::new());
        let outcome = with_retries(
            can_interrupt,
            |id| {
                request_ids.push(id);
                std::future::ready(script.pop_front().expect("scripted reply"))
            },
            |wait| {
                waits.push(wait);
                std::future::ready(())
            },
        )
        .await;
        assert!(script.is_empty(), "{} replies left", script.len());
        Ran {
            outcome,
            request_ids,
            waits,
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    const MESSAGES: &str = r##"{"messages":[{"instance_ptr":"#/traits/email","messages":[{"id":123,"text":"Email is taken.","type":"error","context":{"value":"a@b"}}]}]}"##;

    #[tokio::test]
    async fn three_attempts_with_waits_of_one_then_two_seconds() {
        let ran = policy(
            false,
            vec![Err("transport: refused".into()), reply(500), reply(502)],
        )
        .await;
        assert_eq!(ran.outcome, HookOutcome::Failed("HTTP 502".into()));
        assert_eq!(ran.waits, [secs(1), secs(2)]);
        let ids: std::collections::HashSet<_> = ran.request_ids.iter().collect();
        assert_eq!(ids.len(), 3);

        let ran = policy(false, vec![reply(503), reply(204)]).await;
        assert_eq!(ran.outcome, HookOutcome::Done);
        assert_eq!(ran.waits, [secs(1)]);

        let ran = policy(false, vec![reply(500), reply(500), Err("timed out".into())]).await;
        assert_eq!(ran.outcome, HookOutcome::Failed("timed out".into()));
    }

    #[tokio::test]
    async fn retry_after_is_read_on_429_and_503_and_capped() {
        let ran = policy(
            false,
            vec![
                retry_after_reply(429, "5"),
                retry_after_reply(503, "120"),
                reply(200),
            ],
        )
        .await;
        assert_eq!(
            (ran.outcome, ran.waits),
            (HookOutcome::Done, vec![secs(5), secs(30)])
        );

        let ran = policy(
            false,
            vec![
                retry_after_reply(500, "5"),
                retry_after_reply(503, "Fri, 31 Dec 9999 23:59:59 GMT"),
                reply(200),
            ],
        )
        .await;
        assert_eq!(ran.waits, [secs(1), secs(30)]);

        let ran = policy(
            false,
            vec![
                retry_after_reply(503, "Fri, 31 Dec 1999 23:59:59 GMT"),
                retry_after_reply(429, "-1"),
                reply(200),
            ],
        )
        .await;
        assert_eq!(ran.waits, [Duration::ZERO, secs(2)]);
    }

    #[tokio::test]
    async fn a_429_never_interrupts() {
        let ran = policy(
            true,
            vec![
                body_reply(429, MESSAGES),
                body_reply(429, MESSAGES),
                body_reply(429, MESSAGES),
            ],
        )
        .await;
        assert_eq!(ran.outcome, HookOutcome::Failed("HTTP 429".into()));
        assert_eq!(ran.request_ids.len(), 3);
    }

    #[tokio::test]
    async fn a_4xx_or_501_with_messages_interrupts_a_hook_that_may() {
        for status in [400, 403, 422, 501] {
            let ran = policy(true, vec![body_reply(status, MESSAGES)]).await;
            let HookOutcome::Interrupt(messages) = ran.outcome else {
                panic!("{status}: {:?}", ran.outcome);
            };
            assert_eq!(messages[0].instance_ptr, "#/traits/email");
        }
        for (can_interrupt, status, body) in [
            (false, 400, MESSAGES),
            (false, 501, MESSAGES),
            (true, 400, "not json"),
            (true, 400, r#"{"messages":[]}"#),
            (true, 400, ""),
            (true, 302, MESSAGES),
        ] {
            let ran = policy(can_interrupt, vec![body_reply(status, body)]).await;
            assert_eq!(
                ran.outcome,
                HookOutcome::Failed(format!("HTTP {status}")),
                "{can_interrupt} {status} {body}"
            );
        }
        let ran = policy(
            true,
            vec![
                body_reply(500, MESSAGES),
                body_reply(500, MESSAGES),
                body_reply(502, MESSAGES),
            ],
        )
        .await;
        assert_eq!(ran.outcome, HookOutcome::Failed("HTTP 502".into()));
    }

    #[tokio::test]
    async fn the_interrupt_body_parses_as_kratos_sends_it() {
        let parsed = parse_messages(MESSAGES.as_bytes()).unwrap();
        assert_eq!(
            parsed,
            [HookMessage {
                instance_ptr: "#/traits/email".into(),
                messages: vec![
                    Message::error(123, "Email is taken.").with_context(json!({ "value": "a@b" }))
                ],
            }]
        );
        let parsed = parse_messages(
            br##"{"messages":[{"messages":[{"id":1,"text":"a","type":"warning"},{"id":2,"text":"b"}]},{"instance_ptr":"#/"}]}"##,
        )
        .unwrap();
        assert_eq!(
            parsed,
            [HookMessage {
                instance_ptr: String::new(),
                messages: vec![Message::info(1, "a"), Message::info(2, "b")],
            }]
        );
        assert_eq!(
            parse_messages(br##"{"messages":[{"instance_ptr":"#/","messages":[]}]}"##),
            None
        );
        let ran = policy(
            true,
            vec![body_reply(
                400,
                r##"{"messages":[{"instance_ptr":"#/","messages":[]}]}"##,
            )],
        )
        .await;
        assert_eq!(ran.outcome, HookOutcome::Failed("HTTP 400".into()));
    }

    #[test]
    fn auth_is_applied_as_basic_header_or_cookie() {
        let basic = auth_headers(Some(&super::super::Auth::Basic {
            user: "forseti".into(),
            password: "p@ss w:rd".into(),
        }));
        let expected = base64::engine::general_purpose::STANDARD.encode("forseti:p@ss w:rd");
        assert_eq!(basic[AUTHORIZATION], format!("Basic {expected}").as_str());
        assert!(basic[AUTHORIZATION].is_sensitive());
        let header = auth_headers(Some(&super::super::Auth::ApiKey {
            name: "X-Key".into(),
            value: "k1".into(),
            in_: ApiKeyIn::Header,
        }));
        assert_eq!(header.len(), 1);
        assert_eq!(header["x-key"], "k1");
        let cookie = auth_headers(Some(&super::super::Auth::ApiKey {
            name: "session".into(),
            value: "k2".into(),
            in_: ApiKeyIn::Cookie,
        }));
        assert_eq!(cookie[COOKIE], "session=k2");
        assert!(auth_headers(None).is_empty());
    }

    fn hook_config(url: String) -> HookConfig {
        HookConfig {
            flow: FlowKind::Registration,
            when: HookWhen::After,
            methods: Vec::new(),
            url,
            method: "PUT".into(),
            headers: [("X-Static".to_string(), "s".to_string())].into(),
            body: Some(format!(
                "base64://{}",
                base64::engine::general_purpose::STANDARD.encode(
                    "function(ctx) if std.objectHas(ctx, 'cancel') && ctx.cancel \
                     then error 'cancel' else { flow: ctx.flow.id }",
                )
            )),
            auth: Some(HookAuthConfig::ApiKey(ApiKeyConfig {
                name: "X-Key".into(),
                value: Some("secret-key".into()),
                value_env: None,
                in_: ApiKeyIn::Header,
            })),
            response: HookResponseConfig::default(),
            can_interrupt: false,
        }
    }

    /// A backend whose `[[identity.hooks]]` are `hooks`, without the boot check of the bodies.
    async fn backend_with(hooks: Vec<HookConfig>) -> (std::sync::Arc<NativeBackend>, DbPool) {
        let db = crate::db::test_pool().await;
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.hooks = hooks;
        let backend = NativeBackend::new(&cfg, &db, &Secrets::single(&[0x42; 32]));
        (backend, db)
    }

    fn ctx(cancel: bool) -> Value {
        json!({ "flow": { "id": "f-1" }, "cancel": cancel })
    }

    async fn rows(db: &DbPool) -> Vec<OutboxRow> {
        let load = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |conn| {
                webhook_outbox::table
                    .select(OutboxRow::as_select())
                    .load(conn)
            })?)
        };
        load.await.unwrap()
    }

    fn header<'a>(r: &'a crate::webhook::test_receiver::Received, name: &str) -> &'a str {
        r.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_blocking_hook_retries_on_the_wire_after_a_short_retry_after() {
        let receiver = Receiver::start(vec![
            Scripted::status(503).header("Retry-After", "0"),
            Scripted::status(200),
        ])
        .await;
        let (backend, _db) = backend_with(vec![hook_config(receiver.url("/blocking"))]).await;
        let hook = backend
            .hooks
            .after(FlowKind::Registration, "password")
            .next()
            .unwrap();

        let started = std::time::Instant::now();
        assert_eq!(run(hook, ctx(false)).await, HookOutcome::Done);
        // Retry-After: 0 replaces the 1 s backoff.
        assert!(started.elapsed() < secs(1), "{:?}", started.elapsed());

        let received = receiver.received();
        assert_eq!(received.len(), 2);
        for r in &received {
            assert_eq!((r.method.as_str(), r.path.as_str()), ("PUT", "/blocking"));
            assert_eq!(r.body, r#"{"flow": "f-1"}"#);
            assert_eq!(header(r, "content-type"), "application/json");
            assert_eq!(header(r, "x-static"), "s");
            assert_eq!(header(r, "x-key"), "secret-key");
            assert_eq!(
                header(r, "ory-webhook-trigger-id"),
                header(&received[0], "ory-webhook-trigger-id")
            );
            assert!(Uuid::parse_str(header(r, "ory-webhook-request-id")).is_ok());
        }
        assert!(Uuid::parse_str(header(&received[0], "ory-webhook-trigger-id")).is_ok());
        assert_ne!(
            header(&received[0], "ory-webhook-request-id"),
            header(&received[1], "ory-webhook-request-id")
        );
    }

    #[tokio::test]
    async fn a_blocking_hook_reaches_a_hostname_the_guarded_client_refuses() {
        let receiver = Receiver::start_on_localhost(Vec::new()).await;
        let url = receiver.url("/named");
        let (backend, _db) = backend_with(vec![hook_config(url.clone())]).await;
        let hook = backend
            .hooks
            .after(FlowKind::Registration, "password")
            .next()
            .unwrap();
        assert_eq!(run(hook, ctx(false)).await, HookOutcome::Done);
        assert_eq!(receiver.received().len(), 1);

        let guarded = crate::outbound::client(false).put(&url).send().await;
        assert!(guarded.is_err(), "{guarded:?}");
        assert_eq!(receiver.received().len(), 1);
    }

    #[tokio::test]
    async fn a_cancelled_body_sends_and_queues_nothing() {
        let receiver = Receiver::start(Vec::new()).await;
        let (backend, db) = backend_with(vec![hook_config(receiver.url("/h"))]).await;
        let hook = backend
            .hooks
            .after(FlowKind::Registration, "password")
            .next()
            .unwrap();
        assert_eq!(run(hook, ctx(true)).await, HookOutcome::Cancelled);
        backend.enqueue_hook(hook, ctx(true)).await.unwrap();
        assert!(receiver.received().is_empty());
        assert!(rows(&db).await.is_empty());
    }

    #[tokio::test]
    async fn an_async_hook_is_queued_and_delivered_with_its_auth_by_the_worker() {
        let receiver = Receiver::start(Vec::new()).await;
        let mut cfg = hook_config(receiver.url("/async"));
        cfg.response.ignore = true;
        cfg.method = "post".into();
        cfg.auth = Some(HookAuthConfig::BasicAuth(BasicAuthConfig {
            user: "forseti".into(),
            password: Some("secret-password".into()),
            password_env: None,
        }));
        let (backend, db) = backend_with(vec![cfg]).await;
        let hook = backend
            .hooks
            .after(FlowKind::Registration, "password")
            .next()
            .unwrap();
        backend.enqueue_hook(hook, ctx(false)).await.unwrap();

        let queued = rows(&db).await;
        let [row] = &queued[..] else {
            panic!("one row");
        };
        assert_eq!(
            (
                row.kind.as_str(),
                row.state.as_str(),
                row.client_id.as_deref()
            ),
            ("hook", "CONFIRMED", None)
        );
        assert_eq!(row.url, receiver.url("/async"));
        assert_eq!(row.method.as_deref(), Some("POST"));
        assert_eq!(row.hook_ref.as_deref(), Some(hook.hook_ref()));
        assert_eq!(row.payload, r#"{"flow": "f-1"}"#);
        assert!(Uuid::parse_str(&row.event_id).is_ok());
        assert!(!format!("{row:?}").contains("secret-password"));

        let webhook = crate::config::WebhookConfig::default();
        let auth = backend.hook_resolver();
        let drained =
            crate::webhook::drain_once(&db, crate::outbound::client(false), Some(&auth), &webhook)
                .await
                .unwrap();
        assert_eq!((drained.fetched, drained.claimed), (1, 1));

        let received = receiver.received();
        let [r] = &received[..] else {
            panic!("one request");
        };
        assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/async"));
        assert_eq!(r.body, row.payload);
        let basic = base64::engine::general_purpose::STANDARD.encode("forseti:secret-password");
        assert_eq!(header(r, "authorization"), format!("Basic {basic}"));
        assert_eq!(header(r, "x-static"), "s");
        assert_eq!(header(r, "content-type"), "application/json");
        assert_eq!(header(r, "ory-webhook-trigger-id"), row.event_id);
        assert!(r.headers.get("x-forseti-event").is_none());

        let delivered = rows(&db).await;
        let [row] = &delivered[..] else {
            panic!("one row");
        };
        assert!(row.delivered_at.is_some());
        assert_eq!((row.attempts, row.last_error.as_deref()), (1, None));
    }

    #[tokio::test]
    async fn a_queued_call_sends_the_headers_configured_at_delivery() {
        let receiver = Receiver::start(Vec::new()).await;
        let mut cfg = hook_config(receiver.url("/async"));
        cfg.response.ignore = true;
        let (backend, db) = backend_with(vec![cfg.clone()]).await;
        let hook = backend
            .hooks
            .after(FlowKind::Registration, "password")
            .next()
            .unwrap();
        backend.enqueue_hook(hook, ctx(false)).await.unwrap();

        let mut app = AppConfig::test_fixture();
        cfg.headers = [("X-Static".to_string(), "s2".to_string())].into();
        app.identity.hooks = vec![cfg];
        let changed = NativeBackend::new(&app, &db, &Secrets::single(&[0x42; 32]));
        let resolver = changed.hook_resolver();
        crate::webhook::drain_once(
            &db,
            crate::outbound::client(false),
            Some(&resolver),
            &crate::config::WebhookConfig::default(),
        )
        .await
        .unwrap();

        let received = receiver.received();
        let [r] = &received[..] else {
            panic!("one request");
        };
        assert_eq!(header(r, "x-static"), "s2");
        assert_eq!(header(r, "x-key"), "secret-key");
    }

    #[tokio::test]
    async fn run_hooks_goes_in_order_and_stops_at_an_interrupt() {
        let receiver = Receiver::start(vec![Scripted::status(400).body(MESSAGES)]).await;
        let queued = HookConfig {
            response: HookResponseConfig {
                ignore: true,
                parse: false,
            },
            ..hook_config(receiver.url("/queued"))
        };
        let interrupting = HookConfig {
            can_interrupt: true,
            ..hook_config(receiver.url("/interrupt"))
        };
        let skipped = hook_config(receiver.url("/skipped"));
        let (backend, db) = backend_with(vec![queued, interrupting, skipped]).await;
        let hooks = backend.hooks.after(FlowKind::Registration, "password");

        let HookOutcome::Interrupt(messages) = backend.run_hooks(hooks, &ctx(false)).await else {
            panic!("interrupt");
        };
        assert_eq!(messages[0].messages[0].id, 123);
        let paths: Vec<_> = receiver.received().into_iter().map(|r| r.path).collect();
        assert_eq!(paths, ["/interrupt"]);
        let rows = rows(&db).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].url, receiver.url("/queued"));

        let (backend, _db) = backend_with(vec![hook_config(receiver.url("/ok"))]).await;
        let hooks = backend.hooks.after(FlowKind::Registration, "password");
        assert_eq!(
            backend.run_hooks(hooks, &ctx(true)).await,
            HookOutcome::Done
        );
    }
}
