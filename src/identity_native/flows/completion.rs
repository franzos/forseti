//! The `after` hooks of a completion point: blocking ones before its result is stored, async ones
//! queued once it is.

use std::future::Future;
use std::time::Duration;

use anyhow::Result;
use serde_json::Value;

use super::{FlowRecord, FlowRow, SAVE_ATTEMPTS, Saved, SubmitOutcome, Submitted, page_url};
use crate::backend::identity::{FlowKind, HookRefusal};
use crate::identity_native::hooks::Hook;
use crate::identity_native::hooks::deliver::{HookMessage, HookOutcome};
use crate::identity_native::ui::Message;
use crate::identity_native::{NativeBackend, errors};

/// The blocking hooks a [`blocking`] call runs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Blocking {
    All,
    /// `can_interrupt` hooks: a registration's, before the identity is stored.
    Interrupting,
    /// The others: a registration's, after the identity is stored.
    Others,
}

impl Blocking {
    fn takes(self, hook: &Hook) -> bool {
        match self {
            Self::All => true,
            Self::Interrupting => hook.can_interrupt(),
            Self::Others => !hook.can_interrupt(),
        }
    }

    /// The two halves of a split point share [`BLOCKING_BUDGET`].
    pub(super) fn budget(self) -> Duration {
        match self {
            Self::All => BLOCKING_BUDGET,
            Self::Interrupting | Self::Others => BLOCKING_BUDGET / 2,
        }
    }
}

/// How the blocking hooks of a completion point ended.
#[must_use]
pub(super) enum Gate {
    /// None is configured.
    Open,
    /// All let the flow through; what was read before them may have changed.
    Passed,
    /// One stopped the flow; this is the answer.
    Stopped(Submitted),
}

/// What all blocking hooks of one completion point may take, inside the router's 30 s timeout.
pub(in crate::identity_native) const BLOCKING_BUDGET: Duration = Duration::from_secs(20);

/// Run the blocking `after` hooks of `kind` for `method` that `which` selects, holding no DB
/// connection. An interrupt saves the hook's messages on `flow` and answers with its page; a
/// failure, or a run past the budget of `which`, answers with the `webhook_request_failed` error page.
pub(super) async fn blocking(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    kind: FlowKind,
    method: &str,
    which: Blocking,
    ctx: impl FnOnce(&FlowRow) -> Result<Value>,
) -> Result<Gate> {
    let hooks: Vec<&Hook> = backend
        .hooks
        .after(kind, method)
        .filter(|h| !h.ignore_response() && which.takes(h))
        .collect();
    if hooks.is_empty() {
        return Ok(Gate::Open);
    }
    let ctx = ctx(&flow.row)?;
    match within(which.budget(), backend.run_hooks(hooks, &ctx)).await {
        HookOutcome::Done | HookOutcome::Cancelled => Ok(Gate::Passed),
        HookOutcome::Interrupt(groups) => {
            store_messages(backend, flow, &groups).await?;
            let kind = flow.kind().unwrap_or(kind);
            Ok(Gate::Stopped(
                SubmitOutcome::Redirect {
                    location: page_url(kind, &flow.row.id),
                    set_cookies: Vec::new(),
                }
                .into(),
            ))
        }
        HookOutcome::Failed(reason) => {
            tracing::warn!(flow_id = %flow.row.id, method, reason, "flow hook failed");
            Ok(Gate::Stopped(failed()))
        }
    }
}

/// `run`'s outcome, or `Failed` once `budget` is spent.
pub(super) async fn within(
    budget: Duration,
    run: impl Future<Output = HookOutcome>,
) -> HookOutcome {
    tokio::time::timeout(budget, run)
        .await
        .unwrap_or_else(|_| HookOutcome::Failed(format!("hooks ran past {budget:?}")))
}

/// The answer to a request a blocking hook failed.
pub(super) fn failed() -> Submitted {
    SubmitOutcome::Redirect {
        location: errors::url(errors::WEBHOOK_REQUEST_FAILED),
        set_cookies: Vec::new(),
    }
    .into()
}

/// What a hook run that stopped `flow_id` leaves to show; `None` when it let the flow through.
pub(super) fn refusal(outcome: HookOutcome, flow_id: &str) -> Option<HookRefusal> {
    match outcome {
        HookOutcome::Done | HookOutcome::Cancelled => None,
        HookOutcome::Interrupt(groups) => Some(HookRefusal::Interrupted(
            groups
                .into_iter()
                .flat_map(|g| g.messages)
                .map(|m| m.text)
                .collect(),
        )),
        HookOutcome::Failed(reason) => {
            tracing::warn!(flow_id, reason, "flow hook failed");
            Some(HookRefusal::Failed(
                errors::lookup(errors::WEBHOOK_REQUEST_FAILED).unwrap_or_default(),
            ))
        }
    }
}

/// Queue the async `after` hooks of `kind` for `method`; call once the flow's writes are stored.
pub(super) async fn queue(
    backend: &NativeBackend,
    flow: &FlowRow,
    kind: FlowKind,
    method: &str,
    ctx: impl FnOnce(&FlowRow) -> Result<Value>,
) {
    let hooks: Vec<&Hook> = backend
        .hooks
        .after(kind, method)
        .filter(|h| h.ignore_response())
        .collect();
    if hooks.is_empty() {
        return;
    }
    match ctx(flow) {
        Ok(ctx) => {
            let _ = backend.run_hooks(hooks, &ctx).await;
        }
        Err(e) => tracing::error!(error = ?e, flow_id = %flow.id, "flow hooks not queued"),
    }
}

/// Save `groups` on `flow`; a concurrent save of the flow reloads it and adds them again.
async fn store_messages(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    groups: &[HookMessage],
) -> Result<()> {
    for _ in 0..SAVE_ATTEMPTS {
        show(flow, groups);
        if flow.save(&backend.db).await? == Saved::Done {
            return Ok(());
        }
        match backend.load_flow(&flow.row.id).await? {
            Some(current) => *flow = current,
            None => return Ok(()),
        }
    }
    tracing::warn!(flow_id = %flow.row.id, "flow hook messages not saved: the flow kept changing");
    Ok(())
}

/// Put each group's messages under the node its `instance_ptr` names, as Kratos does; `#/`, an
/// empty pointer or one that is no JSON pointer go on the flow. Texts are shown as sent.
fn show(flow: &mut FlowRecord, groups: &[HookMessage]) {
    for group in groups {
        let node = node_of(&group.instance_ptr);
        for message in &group.messages {
            let message = Message {
                id: 0,
                ..message.clone()
            };
            match &node {
                Some(node) => flow.add_node_message(node, message),
                None => flow.add_message(message),
            }
        }
    }
}

/// `#/traits/email` to `traits.email`, Kratos's `JSONPointerToDotNotation`.
fn node_of(instance_ptr: &str) -> Option<String> {
    let path = instance_ptr.strip_prefix('#').unwrap_or(instance_ptr);
    let path = path.strip_prefix('/')?;
    if path.is_empty() {
        return None;
    }
    Some(
        path.split('/')
            .map(|token| token.replace("~1", "/").replace("~0", "~"))
            .collect::<Vec<_>>()
            .join("."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointers_name_nodes_or_the_flow() {
        for (ptr, node) in [
            ("#/traits/email", Some("traits.email")),
            ("#/traits/name/first", Some("traits.name.first")),
            ("/identifier", Some("identifier")),
            ("#/password", Some("password")),
            ("#/a~1b/c~0d", Some("a/b.c~d")),
            ("#/", None),
            ("#", None),
            ("", None),
            ("traits.email", None),
        ] {
            assert_eq!(node_of(ptr).as_deref(), node, "{ptr}");
        }
    }

    #[test]
    fn a_split_point_stays_inside_the_budget() {
        assert_eq!(Blocking::All.budget(), BLOCKING_BUDGET);
        assert_eq!(
            Blocking::Interrupting.budget() + Blocking::Others.budget(),
            BLOCKING_BUDGET
        );
    }

    #[tokio::test]
    async fn hooks_past_the_budget_fail() {
        let outcome = within(Duration::from_millis(50), std::future::pending()).await;
        assert!(matches!(outcome, HookOutcome::Failed(_)), "{outcome:?}");
        let done = within(Duration::from_millis(50), async { HookOutcome::Done }).await;
        assert_eq!(done, HookOutcome::Done);
    }

    #[tokio::test]
    async fn interrupt_messages_survive_a_concurrent_save_of_the_flow() {
        use super::super::{InitOutcome, InitParams};
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let InitOutcome::Created(id) = backend
            .init_flow(
                FlowKind::Login,
                InitParams::default(),
                "csrf",
                "forseti_csrf=csrf",
                &crate::identity_native::RequestMeta::fixture(),
            )
            .await
            .unwrap()
        else {
            panic!("a flow");
        };
        let mut stale = backend.load_flow(&id).await.unwrap().unwrap();
        let mut other = backend.load_flow(&id).await.unwrap().unwrap();
        other.ctx.identifier = Some("other@x.test".into());
        assert_eq!(other.save(&db).await.unwrap(), Saved::Done);

        let groups = [HookMessage {
            instance_ptr: "#/".into(),
            messages: vec![Message::error(7, "Hooked out.")],
        }];
        store_messages(&backend, &mut stale, &groups).await.unwrap();
        let stored = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(stored.ctx.identifier.as_deref(), Some("other@x.test"));
        let texts: Vec<(u64, &str)> = stored
            .ctx
            .messages
            .iter()
            .map(|m| (m.id, m.text.as_str()))
            .collect();
        assert_eq!(texts, [(0, "Hooked out.")]);
    }
}
