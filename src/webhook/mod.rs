//! Account-deletion webhook fan-out and operator flow hooks: outbox saga and background worker.
//!
//! Rows are written `PENDING` *before* the destructive Kratos call. Once
//! Kratos confirms the identity is gone, they flip to `CONFIRMED` and a
//! background worker drains them with retry/backoff. The full state
//! machine lives in [`outbox`]; signing in [`signing`]; the worker loop
//! and reconciler scheduler in [`worker`]; the JWKS endpoint in [`jwks`];
//! the SSRF target-URL guard in [`validate`]. Operator hook rows (`kind = 'hook'`, native build)
//! are written `CONFIRMED` and drained by the same worker.
//!
//! Every `set` row's payload is a compact-serialised RFC 8417 Security Event Token
//! (SET) signed EdDSA (RFC 8037, Ed25519) or ES384 against the Forseti-owned key,
//! following the Google Cross-Account Protection / RISC convention so
//! integrators can reuse existing RISC handlers. See [`signing`] for the
//! claims shape.

mod jwks;
mod outbox;
mod signing;
#[cfg(test)]
pub(crate) mod test_receiver;
mod validate;
mod worker;

/// RISC event-type URIs we emit. Follows
/// <https://schemas.openid.net/secevent/risc/event-type/> so integrators
/// already wired up to Google's Cross-Account Protection can reuse
/// receivers.
pub mod event_type {
    pub const ACCOUNT_PURGED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-purged";
}

pub use jwks::{jwks_endpoint, load_verification_jwks};
#[cfg(test)]
pub(crate) use outbox::insert_test_hook_row;
#[cfg(feature = "identity-native")]
pub(crate) use outbox::{NewHookRow, insert_hook};
pub use outbox::{
    OutboxRow, WebhookTarget, abort_event, check_queued_kids, confirm_event, dead_letter_count,
    discard_dead, enqueue_pending, find_by_id, list_dead, reconcile_pending, requeue_dead,
};
pub use signing::{SetIssuers, SigningKey};
pub use validate::{guarded_resolver, is_blocked_ip, validate_webhook_url};
#[cfg(all(test, feature = "identity-native"))]
pub(crate) use worker::drain_once;
#[cfg(feature = "identity-native")]
pub(crate) use worker::{HookCall, HookResolver, HookTarget, transport_error};
pub use worker::{WorkerHandle, spawn_reconcile, spawn_worker};
