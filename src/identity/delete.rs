//! One deletion path for every entry point: the settings page, the admin
//! page, the CLI, the email-reclaim flow and `unverified-prune`.
//!
//! Order: guard, collect, enqueue the `account-purged` SETs as PENDING, end
//! the OP sessions, delete the Kratos identity (point of no return; the
//! outbox is confirmed here, or aborted when the identity is still there),
//! revoke the grants, delete the rows the Kratos cascade never reaches, null
//! the references other people's data keeps, write one audit row. Everything
//! after the Kratos call is best-effort and reported as orphans rather than
//! returned as an error.

use std::fmt;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::audit::{self, AuditCtx, AuditEvent, SafeMetadata, action, target_kind};
use crate::audit_metadata;
use crate::backend::identity::Identity;
use crate::backend::{IdentityBackend, IdentityImpl, OAuthBackend, OAuthImpl};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::oauth::app_authorizations;
use crate::oauth::op_sessions::{end_op_sessions_before_deletion, forget_subject};
use crate::profiles::Handles;
use crate::state::AppState;
use crate::webhook::{self, SetIssuers, SigningKey, WebhookTarget};

/// What a deletion needs from the process, borrowed so the server, the CLI
/// and the prune can all supply it.
pub struct DeleteEnv<'a> {
    pub db: &'a DbPool,
    pub identity: &'a IdentityImpl,
    pub oauth: &'a OAuthImpl,
    pub signing_key: &'a SigningKey,
    /// Forseti's own URL, the SET's envelope `iss`.
    pub self_url: &'a str,
    /// The OIDC issuer, the SET's `sub_id.iss`.
    pub issuer: &'a str,
}

impl<'a> DeleteEnv<'a> {
    pub fn from_state(state: &'a AppState) -> Self {
        Self {
            db: &state.db,
            identity: &state.identity,
            oauth: &state.oauth,
            signing_key: &state.signing_key,
            self_url: &state.cfg.self_.url,
            issuer: state.oauth.issuer(),
        }
    }
}

/// Load the webhook signing key the way the server does, for CLI callers.
/// Returns the key and whether a fresh one had to be generated.
pub(crate) fn signing_key_from_config(cfg: &AppConfig) -> anyhow::Result<(SigningKey, bool)> {
    let path = std::path::Path::new(&cfg.webhook.signing_key_path);
    let existed = path.exists();
    let key = SigningKey::load_or_generate(path, cfg.webhook.signing_alg)?;
    Ok((key, !existed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteReason {
    SelfService,
    Admin,
    Cli,
    Reclaim,
    Prune,
}

impl DeleteReason {
    fn action(self) -> &'static str {
        match self {
            DeleteReason::SelfService => action::ACCOUNT_SELF_DELETED,
            DeleteReason::Admin | DeleteReason::Cli => action::ADMIN_IDENTITY_DELETED,
            DeleteReason::Reclaim => action::IDENTITY_RECLAIMED,
            DeleteReason::Prune => action::IDENTITY_PRUNED,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            DeleteReason::SelfService => "self_service",
            DeleteReason::Admin => "admin",
            DeleteReason::Cli => "cli",
            DeleteReason::Reclaim => "reclaim",
            DeleteReason::Prune => "prune",
        }
    }

    /// Reclaim hands the address to its proven owner, so it skips the guard.
    fn guards_sole_owner(self) -> bool {
        matches!(
            self,
            DeleteReason::SelfService
                | DeleteReason::Admin
                | DeleteReason::Cli
                | DeleteReason::Prune
        )
    }

    /// Reclaim hands the address to the person proving ownership, prune may
    /// free it for its real owner; their pending invites and the email-matched
    /// references must survive.
    fn removes_email_rows(self) -> bool {
        matches!(
            self,
            DeleteReason::SelfService | DeleteReason::Admin | DeleteReason::Cli
        )
    }

    /// Throwaway sign-ups must not reserve names for good, so these free the
    /// handles of an identity that is also [`never_verified`].
    fn frees_unverified_handles(self) -> bool {
        matches!(self, DeleteReason::Reclaim | DeleteReason::Prune)
    }
}

#[derive(Debug, Clone)]
pub enum DeleteActor {
    User { id: String, email: String },
    Admin { id: String, email: String },
    System { source: String },
}

pub struct DeleteRequest {
    pub identity_id: String,
    pub reason: DeleteReason,
    pub actor: DeleteActor,
    /// CLI only: proceed past the sole-owner guard and a failed OAuth session end.
    pub force: bool,
    pub ctx: Option<AuditCtx>,
    /// Extra audit metadata; merged under the deletion's own keys.
    pub metadata: SafeMetadata,
}

/// What each best-effort step removed.
#[derive(Debug, Clone, Default)]
pub struct Removed {
    pub webhook_targets: usize,
    pub org_memberships: usize,
    pub posix: bool,
    pub profile: bool,
    pub username_history: usize,
    pub oidc_links: usize,
    pub op_session_rows: bool,
    pub app_authorizations: usize,
    /// Invites to the identity's addresses plus pending ones it sent.
    pub invites: usize,
    pub references_nulled: usize,
}

impl Removed {
    /// One line for logs and CLI output.
    pub fn summary(&self) -> String {
        let mut parts = vec![
            format!("webhook targets {}", self.webhook_targets),
            format!("org memberships {}", self.org_memberships),
        ];
        if self.posix {
            parts.push("posix rows".to_string());
        }
        if self.profile {
            parts.push("profile".to_string());
        }
        parts.push(format!("username history {}", self.username_history));
        parts.push(format!("oidc links {}", self.oidc_links));
        if self.op_session_rows {
            parts.push("op session rows".to_string());
        }
        parts.push(format!("app authorizations {}", self.app_authorizations));
        parts.push(format!("invites {}", self.invites));
        parts.push(format!("references nulled {}", self.references_nulled));
        parts.join(", ")
    }
}

/// A step that failed after the point of no return.
#[derive(Debug, Clone)]
pub struct Orphan {
    pub step: &'static str,
    pub error: String,
}

#[derive(Debug, Clone)]
pub struct DeletionReport {
    pub identity_id: String,
    pub event_id: Uuid,
    /// Verified addresses the email-matched steps used.
    pub emails: Vec<String>,
    pub removed: Removed,
    pub orphans: Vec<Orphan>,
    /// Organizations whose only owner was deleted (CLI with `force`).
    pub orgs_left_without_owner: Vec<String>,
}

/// Which read of the collect step failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectStep {
    /// The consents and the recorded authorizations (the webhook targets).
    Consents,
    /// The Kratos identity (its verified addresses).
    Identity,
}

/// Failures before the point of no return; the identity is intact, except
/// after [`DeleteError::Kratos`] when Kratos didn't answer.
#[derive(Debug)]
pub enum DeleteError {
    /// A prune found a verified address.
    Verified,
    /// Names of the organizations the identity is the sole owner of while
    /// other members remain.
    SoleOwner(Vec<String>),
    /// The sole-owner lookup itself failed.
    Guard(anyhow::Error),
    Collect(CollectStep, anyhow::Error),
    Outbox(anyhow::Error),
    /// A login session could not be revoked.
    OpSessions,
    Kratos(anyhow::Error),
}

impl fmt::Display for DeleteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeleteError::Verified => f.write_str("the identity has a verified address"),
            DeleteError::SoleOwner(names) => {
                write!(f, "sole owner of {} with other members", names.join(", "))
            }
            DeleteError::Guard(e) => write!(f, "ownership check failed: {e}"),
            DeleteError::Collect(CollectStep::Consents, e) => {
                write!(f, "consent lookup failed: {e}")
            }
            DeleteError::Collect(CollectStep::Identity, e) => {
                write!(f, "identity lookup failed: {e}")
            }
            DeleteError::Outbox(e) => write!(f, "outbox write failed: {e}"),
            DeleteError::OpSessions => f.write_str("ending the OAuth sessions failed"),
            DeleteError::Kratos(e) => write!(f, "kratos delete failed: {e}"),
        }
    }
}

impl std::error::Error for DeleteError {}

/// An authorized client that registered a deletion URL that passes the SSRF
/// guard. Hydra's RFC 7592 endpoint writes client metadata without the admin
/// form, so the save-time check is re-applied on every read.
pub(crate) struct NotifiedClient {
    pub client_id: String,
    pub name: String,
    pub url: String,
}

/// The clients with a live consent, then the recorded ones; a client that no
/// longer exists is skipped, a failed lookup is an error.
pub(crate) async fn notified_clients(
    db: &DbPool,
    oauth: &OAuthImpl,
    user_id: &str,
) -> anyhow::Result<Vec<NotifiedClient>> {
    let mut seen: std::collections::HashSet<String> = Default::default();
    let mut clients = Vec::new();
    for sess in oauth.list_consent_sessions_by_subject(user_id).await? {
        let Some(client) = sess.consent_request.and_then(|r| r.client) else {
            continue;
        };
        if client
            .client_id
            .as_ref()
            .is_some_and(|id| seen.insert(id.clone()))
        {
            clients.push(client);
        }
    }
    let recorded = app_authorizations::unlisted_clients(db, oauth, user_id, &seen).await?;
    clients.extend(recorded.into_iter().map(|(client, _)| client));
    let mut out = Vec::new();
    for client in clients {
        let Some(client_id) = client.client_id else {
            continue;
        };
        let Some(url) = deletion_url_from_metadata(client.metadata.as_ref()) else {
            continue;
        };
        if let Err(reason) = webhook::validate_webhook_url(&url) {
            tracing::warn!(
                client_id = %client_id,
                reason = %reason,
                "skipping account-deletion webhook target: unsafe URL"
            );
            continue;
        }
        out.push(NotifiedClient {
            name: client.client_name.unwrap_or_else(|| client_id.clone()),
            client_id,
            url,
        });
    }
    Ok(out)
}

/// `metadata.forseti.account_deletion_url` from a Hydra client.
fn deletion_url_from_metadata(metadata: Option<&serde_json::Value>) -> Option<String> {
    metadata?
        .get("forseti")?
        .get("account_deletion_url")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// The identity's verified addresses, lowercased and de-duplicated. Only
/// these drive the email-matched deletes: an unverified trait may be someone
/// else's address, whose invites and provenance must not go with this account.
/// Recovery addresses carry no verified flag in Kratos and are left out.
pub(crate) fn verified_emails(identity: &Identity) -> Vec<String> {
    let mut emails: Vec<String> = Vec::new();
    for addr in identity.verifiable_addresses.iter().flatten() {
        if !addr.verified {
            continue;
        }
        let v = addr.value.trim().to_lowercase();
        if !v.is_empty() && !emails.contains(&v) {
            emails.push(v);
        }
    }
    emails
}

/// Whether the identity never proved an address. Kratos stores a changed
/// address as a new unverified row, so one younger than the identity may have
/// replaced a verified one; a missing timestamp counts as that.
fn never_verified(identity: &Identity) -> bool {
    let at = |s: &Option<String>| DateTime::parse_from_rfc3339(s.as_deref()?).ok();
    let Some(created) = at(&identity.created_at) else {
        return false;
    };
    let addrs = identity.verifiable_addresses.as_deref().unwrap_or_default();
    !addrs.is_empty()
        && addrs.iter().all(|a| {
            !a.verified && at(&a.created_at).is_some_and(|t| t - created <= Duration::seconds(5))
        })
}

/// A missing identity yields an empty set.
pub(crate) async fn identity_verified_emails(
    identity: &IdentityImpl,
    id: &str,
) -> anyhow::Result<Vec<String>> {
    Ok(identity
        .admin_get_identity_full_optional(id)
        .await?
        .as_ref()
        .map(verified_emails)
        .unwrap_or_default())
}

pub async fn delete_identity(
    env: &DeleteEnv<'_>,
    req: DeleteRequest,
) -> Result<DeletionReport, DeleteError> {
    let id = req.identity_id.as_str();
    let event_id = Uuid::new_v4();
    let deleted_at = Utc::now();
    let reason = req.reason;

    tracing::info!(
        action = "identity.delete.start",
        reason = reason.as_str(),
        event_id = %event_id,
        identity_id = %id,
        "identity delete starting"
    );

    let mut orgs_left_without_owner = Vec::new();
    if reason.guards_sole_owner() {
        let blocking = crate::orgs::db::orgs_where_sole_owner_with_other_members(env.db, id)
            .await
            .map_err(DeleteError::Guard)?;
        if !blocking.is_empty() {
            let names: Vec<String> = blocking.into_iter().map(|(_, name)| name).collect();
            if reason == DeleteReason::Cli && req.force {
                orgs_left_without_owner = names;
            } else {
                return Err(DeleteError::SoleOwner(names));
            }
        }
    }

    // Reads before any write: a Hydra outage here is a clean refusal, while
    // an empty target list after the delete would leave integrators with a
    // copy nobody told them to drop.
    let targets: Vec<WebhookTarget> = notified_clients(env.db, env.oauth, id)
        .await
        .map_err(|e| DeleteError::Collect(CollectStep::Consents, e))?
        .into_iter()
        .map(|c| WebhookTarget {
            client_id: c.client_id,
            url: c.url,
        })
        .collect();
    let identity = env
        .identity
        .admin_get_identity_full_optional(id)
        .await
        .map_err(|e| DeleteError::Collect(CollectStep::Identity, e))?;
    let emails = identity.as_ref().map(verified_emails).unwrap_or_default();
    let handles =
        if reason.frees_unverified_handles() && identity.as_ref().is_some_and(never_verified) {
            Handles::Free
        } else {
            Handles::Keep
        };
    if reason == DeleteReason::Prune && !emails.is_empty() {
        return Err(DeleteError::Verified);
    }

    webhook::enqueue_pending(
        env.db,
        env.signing_key,
        SetIssuers {
            set: env.self_url,
            subject: env.issuer,
        },
        event_id,
        id,
        deleted_at,
        &targets,
    )
    .await
    .map_err(DeleteError::Outbox)?;

    // `forget_subject` below drops the sid rows, so a partial revoke stops here
    // unless forced, when nothing will retry.
    let forced = reason == DeleteReason::Cli && req.force;
    let op_sessions_revoked = end_op_sessions_before_deletion(env.db, env.oauth, id, forced).await;
    if !op_sessions_revoked {
        if !forced {
            abort_outbox(env.db, event_id).await;
            return Err(DeleteError::OpSessions);
        }
        tracing::warn!(
            identity_id = %id,
            "identity delete: OAuth sessions not all ended; continuing"
        );
    }

    if let Err(e) = env.identity.admin_delete_identity(id).await {
        match env.identity.admin_get_identity_optional(id).await {
            Ok(None) => {
                tracing::warn!(error = %e, identity_id = %id, "identity delete failed, but the identity is gone; continuing");
            }
            Ok(Some(_)) => {
                abort_outbox(env.db, event_id).await;
                return Err(DeleteError::Kratos(e));
            }
            Err(lookup) => {
                tracing::error!(
                    error = %e,
                    lookup_error = %lookup,
                    event_id = %event_id,
                    identity_id = %id,
                    "identity delete failed and the identity can't be looked up; outbox rows stay PENDING for the reconciler, and `forseti delete-identity {id} --yes` finishes the deletion"
                );
                let metadata = audit_metadata!(
                    "reason" => reason.as_str(),
                    "event_id" => event_id.to_string(),
                    "webhook_targets" => targets.len(),
                );
                let event =
                    deletion_event(&req, metadata).failed(format!("{e:#}; lookup: {lookup:#}"));
                log_deletion(env.db, event, event_id, id).await;
                return Err(DeleteError::Kratos(e));
            }
        }
    }
    if let Err(e) = webhook::confirm_event(env.db, event_id).await {
        tracing::error!(
            error = %e,
            event_id = %event_id,
            "outbox confirm failed; rows stay PENDING for the reconciler"
        );
    }

    let mut removed = Removed {
        webhook_targets: targets.len(),
        ..Removed::default()
    };
    let mut orphans: Vec<Orphan> = Vec::new();
    let mut orphan = |step: &'static str, e: anyhow::Error| {
        orphans.push(Orphan {
            step,
            error: format!("{e:#}"),
        });
    };

    // Again for a login that slipped in, and first, so it can't make another grant.
    if let Err(e) = env.oauth.revoke_login_sessions_for_subject(id).await {
        orphan("oauth_login_sessions", e);
    }
    if let Err(e) = env.oauth.revoke_consent_sessions_for_subject(id).await {
        orphan("oauth_grants", e);
    }
    match crate::orgs::db::remove_member_everywhere(env.db, id).await {
        Ok(n) => removed.org_memberships = n,
        Err(e) => orphan("org_memberships", e),
    }
    match crate::posix::db::delete_account_rows(env.db, id).await {
        Ok(()) => removed.posix = true,
        Err(e) => orphan("posix", e),
    }
    match crate::profiles::delete_for_identity(env.db, id, handles).await {
        Ok((profile, history)) => {
            removed.profile = profile;
            removed.username_history = history;
        }
        Err(e) => orphan("profile", e),
    }
    match crate::settings::oidc_links_db::delete_for_identity(env.db, id).await {
        Ok(n) => removed.oidc_links = n,
        Err(e) => orphan("oidc_links", e),
    }
    match forget_subject(env.db, id).await {
        Ok(()) => removed.op_session_rows = true,
        Err(e) => orphan("op_sessions", e),
    }
    match app_authorizations::forget_subject(env.db, id).await {
        Ok(n) => removed.app_authorizations = n,
        Err(e) => orphan("app_authorizations", e),
    }
    if reason.removes_email_rows() && !emails.is_empty() {
        match crate::orgs::db::delete_invites_for_emails(env.db, &emails).await {
            Ok(n) => removed.invites = n,
            Err(e) => orphan("invites", e),
        }
    }
    let email_match: &[String] = if reason.removes_email_rows() {
        &emails
    } else {
        &[]
    };
    match super::pseudonymise::null_references(env.db, id, email_match).await {
        Ok((nulled, invites)) => {
            removed.references_nulled = nulled;
            removed.invites += invites;
        }
        Err(e) => orphan("references", e),
    }

    let orphan_steps: Vec<&str> = orphans.iter().map(|o| o.step).collect();
    let mut metadata = audit_metadata!(
        "reason" => reason.as_str(),
        "event_id" => event_id.to_string(),
        "webhook_targets" => targets.len(),
        "orphan_count" => orphans.len(),
        "orphans" => orphan_steps,
    );
    if !orgs_left_without_owner.is_empty() {
        metadata = metadata.merge(audit_metadata!(
            "orgs_left_without_owner" => orgs_left_without_owner.clone(),
        ));
    }
    if !op_sessions_revoked {
        metadata = metadata.merge(audit_metadata!("op_sessions_revoked" => false));
    }
    log_deletion(env.db, deletion_event(&req, metadata), event_id, id).await;

    let report = DeletionReport {
        identity_id: req.identity_id,
        event_id,
        emails,
        removed,
        orphans,
        orgs_left_without_owner,
    };
    for o in &report.orphans {
        tracing::error!(
            identity_id = %report.identity_id,
            step = o.step,
            error = %o.error,
            "identity delete: step failed after the Kratos delete; rows left behind"
        );
    }
    if !report.orgs_left_without_owner.is_empty() {
        tracing::warn!(
            identity_id = %report.identity_id,
            orgs = %report.orgs_left_without_owner.join(", "),
            "identity delete: organizations left without an owner"
        );
    }
    tracing::info!(
        action = "identity.delete.done",
        reason = reason.as_str(),
        event_id = %report.event_id,
        identity_id = %report.identity_id,
        emails = report.emails.len(),
        removed = %report.removed.summary(),
        orphans = report.orphans.len(),
        "identity deleted"
    );
    Ok(report)
}

/// The critical audit row of a deletion, `metadata` over the request's own.
fn deletion_event(req: &DeleteRequest, metadata: SafeMetadata) -> AuditEvent {
    let event = AuditEvent::new(req.reason.action())
        .target(target_kind::IDENTITY, req.identity_id.clone())
        .critical()
        .metadata(req.metadata.clone().merge(metadata));
    let event = match &req.actor {
        DeleteActor::User { id, email } => event.actor_user(id, email),
        DeleteActor::Admin { id, email } => event.actor_admin(id, email),
        DeleteActor::System { source } => event.actor_system(source),
    };
    match &req.ctx {
        Some(ctx) => event.with_ctx(ctx),
        None => event,
    }
}

/// A failed row can't unwind anything; `audit::log` emits the `audit_fallback` stderr line.
async fn log_deletion(db: &DbPool, event: AuditEvent, event_id: Uuid, id: &str) {
    if let Err(e) = audit::log(db, event).await {
        tracing::error!(
            error = %e,
            event_id = %event_id,
            identity_id = %id,
            "CRITICAL audit row for identity delete failed to persist; recover from audit_fallback stderr event"
        );
    }
}

async fn abort_outbox(db: &DbPool, event_id: Uuid) {
    if let Err(e) = webhook::abort_event(db, event_id).await {
        tracing::error!(error = %e, event_id = %event_id, "outbox abort failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_url_is_read_from_the_forseti_namespace() {
        let meta = serde_json::json!({ "forseti": { "account_deletion_url": "https://x/y" } });
        assert_eq!(
            deletion_url_from_metadata(Some(&meta)).as_deref(),
            Some("https://x/y")
        );
        let empty = serde_json::json!({ "forseti": { "account_deletion_url": "" } });
        assert!(deletion_url_from_metadata(Some(&empty)).is_none());
        let other = serde_json::json!({ "account_deletion_url": "https://x/y" });
        assert!(deletion_url_from_metadata(Some(&other)).is_none());
        assert!(deletion_url_from_metadata(None).is_none());
    }

    #[test]
    fn only_verified_addresses_drive_email_matches() {
        use crate::backend::identity::VerifiableAddress;
        let addr = |value: &str, verified: bool| VerifiableAddress {
            status: "completed".to_string(),
            value: value.to_string(),
            verified,
            via: "email".to_string(),
            ..Default::default()
        };
        let mut identity = Identity {
            id: "id".to_string(),
            schema_id: "default".to_string(),
            ..Default::default()
        };
        identity.traits = Some(serde_json::json!({ "email": "Victim@Example.com" }));
        identity.verifiable_addresses = Some(vec![
            addr("Victim@Example.com", false),
            addr(" Mine@Example.com ", true),
            addr("mine@example.com", true),
        ]);
        assert_eq!(
            verified_emails(&identity),
            vec!["mine@example.com".to_string()]
        );
        identity.verifiable_addresses = None;
        assert!(verified_emails(&identity).is_empty());
    }

    #[test]
    fn reasons_map_to_actions_and_guards() {
        assert_eq!(
            DeleteReason::SelfService.action(),
            action::ACCOUNT_SELF_DELETED
        );
        assert_eq!(DeleteReason::Admin.action(), action::ADMIN_IDENTITY_DELETED);
        assert_eq!(DeleteReason::Cli.action(), action::ADMIN_IDENTITY_DELETED);
        assert_eq!(DeleteReason::Reclaim.action(), action::IDENTITY_RECLAIMED);
        assert_eq!(DeleteReason::Prune.action(), action::IDENTITY_PRUNED);
        for r in [
            DeleteReason::SelfService,
            DeleteReason::Admin,
            DeleteReason::Cli,
        ] {
            assert!(r.guards_sole_owner());
            assert!(r.removes_email_rows());
            assert!(!r.frees_unverified_handles());
        }
        assert!(!DeleteReason::Reclaim.guards_sole_owner());
        assert!(DeleteReason::Prune.guards_sole_owner());
        for r in [DeleteReason::Reclaim, DeleteReason::Prune] {
            assert!(!r.removes_email_rows());
            assert!(r.frees_unverified_handles());
        }
    }

    #[test]
    fn a_changed_address_may_have_been_verified_before() {
        use crate::backend::identity::VerifiableAddress;
        const SIGN_UP: &str = "2026-11-20T21:08:30.657411Z";
        let identity = |created_at: Option<&str>, addrs: &[(bool, Option<&str>)]| Identity {
            created_at: created_at.map(str::to_string),
            verifiable_addresses: Some(
                addrs
                    .iter()
                    .map(|(verified, at)| VerifiableAddress {
                        verified: *verified,
                        created_at: at.map(str::to_string),
                        ..Default::default()
                    })
                    .collect(),
            ),
            ..Default::default()
        };
        let original = (false, Some("2026-11-20T21:08:30.65851Z"));
        let changed = (false, Some("2026-11-20T21:08:37.079789Z"));
        assert!(never_verified(&identity(Some(SIGN_UP), &[original])));
        for (case, addrs) in [
            ("verified", vec![(true, original.1)]),
            ("changed", vec![changed]),
            ("one of two changed", vec![original, changed]),
            ("no address age", vec![(false, None)]),
            ("no address", vec![]),
        ] {
            assert!(!never_verified(&identity(Some(SIGN_UP), &addrs)), "{case}");
        }
        assert!(!never_verified(&identity(None, &[original])));
    }
}
