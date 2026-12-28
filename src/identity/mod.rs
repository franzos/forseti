//! Identity-management helpers + CLI subcommands.
//!
//! Today this carries the unverified-account reaper (`unverified-prune`
//! CLI) and the hand-rolled "claim this email" flow. Future
//! identity-shaped helpers (bulk-disable, etc.) land here too.

pub mod claim_email;
pub mod delete;
pub mod pseudonymise;

use chrono::{DateTime, Duration as ChronoDuration, Utc};

use crate::backend::{IdentityBackend, IdentityImpl, OAuthBackend, OAuthImpl};
use crate::config::AppConfig;
use crate::db::DbPool;
use crate::webhook::SigningKey;
use delete::{DeleteActor, DeleteEnv, DeleteError, DeleteReason, DeleteRequest, delete_identity};

/// The webhook signing key for a CLI verb; `None` after printing the error.
fn cli_signing_key(cfg: &AppConfig, verb: &str) -> Option<SigningKey> {
    let (signing_key, generated) = match delete::signing_key_from_config(cfg) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{verb}: webhook signing key: {e:?}");
            return None;
        }
    };
    if generated {
        eprintln!(
            "{verb}: no webhook signing key at {}; generated one. Receivers of the deletion notifications must reload the JWKS",
            cfg.webhook.signing_key_path
        );
    }
    Some(signing_key)
}

/// Entry point for the `set-resource-claim` subcommand: sets `key` to `value`, or removes it when
/// `value` is `None`. Returns the process exit code: 0 done, 1 failed or identity not found.
pub async fn set_resource_claim_cli(
    identity: &IdentityImpl,
    id: &str,
    key: &str,
    value: Option<&str>,
) -> i32 {
    let result = match value {
        Some(value) => identity
            .admin_set_metadata_admin_key(id, key, value)
            .await
            .map(|()| format!("set {key} on identity {id}")),
        None => identity
            .admin_remove_metadata_admin_key(id, key)
            .await
            .map(|was_set| {
                if was_set {
                    format!("removed {key} from identity {id}")
                } else {
                    format!("{key} was not set on identity {id}")
                }
            }),
    };
    match result {
        Ok(line) => {
            println!("set-resource-claim: {line}");
            0
        }
        Err(e) => {
            eprintln!("set-resource-claim: {e:#}");
            1
        }
    }
}

/// Entry point for the `delete-identity` subcommand. Returns the process
/// exit code: 0 deleted, 1 refused or failed, 2 confirmation needed but
/// stdin is not a terminal.
pub async fn delete_identity_cli(
    cfg: &AppConfig,
    db: &DbPool,
    identity: &IdentityImpl,
    oauth: &OAuthImpl,
    id: &str,
    yes: bool,
    force: bool,
) -> i32 {
    use std::io::{IsTerminal as _, Write as _};

    if !yes {
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "delete-identity: stdin is not a terminal; pass --yes to skip the confirmation"
            );
            return 2;
        }
        let found = match identity.admin_get_identity_full_optional(id).await {
            Ok(Some(found)) => found,
            Ok(None) => {
                eprintln!("delete-identity: identity {id} not found");
                return 1;
            }
            Err(e) => {
                eprintln!("delete-identity: {e:?}");
                return 1;
            }
        };
        let email = delete::verified_emails(&found).into_iter().next();
        match &email {
            Some(email) => {
                print!("Delete identity {id} ({email})? Type the id or the email to confirm: ")
            }
            None => print!("Delete identity {id} (no verified email)? Type the id to confirm: "),
        }
        let _ = std::io::stdout().flush();
        let mut typed = String::new();
        if std::io::stdin().read_line(&mut typed).is_err() {
            eprintln!("delete-identity: could not read the confirmation");
            return 1;
        }
        let typed = typed.trim();
        let matches_email = email
            .as_deref()
            .is_some_and(|e| typed.eq_ignore_ascii_case(e));
        if typed != id && !matches_email {
            eprintln!("delete-identity: confirmation does not match; nothing deleted");
            return 1;
        }
    }

    let Some(signing_key) = cli_signing_key(cfg, "delete-identity") else {
        return 1;
    };
    let env = DeleteEnv {
        db,
        identity,
        oauth,
        signing_key: &signing_key,
        self_url: &cfg.self_.url,
        issuer: oauth.issuer(),
    };
    let req = DeleteRequest {
        identity_id: id.to_string(),
        reason: DeleteReason::Cli,
        actor: DeleteActor::System {
            source: "delete-identity".to_string(),
        },
        force,
        ctx: None,
        metadata: crate::audit::SafeMetadata::empty(),
    };
    match delete_identity(&env, req).await {
        Ok(report) => {
            println!(
                "delete-identity: deleted {} (event {})",
                report.identity_id, report.event_id
            );
            println!("removed: {}", report.removed.summary());
            if report.orphans.is_empty() {
                println!("left as orphans: none");
            } else {
                let steps: Vec<String> = report
                    .orphans
                    .iter()
                    .map(|o| format!("{} ({})", o.step, o.error))
                    .collect();
                println!("left as orphans: {}", steps.join(", "));
            }
            for org in &report.orgs_left_without_owner {
                println!("left without an owner: {org}");
            }
            0
        }
        Err(DeleteError::SoleOwner(names)) => {
            eprintln!(
                "delete-identity: refused: {id} is the only owner of {} and other members remain; transfer ownership or pass --force",
                names.join(", ")
            );
            1
        }
        Err(e) => {
            eprintln!("delete-identity: {e}");
            1
        }
    }
}

/// Entry point for the `unverified-prune` subcommand. Mirrors `audit-prune`:
/// reads `[identity].unverified_ttl_days`, deletes Kratos identities that
/// have only unverified addresses, the newest older than N days. Returns
/// the process exit code (0 on success, 1 on failure).
pub async fn prune_unverified_cli(
    cfg: &AppConfig,
    db: &DbPool,
    identity: &IdentityImpl,
    oauth: &OAuthImpl,
) -> i32 {
    let Some(signing_key) = cli_signing_key(cfg, "unverified-prune") else {
        return 1;
    };
    let env = DeleteEnv {
        db,
        identity,
        oauth,
        signing_key: &signing_key,
        self_url: &cfg.self_.url,
        issuer: oauth.issuer(),
    };
    let ttl_days = cfg.identity.unverified_ttl_days;
    match prune_unverified(&env, ttl_days, None).await {
        Ok(outcome) => {
            println!(
                "unverified-prune: scanned {} identities, deleted {} with only unverified addresses older than {ttl_days} days, {} failed",
                outcome.scanned, outcome.deleted, outcome.failed
            );
            for o in &outcome.orphans {
                println!("  {}: left behind {}", o.identity_id, o.steps.join(", "));
            }
            0
        }
        Err(e) => {
            eprintln!("unverified-prune: {e:?}");
            1
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct PruneOutcome {
    pub deleted: u64,
    pub failed: u64,
    pub scanned: u64,
    /// Identities deleted with a best-effort step left undone.
    pub orphans: Vec<PruneOrphan>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PruneOrphan {
    pub identity_id: String,
    pub steps: Vec<&'static str>,
}

const IDENTITY_PAGE_SIZE: i64 = 250;

/// Ids passing [`should_prune`] and how many identities were read to find them.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PruneCandidates {
    pub ids: Vec<String>,
    pub scanned: u64,
    pub pages: u64,
}

/// How far [`walk_identities`] got.
#[derive(Default)]
struct Walk {
    pages: u64,
    scanned: u64,
    /// The backend ignored or rewound the page token, so identities may be missing.
    cut_short: bool,
}

/// Page through `list_identities`, the last id of each page as the next page
/// token, and hand each identity to `each`.
///
/// Stops on a page shorter than the page size, and on a page whose last id
/// was already seen; that page is dropped.
async fn walk_identities(
    identity: &IdentityImpl,
    mut each: impl FnMut(crate::backend::identity::Identity),
) -> anyhow::Result<Walk> {
    let mut walk = Walk::default();
    let mut seen = std::collections::HashSet::new();
    let mut token: Option<String> = None;
    loop {
        let page = identity
            .list_identities(IDENTITY_PAGE_SIZE, token.as_deref(), None)
            .await?;
        let last = page.last().map(|i| i.id.clone());
        if let Some(last) = &last
            && !seen.insert(last.clone())
        {
            tracing::warn!(
                pages = walk.pages,
                token = ?token,
                "the identity list repeated a page; stopped paging"
            );
            walk.cut_short = true;
            break;
        }
        walk.pages += 1;
        walk.scanned += page.len() as u64;
        let full = page.len() == IDENTITY_PAGE_SIZE as usize;
        page.into_iter().for_each(&mut each);
        if !full {
            break;
        }
        token = last;
    }
    Ok(walk)
}

/// The id of every identity, disabled ones included; an incomplete listing is an error.
pub(crate) async fn all_identity_ids(identity: &IdentityImpl) -> anyhow::Result<Vec<String>> {
    let mut ids = Vec::new();
    let walk = walk_identities(identity, |i| ids.push(i.id)).await?;
    anyhow::ensure!(!walk.cut_short, "the identity list repeated a page");
    Ok(ids)
}

/// Collect the ids passing [`should_prune`].
pub(crate) async fn prune_candidates(
    identity: &IdentityImpl,
    cutoff: DateTime<Utc>,
) -> anyhow::Result<PruneCandidates> {
    let mut ids = Vec::new();
    let walk = walk_identities(identity, |i| {
        if should_prune(&i, cutoff) {
            ids.push(i.id);
        }
    })
    .await?;
    tracing::info!(
        pages = walk.pages,
        scanned = walk.scanned,
        candidates = ids.len(),
        "unverified-prune: identity list read"
    );
    Ok(PruneCandidates {
        ids,
        scanned: walk.scanned,
        pages: walk.pages,
    })
}

/// Delete the unverified-and-old identities through [`delete_identity`],
/// listed by [`prune_candidates`]. `only` restricts the run to one identity
/// id, fetched directly instead of listed.
pub async fn prune_unverified(
    env: &DeleteEnv<'_>,
    ttl_days: i64,
    only: Option<&str>,
) -> anyhow::Result<PruneOutcome> {
    let cutoff = Utc::now() - ChronoDuration::days(ttl_days.max(0));

    // Deleting while paging would remove the row the next page token points at.
    let found = match only {
        Some(id) => {
            let ident = env.identity.admin_get_identity(id).await?;
            PruneCandidates {
                ids: should_prune(&ident, cutoff)
                    .then_some(ident.id)
                    .into_iter()
                    .collect(),
                scanned: 1,
                pages: 0,
            }
        }
        None => prune_candidates(env.identity, cutoff).await?,
    };

    let mut outcome = PruneOutcome {
        scanned: found.scanned,
        ..PruneOutcome::default()
    };
    for identity_id in found.ids {
        let req = DeleteRequest {
            identity_id: identity_id.clone(),
            reason: DeleteReason::Prune,
            actor: DeleteActor::System {
                source: "unverified-prune".to_string(),
            },
            force: false,
            ctx: None,
            metadata: crate::audit::SafeMetadata::empty(),
        };
        match delete_identity(env, req).await {
            Ok(report) => {
                outcome.deleted += 1;
                if !report.orphans.is_empty() {
                    outcome.orphans.push(PruneOrphan {
                        identity_id: report.identity_id,
                        steps: report.orphans.iter().map(|o| o.step).collect(),
                    });
                }
            }
            Err(DeleteError::Verified) => {
                tracing::info!(id = %identity_id, "unverified-prune: verified since the listing; skipped");
            }
            Err(e) => {
                tracing::warn!(error = %e, id = %identity_id, "unverified-prune: delete failed");
                outcome.failed += 1;
            }
        }
    }
    Ok(outcome)
}

/// True when this identity and its newest address are older than `cutoff`
/// AND it has no verified verifiable address.
///
/// Predicate semantics — prune iff:
///  - the identity's `created_at` parses, AND
///  - the newer of it and each address's `created_at` is not after
///    `cutoff` (an address timestamp that is missing or does not parse
///    counts as the identity's), AND
///  - `verifiable_addresses` is present and non-empty, AND
///  - NONE of those addresses are verified.
///
/// A verified primary email with an unverified secondary recovery address
/// must NOT be pruned — the user has at least one verified channel and
/// would lose access otherwise. Identities with no verifiable addresses
/// are ignored too: they're typically API-only identities (or test
/// fixtures) that have no concept of "verified".
fn should_prune(ident: &crate::backend::identity::Identity, cutoff: DateTime<Utc>) -> bool {
    // `created_at` is an ISO-8601 string; an unparseable timestamp is
    // suspicious enough that we skip rather than delete.
    let Some(created_at_str) = ident.created_at.as_deref() else {
        return false;
    };
    let Ok(created_at) = DateTime::parse_from_rfc3339(created_at_str) else {
        return false;
    };
    let created_at = created_at.with_timezone(&Utc);
    let Some(addrs) = ident.verifiable_addresses.as_ref() else {
        return false;
    };
    if addrs.is_empty() {
        return false;
    }
    let newest = addrs
        .iter()
        .filter_map(|a| DateTime::parse_from_rfc3339(a.created_at.as_deref()?).ok())
        .map(|t| t.with_timezone(&Utc))
        .fold(created_at, std::cmp::max);
    newest <= cutoff && addrs.iter().all(|a| !a.verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::identity::Identity;
    use crate::backend::identity::VerifiableAddress;

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn set_resource_claim_sets_and_removes_one_key() {
        let cfg = AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let backend = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let id = backend
            .admin_create_identity_verified("default", "rc@x.test", "A", "B")
            .await
            .unwrap()
            .unwrap()
            .id;
        let claim = |key: &'static str| {
            let backend = backend.clone();
            let id = id.clone();
            async move {
                backend
                    .admin_get_identity(&id)
                    .await
                    .unwrap()
                    .metadata_admin
                    .and_then(|m| m.get(key).cloned())
            }
        };

        assert_eq!(
            set_resource_claim_cli(&backend, &id, "other", Some("o")).await,
            0
        );
        assert_eq!(
            set_resource_claim_cli(&backend, &id, "forgejo_aud", Some("u:1:x")).await,
            0
        );
        assert_eq!(claim("forgejo_aud").await, Some(serde_json::json!("u:1:x")));

        assert_eq!(
            set_resource_claim_cli(&backend, &id, "forgejo_aud", None).await,
            0
        );
        assert_eq!(claim("forgejo_aud").await, None);
        assert_eq!(claim("other").await, Some(serde_json::json!("o")));
        assert_eq!(
            set_resource_claim_cli(&backend, &id, "forgejo_aud", None).await,
            0
        );
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn set_resource_claim_on_a_missing_identity_exits_1() {
        let cfg = AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let backend = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let missing = "00000000-0000-0000-0000-000000000000";
        assert_eq!(
            set_resource_claim_cli(&backend, missing, "k", Some("v")).await,
            1
        );
        assert_eq!(
            set_resource_claim_cli(&backend, missing, "k", None).await,
            1
        );
    }

    fn addr(value: &str, verified: bool) -> VerifiableAddress {
        VerifiableAddress {
            status: "completed".to_string(),
            value: value.to_string(),
            verified,
            via: "email".to_string(),
            ..Default::default()
        }
    }

    fn ident(created_at: Option<&str>, addrs: Option<Vec<VerifiableAddress>>) -> Identity {
        Identity {
            id: "test-id".to_string(),
            schema_id: "default".to_string(),
            created_at: created_at.map(str::to_string),
            verifiable_addresses: addrs,
            ..Default::default()
        }
    }

    fn cutoff() -> DateTime<Utc> {
        // Anything before 2026-01-01 is "old".
        DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn should_prune_single_unverified_old_identity() {
        let id = ident(
            Some("2025-01-01T00:00:00Z"),
            Some(vec![addr("a@example.com", false)]),
        );
        assert!(should_prune(&id, cutoff()));
    }

    #[test]
    fn should_not_prune_verified_primary_with_unverified_secondary() {
        let id = ident(
            Some("2025-01-01T00:00:00Z"),
            Some(vec![
                addr("primary@example.com", true),
                addr("secondary@example.com", false),
            ]),
        );
        assert!(!should_prune(&id, cutoff()));
    }

    #[test]
    fn should_not_prune_no_verifiable_addresses() {
        let id_none = ident(Some("2025-01-01T00:00:00Z"), None);
        assert!(!should_prune(&id_none, cutoff()));
        let id_empty = ident(Some("2025-01-01T00:00:00Z"), Some(Vec::new()));
        assert!(!should_prune(&id_empty, cutoff()));
    }

    #[test]
    fn should_not_prune_when_timestamp_parse_fails() {
        let id = ident(
            Some("not-a-timestamp"),
            Some(vec![addr("a@example.com", false)]),
        );
        assert!(!should_prune(&id, cutoff()));
        let id_missing = ident(None, Some(vec![addr("a@example.com", false)]));
        assert!(!should_prune(&id_missing, cutoff()));
    }

    #[test]
    fn should_not_prune_recently_created_identity() {
        let id = ident(
            Some("2027-01-01T00:00:00Z"),
            Some(vec![addr("a@example.com", false)]),
        );
        assert!(!should_prune(&id, cutoff()));
    }

    #[test]
    fn prune_spares_an_old_identity_with_a_fresh_unverified_address() {
        let fresh = VerifiableAddress {
            created_at: Some("2027-01-01T00:00:00Z".to_string()),
            ..addr("new@example.com", false)
        };
        let id = ident(Some("2025-01-01T00:00:00Z"), Some(vec![fresh]));
        assert!(!should_prune(&id, cutoff()));
    }

    #[test]
    fn prune_falls_back_to_the_identity_age_when_the_address_has_no_timestamp() {
        let garbled = VerifiableAddress {
            created_at: Some("not-a-timestamp".to_string()),
            ..addr("b@example.com", false)
        };
        let id = ident(
            Some("2025-01-01T00:00:00Z"),
            Some(vec![addr("a@example.com", false), garbled]),
        );
        assert!(should_prune(&id, cutoff()));
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn prune_of_a_sole_owner_with_other_members_counts_as_failed() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = crate::backend::build_oauth(
            &AppConfig::test_fixture(),
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let owner = plant_native(&db, 1, "2025-01-01T00:00:00Z", false)
            .await
            .unwrap()
            .remove(0);
        let member = plant_native(&db, 1, "2025-01-01T00:00:00Z", true)
            .await
            .unwrap()
            .remove(0);
        crate::orgs::db::create_org(&db, "o1", "acme", "Acme", None)
            .await
            .unwrap();
        crate::orgs::db::add_member_race_safe(&db, &owner, "o1", crate::orgs::Role::Owner)
            .await
            .unwrap();
        crate::orgs::db::add_member_race_safe(&db, &member, "o1", crate::orgs::Role::Member)
            .await
            .unwrap();
        let key_path =
            std::env::temp_dir().join(format!("forseti-prune-{}.pem", uuid::Uuid::new_v4()));
        let signing_key = crate::webhook::SigningKey::load_or_generate(
            &key_path,
            crate::config::WebhookSigningAlg::EdDsa,
        )
        .expect("signing key");
        let env = DeleteEnv {
            db: &db,
            identity: &backend,
            oauth: &oauth,
            signing_key: &signing_key,
            self_url: "http://localhost:3000",
            issuer: "http://localhost:3000",
        };

        let outcome = prune_unverified(&env, 0, Some(&owner)).await;
        let _ = std::fs::remove_file(&key_path);
        assert_eq!(
            outcome.expect("prune"),
            PruneOutcome {
                scanned: 1,
                failed: 1,
                ..PruneOutcome::default()
            }
        );
        assert!(
            backend
                .admin_get_identity_optional(&owner)
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Writes `count` identities created at `created_at` straight to the native store; returns their ids.
    #[cfg(feature = "identity-native")]
    async fn plant_native(
        db: &DbPool,
        count: usize,
        created_at: &str,
        verified: bool,
    ) -> anyhow::Result<Vec<String>> {
        use crate::schema::identities;
        use diesel::prelude::*;
        let created_at = created_at.to_string();
        let ids = crate::db_interact!(db, |conn| {
            conn.transaction(|conn| {
                let mut ids = Vec::with_capacity(count);
                for _ in 0..count {
                    let id = uuid::Uuid::new_v4().to_string();
                    let email = format!("{id}@example.test");
                    diesel::insert_into(identities::table)
                        .values((
                            identities::id.eq(&id),
                            identities::email.eq(&email),
                            identities::email_norm.eq(&email),
                            identities::email_verified_at.eq(verified.then(|| created_at.clone())),
                            identities::state.eq("active"),
                            identities::state_changed_at.eq(&created_at),
                            identities::created_at.eq(&created_at),
                            identities::updated_at.eq(&created_at),
                            identities::first_verified_at.eq(verified.then(|| created_at.clone())),
                        ))
                        .execute(conn)?;
                    ids.push(id);
                }
                Ok::<_, diesel::result::Error>(ids)
            })
        })?;
        Ok(ids)
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn prune_candidates_reach_old_identities_past_the_first_page() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let mut old = plant_native(&db, 600, "2025-01-01T00:00:00Z", false)
            .await
            .unwrap();
        plant_native(&db, 300, "2025-06-01T00:00:00Z", true)
            .await
            .unwrap();

        let mut found = prune_candidates(&backend, cutoff()).await.expect("walk");
        assert_eq!((found.scanned, found.pages), (900, 4));
        old.sort();
        found.ids.sort();
        assert_eq!(found.ids, old);
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn prune_candidates_stop_on_an_empty_page_after_a_full_one() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        plant_native(&db, 250, "2025-01-01T00:00:00Z", false)
            .await
            .unwrap();

        let found = prune_candidates(&backend, cutoff()).await.expect("walk");
        assert_eq!((found.ids.len(), found.scanned, found.pages), (250, 250, 2));
    }

    /// `only` reads the one identity and leaves a verified one alone, without listing or calling Hydra.
    #[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
    #[tokio::test]
    async fn prune_only_checks_the_named_identity() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        plant_native(&db, 300, "2025-01-01T00:00:00Z", false)
            .await
            .unwrap();
        let verified = plant_native(&db, 1, "2025-01-01T00:00:00Z", true)
            .await
            .unwrap();
        let mut cfg = AppConfig::test_fixture();
        cfg.hydra.admin_url = "http://127.0.0.1:9".to_string();
        cfg.hydra.public_url = "http://127.0.0.1:9".to_string();
        let oauth = crate::backend::build_oauth(&cfg, &db, &crate::secrets::Secrets::single(&[]));
        let key_path =
            std::env::temp_dir().join(format!("forseti-prune-{}.pem", uuid::Uuid::new_v4()));
        let signing_key = crate::webhook::SigningKey::load_or_generate(
            &key_path,
            crate::config::WebhookSigningAlg::EdDsa,
        )
        .expect("signing key");
        let env = DeleteEnv {
            db: &db,
            identity: &backend,
            oauth: &oauth,
            signing_key: &signing_key,
            self_url: "http://localhost:3000",
            issuer: "http://localhost:3000/hydra",
        };

        let outcome = prune_unverified(&env, 0, Some(&verified[0])).await;
        let missing = prune_unverified(&env, 0, Some("no-such-id")).await;
        let _ = std::fs::remove_file(&key_path);
        assert_eq!(
            outcome.expect("prune"),
            PruneOutcome {
                scanned: 1,
                ..PruneOutcome::default()
            }
        );
        assert!(missing.is_err());
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    async fn exec_sql(db: &DbPool, sql: &'static str) {
        use diesel::RunQueryDsl;
        let r: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(db, |c| {
                diesel::sql_query(sql).execute(c)
            })?)
        }
        .await;
        r.unwrap();
    }

    /// One native identity with a remembered grant to a client that registered a deletion URL.
    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    async fn identity_with_notified_app(db: &DbPool, oauth: &OAuthImpl) -> String {
        use crate::schema::oauth_consent_grants;
        use diesel::prelude::*;
        let id = plant_native(db, 1, "2025-01-01T00:00:00Z", false)
            .await
            .unwrap()
            .remove(0);
        oauth
            .create_client(crate::backend::oauth::OAuthClient {
                client_id: Some("notified".to_string()),
                client_name: Some("Notified".to_string()),
                redirect_uris: Some(vec!["https://app.example/cb".to_string()]),
                scope: Some("openid".to_string()),
                token_endpoint_auth_method: Some("client_secret_basic".to_string()),
                metadata: Some(serde_json::json!({"forseti": {
                    "client_type": "web_app",
                    "account_deletion_url": "https://app.example/deleted",
                }})),
                ..Default::default()
            })
            .await
            .unwrap();
        let (subject, now) = (id.clone(), crate::db::now_rfc3339());
        let inserted: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(db, |c| {
                diesel::insert_into(oauth_consent_grants::table)
                    .values((
                        oauth_consent_grants::id.eq("grant-1"),
                        oauth_consent_grants::client_id.eq("notified"),
                        oauth_consent_grants::subject.eq(&subject),
                        oauth_consent_grants::session_id.eq("sid-1"),
                        oauth_consent_grants::scope.eq("[\"openid\"]"),
                        oauth_consent_grants::audience.eq("[]"),
                        oauth_consent_grants::id_token_claims.eq("{}"),
                        oauth_consent_grants::access_token_claims.eq("{}"),
                        oauth_consent_grants::remember.eq(1),
                        oauth_consent_grants::skipped.eq(0),
                        oauth_consent_grants::handled_at.eq(&now),
                    ))
                    .execute(c)
            })?)
        }
        .await;
        inserted.unwrap();
        id
    }

    #[cfg(any(
        all(feature = "identity-native", feature = "oauth-native"),
        all(feature = "identity-ory", feature = "oauth-ory")
    ))]
    async fn delete_with(
        db: &DbPool,
        identity: &IdentityImpl,
        oauth: &OAuthImpl,
        id: &str,
        reason: DeleteReason,
        force: bool,
    ) -> Result<delete::DeletionReport, DeleteError> {
        let key_path =
            std::env::temp_dir().join(format!("forseti-delete-{}.pem", uuid::Uuid::new_v4()));
        let signing_key = crate::webhook::SigningKey::load_or_generate(
            &key_path,
            crate::config::WebhookSigningAlg::EdDsa,
        )
        .expect("signing key");
        let env = DeleteEnv {
            db,
            identity,
            oauth,
            signing_key: &signing_key,
            self_url: "http://localhost:3000",
            issuer: "http://localhost:3000",
        };
        let req = DeleteRequest {
            identity_id: id.to_string(),
            reason,
            actor: DeleteActor::System {
                source: "test".to_string(),
            },
            force,
            ctx: None,
            metadata: crate::audit::SafeMetadata::empty(),
        };
        let result = delete_identity(&env, req).await;
        let _ = std::fs::remove_file(&key_path);
        result
    }

    /// A failed OP-session end stops before the identity delete and leaves the consents, so the
    /// retry still notifies their clients.
    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn delete_aborts_before_the_identity_when_op_sessions_fail() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = crate::backend::build_oauth(
            &AppConfig::test_fixture(),
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let id = identity_with_notified_app(&db, &oauth).await;
        exec_sql(
            &db,
            "ALTER TABLE hydra_login_sessions RENAME TO hydra_login_sessions_gone",
        )
        .await;

        let result = delete_with(&db, &backend, &oauth, &id, DeleteReason::Prune, false).await;
        assert!(
            matches!(result, Err(DeleteError::OpSessions)),
            "{:?}",
            result.map(|r| r.identity_id)
        );
        assert!(
            backend
                .admin_get_identity_optional(&id)
                .await
                .unwrap()
                .is_some()
        );
        let targets = delete::notified_clients(&db, &oauth, &id).await.unwrap();
        assert_eq!(targets.len(), 1);

        exec_sql(
            &db,
            "ALTER TABLE hydra_login_sessions_gone RENAME TO hydra_login_sessions",
        )
        .await;
        let report = delete_with(&db, &backend, &oauth, &id, DeleteReason::Prune, false)
            .await
            .expect("retry deletes");
        assert_eq!(report.removed.webhook_targets, 1);
        assert!(
            backend
                .admin_get_identity_optional(&id)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// The metadata of the one `action` audit row targeting `id`.
    #[cfg(any(
        all(feature = "identity-native", feature = "oauth-native"),
        all(feature = "identity-ory", feature = "oauth-ory")
    ))]
    async fn audited_metadata(db: &DbPool, id: &str, action: &'static str) -> serde_json::Value {
        use crate::schema::audit_events;
        use diesel::prelude::*;
        let target = id.to_string();
        let rows: anyhow::Result<Vec<String>> = async {
            Ok(crate::db_interact!(db, |c| {
                audit_events::table
                    .filter(audit_events::target_id.eq(&target))
                    .filter(audit_events::action.eq(action))
                    .select(audit_events::metadata)
                    .load::<String>(c)
            })?)
        }
        .await;
        let rows = rows.unwrap();
        assert_eq!(rows.len(), 1);
        serde_json::from_str(&rows[0]).unwrap()
    }

    /// The grants are revoked once the identity is gone, so a failure there is an orphan.
    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn a_failed_grant_revoke_is_reported_as_an_orphan() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = native_oauth(&db);
        let id = identity_with_notified_app(&db, &oauth).await;
        exec_sql(
            &db,
            "CREATE TRIGGER block_grant_delete BEFORE DELETE ON oauth_consent_grants \
             BEGIN SELECT RAISE(ABORT, 'blocked'); END",
        )
        .await;

        let report = delete_with(&db, &backend, &oauth, &id, DeleteReason::Prune, false)
            .await
            .expect("delete proceeds");
        assert_eq!(report.removed.webhook_targets, 1);
        let steps: Vec<_> = report.orphans.iter().map(|o| o.step).collect();
        assert_eq!(steps, ["oauth_grants"]);
        assert!(
            backend
                .admin_get_identity_optional(&id)
                .await
                .unwrap()
                .is_none()
        );
        let meta = audited_metadata(&db, &id, crate::audit::action::IDENTITY_PRUNED).await;
        assert_eq!(meta["orphans"], serde_json::json!(["oauth_grants"]));
        assert_eq!(meta["op_sessions_revoked"], serde_json::Value::Null);
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    fn native_oauth(db: &DbPool) -> std::sync::Arc<OAuthImpl> {
        crate::backend::build_oauth(
            &AppConfig::test_fixture(),
            db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        )
    }

    /// `(state, client_id)` of every outbox row, oldest first.
    #[cfg(any(
        all(feature = "identity-native", feature = "oauth-native"),
        all(feature = "identity-ory", feature = "oauth-ory")
    ))]
    async fn outbox(db: &DbPool) -> Vec<(String, Option<String>)> {
        use crate::schema::webhook_outbox;
        use diesel::prelude::*;
        let rows: anyhow::Result<Vec<(String, Option<String>)>> = async {
            Ok(crate::db_interact!(db, |c| {
                webhook_outbox::table
                    .order(webhook_outbox::created_at.asc())
                    .select((webhook_outbox::state, webhook_outbox::client_id))
                    .load(c)
            })?)
        }
        .await;
        rows.unwrap()
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn deleting_a_missing_identity_cleans_its_leftovers() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = native_oauth(&db);
        let id = identity_with_notified_app(&db, &oauth).await;
        crate::profiles::set_username(&db, &id, "leftover")
            .await
            .unwrap();
        exec_sql(&db, "DELETE FROM identities").await;

        let report = delete_with(&db, &backend, &oauth, &id, DeleteReason::Cli, false)
            .await
            .expect("a missing identity counts as deleted");
        assert!(report.orphans.is_empty(), "{:?}", report.orphans);
        assert!(report.removed.profile);
        assert!(
            delete::notified_clients(&db, &oauth, &id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            outbox(&db).await,
            [("CONFIRMED".to_string(), Some("notified".to_string()))]
        );
        audited_metadata(&db, &id, crate::audit::action::ADMIN_IDENTITY_DELETED).await;
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn the_cli_exits_0_for_an_unknown_id_with_yes() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = native_oauth(&db);
        let key_path =
            std::env::temp_dir().join(format!("forseti-delete-{}.pem", uuid::Uuid::new_v4()));
        let mut cfg = AppConfig::test_fixture();
        cfg.webhook.signing_key_path = key_path.to_string_lossy().into_owned();

        let code = delete_identity_cli(&cfg, &db, &backend, &oauth, "typo", true, false).await;
        let _ = std::fs::remove_file(&key_path);
        assert_eq!(code, 0);
        audited_metadata(&db, "typo", crate::audit::action::ADMIN_IDENTITY_DELETED).await;
    }

    /// The trigger signs the user in and grants an app between the first revoke and the delete.
    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn a_grant_made_during_the_delete_is_revoked() {
        use crate::schema::{oauth_consent_grants, oauth_login_sessions};
        use diesel::prelude::*;
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = native_oauth(&db);
        let id = identity_with_notified_app(&db, &oauth).await;
        exec_sql(
            &db,
            "CREATE TRIGGER late_grant BEFORE DELETE ON identities BEGIN \
             INSERT INTO oauth_login_sessions \
             (sid, subject, auth_time, amr, remember, created_at, expires_at) \
             VALUES ('late', OLD.id, OLD.created_at, '[]', 1, OLD.created_at, '2999-01-01T00:00:00Z'); \
             INSERT INTO oauth_consent_grants \
             (id, client_id, subject, session_id, scope, audience, id_token_claims, \
             access_token_claims, remember, skipped, handled_at) \
             VALUES ('late', 'notified', OLD.id, 'late', '[]', '[]', '{}', '{}', 1, 0, OLD.created_at); \
             END",
        )
        .await;

        let report = delete_with(&db, &backend, &oauth, &id, DeleteReason::Cli, false)
            .await
            .expect("deletes");
        assert!(report.orphans.is_empty(), "{:?}", report.orphans);
        let left: anyhow::Result<(i64, i64)> = async {
            Ok(crate::db_interact!(db, |c| {
                let grants = oauth_consent_grants::table.count().get_result(c)?;
                let sessions = oauth_login_sessions::table.count().get_result(c)?;
                Ok::<_, diesel::result::Error>((grants, sessions))
            })?)
        }
        .await;
        assert_eq!(left.unwrap(), (0, 0));
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn prune_refuses_an_identity_verified_after_the_listing() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = native_oauth(&db);
        let id = plant_native(&db, 1, "2025-01-01T00:00:00Z", true)
            .await
            .unwrap()
            .remove(0);

        let result = delete_with(&db, &backend, &oauth, &id, DeleteReason::Prune, false).await;
        assert!(matches!(result, Err(DeleteError::Verified)));
        assert!(
            backend
                .admin_get_identity_optional(&id)
                .await
                .unwrap()
                .is_some()
        );
        delete_with(&db, &backend, &oauth, &id, DeleteReason::Cli, false)
            .await
            .expect("other reasons delete it");
    }

    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn only_a_never_verified_account_frees_its_handles() {
        use crate::profiles::{SaveError, set_username};
        use DeleteReason::{Admin, Cli, Prune, Reclaim, SelfService};
        for (reason, verified, frees) in [
            (Prune, false, true),
            (Reclaim, false, true),
            (Reclaim, true, false),
            (SelfService, false, false),
            (Admin, true, false),
            (Cli, true, false),
        ] {
            let case = format!("{reason:?}, verified: {verified}");
            let db = crate::db::test_pool().await;
            let backend = IdentityImpl::for_test(&db);
            let oauth = native_oauth(&db);
            let id = plant_native(&db, 1, "2025-01-01T00:00:00Z", verified)
                .await
                .unwrap()
                .remove(0);
            for handle in ["earlier", "live"] {
                set_username(&db, &id, handle).await.unwrap();
            }
            for (reason, missing) in [(reason, false), (Prune, true), (Cli, true)] {
                delete_with(&db, &backend, &oauth, &id, reason, false)
                    .await
                    .unwrap_or_else(|e| panic!("{case}, missing: {missing}: {e}"));
            }
            for (who, handle) in [("b", "earlier"), ("c", "live")] {
                let taken = set_username(&db, who, handle).await;
                assert_eq!(taken.is_ok(), frees, "{case}: {handle}");
                assert!(
                    matches!(taken, Ok(()) | Err(SaveError::UsernameTaken)),
                    "{case}: {handle}"
                );
            }
        }
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    const ORY_ID: &str = "00000000-0000-0000-0000-000000000001";

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    const NOT_FOUND: &str = include_str!("../ory/fixtures/kratos/error_identity_not_found.json");

    /// Kratos admin and Hydra admin behind one address.
    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    struct OryStub {
        identity: std::sync::Arc<IdentityImpl>,
        oauth: std::sync::Arc<OAuthImpl>,
        script: std::sync::Arc<std::sync::Mutex<OryScript>>,
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    struct OryScript {
        /// Kratos's answer to the identity delete.
        delete: u16,
        /// Kratos's answer to an identity lookup once a delete was sent; at 200 the identity.
        lookup: (u16, &'static str),
        /// `METHOD path?query` of every call.
        log: Vec<String>,
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    impl OryStub {
        /// One consent, to a client with a deletion URL, is listed until it is revoked.
        async fn start(delete: u16, lookup: (u16, &'static str)) -> Self {
            use axum::http::{Method, StatusCode, Uri};
            use axum::response::IntoResponse as _;
            const CONSENTS: &str = "/admin/oauth2/auth/sessions/consent";
            let script = std::sync::Arc::new(std::sync::Mutex::new(OryScript {
                delete,
                lookup,
                log: Vec::new(),
            }));
            let shared = script.clone();
            let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
                let shared = shared.clone();
                async move {
                    let mut script = shared.lock().unwrap();
                    let sent = |log: &[String], call: &str| log.iter().any(|e| e.starts_with(call));
                    let identity = format!("/admin/identities/{ORY_ID}");
                    let deleted = sent(&script.log, &format!("DELETE {identity}"));
                    let revoked = sent(&script.log, &format!("DELETE {CONSENTS}"));
                    script.log.push(format!("{method} {uri}"));
                    let status = |code| StatusCode::from_u16(code).unwrap();
                    if uri.path() == identity {
                        if method == Method::DELETE {
                            return status(script.delete).into_response();
                        }
                        let (code, body) = script.lookup;
                        if deleted && code != 200 {
                            return (status(code), body).into_response();
                        }
                        return axum::Json(serde_json::json!({
                            "id": ORY_ID,
                            "schema_id": "default",
                            "schema_url": "",
                            "state": "active",
                            "traits": {"email": "t@x.test"},
                        }))
                        .into_response();
                    }
                    if method == Method::DELETE {
                        return StatusCode::NO_CONTENT.into_response();
                    }
                    if uri.path() == CONSENTS && !revoked {
                        return axum::Json(serde_json::json!([{
                            "consent_request": {
                                "challenge": "c",
                                "client": {
                                    "client_id": "notified",
                                    "metadata": {"forseti": {
                                        "account_deletion_url": "https://app.example/deleted",
                                    }},
                                },
                            },
                        }]))
                        .into_response();
                    }
                    axum::Json(serde_json::json!([])).into_response()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            Self {
                identity: crate::ory::test_kratos_backend(&base, &base),
                oauth: crate::ory::test_hydra_backend(&base, &base),
                script,
            }
        }

        async fn delete(&self, db: &DbPool) -> Result<delete::DeletionReport, DeleteError> {
            let reason = DeleteReason::Admin;
            delete_with(db, &self.identity, &self.oauth, ORY_ID, reason, false).await
        }

        /// The `DELETE`s sent, in order.
        fn deletes(&self) -> Vec<String> {
            let script = self.script.lock().unwrap();
            script
                .log
                .iter()
                .filter_map(|e| e.strip_prefix("DELETE ").map(str::to_string))
                .collect()
        }
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    fn notified_in(state: &str) -> (String, Option<String>) {
        (state.to_string(), Some("notified".to_string()))
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn a_failed_delete_of_a_gone_identity_carries_on() {
        let db = crate::db::test_pool().await;
        let ory = OryStub::start(500, (404, NOT_FOUND)).await;

        let report = ory.delete(&db).await.expect("the identity is gone");
        assert!(report.orphans.is_empty(), "{:?}", report.orphans);
        assert_eq!(outbox(&db).await, [notified_in("CONFIRMED")]);
        let logins = format!("/admin/oauth2/auth/sessions/login?subject={ORY_ID}");
        assert_eq!(
            ory.deletes(),
            [
                logins.clone(),
                format!("/admin/identities/{ORY_ID}"),
                logins,
                format!("/admin/oauth2/auth/sessions/consent?subject={ORY_ID}&all=true"),
            ]
        );
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn a_failed_delete_aborts_and_the_retry_notifies_the_same_apps() {
        let db = crate::db::test_pool().await;
        let ory = OryStub::start(500, (200, "")).await;

        let result = ory.delete(&db).await;
        assert!(matches!(result, Err(DeleteError::Kratos(_))));
        assert_eq!(outbox(&db).await, [notified_in("ABORTED")]);

        ory.script.lock().unwrap().delete = 204;
        ory.delete(&db).await.expect("the retry deletes");
        assert_eq!(
            outbox(&db).await,
            [notified_in("ABORTED"), notified_in("CONFIRMED")]
        );
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn a_failed_delete_without_an_answer_leaves_the_webhooks_pending() {
        let db = crate::db::test_pool().await;
        let ory = OryStub::start(500, (500, "")).await;
        assert_unanswered(&ory, &db, "500 Internal Server Error").await;
    }

    /// A 404 that isn't Kratos's own says nothing about the identity.
    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn a_failed_delete_behind_a_foreign_404_leaves_the_webhooks_pending() {
        let db = crate::db::test_pool().await;
        let ory = OryStub::start(404, (404, "<html>404 Not Found</html>")).await;
        assert_unanswered(&ory, &db, "404 Not Found").await;
    }

    /// The delete fails with the webhooks PENDING, the grants kept and a failed audit row naming
    /// the lookup's `status`.
    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    async fn assert_unanswered(ory: &OryStub, db: &DbPool, status: &str) {
        let result = ory.delete(db).await;
        assert!(matches!(result, Err(DeleteError::Kratos(_))));
        assert_eq!(outbox(db).await, [notified_in("PENDING")]);
        assert!(
            !ory.deletes().iter().any(|d| d.contains("sessions/consent")),
            "{:?}",
            ory.deletes()
        );
        let action = crate::audit::action::ADMIN_IDENTITY_DELETED;
        let meta = audited_metadata(db, ORY_ID, action).await;
        let error = meta["error"].as_str().expect("a failed row");
        assert!(
            error.contains("get_identity failed") && error.ends_with(status),
            "{meta}"
        );
        assert_eq!(meta["webhook_targets"], 1);
    }

    /// `delete-identity --force` proceeds past a failed OP-session end and says so in the audit row.
    #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
    #[tokio::test]
    async fn forced_cli_delete_proceeds_past_a_failed_op_session_end() {
        let db = crate::db::test_pool().await;
        let backend = IdentityImpl::for_test(&db);
        let oauth = crate::backend::build_oauth(
            &AppConfig::test_fixture(),
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let id = identity_with_notified_app(&db, &oauth).await;
        exec_sql(
            &db,
            "ALTER TABLE hydra_login_sessions RENAME TO hydra_login_sessions_gone",
        )
        .await;

        let unforced = delete_with(&db, &backend, &oauth, &id, DeleteReason::Cli, false).await;
        assert!(matches!(unforced, Err(DeleteError::OpSessions)));
        let report = delete_with(&db, &backend, &oauth, &id, DeleteReason::Cli, true)
            .await
            .expect("forced delete");
        assert_eq!(report.removed.webhook_targets, 1);
        assert_eq!(
            audited_metadata(&db, &id, crate::audit::action::ADMIN_IDENTITY_DELETED).await["op_sessions_revoked"],
            serde_json::json!(false)
        );
    }

    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    type Leftovers = (i64, Vec<(String, Option<String>)>);

    /// Profile rows left for `id` and the `(actor_kind, actor_email)` of its
    /// prune audit rows.
    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    async fn leftovers(db: &DbPool, id: &str) -> anyhow::Result<Leftovers> {
        use crate::schema::{audit_events, member_profiles};
        use diesel::prelude::*;
        let id = id.to_string();
        let out = crate::db_interact!(db, |conn| {
            let profiles = member_profiles::table
                .filter(member_profiles::identity_id.eq(&id))
                .count()
                .get_result::<i64>(conn)?;
            let audit = audit_events::table
                .filter(audit_events::target_id.eq(&id))
                .filter(audit_events::action.eq(crate::audit::action::IDENTITY_PRUNED))
                .select((audit_events::actor_kind, audit_events::actor_email))
                .load::<(String, Option<String>)>(conn)?;
            Ok::<_, diesel::result::Error>((profiles, audit))
        })?;
        Ok(out)
    }

    /// Runs against the playground's Kratos and Hydra admin APIs with a
    /// private sqlite pool; skipped when they aren't reachable.
    #[cfg(all(feature = "identity-ory", feature = "oauth-ory"))]
    #[tokio::test]
    async fn prune_deletes_one_unverified_identity_and_its_rows() {
        use uuid::Uuid;

        let kratos_admin = std::env::var("FORSETI_TEST_KRATOS_ADMIN_URL")
            .unwrap_or_else(|_| "http://localhost:4434".to_string());
        let hydra_admin = std::env::var("FORSETI_TEST_HYDRA_ADMIN_URL")
            .unwrap_or_else(|_| "http://localhost:4445".to_string());
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .expect("http client");
        for base in [&kratos_admin, &hydra_admin] {
            let ready = http
                .get(format!("{base}/health/ready"))
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false);
            if !ready {
                eprintln!("skipping prune test: {base} not reachable");
                return;
            }
        }
        let identity = crate::ory::test_kratos_backend(&kratos_admin, &kratos_admin);
        let oauth = crate::ory::test_hydra_backend(&hydra_admin, &hydra_admin);
        let db = crate::orgs::db::test_pool().await;
        let key_path = std::env::temp_dir().join(format!("forseti-prune-{}.pem", Uuid::new_v4()));
        let signing_key = crate::webhook::SigningKey::load_or_generate(
            &key_path,
            crate::config::WebhookSigningAlg::EdDsa,
        )
        .expect("signing key");
        let env = DeleteEnv {
            db: &db,
            identity: &identity,
            oauth: &oauth,
            signing_key: &signing_key,
            self_url: "http://localhost:3000",
            issuer: "http://localhost:3000/hydra",
        };

        let email = format!("prune-{}@example.com", Uuid::new_v4().simple());
        let id = crate::ory::create_unverified_test_identity(&identity, &email)
            .await
            .expect("create unverified identity");
        crate::profiles::set_username(&db, &id, &format!("prune-{}", &id[..8]))
            .await
            .expect("seed profile row");

        let outcome = prune_unverified(&env, 0, Some(&id)).await.expect("prune");
        let _ = std::fs::remove_file(&key_path);
        assert_eq!(
            (outcome.scanned, outcome.deleted, outcome.failed),
            (1, 1, 0),
            "{outcome:?}"
        );
        assert!(outcome.orphans.is_empty(), "{:?}", outcome.orphans);
        assert!(
            identity
                .admin_get_identity_optional(&id)
                .await
                .expect("kratos lookup")
                .is_none(),
            "identity must be gone from Kratos"
        );

        let (profiles, audit) = leftovers(&db, &id).await.expect("query");
        assert_eq!(profiles, 0, "profile row must be removed");
        assert_eq!(
            audit,
            vec![("system".to_string(), Some("unverified-prune".to_string()))]
        );
    }
}
