//! POSIX provisioning surface (name validation, id allocation, NSS plumbing).

pub mod allocate;
pub mod db;
pub mod device;
pub mod host_auth;
pub mod offline;
pub mod resolver;
pub mod scope;
pub(crate) mod sequences;
#[cfg(test)]
pub(crate) mod test_harness;

use axum::Router;
use sha2::{Digest, Sha256};

use crate::state::AppState;

/// SHA-256 hex of `raw_token`. Tokens are 32 random bytes base64url-encoded;
/// we never persist the plaintext, only this hash.
pub(crate) fn hash_token(raw_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(raw_token.as_bytes());
    hex::encode(h.finalize())
}

/// Internal-listener POSIX router: NSS/SSH resolver plus host-authenticated
/// device-auth endpoints, both gated by `RequirePosixHost`. Neither is
/// license-gated: `Feature::LinuxAuth` only caps provisioning (see
/// [`crate::admin::posix`]), never resolution or login.
pub fn router(state: AppState) -> Router<AppState> {
    let proxy = state.cfg.internal_proxy();
    resolver::router(state).merge(device::router(&proxy))
}

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::backend::{IdentityBackend, IdentityImpl};
use crate::db::DbPool;

/// One `?ids=` Kratos query per batch; kept modest so a single Kratos error
/// only forces skipping a small slice rather than the whole sweep.
const RECONCILE_BATCH: usize = 100;

/// Remove posix rows whose Kratos identity no longer exists (covers
/// out-of-band Kratos admin-API deletes the per-site cascade can't see).
///
/// An id is purged ONLY when the batch lookup succeeds without it AND a single
/// lookup returns not-found: a "don't know" (Kratos outage) must never purge a
/// live user's account. Returns the number of accounts removed.
pub async fn reconcile_orphans(db: &DbPool, identity: &IdentityImpl) -> anyhow::Result<usize> {
    match db::lazy_prune_expired(db, &crate::db::now_rfc3339()).await {
        Ok(n) if n > 0 => tracing::info!(
            pruned = n,
            "posix reconcile: removed expired device sessions"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "posix reconcile: device-session prune failed"),
    }

    // Union of identities holding posix accounts AND offline secrets: an
    // identity can carry an offline verifier without a posix account.
    let mut id_set: std::collections::HashSet<String> = db::all_account_identity_ids(db)
        .await?
        .into_iter()
        .collect();
    match db::all_offline_secret_identity_ids(db).await {
        Ok(offline_ids) => id_set.extend(offline_ids),
        Err(e) => {
            tracing::warn!(error = %e, "posix reconcile: offline-secret id scan failed; continuing with account ids")
        }
    }
    let ids: Vec<String> = id_set.into_iter().collect();
    if ids.is_empty() {
        return Ok(0);
    }
    let total = ids.len();
    let mut removed = 0usize;
    let mut skipped_batches = 0usize;

    for batch in ids.chunks(RECONCILE_BATCH) {
        let batch_vec: Vec<String> = batch.to_vec();
        let present = match identity.admin_list_identities_by_ids(batch_vec).await {
            Ok(found) => found,
            Err(e) => {
                // Kratos failure is "don't know", never purge.
                tracing::warn!(error = %e, "posix reconcile: kratos lookup failed for a batch; skipping (no purge)");
                skipped_batches += 1;
                continue;
            }
        };
        let present_ids: std::collections::HashSet<&str> =
            present.iter().map(|i| i.id.as_str()).collect();

        for id in batch {
            if present_ids.contains(id.as_str()) {
                continue;
            }
            // The bulk list can omit live identities; confirm with a single lookup.
            match identity.admin_get_identity_optional(id).await {
                Ok(None) => {}
                Ok(Some(_)) => {
                    tracing::warn!(identity_id = %id, "posix reconcile: identity missing from bulk list but present on single lookup; skipping (no purge)");
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, identity_id = %id, "posix reconcile: single kratos lookup failed; skipping (no purge)");
                    continue;
                }
            }
            match db::delete_account_rows(db, id).await {
                Ok(()) => {
                    removed += 1;
                    tracing::info!(identity_id = %id, "posix reconcile: purged orphaned posix rows (kratos identity gone)");
                }
                Err(e) => {
                    tracing::error!(error = ?e, identity_id = %id, "posix reconcile: failed to purge orphaned posix rows");
                }
            }
            // Drop the offline verifier too, so a deleted identity can't keep
            // an offline credential alive on any host past the next pull.
            if let Err(e) = db::delete_offline_secret(db, id).await {
                tracing::error!(error = ?e, identity_id = %id, "posix reconcile: failed to purge orphaned offline secret");
            }
        }
    }

    tracing::info!(
        scanned = total,
        removed,
        skipped_batches,
        "posix reconcile: sweep complete"
    );
    Ok(removed)
}

/// Hourly orphan-purge sweep. Mirrors `webhook::spawn_reconcile`.
pub fn spawn_reconcile(
    db: DbPool,
    identity: Arc<IdentityImpl>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(60 * 60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // consume the immediate first tick
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    tracing::info!("posix reconcile task: shutdown received, exiting");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(e) = reconcile_orphans(&db, &identity).await {
                        tracing::warn!(error = %e, "periodic posix reconcile failed");
                    }
                }
            }
        }
    })
}

/// The `force_mfa` second-factor `amr` allowlist, for the `oauth::login` test
/// that pins the RFC 8176 mapping and this allowlist together.
#[cfg(test)]
pub(crate) fn device_second_factor_amr() -> &'static [&'static str] {
    device::SECOND_FACTOR_AMR
}

#[cfg(all(test, feature = "identity-ory"))]
mod tests {
    use axum::extract::Path;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::get;

    const LIVE: &str = "live-identity";
    const GONE: &str = "gone-identity";
    const PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g";

    async fn single_lookup(Path(id): Path<String>) -> Response {
        if id == LIVE {
            axum::Json(serde_json::json!({
                "id": LIVE,
                "schema_id": "default",
                "schema_url": "http://kratos:4434/schemas/default",
                "traits": {}
            }))
            .into_response()
        } else {
            let body = include_str!("../ory/fixtures/kratos/error_identity_not_found.json");
            (StatusCode::NOT_FOUND, body).into_response()
        }
    }

    #[tokio::test]
    async fn reconcile_confirms_absence_before_purging() {
        // The bulk list omits both ids; only the single lookup tells them apart.
        let app = axum::Router::new()
            .route(
                "/admin/identities",
                get(|| async { axum::Json(serde_json::json!([])) }),
            )
            .route("/admin/identities/{id}", get(single_lookup));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let identity = crate::ory::test_kratos_backend(&admin, &admin);

        let db = crate::db::test_pool().await;
        for (id, name) in [(LIVE, "live"), (GONE, "gone")] {
            super::db::provision_account(&db, id, name, 10_000, 20_000, "/bin/bash", "/home")
                .await
                .expect("provision");
            super::db::upsert_offline_secret(&db, id, PHC, 1)
                .await
                .expect("offline secret");
        }

        let removed = super::reconcile_orphans(&db, &identity)
            .await
            .expect("reconcile");
        assert_eq!(removed, 1);
        assert!(
            super::db::account_by_identity(&db, LIVE)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            super::db::account_by_identity(&db, GONE)
                .await
                .unwrap()
                .is_none()
        );
        let secrets =
            super::db::offline_secrets_for_identities(&db, vec![LIVE.into(), GONE.into()])
                .await
                .unwrap();
        let ids: Vec<&str> = secrets.iter().map(|(id, _, _)| id.as_str()).collect();
        assert_eq!(ids, vec![LIVE]);
    }
}
