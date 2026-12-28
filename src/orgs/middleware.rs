//! Tower middleware firing the lazy Default-org floor when a Kratos session is
//! present, at most once per identity within [`FLOOR_SEEN_TTL`], kept out of
//! `RequireSession` so session resolution stays a pure read.
//!
//! Caches the resolved session in request extensions so the extractors skip a
//! second whoami. Any failure forwards silently; auto-join is opportunistic
//! and the next authenticated request retries.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;

use crate::backend::IdentityBackend;
use crate::backend::identity::{Session, WhoamiOutcome};
use crate::cookies;
use crate::state::AppState;

/// A request to this exact path is mid external-self-serve join; force-
/// joining Default here first would strand the user in the wrong org.
const JOIN_CONFIRM_PATH: &str = "/join/confirm";

const FLOOR_SEEN_TTL: Duration = Duration::from_secs(60);
const FLOOR_SEEN_MAX: u64 = 10_000;

fn is_join_confirm_path(path: &str) -> bool {
    path == JOIN_CONFIRM_PATH
}

/// Identity ids whose Default floor held within [`FLOOR_SEEN_TTL`]; held in [`AppState::floor_seen`].
pub(crate) fn floor_seen_cache() -> moka::sync::Cache<String, ()> {
    moka::sync::Cache::builder()
        .max_capacity(FLOOR_SEEN_MAX)
        .time_to_live(FLOOR_SEEN_TTL)
        .build()
}

// A member-less identity (removed from Default, or its last org deleted) re-joins within the TTL.
async fn floor_once(state: &AppState, session: &Session) {
    let (identity_id, email) = session.principal();
    if identity_id.is_empty() || state.floor_seen.contains_key(&identity_id) {
        return;
    }
    if super::ensure_default_floor(
        &state.db,
        &state.cfg.admin,
        &identity_id,
        &email,
        session.addresses(),
    )
    .await
    {
        state.floor_seen.insert(identity_id, ());
    }
}

pub async fn auto_join_default_org(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    if state.identity.has_session_cookie(req.headers()) {
        let cookie = cookies::cookie_header(req.headers());
        match state
            .identity
            .whoami((!cookie.is_empty()).then_some(cookie.as_str()))
            .await
        {
            Ok(outcome) => {
                if let WhoamiOutcome::Ok(session) = &outcome
                    && !is_join_confirm_path(req.uri().path())
                {
                    floor_once(&state, session).await;
                }
                req.extensions_mut().insert(CachedWhoami(Arc::new(outcome)));
            }
            Err(e) => {
                tracing::debug!(error = ?e, "auto_join_default_org: whoami failed; forwarding");
            }
        }
    }
    next.run(req).await
}

#[derive(Clone)]
pub(crate) struct CachedWhoami(pub(crate) Arc<WhoamiOutcome>);

#[cfg(test)]
mod tests {
    #[test]
    fn join_confirm_path_matches_exactly() {
        assert!(super::is_join_confirm_path("/join/confirm"));
        assert!(!super::is_join_confirm_path("/join/confirm/"));
        assert!(!super::is_join_confirm_path("/"));
        assert!(!super::is_join_confirm_path("/join/confirmx"));
    }

    #[tokio::test]
    async fn floor_runs_once_per_identity_within_the_ttl() {
        use crate::backend::identity::{Identity, Session};
        use crate::orgs::{DEFAULT_ORG_ID, Role, db, org_role};

        let state = crate::orgs::test_harness::OrgHarness::new().await.state;
        let session = Session {
            identity: Some(Box::new(Identity {
                id: "ident-1".into(),
                traits: Some(serde_json::json!({ "email": "user@example.com" })),
                ..Default::default()
            })),
            ..Default::default()
        };
        super::floor_once(&state, &session).await;
        assert_eq!(
            org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );

        db::remove_member(&state.db, DEFAULT_ORG_ID, "ident-1", &[])
            .await
            .unwrap();
        super::floor_once(&state, &session).await;
        assert_eq!(org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await, None);

        state.floor_seen.invalidate("ident-1");
        super::floor_once(&state, &session).await;
        assert_eq!(
            org_role(&state.db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }
}
