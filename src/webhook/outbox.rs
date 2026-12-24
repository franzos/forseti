//! Outbox saga state machine + DB row read/write.
//!
//! ## State machine
//!
//! ```text
//!   PENDING  ─(Kratos delete succeeded)──▶  CONFIRMED  ──(worker delivers)──▶  delivered_at set
//!      │
//!      ├─(Kratos delete failed)──────────▶  ABORTED
//!      │
//!      └─(crash recovery: identity gone)─▶  CONFIRMED
//!                            (still there)─▶ ABORTED
//!
//!   CONFIRMED  ─(>12 attempts or >72h)───▶  DEAD
//! ```
//!
//! Rows are written `PENDING` *before* the destructive Kratos call. Once
//! Kratos confirms the identity is gone, they flip to `CONFIRMED` and a
//! background worker drains them with retry/backoff. Worker only ever
//! touches `CONFIRMED` — `PENDING` rows are invisible to it.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use uuid::Uuid;

use crate::backend::{IdentityBackend, IdentityImpl};
use crate::db::DbPool;
use crate::db_interact;
use crate::schema::webhook_outbox;

use super::signing::{SetIssuers, SigningKey, extract_subject_from_jws, sign_set};

/// Outbox row state. Stored as a `TEXT` column so the strings are the
/// source of truth — no `#[repr]` games across the diesel boundary.
pub mod state {
    pub const PENDING: &str = "PENDING";
    pub const CONFIRMED: &str = "CONFIRMED";
    pub const ABORTED: &str = "ABORTED";
    pub const DEAD: &str = "DEAD";
}

/// Outbox row kind: `set` is an account-deletion SET for one client, `hook`
/// an operator hook with no client.
pub mod kind {
    pub const SET: &str = "set";
    pub const HOOK: &str = "hook";
}

/// Target of a single webhook delivery as recorded at enqueue time.
#[derive(Debug, Clone)]
pub struct WebhookTarget {
    pub client_id: String,
    pub url: String,
}

/// Full row projection. Some fields (`state`, `delivered_at`) aren't
/// field-accessed in Rust today but are written / filtered on via
/// `webhook_outbox::dsl::*`; dropping them from the struct would force
/// every `.load()` call to project a partial row. Allow the dead-code
/// warning rather than fight that.
#[derive(Queryable, Selectable, Debug, Clone)]
#[diesel(table_name = webhook_outbox)]
#[allow(dead_code)]
pub struct OutboxRow {
    pub id: String,
    pub event_id: String,
    pub client_id: Option<String>,
    pub url: String,
    pub payload: String,
    pub state: String,
    pub attempts: i32,
    pub next_attempt_at: String,
    pub last_error: Option<String>,
    pub created_at: String,
    pub delivered_at: Option<String>,
    pub kind: String,
    pub method: Option<String>,
    pub hook_ref: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = webhook_outbox)]
struct NewOutboxRow {
    id: String,
    event_id: String,
    client_id: Option<String>,
    url: String,
    payload: String,
    state: String,
    attempts: i32,
    next_attempt_at: String,
    created_at: String,
    kind: &'static str,
}

/// Write one PENDING outbox row per (client, target URL) for a single
/// delete event. Returns the row ids so a caller can correlate them with
/// log lines.
pub async fn enqueue_pending(
    db: &DbPool,
    key: &SigningKey,
    issuers: SetIssuers<'_>,
    event_id: Uuid,
    user_id: &str,
    deleted_at: DateTime<Utc>,
    targets: &[WebhookTarget],
) -> anyhow::Result<Vec<String>> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let now = crate::db::now_rfc3339();
    let mut rows = Vec::with_capacity(targets.len());
    for target in targets {
        let payload = sign_set(
            key,
            issuers,
            event_id,
            user_id,
            &target.client_id,
            deleted_at,
        )?;
        rows.push(NewOutboxRow {
            id: Uuid::new_v4().to_string(),
            event_id: event_id.to_string(),
            client_id: Some(target.client_id.clone()),
            url: target.url.clone(),
            payload,
            state: state::PENDING.to_string(),
            attempts: 0,
            next_attempt_at: now.clone(),
            created_at: now.clone(),
            kind: kind::SET,
        });
    }
    let row_ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    db_interact!(db, |conn| {
        diesel::insert_into(webhook_outbox::table)
            .values(&rows)
            .execute(conn)?;
        Ok::<_, diesel::result::Error>(())
    })?;
    Ok(row_ids)
}

/// Refuses when an undelivered row was signed under a `kid` that `key` does not publish: SETs are
/// signed at enqueue and sent as stored, so a switched signing key must keep the old one published.
pub async fn check_queued_kids(db: &DbPool, key: &SigningKey) -> anyhow::Result<()> {
    let payloads: Vec<String> = db_interact!(db, |conn| {
        webhook_outbox::table
            .filter(webhook_outbox::kind.eq(kind::SET))
            .filter(webhook_outbox::state.eq_any([state::PENDING, state::CONFIRMED]))
            .filter(webhook_outbox::delivered_at.is_null())
            .select(webhook_outbox::payload)
            .load::<String>(conn)
    })?;
    let published: std::collections::HashSet<&str> = key.published_kids().collect();
    for payload in &payloads {
        let kid = jsonwebtoken::decode_header(payload)
            .ok()
            .and_then(|h| h.kid)
            .unwrap_or_default();
        if !published.contains(kid.as_str()) {
            anyhow::bail!(
                "webhook_outbox holds undelivered SETs signed with kid {kid:?}, which \
                 /.well-known/webhook-jwks.json would not publish; add that key's public JWK to \
                 [webhook].verification_jwks_path, or go back to the previous signing key until \
                 the outbox drains"
            );
        }
    }
    Ok(())
}

/// Flip every PENDING row for an event to CONFIRMED so the worker can
/// pick them up. Called immediately after Kratos confirms the identity is
/// gone.
pub async fn confirm_event(db: &DbPool, event_id: Uuid) -> anyhow::Result<usize> {
    let event_id = event_id.to_string();
    let n = db_interact!(db, |conn| {
        diesel::update(
            webhook_outbox::table
                .filter(webhook_outbox::kind.eq(kind::SET))
                .filter(webhook_outbox::event_id.eq(&event_id))
                .filter(webhook_outbox::state.eq(state::PENDING)),
        )
        .set(webhook_outbox::state.eq(state::CONFIRMED))
        .execute(conn)
    })?;
    Ok(n)
}

/// Flip every PENDING row for an event to ABORTED so the worker never
/// picks them up. Called when the Kratos delete fails — the user is told
/// nothing happened, so neither should the downstream apps be.
pub async fn abort_event(db: &DbPool, event_id: Uuid) -> anyhow::Result<usize> {
    let event_id = event_id.to_string();
    let n = db_interact!(db, |conn| {
        diesel::update(
            webhook_outbox::table
                .filter(webhook_outbox::kind.eq(kind::SET))
                .filter(webhook_outbox::event_id.eq(&event_id))
                .filter(webhook_outbox::state.eq(state::PENDING)),
        )
        .set(webhook_outbox::state.eq(state::ABORTED))
        .execute(conn)
    })?;
    Ok(n)
}

/// Count of `DEAD` rows of every kind. Drives the banner on `/admin/status`, which only
/// unscoped admins reach.
pub async fn dead_letter_count(db: &DbPool) -> anyhow::Result<i64> {
    let n: i64 = db_interact!(db, |conn| {
        webhook_outbox::table
            .filter(webhook_outbox::state.eq(state::DEAD))
            .filter(webhook_outbox::delivered_at.is_null())
            .count()
            .get_result(conn)
    })?;
    Ok(n)
}

/// Fetch a single outbox row by id, regardless of state. Used by the
/// `/admin/webhooks/{id}` detail page so an operator can inspect the
/// payload, full URL, and full last_error without the summary table
/// having to carry them.
pub async fn find_by_id(db: &DbPool, row_id: &str) -> anyhow::Result<Option<OutboxRow>> {
    let row_id = row_id.to_string();
    let row = db_interact!(db, |conn| {
        webhook_outbox::table
            .filter(webhook_outbox::id.eq(&row_id))
            .select(OutboxRow::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

/// Hard cap on the dead-letter list (see `orgs::db::MAX_ROWS_PER_LIST`).
const MAX_ROWS_PER_LIST: i64 = 500;

/// DEAD rows of every kind for the `/admin/webhooks` page, which filters them by
/// admin scope. Newest first, capped at [`MAX_ROWS_PER_LIST`].
pub async fn list_dead(db: &DbPool) -> anyhow::Result<Vec<OutboxRow>> {
    let rows = db_interact!(db, |conn| {
        webhook_outbox::table
            .filter(webhook_outbox::state.eq(state::DEAD))
            .filter(webhook_outbox::delivered_at.is_null())
            .order(webhook_outbox::created_at.desc())
            .limit(MAX_ROWS_PER_LIST)
            .select(OutboxRow::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// Reset a DEAD row back to CONFIRMED with `attempts=0` and `created_at` now, which
/// `max_age_hours` counts from, so the worker retries it on the full schedule.
pub async fn requeue_dead(db: &DbPool, row_id: &str) -> anyhow::Result<bool> {
    let row_id = row_id.to_string();
    let now = crate::db::now_rfc3339();
    let n = db_interact!(db, |conn| {
        diesel::update(
            webhook_outbox::table
                .filter(webhook_outbox::id.eq(&row_id))
                .filter(webhook_outbox::state.eq(state::DEAD)),
        )
        .set((
            webhook_outbox::state.eq(state::CONFIRMED),
            webhook_outbox::attempts.eq(0),
            webhook_outbox::next_attempt_at.eq(&now),
            webhook_outbox::created_at.eq(&now),
            webhook_outbox::last_error.eq::<Option<String>>(None),
        ))
        .execute(conn)
    })?;
    Ok(n > 0)
}

/// Hard-delete a DEAD row. Operator explicitly chose to drop it; no
/// retention.
pub async fn discard_dead(db: &DbPool, row_id: &str) -> anyhow::Result<bool> {
    let row_id = row_id.to_string();
    let n = db_interact!(db, |conn| {
        diesel::delete(
            webhook_outbox::table
                .filter(webhook_outbox::id.eq(&row_id))
                .filter(webhook_outbox::state.eq(state::DEAD)),
        )
        .execute(conn)
    })?;
    Ok(n > 0)
}

/// Days a delivered or aborted row is kept.
pub const RETENTION_DAYS: i64 = 30;

/// Delete rows delivered, and `ABORTED` rows created, more than [`RETENTION_DAYS`] ago; `DEAD`
/// rows stay for requeue. Returns the number of rows deleted.
pub async fn prune_finished(db: &DbPool) -> anyhow::Result<usize> {
    let cutoff = crate::db::rfc3339(Utc::now() - chrono::Duration::days(RETENTION_DAYS));
    let n = db_interact!(db, |conn| {
        diesel::delete(
            webhook_outbox::table.filter(
                webhook_outbox::delivered_at
                    .lt(&cutoff)
                    .or(webhook_outbox::state
                        .eq(state::ABORTED)
                        .and(webhook_outbox::created_at.lt(&cutoff))),
            ),
        )
        .execute(conn)
    })?;
    Ok(n)
}

/// `PENDING` SET rows created before `cutoff`.
#[diesel::dsl::auto_type]
fn stuck_pending<'a>(cutoff: &'a str) -> _ {
    let set: &'static str = kind::SET;
    let pending: &'static str = state::PENDING;
    webhook_outbox::table
        .filter(webhook_outbox::kind.eq(set))
        .filter(webhook_outbox::state.eq(pending))
        .filter(webhook_outbox::delivered_at.is_null())
        .filter(webhook_outbox::created_at.lt(cutoff))
}

/// Crash recovery: if Forseti died between writing PENDING rows and
/// flipping them (saga step 4 → step 6), reconcile against Kratos. If the
/// identity is gone, flip to CONFIRMED; if it still exists, flip to
/// ABORTED. Bounded to rows older than the 5-minute reconcile window so
/// in-flight transactions aren't disturbed.
pub(super) async fn reconcile_pending(db: &DbPool, identity: &IdentityImpl) -> anyhow::Result<()> {
    let cutoff = crate::db::rfc3339(Utc::now() - chrono::Duration::minutes(5));
    let stuck = db_interact!(db, |conn| {
        stuck_pending(&cutoff)
            .select(OutboxRow::as_select())
            .load(conn)
    })?;
    if stuck.is_empty() {
        return Ok(());
    }
    tracing::warn!(rows = stuck.len(), "reconciling stuck PENDING outbox rows");

    // Group by event_id and probe Kratos once per event. The subject lives
    // inside the SET JWS, which Forseti signed itself, so we extract it
    // without verifying — refusing the row only if the payload won't parse.
    let mut by_event: std::collections::HashMap<String, Vec<OutboxRow>> = Default::default();
    for row in stuck {
        by_event.entry(row.event_id.clone()).or_default().push(row);
    }

    for (event_id, rows) in by_event {
        let user_id = rows
            .first()
            .and_then(|r| extract_subject_from_jws(&r.payload));
        let Some(user_id) = user_id else {
            tracing::error!(
                event_id,
                "could not parse stuck PENDING payload for reconcile"
            );
            continue;
        };

        let identity_gone = match identity.admin_get_identity_optional(&user_id).await {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(e) => {
                tracing::warn!(error = %e, event_id, "reconcile: identity probe failed; leaving PENDING");
                continue;
            }
        };

        let event_uuid = match Uuid::parse_str(&event_id) {
            Ok(u) => u,
            Err(_) => continue,
        };
        if identity_gone {
            confirm_event(db, event_uuid).await?;
            tracing::info!(event_id, "reconciled: identity gone, rows → CONFIRMED");
        } else {
            abort_event(db, event_uuid).await?;
            tracing::info!(
                event_id,
                "reconciled: identity still present, rows → ABORTED"
            );
        }
    }
    Ok(())
}

/// One operator hook call to queue; see [`insert_hook`].
#[cfg(feature = "identity-native")]
pub(crate) struct NewHookRow {
    pub(crate) trigger_id: String,
    pub(crate) url: String,
    pub(crate) method: String,
    pub(crate) hook_ref: String,
    pub(crate) body: String,
}

/// Queue one operator hook call as a `CONFIRMED` row, due now; returns its id.
#[cfg(feature = "identity-native")]
pub(crate) async fn insert_hook(db: &DbPool, hook: NewHookRow) -> anyhow::Result<String> {
    let id = Uuid::new_v4().to_string();
    let now = crate::db::now_rfc3339();
    let row_id = id.clone();
    db_interact!(db, |conn| {
        diesel::insert_into(webhook_outbox::table)
            .values((
                webhook_outbox::id.eq(&row_id),
                webhook_outbox::event_id.eq(&hook.trigger_id),
                webhook_outbox::url.eq(&hook.url),
                webhook_outbox::payload.eq(&hook.body),
                webhook_outbox::state.eq(state::CONFIRMED),
                webhook_outbox::attempts.eq(0),
                webhook_outbox::next_attempt_at.eq(&now),
                webhook_outbox::created_at.eq(&now),
                webhook_outbox::kind.eq(kind::HOOK),
                webhook_outbox::method.eq(&hook.method),
                webhook_outbox::hook_ref.eq(&hook.hook_ref),
            ))
            .execute(conn)
    })?;
    Ok(id)
}

/// Insert an operator hook row to `url` in `state` for `event_id`, due now; returns its id.
#[cfg(test)]
pub(crate) async fn insert_test_hook_row(
    db: &DbPool,
    row_state: &str,
    event_id: &str,
    url: &str,
) -> String {
    let id = Uuid::new_v4().to_string();
    let now = crate::db::now_rfc3339();
    let (row_id, row_state, event_id) = (id.clone(), row_state.to_string(), event_id.to_string());
    let url = url.to_string();
    let insert = async {
        Ok::<_, anyhow::Error>(db_interact!(db, |conn| {
            diesel::insert_into(webhook_outbox::table)
                .values((
                    webhook_outbox::id.eq(&row_id),
                    webhook_outbox::event_id.eq(&event_id),
                    webhook_outbox::url.eq(&url),
                    webhook_outbox::payload.eq(r#"{"identity_id":"u-1"}"#),
                    webhook_outbox::state.eq(&row_state),
                    webhook_outbox::next_attempt_at.eq(&now),
                    webhook_outbox::created_at.eq("2000-01-01T00:00:00.000000+00:00"),
                    webhook_outbox::kind.eq(kind::HOOK),
                    webhook_outbox::method.eq("POST"),
                    webhook_outbox::hook_ref.eq("ref"),
                ))
                .execute(conn)
        })?)
    };
    insert.await.expect("insert hook row");
    id
}

#[cfg(test)]
#[derive(QueryableByName)]
struct PlanStep {
    #[diesel(sql_type = diesel::sql_types::Text)]
    detail: String,
}

/// The `EXPLAIN QUERY PLAN` details of `query` as diesel builds it for sqlite, run with the
/// values `bind` adds.
#[cfg(test)]
pub(crate) async fn sqlite_plan<Q>(
    db: &DbPool,
    query: Q,
    bind: impl FnOnce(
        diesel::query_builder::BoxedSqlQuery<
            'static,
            diesel::sqlite::Sqlite,
            diesel::query_builder::SqlQuery,
        >,
    ) -> diesel::query_builder::BoxedSqlQuery<
        'static,
        diesel::sqlite::Sqlite,
        diesel::query_builder::SqlQuery,
    > + Send
    + 'static,
) -> String
where
    Q: diesel::query_builder::QueryFragment<diesel::sqlite::Sqlite>,
{
    let sql = diesel::debug_query::<diesel::sqlite::Sqlite, _>(&query).to_string();
    let sql = sql
        .split_once(" -- binds: ")
        .map_or(sql.as_str(), |(s, _)| s);
    let stmt = format!("EXPLAIN QUERY PLAN {sql}");
    let DbPool::Sqlite(pool) = db else {
        panic!("sqlite_plan needs a sqlite pool");
    };
    let steps = pool
        .get()
        .await
        .expect("sqlite conn")
        .interact(move |c| bind(diesel::sql_query(stmt).into_boxed()).load::<PlanStep>(c))
        .await
        .expect("interact")
        .expect("explain query plan");
    steps
        .into_iter()
        .map(|s| s.detail)
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::sql_types::Text;

    const HOOK_URL: &str = "https://hooks.example.com/after-login";

    #[tokio::test]
    async fn the_reconcile_query_uses_the_drain_index() {
        let db = crate::db::test_pool().await;
        let cutoff = crate::db::now_rfc3339();
        let bound = cutoff.clone();
        let plan = sqlite_plan(
            &db,
            stuck_pending(&cutoff).select(OutboxRow::as_select()),
            move |q| {
                q.bind::<Text, _>(kind::SET)
                    .bind::<Text, _>(state::PENDING)
                    .bind::<Text, _>(bound)
            },
        )
        .await;
        assert!(plan.contains("idx_webhook_outbox_drain"), "{plan}");
    }

    async fn set_row(db: &DbPool, row_state: &str, created_at: &str, delivered_at: Option<&str>) {
        let (row_state, created_at) = (row_state.to_string(), created_at.to_string());
        let delivered_at = delivered_at.map(str::to_string);
        let insert = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |conn| {
                diesel::insert_into(webhook_outbox::table)
                    .values((
                        webhook_outbox::id.eq(format!("{row_state}-{created_at}-{delivered_at:?}")),
                        webhook_outbox::event_id.eq("e"),
                        webhook_outbox::client_id.eq("rp"),
                        webhook_outbox::url.eq("https://rp.example.com/hook"),
                        webhook_outbox::payload.eq("x.y.z"),
                        webhook_outbox::state.eq(&row_state),
                        webhook_outbox::next_attempt_at.eq(&created_at),
                        webhook_outbox::created_at.eq(&created_at),
                        webhook_outbox::delivered_at.eq(&delivered_at),
                    ))
                    .execute(conn)
            })?)
        };
        insert.await.expect("insert set row");
    }

    #[tokio::test]
    async fn pruning_drops_only_old_delivered_and_aborted_rows() {
        let db = crate::db::test_pool().await;
        let ago = |days| crate::db::rfc3339(Utc::now() - chrono::Duration::days(days));
        let (old, new) = (ago(RETENTION_DAYS + 1), ago(RETENTION_DAYS - 1));
        for at in [&old, &new] {
            set_row(&db, state::CONFIRMED, &old, Some(at)).await;
            set_row(&db, state::ABORTED, at, None).await;
            set_row(&db, state::DEAD, at, None).await;
            set_row(&db, state::CONFIRMED, at, None).await;
            set_row(&db, state::PENDING, at, None).await;
        }

        assert_eq!(prune_finished(&db).await.unwrap(), 2);
        let load = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |conn| {
                webhook_outbox::table
                    .select((
                        webhook_outbox::state,
                        webhook_outbox::created_at,
                        webhook_outbox::delivered_at,
                    ))
                    .load::<(String, String, Option<String>)>(conn)
            })?)
        };
        let left = load.await.unwrap();
        assert_eq!(left.len(), 8);
        assert!(!left.contains(&(state::CONFIRMED.into(), old.clone(), Some(old.clone()))));
        assert!(!left.contains(&(state::ABORTED.into(), old.clone(), None)));
        assert!(left.contains(&(state::CONFIRMED.into(), old.clone(), Some(new.clone()))));
        assert!(left.contains(&(state::ABORTED.into(), new.clone(), None)));
        assert!(left.contains(&(state::DEAD.into(), old.clone(), None)));
        assert_eq!(prune_finished(&db).await.unwrap(), 0);
    }

    async fn state_of(db: &DbPool, row_id: &str) -> String {
        find_by_id(db, row_id).await.unwrap().unwrap().state
    }

    #[tokio::test]
    async fn the_set_paths_leave_hook_rows_alone() {
        let db = crate::db::test_pool().await;
        let event_id = Uuid::new_v4();
        let pending =
            insert_test_hook_row(&db, state::PENDING, &event_id.to_string(), HOOK_URL).await;
        let dead = insert_test_hook_row(&db, state::DEAD, &event_id.to_string(), HOOK_URL).await;

        // A hook payload is not a JWS, so a SET-only check would refuse it.
        check_queued_kids(&db, &SigningKey::ephemeral())
            .await
            .unwrap();
        assert_eq!(confirm_event(&db, event_id).await.unwrap(), 0);
        assert_eq!(abort_event(&db, event_id).await.unwrap(), 0);
        assert_eq!(state_of(&db, &pending).await, state::PENDING);

        let row = find_by_id(&db, &dead).await.unwrap().unwrap();
        assert_eq!(row.client_id, None);
        assert_eq!(row.kind, "hook");
        assert_eq!(dead_letter_count(&db).await.unwrap(), 1);
        assert_eq!(list_dead(&db).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_set_row_is_kind_set_with_its_client() {
        let db = crate::db::test_pool().await;
        let target = WebhookTarget {
            client_id: "rp".into(),
            url: "https://rp.example.com/hook".into(),
        };
        let issuers = SetIssuers {
            set: "https://forseti.example.com",
            subject: "https://forseti.example.com/hydra",
        };
        let ids = enqueue_pending(
            &db,
            &SigningKey::ephemeral(),
            issuers,
            Uuid::new_v4(),
            "u-1",
            Utc::now(),
            &[target],
        )
        .await
        .unwrap();
        let row = find_by_id(&db, &ids[0]).await.unwrap().unwrap();
        assert_eq!(row.kind, kind::SET);
        assert_eq!(row.client_id.as_deref(), Some("rp"));
        assert_eq!((row.method, row.hook_ref), (None, None));
    }
    use crate::config::WebhookSigningAlg;

    #[tokio::test]
    async fn a_switched_key_must_keep_the_queued_kid_published() {
        let db = crate::db::test_pool().await;
        let old = SigningKey::ephemeral();
        let issuers = SetIssuers {
            set: "https://forseti.example.com",
            subject: "https://forseti.example.com/hydra",
        };
        let target = WebhookTarget {
            client_id: "rp".into(),
            url: "https://rp.example.com/hook".into(),
        };
        enqueue_pending(
            &db,
            &old,
            issuers,
            Uuid::new_v4(),
            "u-1",
            Utc::now(),
            &[target],
        )
        .await
        .unwrap();
        check_queued_kids(&db, &old).await.unwrap();

        let path =
            std::env::temp_dir().join(format!("forseti-outbox-switch-{}.pem", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut new = SigningKey::load_or_generate(&path, WebhookSigningAlg::Es384).unwrap();
        let err = check_queued_kids(&db, &new).await.unwrap_err();
        assert!(err.to_string().contains(&old.kid), "{err}");
        new.verification_jwks = vec![old.jwk.clone()].into();
        check_queued_kids(&db, &new).await.unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
