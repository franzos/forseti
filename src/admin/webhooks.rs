//! `/admin/webhooks`: surfaces dead-lettered outbox rows so an operator
//! can either retry delivery (rare; usually the receiver fixed something)
//! or discard if delivery is genuinely no longer possible.
//!
//! Healthy rows never appear here; the worker drains them silently. A
//! count of `state=DEAD` rows surfaces on `/admin/status` so operators
//! notice even if they don't open this page directly.
//!
//! Master/detail. Discard lives only on the detail page because it's
//! irreversible: one extra click away from a fat-finger.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};

use crate::admin::{AdminSection, ConfirmForm, render_scoped_error, with_org};
use crate::audit::{self, AuditCtx, action, target_kind};
use crate::backend::OAuthBackend;
use crate::backend::oauth::OAuthClient;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireAdminScoped};
use crate::format::humanise_timestamp;
use crate::oauth_client_metadata;
use crate::orgs::AdminScope;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;
use crate::webhook::{self, OutboxRow};

/// Whether `client_id` lives in `scope`. Orphans (no metadata row) default to
/// the Default org per the `oauth_client_metadata` convention, so an org-scoped
/// admin never sees an orphan from another org. Forseti scope is a no-op. A
/// row without a client (operator hook) is Forseti-scope only.
async fn webhook_row_in_scope(
    state: &AppState,
    scope: &AdminScope,
    client_id: Option<&str>,
) -> bool {
    let AdminScope::Org { id: scope_org, .. } = scope else {
        return true;
    };
    let Some(client_id) = client_id else {
        return false;
    };
    let row = match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(row) => row,
        Err(e) => {
            tracing::error!(error = ?e, client_id, "admin/webhooks: scope check failed to fetch client metadata");
            return false;
        }
    };
    let client_org = row
        .map(|r| r.org_id)
        .unwrap_or_else(|| crate::orgs::DEFAULT_ORG_ID.to_string());
    &client_org == scope_org
}

/// One row in the dead-letter summary table.
pub(crate) struct DeadRow {
    pub id: String,
    /// Short prefix of the event UUID; the full id sits in the `title` attr.
    pub event_id_short: String,
    pub event_id: String,
    /// `None` for an operator hook row.
    pub client_id: Option<String>,
    /// Resolved via `HydraBackend::get_client`; falls back to `client_id` if the
    /// client was deleted before the admin opened this page, and is the URL for a hook row.
    pub client_name: String,
    pub client_exists: bool,
    pub attempts: i32,
    pub created_at_pretty: String,
}

/// Full record for the detail page.
pub(crate) struct DeadDetail {
    pub id: String,
    pub event_id: String,
    pub client_id: Option<String>,
    pub client_name: String,
    pub client_exists: bool,
    pub url: String,
    pub attempts: i32,
    pub last_error: String,
    pub created_at: String,
    pub created_at_pretty: String,
    pub next_attempt_at: String,
    pub state: String,
    /// Pretty-printed JSON, falling back to the raw payload if it didn't parse.
    pub payload_pretty: String,
}

#[derive(askama::Template)]
#[template(path = "admin/webhooks.html")]
struct WebhooksTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    rows: Vec<DeadRow>,
}

#[derive(askama::Template)]
#[template(path = "admin/webhook_show.html")]
struct WebhookShowTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    row: DeadDetail,
}

/// DEAD rows visible in `scope`. Filtering in Rust after one SELECT is fine for
/// a small dead-letter list; a SQL join would need a FK view across tables that
/// don't reference each other.
async fn dead_rows_in_scope(
    state: &AppState,
    scope: &AdminScope,
) -> anyhow::Result<Vec<OutboxRow>> {
    let rows = webhook::list_dead(&state.db).await?;
    if scope.org_id().is_none() {
        return Ok(rows);
    }
    let mut keep = Vec::with_capacity(rows.len());
    for r in rows {
        if webhook_row_in_scope(state, scope, r.client_id.as_deref()).await {
            keep.push(r);
        }
    }
    Ok(keep)
}

pub async fn show(
    State(state): State<AppState>,
    admin: RequireAdminScoped,
    csrf: Csrf,
) -> Response {
    let RequireAdminScoped { ctx, scope } = admin;

    let outbox_rows = match dead_rows_in_scope(&state, &scope).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = ?e, "admin: list_dead failed");
            return render_scoped_error(
                &state,
                &scope,
                "Webhooks unavailable",
                "We couldn't list dead-lettered webhook rows. Please try again in a moment.",
            );
        }
    };

    let client_names = resolve_client_names(
        &state,
        outbox_rows
            .iter()
            .filter_map(|r| r.client_id.as_deref())
            .collect::<HashSet<_>>(),
    )
    .await;

    let rows: Vec<DeadRow> = outbox_rows
        .into_iter()
        .map(|r| {
            let (client_name, client_exists) = client_label(&client_names, &r);
            DeadRow {
                event_id_short: short_id(&r.event_id),
                created_at_pretty: humanise_timestamp(&ctx.locale, &r.created_at),
                id: r.id,
                event_id: r.event_id,
                client_id: r.client_id,
                client_name,
                client_exists,
                attempts: r.attempts,
            }
        })
        .collect();

    tracing::info!(
        action = "admin.webhooks.list",
        actor = %ctx.email,
        count = rows.len(),
        "admin action"
    );

    let chrome = ctx.chrome(&csrf);
    render(&WebhooksTemplate {
        chrome,
        admin_active: AdminSection::Webhooks,
        rows,
    })
}

pub async fn show_one(
    State(state): State<AppState>,
    Path(row_id): Path<String>,
    admin: RequireAdminScoped,
    csrf: Csrf,
) -> Response {
    let RequireAdminScoped { ctx, scope } = admin;

    let outbox = match webhook::find_by_id(&state.db, &row_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return render_scoped_error(
                &state,
                &scope,
                "Not found",
                "That webhook row no longer exists. It may have been requeued or discarded.",
            );
        }
        Err(e) => {
            tracing::error!(error = ?e, row_id, "admin: find_by_id failed");
            return render_scoped_error(
                &state,
                &scope,
                "Webhooks unavailable",
                "We couldn't load that webhook row. Please try again in a moment.",
            );
        }
    };

    if !webhook_row_in_scope(&state, &scope, outbox.client_id.as_deref()).await {
        // 404-shape so an org-scoped admin can't probe for sibling-org
        // row IDs by URL-guessing.
        return render_scoped_error(
            &state,
            &scope,
            "Not found",
            "That webhook row no longer exists. It may have been requeued or discarded.",
        );
    }

    let client_names = resolve_client_names(
        &state,
        outbox
            .client_id
            .as_deref()
            .into_iter()
            .collect::<HashSet<_>>(),
    )
    .await;
    let (client_name, client_exists) = client_label(&client_names, &outbox);

    let payload_pretty = match serde_json::from_str::<serde_json::Value>(&outbox.payload) {
        Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| outbox.payload.clone()),
        Err(_) => outbox.payload.clone(),
    };

    let row = DeadDetail {
        created_at_pretty: humanise_timestamp(&ctx.locale, &outbox.created_at),
        id: outbox.id,
        event_id: outbox.event_id,
        client_id: outbox.client_id,
        client_name,
        client_exists,
        url: outbox.url,
        attempts: outbox.attempts,
        last_error: outbox.last_error.unwrap_or_default(),
        created_at: outbox.created_at,
        next_attempt_at: outbox.next_attempt_at,
        state: outbox.state,
        payload_pretty,
    };

    let chrome = ctx.chrome(&csrf);
    render(&WebhookShowTemplate {
        chrome,
        admin_active: AdminSection::Webhooks,
        row,
    })
}

pub async fn requeue(
    State(state): State<AppState>,
    Path(row_id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdminScoped,
    _: CsrfForm<ConfirmForm>,
) -> Response {
    let RequireAdminScoped { ctx, scope } = admin;
    if let Err(resp) = enforce_row_scope(&state, &scope, &row_id).await {
        return resp;
    }
    let redirect = with_org("/admin/webhooks", &scope);
    match webhook::requeue_dead(&state.db, &row_id).await {
        Ok(true) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_WEBHOOK_REQUEUED, &actx)
                    .target(target_kind::WEBHOOK_OUTBOX, row_id.clone())
                    .org(scope.org_id().map(str::to_string)),
            )
            .await;
        }
        Ok(false) => {
            tracing::warn!(actor = %ctx.email, row_id, "admin.webhooks.requeue: row not found / not DEAD");
        }
        Err(e) => {
            tracing::error!(error = ?e, row_id, "admin: requeue failed");
            return render_scoped_error(
                &state,
                &scope,
                "Requeue failed",
                "We couldn't requeue that row. Please try again.",
            );
        }
    }
    Redirect::to(&redirect).into_response()
}

pub async fn discard(
    State(state): State<AppState>,
    Path(row_id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdminScoped,
    _: CsrfForm<ConfirmForm>,
) -> Response {
    let RequireAdminScoped { ctx, scope } = admin;
    if let Err(resp) = enforce_row_scope(&state, &scope, &row_id).await {
        return resp;
    }
    let redirect = with_org("/admin/webhooks", &scope);
    match webhook::discard_dead(&state.db, &row_id).await {
        Ok(true) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_WEBHOOK_DISCARDED, &actx)
                    .target(target_kind::WEBHOOK_OUTBOX, row_id.clone())
                    .org(scope.org_id().map(str::to_string)),
            )
            .await;
        }
        Ok(false) => {
            tracing::warn!(actor = %ctx.email, row_id, "admin.webhooks.discard: row not found / not DEAD");
        }
        Err(e) => {
            tracing::error!(error = ?e, row_id, "admin: discard failed");
            return render_scoped_error(
                &state,
                &scope,
                "Discard failed",
                "We couldn't discard that row. Please try again.",
            );
        }
    }
    Redirect::to(&redirect).into_response()
}

/// Verify the row's client belongs to the active scope. Rendered as 404-shape
/// not 403 so an org-scoped caller can't enumerate sibling-org row IDs by
/// telling "wrong scope" apart from "doesn't exist".
async fn enforce_row_scope(
    state: &AppState,
    scope: &AdminScope,
    row_id: &str,
) -> Result<(), Response> {
    if scope.org_id().is_none() {
        return Ok(());
    }
    let outbox = match webhook::find_by_id(&state.db, row_id).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return Err(render_scoped_error(
                state,
                scope,
                "Not found",
                "That webhook row no longer exists. It may have been requeued or discarded.",
            ));
        }
        Err(e) => {
            tracing::error!(error = ?e, row_id, "admin: find_by_id failed during scope check");
            return Err(render_scoped_error(
                state,
                scope,
                "Webhooks unavailable",
                "We couldn't verify access to that webhook row. Please try again in a moment.",
            ));
        }
    };
    if webhook_row_in_scope(state, scope, outbox.client_id.as_deref()).await {
        Ok(())
    } else {
        Err(render_scoped_error(
            state,
            scope,
            "Not found",
            "That webhook row no longer exists. It may have been requeued or discarded.",
        ))
    }
}

/// Resolve client names. `Some(name)` when Hydra returned a client (name may be
/// empty), `None` when the client no longer exists.
///
/// Fans out up to `MAX_CONCURRENT` lookups via `JoinSet` so the page renders in
/// roughly one Hydra round-trip; bounded so a large table can't stampede Hydra.
async fn resolve_client_names(
    state: &AppState,
    client_ids: HashSet<&str>,
) -> HashMap<String, Option<String>> {
    const MAX_CONCURRENT: usize = 8;
    let mut out = HashMap::with_capacity(client_ids.len());
    let mut pending: Vec<String> = client_ids.into_iter().map(|s| s.to_string()).collect();
    let mut set: tokio::task::JoinSet<(String, anyhow::Result<OAuthClient>)> =
        tokio::task::JoinSet::new();

    let initial = MAX_CONCURRENT.min(pending.len());
    for _ in 0..initial {
        if let Some(cid) = pending.pop() {
            let oauth = state.oauth.clone();
            set.spawn(async move {
                let res = oauth.get_client(&cid).await;
                (cid, res)
            });
        }
    }
    while let Some(joined) = set.join_next().await {
        let (cid, res) = match joined {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = ?e, "admin: hydra client lookup task panicked");
                continue;
            }
        };
        match res {
            Ok(c) => {
                out.insert(cid, Some(c.client_name.unwrap_or_default()));
            }
            Err(_) => {
                out.insert(cid, None);
            }
        }
        if let Some(next) = pending.pop() {
            let oauth = state.oauth.clone();
            set.spawn(async move {
                let res = oauth.get_client(&next).await;
                (next, res)
            });
        }
    }
    out
}

/// Pull the resolved `(label, exists)` out of [`resolve_client_names`]. When
/// the client is gone we still show the raw UUID, as plain text not a link. A
/// hook row is labelled with its URL.
fn client_label(names: &HashMap<String, Option<String>>, row: &OutboxRow) -> (String, bool) {
    let Some(client_id) = row.client_id.as_deref() else {
        return (row.url.clone(), false);
    };
    match names.get(client_id) {
        Some(Some(name)) if !name.is_empty() => (name.clone(), true),
        Some(Some(_)) => (client_id.to_string(), true), // exists but unnamed
        Some(None) | None => (client_id.to_string(), false), // deleted / unresolvable
    }
}

/// First eight chars of a UUID; the full id remains in the `title` attr.
fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webhook::insert_test_hook_row;

    async fn state() -> AppState {
        let cfg = crate::config::AppConfig::test_fixture();
        let secret = [0x42; 32];
        let db = crate::db::test_pool().await;
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
        AppState::for_test(cfg, db, identity, &secret)
    }

    async fn insert_dead_set_row(db: &crate::db::DbPool) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let sql = format!(
            "INSERT INTO webhook_outbox (id, event_id, client_id, url, payload, state, attempts, \
             next_attempt_at, created_at) VALUES ('{id}', 'e', 'orphan-client', \
             'https://rp.example.com/hook', 'x.y.z', 'DEAD', 12, '{now}', '{now}')",
            now = crate::db::now_rfc3339()
        );
        let insert = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                diesel::RunQueryDsl::execute(diesel::sql_query(sql), c)
            })?)
        };
        insert.await.unwrap();
        id
    }

    #[tokio::test]
    async fn a_hook_row_is_for_unscoped_admins_only() {
        let state = state().await;
        let set = insert_dead_set_row(&state.db).await;
        let hook = insert_test_hook_row(
            &state.db,
            "DEAD",
            "trigger-1",
            "https://hooks.example.com/after-login",
        )
        .await;
        // An orphan client belongs to the Default org.
        let scoped = AdminScope::Org {
            id: crate::orgs::DEFAULT_ORG_ID.into(),
            slug: "default".into(),
        };

        let ids = |rows: Vec<OutboxRow>| rows.into_iter().map(|r| r.id).collect::<Vec<_>>();
        let unscoped = ids(dead_rows_in_scope(&state, &AdminScope::Forseti)
            .await
            .unwrap());
        assert_eq!(unscoped.len(), 2);
        assert!(unscoped.contains(&hook));
        assert_eq!(
            ids(dead_rows_in_scope(&state, &scoped).await.unwrap()),
            std::slice::from_ref(&set)
        );

        assert!(!webhook_row_in_scope(&state, &scoped, None).await);
        assert!(webhook_row_in_scope(&state, &AdminScope::Forseti, None).await);
        assert!(enforce_row_scope(&state, &scoped, &hook).await.is_err());
        assert!(enforce_row_scope(&state, &scoped, &set).await.is_ok());
        assert!(
            enforce_row_scope(&state, &AdminScope::Forseti, &hook)
                .await
                .is_ok()
        );
    }

    #[test]
    fn a_hook_row_is_labelled_with_its_url() {
        let row = OutboxRow {
            id: "r".into(),
            event_id: "e".into(),
            client_id: None,
            url: "https://hooks.example.com/after-login".into(),
            payload: "{}".into(),
            state: "DEAD".into(),
            attempts: 1,
            next_attempt_at: String::new(),
            last_error: None,
            created_at: String::new(),
            delivered_at: None,
            kind: "hook".into(),
            method: Some("POST".into()),
            hook_ref: None,
        };
        assert_eq!(
            client_label(&HashMap::new(), &row),
            ("https://hooks.example.com/after-login".to_string(), false)
        );
    }
}
