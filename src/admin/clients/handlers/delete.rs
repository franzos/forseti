//! `GET /admin/clients/{id}/delete` (confirm) and `POST` (delete).

use axum::{
    extract::State,
    response::{IntoResponse, Redirect, Response},
};

use crate::admin::with_org;
use crate::admin::{AdminSection, ConfirmForm, ConfirmTemplate, render_scoped_error};
use crate::audit::{self, AuditCtx, action, target_kind};
use crate::backend::OAuthBackend;
use crate::csrf::CsrfForm;
use crate::extractors::Csrf;
use crate::render::render;
use crate::state::AppState;

use crate::admin::clients::scope::{RequireClientInScope, client_org};

pub async fn delete_confirm(client_in_scope: RequireClientInScope, csrf: Csrf) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Clients,
        title: format!("Delete client {id}?"),
        body: "This permanently removes the OAuth2 client with its consents and refresh tokens. Services that validate access tokens themselves accept the ones already issued until they expire.".to_string(),
        action_url: with_org(
            &format!("/admin/clients/{}/delete", crate::web::urlencode(&id)),
            &scope,
        ),
        cancel_url: with_org(
            &format!("/admin/clients/{}", crate::web::urlencode(&id)),
            &scope,
        ),
        submit_label: "Delete client".to_string(),
    })
}

pub async fn delete(
    State(state): State<AppState>,
    client_in_scope: RequireClientInScope,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    if let Some(r) = form.bounce_unless_confirmed(&with_org(
        &format!("/admin/clients/{}", crate::web::urlencode(&id)),
        &scope,
    )) {
        return r;
    }
    // A CIMD request between the two deletes would leave a client without a row.
    let _guard = crate::oauth::cimd::lock_client(&id).await;
    let org = client_org(&state, &id).await;
    match state.oauth.delete_client(&id).await {
        Ok(()) => {
            // Best-effort: an orphaned blob is only wasted storage, not a
            // reason to fail a delete Hydra already accepted.
            if let Err(e) = crate::client_logo::delete(&state.db, &id).await {
                tracing::warn!(error = ?e, id, "admin: client logo cleanup after delete failed");
            }
            state.logo_cache.remove(&crate::logo_cache::client_key(&id));
            if let Err(e) = crate::oauth_client_metadata::delete(&state.db, &id).await {
                tracing::warn!(error = ?e, id, "admin: client metadata cleanup after delete failed");
            }
            if let Err(e) = crate::oauth::app_authorizations::forget_client(&state.db, &id).await {
                tracing::warn!(error = ?e, id, "admin: app authorization cleanup after delete failed");
            }
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_CLIENT_DELETED, &actx)
                    .target(target_kind::OAUTH_CLIENT, id.clone())
                    .org(org)
                    .critical(),
            )
            .await;
            Redirect::to(&with_org("/admin/clients", &scope)).into_response()
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: delete_client failed");
            render_scoped_error(
                &state,
                &scope,
                "Delete failed",
                &format!("Could not delete client: {e}"),
            )
        }
    }
}
