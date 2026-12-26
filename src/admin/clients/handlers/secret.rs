//! `GET /admin/clients/{id}/rotate-secret` (confirm) and `POST` (rotate).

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
use crate::flash::{self, SecretReveal};
use crate::render::render;
use crate::state::AppState;

use crate::admin::clients::scope::{
    DEVICE_CODE_GRANT, RequireClientInScope, client_org, drop_operator_mark,
};

pub async fn rotate_confirm(client_in_scope: RequireClientInScope, csrf: Csrf) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Clients,
        title: format!("Rotate client secret for {id}?"),
        body: "The current secret will stop working immediately. Any deployments using it will need the new secret.".to_string(),
        action_url: with_org(
            &format!("/admin/clients/{}/rotate-secret", crate::web::urlencode(&id)),
            &scope,
        ),
        cancel_url: with_org(
            &format!("/admin/clients/{}", crate::web::urlencode(&id)),
            &scope,
        ),
        submit_label: "Rotate secret".to_string(),
    })
}

pub async fn rotate(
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
    let client = match state.oauth.get_client(&id).await {
        Ok(client) => client,
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: get_client for rotate failed");
            return render_scoped_error(
                &state,
                &scope,
                "Rotate failed",
                "Could not load the client. Please try again in a moment.",
            );
        }
    };
    // The device grant has no redirect URI: its tokens go to whoever holds the secret.
    let device_client = client
        .grant_types
        .is_some_and(|grants| grants.iter().any(|g| g == DEVICE_CODE_GRANT));
    if device_client && let Err(r) = drop_operator_mark(&state, &scope, &ctx, &actx, &id).await {
        return r;
    }
    match state.oauth.rotate_client_secret(&id).await {
        Ok(updated) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_CLIENT_SECRET_ROTATED, &actx)
                    .target(target_kind::OAUTH_CLIENT, id.clone())
                    .org(client_org(&state, &id).await)
                    .critical(),
            )
            .await;
            let reveal = SecretReveal::ClientSecretRotated {
                secret: updated.client_secret.clone().unwrap_or_default(),
            };
            let token = match flash::store_secret_reveal(
                &state.db,
                state.cfg.flash.reveal_ttl_seconds,
                reveal,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::error!(error = ?e, id, "admin: secret rotation reveal store failed");
                    return render_scoped_error(
                        &state,
                        &scope,
                        "Secret rotated — reveal failed",
                        "The secret was rotated, but we couldn't stage it for one-shot \
                         display. Rotate again to retrieve a fresh value.",
                    );
                }
            };
            Redirect::to(&with_org(
                &format!(
                    "/admin/clients/{}?reveal={}",
                    crate::web::urlencode(&id),
                    crate::web::urlencode(&token),
                ),
                &scope,
            ))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: rotate_client_secret failed");
            render_scoped_error(
                &state,
                &scope,
                "Rotate failed",
                &format!("Could not rotate client secret: {e}"),
            )
        }
    }
}
