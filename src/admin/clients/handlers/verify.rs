//! Client verification toggle: `verify`, `unverify_confirm`, `unverify`.

use axum::{extract::State, response::Response};

use crate::admin::with_org;
use crate::admin::{AdminSection, ConfirmForm, ConfirmTemplate, render_scoped_error};
use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::csrf::CsrfForm;
use crate::extractors::Csrf;
use crate::oauth_client_metadata;
use crate::orgs::AdminScope;
use crate::render::render;
use crate::state::AppState;

use crate::admin::clients::scope::{RequireClientInScope, client_org, is_named_org};

/// `POST /admin/clients/{id}/verify` — admin vouches for the client. Writes
/// the `oauth_client_metadata` row (lazy-creating for legacy clients). No
/// interstitial: verification is a non-destructive upgrade.
pub async fn verify(
    State(state): State<AppState>,
    client_in_scope: RequireClientInScope,
    actx: AuditCtx,
    _: CsrfForm<ConfirmForm>,
) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    set_verification(
        &state,
        &id,
        &ctx.identity_id,
        &ctx.email,
        &actx,
        true,
        &scope,
    )
    .await
}

/// `GET /admin/clients/{id}/unverify` — interstitial confirm for the
/// destructive side. Mirrors `delete_confirm` / `rotate_confirm`.
pub async fn unverify_confirm(client_in_scope: RequireClientInScope, csrf: Csrf) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Clients,
        title: format!("Revoke verification for {id}?"),
        body: "End-users will see a caution banner on the consent screen for this client until it is verified again.".to_string(),
        action_url: with_org(
            &format!("/admin/clients/{}/unverify", crate::web::urlencode(&id)),
            &scope,
        ),
        cancel_url: with_org(
            &format!("/admin/clients/{}", crate::web::urlencode(&id)),
            &scope,
        ),
        submit_label: "Revoke verification".to_string(),
    })
}

/// `POST /admin/clients/{id}/unverify` — admin revokes a prior vouch. This
/// is the destructive side; emits a CRITICAL audit row so revocation
/// surfaces alongside delete / rotate-secret in `/admin/audit?severity=critical`.
pub async fn unverify(
    State(state): State<AppState>,
    client_in_scope: RequireClientInScope,
    actx: AuditCtx,
    _: CsrfForm<ConfirmForm>,
) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;
    set_verification(
        &state,
        &id,
        &ctx.identity_id,
        &ctx.email,
        &actx,
        false,
        &scope,
    )
    .await
}

/// Shared body for [`verify`] / [`unverify`]. Touches the Forseti-owned
/// `oauth_client_metadata` table only — the Hydra client is read solely
/// for the `client_name` audit field. Emits the appropriate audit row
/// and redirects to the show page with a flash banner.
async fn set_verification(
    state: &AppState,
    id: &str,
    admin_id: &str,
    admin_email: &str,
    actx: &AuditCtx,
    verify_now: bool,
    scope: &AdminScope,
) -> Response {
    // The consent badge credits the review to "your administrator", so only an operator may set it on a CIMD row.
    if matches!(scope, AdminScope::Org { .. }) {
        match oauth_client_metadata::get(&state.db, id).await {
            Ok(Some(row)) if row.source == oauth_client_metadata::source::CIMD => {
                return render_scoped_error(
                    state,
                    scope,
                    "Verification unchanged",
                    "Only a Forseti operator can verify or unverify a CIMD client. Open it from /admin/clients without an organization.",
                );
            }
            Ok(row)
                if verify_now
                    && is_named_org(scope)
                    && row
                        .as_ref()
                        .is_none_or(|r| r.source != oauth_client_metadata::source::ORG) =>
            {
                return render_scoped_error(
                    state,
                    scope,
                    "Verification unchanged",
                    "Only a Forseti operator can verify this client. An organization can verify only the clients it created.",
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::error!(error = ?e, id, "admin: verify source lookup failed");
                return render_scoped_error(
                    state,
                    scope,
                    "Verification update failed",
                    &format!("Could not update client verification: {e}"),
                );
            }
        }
    }

    // Its new row would read as operator-created, which the CIMD shim refuses for good.
    if verify_now
        && crate::oauth::cimd::client_id_is_cimd(Some(id), true)
        && let Ok(None) = oauth_client_metadata::get(&state.db, id).await
    {
        return render_scoped_error(
            state,
            scope,
            "Verification unchanged",
            "This client's id is a URL, but no metadata document was ever recorded for it. Delete the client; it registers again when it is next used.",
        );
    }

    // Best-effort client_name lookup for the audit row. Don't fail the
    // verification if Hydra is temporarily unreachable — the trust
    // state lives Forseti-side now, and the audit row's `target_id`
    // still resolves later via the same `get_client` call.
    let client_name = match state.oauth.get_client(id).await {
        Ok(c) => c.client_name.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(error = ?e, id, "admin: get_client for verify audit failed; proceeding with empty client_name");
            String::new()
        }
    };

    // A rowless client verified from an org scope must not come out looking
    // operator-written; same mapping the create path uses.
    let lazy_source = match scope {
        AdminScope::Org { .. } => oauth_client_metadata::source::ORG,
        AdminScope::Forseti => oauth_client_metadata::source::ADMIN,
    };
    let prior = if verify_now {
        match oauth_client_metadata::mark_verified(&state.db, id, admin_email, lazy_source).await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = ?e, id, "admin: mark_verified failed");
                return render_scoped_error(
                    state,
                    scope,
                    "Verification update failed",
                    &format!("Could not update client verification: {e}"),
                );
            }
        }
    } else {
        match oauth_client_metadata::mark_unverified(&state.db, id, admin_email, lazy_source).await
        {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = ?e, id, "admin: mark_unverified failed");
                return render_scoped_error(
                    state,
                    scope,
                    "Verification update failed",
                    &format!("Could not update client verification: {e}"),
                );
            }
        }
    };

    let event = if verify_now {
        AuditEvent::new(action::ADMIN_CLIENT_VERIFIED)
            .actor_admin(admin_id, admin_email)
            .target(target_kind::OAUTH_CLIENT, id.to_string())
            .with_ctx(actx)
            .metadata(audit_metadata!(
                "client_name" => client_name,
                "previous_state" => prior,
            ))
    } else {
        AuditEvent::new(action::ADMIN_CLIENT_UNVERIFIED)
            .actor_admin(admin_id, admin_email)
            .target(target_kind::OAUTH_CLIENT, id.to_string())
            .with_ctx(actx)
            .metadata(audit_metadata!(
                "client_name" => client_name,
                "previous_state" => prior,
            ))
            .critical()
    };
    let _ = audit::log(&state.db, event.org(client_org(state, id).await)).await;

    let target = with_org(
        &format!("/admin/clients/{}", crate::web::urlencode(id)),
        scope,
    );
    let msg = if verify_now {
        "Client verified."
    } else {
        "Client verification revoked."
    };
    state.flash_redirect(&target, msg)
}
