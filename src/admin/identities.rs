//! `/admin/identities/*`: Kratos identity browser.
//!
//! Tier-1 only. A Kratos identity is global - one identity spans every org -
//! so an org-scoped view of it would hand an org owner control over the
//! member's whole account. Org owners get their member view from
//! `/settings/organization/members` instead.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::admin::{AdminSection, ConfirmForm, ConfirmTemplate, render_admin_error};
use crate::audit::{self, AuditCtx, action, target_kind};
use crate::backend::IdentityBackend;
use crate::backend::identity::Identity;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireAdmin};
use crate::flash::{self, SecretReveal, attach_set_cookie as attach_cookie_if_some};
use crate::format::{humanise_timestamp, looks_like_uuid};
use crate::identity::delete::{
    DeleteActor, DeleteError, DeleteReason, DeleteRequest, delete_identity_detached,
};
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

pub(crate) struct IdentityRow {
    pub id: String,
    pub email: String,
    pub state: String,
    /// Raw ISO timestamp kept for `title=` hover.
    pub created_at: String,
    pub created_at_pretty: String,
}

fn project_row(locale: &crate::locale::LanguageIdentifier, id: &Identity) -> IdentityRow {
    let email = id
        .traits
        .as_ref()
        .and_then(|t| t.get("email"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    // Kratos treats a missing `state` as `active`; mirror that so identities
    // created via APIs that omit the field don't render an empty red badge.
    let state = id
        .state
        .as_ref()
        .and_then(|s| {
            serde_json::to_value(s)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "active".to_string());
    let created_at = id.created_at.clone().unwrap_or_default();
    IdentityRow {
        id: id.id.clone(),
        email,
        state,
        created_at_pretty: humanise_timestamp(locale, &created_at),
        created_at,
    }
}

pub(crate) struct CredentialView {
    pub method: String,
    pub identifiers: String,
}

pub(crate) struct AddressView {
    pub value: String,
    pub verified: bool,
}

pub(crate) use crate::session_view::SessionView as SessionRow;

#[derive(askama::Template)]
#[template(path = "admin/identities_list.html")]
struct IdentitiesListTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    rows: Vec<IdentityRow>,
    /// Current search input, echoed back into the textbox.
    filter_q: String,
    /// Opaque next-page token; empty when there's no next page.
    next_page_token: String,
    /// Kratos paginates with opaque tokens (no backward seek), so the only
    /// reliable back-step is "go to page 1".
    has_prev: bool,
}

#[derive(askama::Template)]
#[template(path = "admin/identity_show.html")]
struct IdentityShowTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    row: IdentityRow,
    traits_json: String,
    credentials: Vec<CredentialView>,
    addresses: Vec<AddressView>,
    sessions: Vec<SessionRow>,
    /// Native build only, and only while the identity has TOTP or a security key.
    can_reset_second_factors: bool,
    /// One-time recovery code shown after a successful `POST /recovery`.
    recovery_code: Option<String>,
    recovery_link: Option<String>,
    flash: String,
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Matched against identity ID (UUID-shaped) else passed to Kratos as
    /// `credentials_identifier` (email).
    #[serde(default)]
    q: Option<String>,
    /// Legacy `?email=` alias; kept so old links don't 404.
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    page_token: Option<String>,
}

/// Page size, also the "is there more?" heuristic: a full page implies a next.
const IDENTITIES_PAGE_SIZE: i64 = 25;

pub(crate) struct IdentitySearch {
    pub rows: Vec<IdentityRow>,
    pub next_page_token: String,
    pub has_prev: bool,
}

/// Identity search + pagination shared by the list page and the picker.
/// `filter_q` must already be trimmed. The Err variant carries a
/// ready-to-send admin-error Response (DB / Kratos failures).
pub(crate) async fn search_identities(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    filter_q: &str,
    page_token: Option<&str>,
) -> Result<IdentitySearch, axum::response::Response> {
    // UUID-shaped query: single-identity admin GET, because Kratos's
    // `credentials_identifier` filter is name/email-only and won't match IDs.
    let identities = if looks_like_uuid(filter_q) {
        match state.identity.admin_get_identity_full(filter_q).await {
            Ok(id) => vec![id],
            // A 404 here is just an empty result, not a render error.
            Err(e) => {
                tracing::info!(error = ?e, "admin: identity ID lookup miss");
                Vec::new()
            }
        }
    } else {
        let email_filter = if filter_q.is_empty() {
            None
        } else {
            Some(filter_q)
        };
        match state
            .identity
            .list_identities(IDENTITIES_PAGE_SIZE, page_token, email_filter)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(error = ?e, "admin: list_identities failed");
                return Err(render_admin_error(
                    state,
                    "Identities unavailable",
                    "We couldn't list identities. Please try again in a moment.",
                ));
            }
        }
    };

    let rows: Vec<IdentityRow> = identities
        .iter()
        .map(|id| project_row(locale, id))
        .collect();
    // Next-page heuristic: a full page implies more. `list_identities` doesn't
    // return the Link header, so the last row's ID doubles as the opaque
    // token Kratos expects back.
    let next_page_token = if looks_like_uuid(filter_q) {
        String::new()
    } else if rows.len() == IDENTITIES_PAGE_SIZE as usize {
        rows.last().map(|r| r.id.clone()).unwrap_or_default()
    } else {
        String::new()
    };
    let has_prev = page_token.is_some();

    Ok(IdentitySearch {
        rows,
        next_page_token,
        has_prev,
    })
}

pub async fn list(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let RequireAdmin { ctx } = admin;

    let filter_q = query
        .q
        .or(query.email)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let page_token = query.page_token.as_deref().filter(|s| !s.is_empty());

    let search = match search_identities(&state, &ctx.locale, &filter_q, page_token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let IdentitySearch {
        rows,
        next_page_token,
        has_prev,
    } = search;

    tracing::info!(
        action = "admin.identities.list",
        actor = %ctx.email,
        count = rows.len(),
        "admin action"
    );

    let chrome = ctx.chrome(&csrf);
    render(&IdentitiesListTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        rows,
        filter_q,
        next_page_token,
        has_prev,
    })
}

#[derive(Debug, Deserialize)]
pub struct PickQuery {
    #[serde(default)]
    return_to: Option<String>,
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    page_token: Option<String>,
}

struct PickerRow {
    email: String,
    id: String,
    state: String,
    created_at: String,
    created_at_pretty: String,
    select_url: String,
}

#[derive(askama::Template)]
#[template(path = "admin/identity_picker.html")]
struct IdentityPickerTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    rows: Vec<PickerRow>,
    filter_q: String,
    return_to: String,
    next_page_url: String,
    prev_url: String,
    invalid_return: bool,
}

fn append_query(url: &str, key: &str, value: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{key}={}", crate::web::urlencode(value))
}

pub async fn pick(
    State(state): State<AppState>,
    Query(query): Query<PickQuery>,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let raw_rt = query.return_to.as_deref().unwrap_or("").trim().to_string();
    let chrome = ctx.chrome(&csrf);

    // safe_return_to collapses bad input to "/"; treat a collapse (or any
    // fragment) as invalid rather than silently redirecting selections to "/".
    let safe = crate::web::safe_return_to(&state.cfg, &raw_rt);
    let invalid = raw_rt.is_empty() || raw_rt.contains('#') || safe != raw_rt;
    if invalid {
        return render(&IdentityPickerTemplate {
            chrome,
            admin_active: AdminSection::Identities,
            rows: Vec::new(),
            filter_q: String::new(),
            return_to: String::new(),
            next_page_url: String::new(),
            prev_url: String::new(),
            invalid_return: true,
        });
    }
    let return_to = safe.to_string();

    let filter_q = query.q.as_deref().unwrap_or("").trim().to_string();
    let page_token = query.page_token.as_deref().filter(|s| !s.is_empty());
    let search = match search_identities(&state, &ctx.locale, &filter_q, page_token).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let rows: Vec<PickerRow> = search
        .rows
        .into_iter()
        .map(|r| {
            let label = if r.email.is_empty() {
                r.id.clone()
            } else {
                r.email.clone()
            };
            PickerRow {
                select_url: append_query(&return_to, "identity_id", &r.id),
                email: label,
                id: r.id,
                state: r.state,
                created_at: r.created_at,
                created_at_pretty: r.created_at_pretty,
            }
        })
        .collect();

    let base = "/admin/identity-picker";
    let mut next_page_url = String::new();
    if !search.next_page_token.is_empty() {
        let mut u = append_query(base, "return_to", &return_to);
        u = append_query(&u, "page_token", &search.next_page_token);
        if !filter_q.is_empty() {
            u = append_query(&u, "q", &filter_q);
        }
        next_page_url = u;
    }
    let prev_url = if search.has_prev {
        let mut u = append_query(base, "return_to", &return_to);
        if !filter_q.is_empty() {
            u = append_query(&u, "q", &filter_q);
        }
        u
    } else {
        String::new()
    };

    render(&IdentityPickerTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        rows,
        filter_q,
        return_to,
        next_page_url,
        prev_url,
        invalid_return: false,
    })
}

#[derive(Debug, Deserialize)]
pub struct ShowQuery {
    /// Opaque token for a one-shot recovery-code reveal (`take_secret_reveal`).
    #[serde(default)]
    reveal: Option<String>,
}

pub async fn show(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<ShowQuery>,
    headers: HeaderMap,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let RequireAdmin { ctx } = admin;

    let identity = match state.identity.admin_get_identity_full(&id).await {
        Ok(i) => i,
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: get_identity_full failed");
            return render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-identity-unavailable-title"),
                &crate::i18n::lookup(&ctx.locale, "dialog-identity-unavailable-body"),
            );
        }
    };

    let row = project_row(&ctx.locale, &identity);
    let can_reset_second_factors =
        cfg!(feature = "identity-native") && identity.has_second_factor == Some(true);
    let traits_json = identity
        .traits
        .as_ref()
        .map(|v| serde_json::to_string_pretty(v).unwrap_or_default())
        .unwrap_or_default();

    let credentials: Vec<CredentialView> = identity
        .credentials
        .as_ref()
        .map(|map| {
            map.iter()
                .map(|(method, c)| CredentialView {
                    method: method.clone(),
                    identifiers: c.identifiers.clone().unwrap_or_default().join(", "),
                })
                .collect()
        })
        .unwrap_or_default();

    let addresses: Vec<AddressView> = identity
        .verifiable_addresses
        .as_ref()
        .map(|arr| {
            arr.iter()
                .map(|a| AddressView {
                    value: a.value.clone(),
                    verified: a.verified,
                })
                .collect()
        })
        .unwrap_or_default();

    let sessions: Vec<SessionRow> = match state.identity.list_identity_sessions(&id).await {
        Ok(s) => s
            .iter()
            .map(|s| SessionRow::from_kratos(&ctx.locale, s, false))
            .collect(),
        Err(e) => {
            tracing::warn!(
                identity_id = %id,
                error = %e,
                "admin: list_identity_sessions failed; rendering empty session list"
            );
            Vec::new()
        }
    };

    let reveal = match query.reveal.as_deref().filter(|s| !s.is_empty()) {
        Some(token) => {
            flash::take_secret_reveal(&state.db, state.cfg.flash.reveal_ttl_seconds, token).await
        }
        None => None,
    };
    let (recovery_code, recovery_link) = match reveal {
        Some(SecretReveal::RecoveryCode { code, link }) => (
            Some(code).filter(|s| !s.is_empty()),
            Some(link).filter(|s| !s.is_empty()),
        ),
        _ => (None, None),
    };

    let path = format!("/admin/identities/{id}");
    let (flash_msg, clear_flash) = state.take_flash(&headers, &path);

    tracing::info!(
        action = "admin.identities.view",
        actor = %ctx.email,
        target = %id,
        "admin action"
    );
    let chrome = ctx.chrome(&csrf);
    let resp = render(&IdentityShowTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        row,
        traits_json,
        credentials,
        addresses,
        sessions,
        can_reset_second_factors,
        recovery_code,
        recovery_link,
        flash: flash_msg,
    });
    attach_cookie_if_some(resp, clear_flash)
}

pub async fn recovery(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let RequireAdmin { ctx } = admin;
    match state.identity.admin_create_recovery_code(&id).await {
        Ok(code) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_IDENTITY_RECOVERY_CODE_MINTED, &actx)
                    .target(target_kind::IDENTITY, id.clone())
                    .critical(),
            )
            .await;
            let reveal = SecretReveal::RecoveryCode {
                code: code.recovery_code.clone(),
                link: code.recovery_link.clone(),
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
                    tracing::error!(error = ?e, id, "admin: recovery code reveal store failed");
                    return render_admin_error(
                        &state,
                        &crate::i18n::lookup(&ctx.locale, "dialog-recovery-code-failed-title"),
                        &crate::i18n::lookup(&ctx.locale, "dialog-recovery-code-failed-body"),
                    );
                }
            };
            // Only the opaque reveal token goes in the URL; the code itself
            // stays in the DB behind it.
            let url = format!(
                "/admin/identities/{}?reveal={}",
                crate::web::urlencode(&id),
                crate::web::urlencode(&token),
            );
            Redirect::to(&url).into_response()
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: create_recovery_code failed");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-recovery-code-failed-title"),
                &format!("Could not generate recovery code: {e}"),
            )
        }
    }
}

#[cfg(feature = "identity-ory")]
const DISABLE_BODY: &str = "The identity will no longer be able to sign in. Its OAuth sign-in and app grants are revoked; existing Forseti browser sessions are not — use the sessions admin to do that separately.";
#[cfg(feature = "identity-native")]
const DISABLE_BODY: &str = "The identity will no longer be able to sign in. Its OAuth sign-in, app grants and Forseti browser sessions are revoked. Enabling it again restores none of them.";

pub async fn disable_confirm(Path(id): Path<String>, admin: RequireAdmin, csrf: Csrf) -> Response {
    let RequireAdmin { ctx } = admin;
    let action_url = format!("/admin/identities/{}/disable", crate::web::urlencode(&id));
    let cancel_url = format!("/admin/identities/{}", crate::web::urlencode(&id));
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        title: format!("Disable identity {id}?"),
        body: DISABLE_BODY.to_string(),
        action_url,
        cancel_url,
        submit_label: "Disable identity".to_string(),
    })
}

pub async fn disable(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let target = format!("/admin/identities/{}", crate::web::urlencode(&id));
    if let Some(r) = form.bounce_unless_confirmed(&target) {
        return r;
    }
    match state
        .identity
        .admin_update_identity_state(&id, crate::backend::identity::IdentityState::Inactive)
        .await
    {
        Ok(_) => {
            let ended = crate::oauth::op_sessions::end_op_sessions_for_subject(
                &state.db,
                &state.oauth,
                &id,
                None,
                crate::oauth::op_sessions::GrantRevocation::Keep,
            )
            .await;
            let mut event = ctx
                .audit_event(action::ADMIN_IDENTITY_DISABLED, &actx)
                .target(target_kind::IDENTITY, id.clone());
            if !ended {
                tracing::warn!(
                    id,
                    "admin: identity disabled, but its OAuth sessions were not all ended"
                );
                event =
                    event.merge_metadata(crate::audit_metadata!("op_sessions_revoked" => false));
            }
            let _ = audit::log(&state.db, event).await;
            state.flash_redirect(
                &target,
                &crate::oauth::op_sessions::flash_with_partial_end(
                    &ctx.locale,
                    crate::i18n::lookup(&ctx.locale, "flash-identity-disabled"),
                    ended,
                ),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: disable failed");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-disable-failed-title"),
                &format!("Could not disable identity: {e}"),
            )
        }
    }
}

pub async fn enable(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let target = format!("/admin/identities/{}", crate::web::urlencode(&id));
    match state
        .identity
        .admin_update_identity_state(&id, crate::backend::identity::IdentityState::Active)
        .await
    {
        Ok(_) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_IDENTITY_ENABLED, &actx)
                    .target(target_kind::IDENTITY, id.clone()),
            )
            .await;
            state.flash_redirect(
                &target,
                &crate::i18n::lookup(&ctx.locale, "flash-identity-enabled"),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: enable failed");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-enable-failed-title"),
                &format!("Could not enable identity: {e}"),
            )
        }
    }
}

#[cfg(feature = "identity-native")]
pub async fn reset_second_factors_confirm(
    Path(id): Path<String>,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let action_url = format!("/admin/identities/{}/reset-2fa", crate::web::urlencode(&id));
    let cancel_url = format!("/admin/identities/{}", crate::web::urlencode(&id));
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        title: format!("Reset 2FA for identity {id}?"),
        body: "This removes the identity's authenticator app, security keys and recovery codes. Passkeys stay, and so do browser sessions that passed a second factor; the others are signed out. The user signs in without a second factor until they set up 2FA again.".to_string(),
        action_url,
        cancel_url,
        submit_label: "Reset 2FA".to_string(),
    })
}

#[cfg(feature = "identity-native")]
pub async fn reset_second_factors(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let target = format!("/admin/identities/{}", crate::web::urlencode(&id));
    if let Some(r) = form.bounce_unless_confirmed(&target) {
        return r;
    }
    match state.identity.admin_reset_second_factors(&id).await {
        Ok(reset) if reset.is_empty() => state.flash_redirect(
            &target,
            &crate::i18n::lookup(&ctx.locale, "flash-identity-second-factors-none"),
        ),
        Ok(reset) => {
            let removed: Vec<&str> = [
                ("totp", reset.totp),
                ("lookup_secret", reset.lookup_secret),
                ("webauthn", reset.security_keys),
            ]
            .into_iter()
            .filter_map(|(kind, n)| (n > 0).then_some(kind))
            .collect();
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_IDENTITY_SECOND_FACTORS_RESET, &actx)
                    .target(target_kind::IDENTITY, id.clone())
                    .metadata(crate::audit_metadata!(
                        "removed" => removed,
                        "security_keys" => reset.security_keys,
                    ))
                    .critical(),
            )
            .await;
            state.flash_redirect(
                &target,
                &crate::i18n::lookup(&ctx.locale, "flash-identity-second-factors-reset"),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: second-factor reset failed");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-reset-second-factors-failed-title"),
                &format!("Could not reset 2FA: {e}"),
            )
        }
    }
}

pub async fn delete_confirm(Path(id): Path<String>, admin: RequireAdmin, csrf: Csrf) -> Response {
    let RequireAdmin { ctx } = admin;
    let action_url = format!("/admin/identities/{}/delete", crate::web::urlencode(&id));
    let cancel_url = format!("/admin/identities/{}", crate::web::urlencode(&id));
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        title: format!("Delete identity {id}?"),
        body: "This permanently removes the identity with its credentials, sessions, 2FA and recovery codes, profile and username, linked providers, SSH keys, POSIX account, offline passphrase, organization and team memberships, and invites to its email. Apps holding a copy of the data are told to delete it. Audit entries stay for the retention period; organizations, teams, hosts and domains it created stay with the name removed. The action cannot be undone.".to_string(),
        action_url,
        cancel_url,
        submit_label: "Delete identity".to_string(),
    })
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let show_target = format!("/admin/identities/{}", crate::web::urlencode(&id));
    if let Some(r) = form.bounce_unless_confirmed(&show_target) {
        return r;
    }
    let list_target = "/admin/identities";
    let req = DeleteRequest {
        identity_id: id.clone(),
        reason: DeleteReason::Admin,
        actor: DeleteActor::Admin {
            id: ctx.identity_id.clone(),
            email: ctx.email.clone(),
        },
        force: false,
        ctx: Some(actx),
        metadata: crate::audit::SafeMetadata::empty(),
    };
    match delete_identity_detached(&state, req).await {
        Ok(_) => Redirect::to(list_target).into_response(),
        Err(DeleteError::SoleOwner(names)) => {
            tracing::warn!(id, orgs = %names.join(", "), "admin: delete refused, sole owner");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-delete-failed-title"),
                &format!(
                    "Could not delete identity: it is the only owner of {} and other members remain. Transfer ownership first.",
                    names.join(", ")
                ),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: delete failed");
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-delete-failed-title"),
                &format!("Could not delete identity: {e}"),
            )
        }
    }
}

#[cfg(all(test, feature = "identity-ory"))]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    use crate::config::AppConfig;
    use crate::state::AppState;

    #[tokio::test]
    async fn the_ory_build_has_no_second_factor_reset_route() {
        let cfg = AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let router =
            crate::admin::router().with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
        for method in ["GET", "POST"] {
            let req = Request::builder()
                .method(method)
                .uri("/admin/identities/00000000-0000-0000-0000-000000000000/reset-2fa")
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{method}");
        }
    }
}
