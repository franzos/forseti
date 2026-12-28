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
use crate::backend::identity::{Identity, PasswordRemoved};
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireAdmin};
use crate::flash::{self, SecretReveal, attach_set_cookie as attach_cookie_if_some};
use crate::format::{humanise_timestamp, looks_like_uuid};
use crate::identity::delete::{
    DeleteActor, DeleteEnv, DeleteError, DeleteReason, DeleteRequest, delete_identity,
};
use crate::page_chrome::PageChrome;
use crate::posix::db as posix_db;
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
    /// Only while the identity has a second factor.
    can_reset_second_factors: bool,
    can_remove_password: bool,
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
        match state
            .identity
            .admin_get_identity_full_optional(filter_q)
            .await
        {
            Ok(found) => found.into_iter().collect(),
            Err(e) => {
                tracing::error!(error = ?e, "admin: identity ID lookup failed");
                return Err(render_admin_error(
                    state,
                    "Identities unavailable",
                    "We couldn't look up that identity. Please try again in a moment.",
                ));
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
    let can_reset_second_factors = identity.has_second_factor == Some(true);
    let can_remove_password = identity.has_password == Some(true);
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
        can_remove_password,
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

pub async fn disable_confirm(Path(id): Path<String>, admin: RequireAdmin, csrf: Csrf) -> Response {
    let RequireAdmin { ctx } = admin;
    let action_url = format!("/admin/identities/{}/disable", crate::web::urlencode(&id));
    let cancel_url = format!("/admin/identities/{}", crate::web::urlencode(&id));
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        title: format!("Disable identity {id}?"),
        body: crate::i18n::lookup(&ctx.locale, "dialog-identity-disable-body"),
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
            let sessions_revoked = match state.identity.admin_revoke_identity_sessions(&id).await {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(
                        error = ?e,
                        id,
                        "admin: identity disabled, but its browser sessions were not revoked"
                    );
                    false
                }
            };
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
            let (posix_disabled, flash) =
                match posix_db::set_account_enabled(&state.db, &id, false).await {
                    Ok(true) => (Some(true), "flash-identity-disabled-linux"),
                    Ok(false) => (None, "flash-identity-disabled"),
                    Err(e) => {
                        tracing::error!(
                            error = ?e,
                            id,
                            "admin: identity disabled, but its POSIX account was not"
                        );
                        (Some(false), "flash-identity-disabled-linux-failed")
                    }
                };
            if let Some(disabled) = posix_disabled {
                event = event
                    .merge_metadata(crate::audit_metadata!("posix_account_disabled" => disabled));
            }
            if !ended {
                tracing::warn!(
                    id,
                    "admin: identity disabled, but its OAuth sessions were not all ended"
                );
                event =
                    event.merge_metadata(crate::audit_metadata!("op_sessions_revoked" => false));
            }
            if !sessions_revoked {
                event = event.merge_metadata(crate::audit_metadata!("sessions_revoked" => false));
            }
            let _ = audit::log(&state.db, event).await;
            state.flash_redirect(
                &target,
                &crate::oauth::op_sessions::flash_with_partial_end(
                    &ctx.locale,
                    crate::i18n::lookup(&ctx.locale, flash),
                    ended && sessions_revoked,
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
            let flash = match posix_db::account_by_identity(&state.db, &id).await {
                Ok(Some(account)) if account.enabled == 0 => "flash-identity-enabled-linux",
                Ok(_) => "flash-identity-enabled",
                Err(e) => {
                    tracing::warn!(error = ?e, id, "admin: POSIX account lookup failed");
                    "flash-identity-enabled"
                }
            };
            state.flash_redirect(&target, &crate::i18n::lookup(&ctx.locale, flash))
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
const RESET_SECOND_FACTORS_BODY: &str = "dialog-reset-second-factors-body-native";
#[cfg(feature = "identity-ory")]
const RESET_SECOND_FACTORS_BODY: &str = "dialog-reset-second-factors-body-kratos";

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
        body: crate::i18n::lookup(&ctx.locale, RESET_SECOND_FACTORS_BODY),
        action_url,
        cancel_url,
        submit_label: "Reset 2FA".to_string(),
    })
}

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
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_IDENTITY_SECOND_FACTORS_RESET, &actx)
                    .target(target_kind::IDENTITY, id.clone())
                    .failed(format!("{e:#}"))
                    .critical(),
            )
            .await;
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-reset-second-factors-failed-title"),
                &format!("Could not reset 2FA: {e:#}"),
            )
        }
    }
}

#[cfg(feature = "identity-native")]
const REMOVE_PASSWORD_BODY: &str = "dialog-remove-password-body-native";
#[cfg(feature = "identity-ory")]
const REMOVE_PASSWORD_BODY: &str = "dialog-remove-password-body-kratos";

pub async fn remove_password_confirm(
    Path(id): Path<String>,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let RequireAdmin { ctx } = admin;
    let action_url = format!(
        "/admin/identities/{}/remove-password",
        crate::web::urlencode(&id)
    );
    let cancel_url = format!("/admin/identities/{}", crate::web::urlencode(&id));
    let chrome = ctx.chrome(&csrf);
    render(&ConfirmTemplate {
        chrome,
        admin_active: AdminSection::Identities,
        title: format!("Remove the password of identity {id}?"),
        body: crate::i18n::lookup(&ctx.locale, REMOVE_PASSWORD_BODY),
        action_url,
        cancel_url,
        submit_label: "Remove password".to_string(),
    })
}

pub async fn remove_password(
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
    match state.identity.admin_remove_password(&id).await {
        Ok(None) => state.flash_redirect(
            &target,
            &crate::i18n::lookup(&ctx.locale, "flash-identity-password-none"),
        ),
        Ok(Some(PasswordRemoved { sessions_revoked })) => {
            let ended = crate::oauth::op_sessions::end_op_sessions_for_subject(
                &state.db,
                &state.oauth,
                &id,
                None,
                crate::oauth::op_sessions::GrantRevocation::Revoke,
            )
            .await;
            let mut event = ctx
                .audit_event(action::ADMIN_IDENTITY_PASSWORD_REMOVED, &actx)
                .target(target_kind::IDENTITY, id.clone())
                .metadata(crate::audit_metadata!("removed" => ["password"]))
                .critical();
            if !ended {
                tracing::warn!(
                    id,
                    "admin: password removed, but the OAuth sessions and grants were not all ended"
                );
                event =
                    event.merge_metadata(crate::audit_metadata!("op_sessions_revoked" => false));
            }
            if !sessions_revoked {
                event = event.merge_metadata(crate::audit_metadata!("sessions_revoked" => false));
            }
            let _ = audit::log(&state.db, event).await;
            state.flash_redirect(
                &target,
                &crate::oauth::op_sessions::flash_with_partial_end(
                    &ctx.locale,
                    crate::i18n::lookup(&ctx.locale, "flash-identity-password-removed"),
                    ended && sessions_revoked,
                ),
            )
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: password removal failed");
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_IDENTITY_PASSWORD_REMOVED, &actx)
                    .target(target_kind::IDENTITY, id.clone())
                    .failed(format!("{e:#}"))
                    .critical(),
            )
            .await;
            render_admin_error(
                &state,
                &crate::i18n::lookup(&ctx.locale, "dialog-remove-password-failed-title"),
                &format!("Could not remove the password: {e:#}"),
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
        body: "This permanently removes the identity with its credentials, sessions, 2FA and recovery codes, profile, linked providers, SSH keys, POSIX account, offline passphrase, organization and team memberships, and invites to its email. Apps holding a copy of the data are told to delete it. Audit entries stay for the retention period; organizations, teams, hosts and domains it created stay with the name removed, and its usernames stay reserved without a link to it. The action cannot be undone.".to_string(),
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
    match delete_identity(&DeleteEnv::from_state(&state), req).await {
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
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, Uri, header};
    use axum::response::{IntoResponse as _, Response};
    use tower::ServiceExt as _;

    use crate::backend::identity::{Aal, Identity, Session, VerifiableAddress, WhoamiOutcome};
    use crate::state::AppState;

    const ID: &str = "00000000-0000-0000-0000-000000000001";
    const EMAIL: &str = "admin@example.test";
    const CSRF: &str = "csrf-token";

    type Log = Arc<Mutex<Vec<String>>>;

    /// Kratos admin and Hydra admin behind one address, logging `METHOD path?query`. The identity
    /// has a password and TOTP; revoking its sessions answers `revoke`.
    async fn stub(revoke: StatusCode) -> (AppState, Log) {
        stub_with(
            revoke,
            serde_json::json!({
                "password": with_hash(),
                "totp": {"identifiers": [ID]},
            }),
        )
        .await
    }

    /// [`stub`] with an identity holding `credentials`.
    async fn stub_with(revoke: StatusCode, credentials: serde_json::Value) -> (AppState, Log) {
        stub_scripted(Script {
            revokes: vec![revoke],
            credentials,
            ..Script::default()
        })
        .await
    }

    fn with_hash() -> serde_json::Value {
        serde_json::json!({"identifiers": ["t@x.test"], "config": {"hashed_password": "hash"}})
    }

    #[derive(Clone)]
    struct Script {
        /// Answers to the session revokes in turn; the last one repeats.
        revokes: Vec<StatusCode>,
        /// The credentials of the identity; the `password` config is empty once its delete was sent.
        credentials: serde_json::Value,
        password_delete: StatusCode,
        /// Hydra's answer to every revoke.
        oauth_revoke: StatusCode,
    }

    impl Default for Script {
        fn default() -> Self {
            Self {
                revokes: vec![StatusCode::NO_CONTENT],
                credentials: serde_json::json!({"password": with_hash()}),
                password_delete: StatusCode::NO_CONTENT,
                oauth_revoke: StatusCode::NO_CONTENT,
            }
        }
    }

    async fn stub_scripted(script: Script) -> (AppState, Log) {
        let log: Log = Arc::default();
        let seen = log.clone();
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            let seen = seen.clone();
            let Script {
                revokes,
                mut credentials,
                password_delete,
                oauth_revoke,
            } = script.clone();
            async move {
                seen.lock().unwrap().push(format!("{method} {uri}"));
                let identity = format!("/admin/identities/{ID}");
                let password = format!("{identity}/credentials/password");
                if method == Method::DELETE && uri.path() == password {
                    return password_delete.into_response();
                }
                if method == Method::DELETE && uri.path().starts_with("/admin/oauth2/") {
                    return oauth_revoke.into_response();
                }
                if uri.path() == identity && method != Method::DELETE {
                    let sent = format!("DELETE {password}");
                    if seen.lock().unwrap().contains(&sent) {
                        credentials["password"]["config"] = serde_json::json!({});
                    }
                    return axum::Json(serde_json::json!({
                        "id": ID,
                        "schema_id": "default",
                        "schema_url": "",
                        "state": "active",
                        "traits": {"email": "t@x.test"},
                        "credentials": credentials,
                    }))
                    .into_response();
                }
                if method == Method::DELETE && uri.path() == format!("{identity}/sessions") {
                    let call = format!("{method} {uri}");
                    let nth = seen.lock().unwrap().iter().filter(|e| **e == call).count();
                    return revokes[nth.min(revokes.len()) - 1].into_response();
                }
                if method == Method::DELETE {
                    StatusCode::NO_CONTENT.into_response()
                } else {
                    axum::Json(serde_json::json!([])).into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec![EMAIL.into()];
        #[cfg(feature = "oauth-ory")]
        {
            cfg.hydra.admin_url = base.clone();
        }
        let db = crate::db::test_pool().await;
        let identity = crate::ory::test_kratos_backend(&base, &base);
        (AppState::for_test(cfg, db, identity, &[0x42; 32]), log)
    }

    /// `req` through the admin router as a signed-in AAL2 allowlisted admin.
    async fn as_admin(state: &AppState, req: Request<Body>) -> Response {
        as_admin_at(state, req, Aal::Aal2).await
    }

    /// [`as_admin`] with a session at `aal`.
    async fn as_admin_at(state: &AppState, mut req: Request<Body>, aal: Aal) -> Response {
        let session = Session {
            id: "sess-admin".into(),
            active: Some(true),
            authenticator_assurance_level: Some(aal),
            identity: Some(Box::new(Identity {
                id: "admin-id".into(),
                traits: Some(serde_json::json!({ "email": EMAIL })),
                verifiable_addresses: Some(vec![VerifiableAddress {
                    value: EMAIL.into(),
                    via: "email".into(),
                    status: "completed".into(),
                    verified: true,
                    ..Default::default()
                }]),
                ..Default::default()
            })),
            ..Default::default()
        };
        req.extensions_mut()
            .insert(crate::orgs::middleware::CachedWhoami(std::sync::Arc::new(
                WhoamiOutcome::Ok(Box::new(session)),
            )));
        let csrf = format!("{}={CSRF}", crate::csrf::CSRF_COOKIE_NAME);
        let cookie = match req.headers().get(header::COOKIE) {
            Some(c) => format!("{csrf}; {}", c.to_str().unwrap()),
            None => csrf,
        };
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        crate::admin::router()
            .with_state(state.clone())
            .oneshot(req)
            .await
            .unwrap()
    }

    async fn text(resp: Response) -> String {
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8_lossy(&body).into_owned()
    }

    async fn get(state: &AppState, uri: &str) -> String {
        let resp = as_admin(state, Request::get(uri).body(Body::empty()).unwrap()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        text(resp).await
    }

    /// POST a confirmed form to `uri`; returns the identity page with the flash it set.
    async fn confirm(state: &AppState, uri: &str) -> String {
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={CSRF}&confirm=yes")))
            .unwrap();
        let resp = as_admin(state, req).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let show = format!("/admin/identities/{ID}");
        assert_eq!(resp.headers()[header::LOCATION], show.as_str());
        let flash = resp.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let req = Request::get(&show)
            .header(header::COOKIE, flash)
            .body(Body::empty())
            .unwrap();
        text(as_admin(state, req).await).await
    }

    async fn audit_metadata(db: &crate::db::DbPool, action: &str) -> Vec<serde_json::Value> {
        use crate::schema::audit_events;
        use diesel::prelude::*;
        let action = action.to_string();
        let load = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                audit_events::table
                    .filter(audit_events::action.eq(action))
                    .select(audit_events::metadata)
                    .load::<String>(c)
            })?)
        };
        load.await
            .unwrap()
            .iter()
            .map(|m| serde_json::from_str(m).unwrap())
            .collect()
    }

    fn position(log: &Log, entry: &str) -> usize {
        let log = log.lock().unwrap();
        log.iter()
            .position(|e| e == entry)
            .unwrap_or_else(|| panic!("{entry} not in {log:#?}"))
    }

    #[tokio::test]
    async fn a_failed_uuid_lookup_is_an_error_page_not_an_empty_list() {
        let (state, _) = stub(StatusCode::NO_CONTENT).await;
        let page = get(&state, &format!("/admin/identities?q={ID}")).await;
        assert!(page.contains("t@x.test"), "{page}");
        // The stub's answer for any other id is not an identity.
        let other = ID.replace('1', "2");
        let page = get(&state, &format!("/admin/identities?q={other}")).await;
        assert!(page.contains("Identities unavailable"), "{page}");
    }

    #[tokio::test]
    async fn disable_revokes_the_sessions_after_the_state_change() {
        let (state, log) = stub(StatusCode::NO_CONTENT).await;
        let show = format!("/admin/identities/{ID}");
        assert!(
            get(&state, &format!("{show}/disable"))
                .await
                .contains("Forseti browser sessions are revoked")
        );
        let page = confirm(&state, &format!("{show}/disable")).await;
        assert!(page.contains("Identity disabled."), "{page}");
        assert!(!page.contains("Some sessions could not be ended."));
        assert!(
            position(&log, &format!("PUT {show}"))
                < position(&log, &format!("DELETE {show}/sessions"))
        );
        let rows = audit_metadata(&state.db, crate::audit::action::ADMIN_IDENTITY_DISABLED).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].get("sessions_revoked").is_none(), "{}", rows[0]);
    }

    #[tokio::test]
    async fn a_failed_session_revoke_after_disable_is_flashed_and_audited() {
        let (state, _) = stub(StatusCode::INTERNAL_SERVER_ERROR).await;
        let page = confirm(&state, &format!("/admin/identities/{ID}/disable")).await;
        assert!(
            page.contains("Identity disabled. Some sessions could not be ended."),
            "{page}"
        );
        let rows = audit_metadata(&state.db, crate::audit::action::ADMIN_IDENTITY_DISABLED).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sessions_revoked"], false);
    }

    /// A Linux account `alice` with one SSH key for the identity.
    async fn plant_linux_account(state: &AppState) {
        use crate::posix::db;
        db::provision_account(
            &state.db,
            ID,
            "alice",
            10_000,
            20_000,
            "/bin/sh",
            "/home/alice",
        )
        .await
        .unwrap();
        db::insert_ssh_key(&state.db, ID, "ssh-ed25519 AAAA alice", "", None)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn disable_withdraws_the_linux_account_and_enable_leaves_it_disabled() {
        use crate::posix::test_harness::{ORG_ID, ResolverHarness};
        let (state, _) = stub(StatusCode::NO_CONTENT).await;
        plant_linux_account(&state).await;
        crate::orgs::db::create_org(&state.db, ORG_ID, "acme", "Acme", None)
            .await
            .unwrap();
        crate::orgs::db::add_member_race_safe(&state.db, ID, ORG_ID, crate::orgs::Role::Member)
            .await
            .unwrap();
        let host = ResolverHarness::with_state(state.clone()).await;
        let keys = "/posix/v1/authorized_keys/alice";
        assert_eq!(host.get(keys).await.body, "ssh-ed25519 AAAA alice");

        let show = format!("/admin/identities/{ID}");
        assert!(
            get(&state, &format!("{show}/disable"))
                .await
                .contains("Linux account")
        );
        let page = confirm(&state, &format!("{show}/disable")).await;
        assert!(
            page.contains("Identity disabled. Its Linux account is disabled too."),
            "{page}"
        );
        assert_eq!(host.get(keys).await.body, "");
        let rows = audit_metadata(&state.db, crate::audit::action::ADMIN_IDENTITY_DISABLED).await;
        assert_eq!(rows, [serde_json::json!({"posix_account_disabled": true})]);

        let page = confirm(&state, &format!("{show}/enable")).await;
        assert!(
            page.contains("Identity enabled. Its Linux account stays disabled"),
            "{page}"
        );
        assert_eq!(host.get(keys).await.body, "");
    }

    #[tokio::test]
    async fn a_failed_linux_account_disable_is_flashed_and_audited() {
        let (state, _) = stub(StatusCode::NO_CONTENT).await;
        plant_linux_account(&state).await;
        let block = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(state.db, |c| {
                use diesel::RunQueryDsl;
                diesel::sql_query(
                    "CREATE TRIGGER block_disable BEFORE UPDATE ON posix_accounts \
                     BEGIN SELECT RAISE(ABORT, 'blocked'); END",
                )
                .execute(c)
            })?)
        };
        block.await.unwrap();

        let page = confirm(&state, &format!("/admin/identities/{ID}/disable")).await;
        assert!(
            page.contains("Identity disabled. Its Linux account could not be disabled."),
            "{page}"
        );
        let rows = audit_metadata(&state.db, crate::audit::action::ADMIN_IDENTITY_DISABLED).await;
        assert_eq!(rows, [serde_json::json!({"posix_account_disabled": false})]);
    }

    #[tokio::test]
    async fn without_a_linux_account_the_flashes_do_not_mention_one() {
        let (state, _) = stub(StatusCode::NO_CONTENT).await;
        for (verb, flash) in [
            ("disable", "Identity disabled."),
            ("enable", "Identity enabled."),
        ] {
            let page = confirm(&state, &format!("/admin/identities/{ID}/{verb}")).await;
            assert!(page.contains(flash), "{page}");
            assert!(!page.contains("Linux account"), "{page}");
        }
        let rows = audit_metadata(&state.db, crate::audit::action::ADMIN_IDENTITY_DISABLED).await;
        assert_eq!(rows, [serde_json::json!({})]);
    }

    #[tokio::test]
    async fn second_factor_reset_ends_every_session() {
        let (state, log) = stub(StatusCode::NO_CONTENT).await;
        let show = format!("/admin/identities/{ID}");
        let uri = format!("{show}/reset-2fa");
        assert!(get(&state, &show).await.contains(&uri));
        let dialog = get(&state, &uri).await;
        assert!(dialog.contains(&format!("action=\"{uri}\"")));
        assert!(dialog.contains("All of the identity"), "{dialog}");

        let page = confirm(&state, &uri).await;
        assert!(page.contains("2FA reset."), "{page}");
        let deletes: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with(&format!("DELETE {show}/")))
            .cloned()
            .collect();
        assert_eq!(
            deletes,
            [
                format!("DELETE {show}/sessions"),
                format!("DELETE {show}/credentials/totp"),
                format!("DELETE {show}/sessions"),
            ]
        );
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_SECOND_FACTORS_RESET,
        )
        .await;
        assert_eq!(
            rows,
            [serde_json::json!({"removed": ["totp"], "security_keys": 0})]
        );
    }

    #[tokio::test]
    async fn a_failed_second_factor_reset_is_audited() {
        let (state, _) = stub(StatusCode::INTERNAL_SERVER_ERROR).await;
        let req = Request::post(format!("/admin/identities/{ID}/reset-2fa"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={CSRF}&confirm=yes")))
            .unwrap();
        let page = text(as_admin(&state, req).await).await;
        assert!(page.contains("Could not reset 2FA"), "{page}");
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_SECOND_FACTORS_RESET,
        )
        .await;
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0]["error"]
                .as_str()
                .unwrap()
                .starts_with("kratos admin delete_identity_sessions failed"),
            "{}",
            rows[0]
        );
    }

    #[tokio::test]
    async fn password_removal_ends_every_session_around_the_delete() {
        let (state, log) = stub(StatusCode::NO_CONTENT).await;
        let show = format!("/admin/identities/{ID}");
        let uri = format!("{show}/remove-password");
        assert!(get(&state, &show).await.contains(&uri));
        let dialog = get(&state, &uri).await;
        assert!(dialog.contains(&format!("action=\"{uri}\"")));
        assert!(dialog.contains("Kratos refuses"), "{dialog}");

        let page = confirm(&state, &uri).await;
        assert!(page.contains("Password removed."), "{page}");
        let deletes: Vec<String> = log
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.starts_with(&format!("DELETE {show}/")))
            .cloned()
            .collect();
        assert_eq!(
            deletes,
            [
                format!("DELETE {show}/sessions"),
                format!("DELETE {show}/credentials/password"),
                format!("DELETE {show}/sessions"),
            ]
        );
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_PASSWORD_REMOVED,
        )
        .await;
        assert_eq!(rows, [serde_json::json!({"removed": ["password"]})]);
    }

    /// The identity signed in to an app from a browser, recorded as the handlers record it.
    #[cfg(feature = "oauth-ory")]
    async fn plant_op_session(state: &AppState) {
        use crate::oauth::op_sessions;
        op_sessions::record(&state.db, "sid-1", ID, "ks-1", 86400)
            .await
            .unwrap();
        op_sessions::record_consent(&state.db, "cr-1", "sid-1", ID, "app")
            .await
            .unwrap();
    }

    #[cfg(feature = "oauth-ory")]
    fn oauth_deletes(log: &Log) -> Vec<String> {
        let log = log.lock().unwrap();
        log.iter()
            .filter_map(|e| e.strip_prefix("DELETE /admin/oauth2/auth/sessions/"))
            .map(str::to_string)
            .collect()
    }

    /// Hydra sends the back-channel logout for a revoke by `sid`.
    #[cfg(feature = "oauth-ory")]
    fn every_oauth_delete() -> [String; 4] {
        [
            "login?sid=sid-1".to_string(),
            "consent?consent_request_id=cr-1".to_string(),
            format!("login?subject={ID}"),
            format!("consent?subject={ID}&all=true"),
        ]
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn password_removal_ends_the_app_sessions_and_grants() {
        let (state, log) = stub(StatusCode::NO_CONTENT).await;
        plant_op_session(&state).await;
        let uri = format!("/admin/identities/{ID}/remove-password");
        let page = confirm(&state, &uri).await;
        assert!(page.contains("Password removed."), "{page}");
        assert!(!page.contains("could not be ended"), "{page}");
        assert_eq!(oauth_deletes(&log), every_oauth_delete());
    }

    /// The password is gone when the second session revoke fails.
    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_password_removal_with_a_failed_last_revoke_still_ends_the_app_sessions() {
        let (state, log) = stub_scripted(Script {
            revokes: vec![StatusCode::NO_CONTENT, StatusCode::INTERNAL_SERVER_ERROR],
            ..Script::default()
        })
        .await;
        plant_op_session(&state).await;
        let uri = format!("/admin/identities/{ID}/remove-password");
        let page = confirm(&state, &uri).await;
        assert!(
            page.contains("Password removed. Some sessions could not be ended."),
            "{page}"
        );
        assert_eq!(oauth_deletes(&log), every_oauth_delete());
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_PASSWORD_REMOVED,
        )
        .await;
        assert_eq!(
            rows,
            [serde_json::json!({"removed": ["password"], "sessions_revoked": false})]
        );
    }

    /// Kratos answers the delete with a 500, but the password is gone.
    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_failed_password_delete_that_took_the_password_ends_the_app_sessions() {
        let (state, log) = stub_scripted(Script {
            password_delete: StatusCode::INTERNAL_SERVER_ERROR,
            ..Script::default()
        })
        .await;
        plant_op_session(&state).await;
        let uri = format!("/admin/identities/{ID}/remove-password");
        let page = confirm(&state, &uri).await;
        assert!(page.contains("Password removed."), "{page}");
        assert!(!page.contains("could not be ended"), "{page}");
        assert_eq!(oauth_deletes(&log), every_oauth_delete());
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_failed_oauth_revoke_after_a_password_removal_is_flashed_and_audited() {
        let (state, _) = stub_scripted(Script {
            oauth_revoke: StatusCode::INTERNAL_SERVER_ERROR,
            ..Script::default()
        })
        .await;
        plant_op_session(&state).await;
        let uri = format!("/admin/identities/{ID}/remove-password");
        let page = confirm(&state, &uri).await;
        assert!(
            page.contains("Password removed. Some sessions could not be ended."),
            "{page}"
        );
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_PASSWORD_REMOVED,
        )
        .await;
        assert_eq!(
            rows,
            [serde_json::json!({"removed": ["password"], "op_sessions_revoked": false})]
        );
    }

    /// Nothing went when the first session revoke fails, so the apps stay signed in.
    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn a_password_removal_that_removed_nothing_keeps_the_app_sessions() {
        let (state, log) = stub(StatusCode::INTERNAL_SERVER_ERROR).await;
        plant_op_session(&state).await;
        let req = Request::post(format!("/admin/identities/{ID}/remove-password"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={CSRF}&confirm=yes")))
            .unwrap();
        let page = text(as_admin(&state, req).await).await;
        assert!(page.contains("Could not remove the password"), "{page}");
        assert!(oauth_deletes(&log).is_empty(), "{log:?}");
    }

    #[tokio::test]
    async fn password_removal_without_a_password_only_flashes() {
        // Kratos keeps an empty `password` credential on an identity that signs in by provider.
        let (state, log) = stub_with(
            StatusCode::NO_CONTENT,
            serde_json::json!({
                "password": {"identifiers": ["t@x.test"], "config": {}},
                "oidc": {"identifiers": ["github:1"]},
            }),
        )
        .await;
        let show = format!("/admin/identities/{ID}");
        let uri = format!("{show}/remove-password");
        assert!(!get(&state, &show).await.contains(&uri));
        let page = confirm(&state, &uri).await;
        assert!(
            page.contains("This identity has no password to remove."),
            "{page}"
        );
        assert!(
            !log.lock().unwrap().iter().any(|e| e.starts_with("DELETE ")),
            "{log:?}"
        );
        assert!(
            audit_metadata(
                &state.db,
                crate::audit::action::ADMIN_IDENTITY_PASSWORD_REMOVED
            )
            .await
            .is_empty()
        );
    }

    #[tokio::test]
    async fn password_removal_needs_aal2_and_the_csrf_token() {
        let (state, log) = stub(StatusCode::NO_CONTENT).await;
        let uri = format!("/admin/identities/{ID}/remove-password");
        let post = |body: String| {
            Request::post(&uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap()
        };
        let resp = as_admin_at(&state, post(format!("_csrf={CSRF}&confirm=yes")), Aal::Aal1).await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let to = resp.headers()[header::LOCATION].to_str().unwrap();
        assert!(to.contains("aal=aal2"), "{to}");
        let resp = as_admin(&state, post("confirm=yes".into())).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(
            !log.lock().unwrap().iter().any(|e| e.starts_with("DELETE ")),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn a_failed_password_removal_is_audited() {
        let (state, _) = stub(StatusCode::INTERNAL_SERVER_ERROR).await;
        let req = Request::post(format!("/admin/identities/{ID}/remove-password"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={CSRF}&confirm=yes")))
            .unwrap();
        let page = text(as_admin(&state, req).await).await;
        assert!(page.contains("Could not remove the password"), "{page}");
        let rows = audit_metadata(
            &state.db,
            crate::audit::action::ADMIN_IDENTITY_PASSWORD_REMOVED,
        )
        .await;
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0]["error"]
                .as_str()
                .unwrap()
                .starts_with("kratos admin delete_identity_sessions failed"),
            "{}",
            rows[0]
        );
    }

    #[test]
    fn next_link_encodes_the_page_token() {
        use askama::Template as _;

        let brand = crate::config::AppConfig::test_fixture().brand;
        let html = super::IdentitiesListTemplate {
            chrome: super::PageChrome::from_brand_with_admin(
                brand,
                String::new(),
                String::new(),
                true,
                "en".parse().unwrap(),
            ),
            admin_active: super::AdminSection::Identities,
            rows: Vec::new(),
            filter_q: "x".into(),
            next_page_token: "a+b/c=".into(),
            has_prev: false,
        }
        .render()
        .unwrap();
        assert!(
            html.contains(r#"href="/admin/identities?page_token=a%2Bb%2Fc%3D&q=x""#),
            "{html}"
        );
    }
}
