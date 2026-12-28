//! Org invite mint + accept + email re-claim flows.
//!
//! The URL carries only the opaque `token`; the row carries the bound
//! `{ org_id, email, role, expires_at }`, so a leaked URL can't be replayed
//! after the row expires and gets pruned.

use askama::Template;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use rand::RngExt;
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::identity::FlowInit;
use crate::backend::identity::FlowKind;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, OptionalSession};
use crate::orgs::db::MembershipChange;
use crate::orgs::{self, Role};
use crate::page_chrome::{PageChrome, ReqLocale};
use crate::render::render;
use crate::state::AppState;
use crate::theming;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/invite/accept",
            get(invite_accept_get).post(invite_accept_post),
        )
        .route("/invite/finalize", get(invite_finalize_get))
        .route(
            "/settings/organization/members/invite",
            post(post_invite_default),
        )
        .route(
            "/settings/organizations/{slug}/members/invite",
            post(post_invite_named),
        )
        .route(
            "/settings/organization/members/invite/revoke",
            post(post_revoke_default),
        )
        .route(
            "/settings/organizations/{slug}/members/invite/revoke",
            post(post_revoke_named),
        )
}

async fn post_invite_default(
    state: State<AppState>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    locale: ReqLocale,
    form: CsrfForm<InviteForm>,
) -> Response {
    post_invite(state, None, sess, csrf, actx, locale, form).await
}

async fn post_invite_named(
    state: State<AppState>,
    Path(slug): Path<String>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    locale: ReqLocale,
    form: CsrfForm<InviteForm>,
) -> Response {
    post_invite(state, Some(slug), sess, csrf, actx, locale, form).await
}

#[derive(Debug, Deserialize)]
struct InviteForm {
    email: String,
    role: Option<String>,
}

async fn post_invite(
    State(state): State<AppState>,
    slug: Option<String>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    ReqLocale(locale): ReqLocale,
    CsrfForm(form): CsrfForm<InviteForm>,
) -> Response {
    let target = match orgs::settings_page::resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    post_invite_for(state, csrf.0, sess, actx, locale, target.org.id, form).await
}

#[allow(clippy::too_many_arguments)]
async fn post_invite_for(
    state: AppState,
    csrf_token: String,
    sess: crate::extractors::RequireSession,
    actx: AuditCtx,
    locale: crate::locale::LanguageIdentifier,
    org_id: String,
    form: InviteForm,
) -> Response {
    let sender_verified =
        crate::backend::identity::address_is_verified(sess.session.addresses(), &sess.email);
    let identity_id = sess.identity_id;
    let email_for_upsell = sess.email;
    if orgs::org_role(&state.db, &identity_id, &org_id).await != Some(Role::Owner) {
        return (StatusCode::FORBIDDEN, "owner role required").into_response();
    }
    // Named orgs require the license; Default org is OSS.
    if org_id != orgs::DEFAULT_ORG_ID {
        match crate::extractors::gate_orgs_feature_or_upsell(&state, &csrf_token, &email_for_upsell)
        {
            Ok(crate::commercial::FeatureStatus::Allowed) => {}
            Ok(_) => {
                let msg = crate::i18n::lookup(&locale, "org-invite-license-grace");
                return back_to_members(&state, &org_id, &msg).await;
            }
            Err(r) => return r,
        }
    }
    // The mail names the sender, so an unproven address sends none.
    if !sender_verified {
        return Redirect::to(&format!(
            "/verification?return_to={}",
            crate::web::urlencode(&members_path(&state.db, &org_id).await)
        ))
        .into_response();
    }

    let email = form.email.trim().to_lowercase();
    if !crate::mailer::is_valid_email(&email) {
        return back_to_members(&state, &org_id, "Enter a valid email address").await;
    }
    let role = match form.role.as_deref() {
        Some("owner") => Role::Owner,
        _ => Role::Member,
    };
    let send_failed = crate::i18n::lookup(&locale, "org-invite-send-failed");
    if !state.mailer.is_enabled() {
        tracing::warn!(org_id = %org_id, "invite refused: [email] is not enabled");
        return back_to_members(&state, &org_id, &send_failed).await;
    }

    // Throttle before the insert, on three keys. Per recipient, so one address
    // can't be buried under invite mail from a handful of orgs; per org, so a
    // compromised owner account can't use the org as a mail cannon; per sender,
    // so a new org doesn't come with a fresh quota. An org
    // owner is a paying customer, not an anonymous caller, so the audit trail
    // (every mint is logged with its actor) is the real backstop — these caps
    // just bound the blast radius.
    // Sender, org, recipient: a refused sender must not use up a quota others share.
    if !state.limits.invite_org.admit(&identity_id) {
        return back_to_members(
            &state,
            &org_id,
            "You have sent too many emails in the last hour. Try again later.",
        )
        .await;
    }
    if !state.limits.invite_org.admit(&org_id) {
        return back_to_members(
            &state,
            &org_id,
            "This organization has sent too many invites in the last hour. Try again later.",
        )
        .await;
    }
    if !state.limits.invite_recipient.admit(&email) {
        return back_to_members(
            &state,
            &org_id,
            "That address has been invited too many times recently. Try again later.",
        )
        .await;
    }

    let token = random_invite_token();
    let ttl_days = state.cfg.orgs.invite_ttl_days;
    match orgs::insert_invite(
        &state.db,
        &token,
        &org_id,
        &email,
        role,
        Some(&identity_id),
        ttl_days,
    )
    .await
    {
        Ok(true) => {}
        Ok(false) => return (StatusCode::FORBIDDEN, "owner role required").into_response(),
        Err(e) => {
            tracing::error!(error = ?e, "invite insert failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "invite insert failed").into_response();
        }
    }
    let role_str = role.as_str();
    let accept_url = format!(
        "{}/invite/accept?token={}",
        state.cfg.self_.url.trim_end_matches('/'),
        token
    );
    let org = orgs::org_by_id(&state.db, &org_id).await.ok().flatten();
    let org_name = org
        .as_ref()
        .map(|o| o.name.clone())
        .unwrap_or_else(|| org_id.clone());
    if let Err(e) = send_invite_email(
        &state.mailer,
        &email,
        &accept_url,
        &state.cfg,
        &org_name,
        &email_for_upsell,
        role_str,
    )
    .await
    {
        tracing::warn!(error = %format!("{e:#}"), email = %email, "invite mail failed; invite deleted");
        if let Err(e) = orgs::db::delete_invite(&state.db, &token).await {
            tracing::error!(error = ?e, "deleting unsent invite failed");
        }
        return back_to_members(&state, &org_id, &send_failed).await;
    }
    if let Err(e) = orgs::db::delete_older_invites(&state.db, &token).await {
        tracing::error!(error = ?e, org_id = %org_id, "deleting the replaced invites failed");
    }

    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_INVITE_CREATED)
            .actor_user(&identity_id, &email_for_upsell)
            .target(target_kind::ORG, org_id.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "email" => &email,
                "role" => role_str,
            )),
    )
    .await;
    Redirect::to(&members_path(&state.db, &org_id).await).into_response()
}

async fn members_path(db: &crate::db::DbPool, org_id: &str) -> String {
    if org_id == orgs::DEFAULT_ORG_ID {
        return "/settings/organization/members".to_string();
    }
    let slug = orgs::org_by_id(db, org_id)
        .await
        .ok()
        .flatten()
        .map(|o| o.slug)
        .unwrap_or_else(|| "default".to_string());
    format!("/settings/organizations/{slug}/members")
}

/// Redirect to the org's members page with `msg` as its one-shot flash.
async fn back_to_members(state: &AppState, org_id: &str, msg: &str) -> Response {
    state.flash_redirect(&members_path(&state.db, org_id).await, msg)
}

#[derive(Debug, Deserialize)]
struct RevokeForm {
    /// Stored token hash, as listed on the members page.
    id: String,
}

async fn post_revoke_default(
    state: State<AppState>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    form: CsrfForm<RevokeForm>,
) -> Response {
    post_revoke(state, None, sess, csrf, actx, form).await
}

async fn post_revoke_named(
    state: State<AppState>,
    Path(slug): Path<String>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    form: CsrfForm<RevokeForm>,
) -> Response {
    post_revoke(state, Some(slug), sess, csrf, actx, form).await
}

async fn post_revoke(
    State(state): State<AppState>,
    slug: Option<String>,
    sess: crate::extractors::RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<RevokeForm>,
) -> Response {
    let target = match orgs::settings_page::resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    if let Err(r) = orgs::settings_page::require_org_owner_with_license(
        &state,
        &csrf.0,
        &sess.identity_id,
        &sess.email,
        org_id,
    )
    .await
    {
        return r;
    }
    let back = Redirect::to(&format!("{}/members", target.base_path)).into_response();
    let invite = orgs::list_org_invites(&state.db, org_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.token == form.id);
    let Some(invite) = invite else {
        return back;
    };
    match orgs::db::revoke_invite(&state.db, org_id, &invite.token).await {
        Ok(true) => {
            let _ = audit::log(
                &state.db,
                AuditEvent::new(action::ORG_INVITE_REVOKED)
                    .actor_user(&sess.identity_id, &sess.email)
                    .target(target_kind::ORG, org_id.clone())
                    .with_ctx(&actx)
                    .metadata(audit_metadata!(
                        "email" => &invite.email,
                        "role" => &invite.role,
                    )),
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => tracing::error!(error = ?e, "revoke_invite failed"),
    }
    back
}

#[derive(Debug, Deserialize)]
struct InviteAcceptQuery {
    token: Option<String>,
}

#[derive(Template)]
#[template(path = "invite/accept.html")]
struct InviteAcceptTemplate {
    chrome: PageChrome,
    org_name: String,
    invited_email: String,
    role: String,
    /// "Sign in to accept", "Register to accept", or "Accept" depending on
    /// session state.
    cta_label: String,
    cta_url: String,
    /// `true` renders the CSRF-protected POST form; `false` renders an `<a>`
    /// CTA, or the sign-out form when `switch_return_to` is set.
    can_accept_now: bool,
    /// Where the sign-out form lands after the next sign-in; empty unless
    /// another account is signed in.
    switch_return_to: String,
    /// Carried into the POST form. Empty when `can_accept_now == false`.
    token: String,
    /// Sign-in alternative to the register CTA, for an invitee who already
    /// has an account. Empty unless anonymous with registration open.
    sign_in_url: String,
}

/// `GET /invite/accept?token=...`: idempotent confirmation page only; the
/// membership write is gated behind the POST handler so it's CSRF-protected.
///
/// 1. Anonymous → CTA to Kratos registration, `return_to=/invite/finalize`; to
///    sign-in while registration is closed.
/// 2. Signed in + verified email matches → CSRF-protected POST form.
/// 3. Signed in as a different email → form that signs out and returns here after sign-in.
async fn invite_accept_get(
    State(state): State<AppState>,
    Query(q): Query<InviteAcceptQuery>,
    Csrf(csrf_token): Csrf,
    session: OptionalSession,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    let Some(token) = q.token.filter(|t| !t.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "missing token").into_response();
    };
    let Ok(Some(invite)) = orgs::fetch_invite(&state.db, &token).await else {
        return render_invalid_invite(&state, &csrf_token, locale, "Invite not found")
            .into_response();
    };
    if invite.is_accepted() {
        return render_invalid_invite(
            &state,
            &csrf_token,
            locale.clone(),
            "Invite already accepted",
        )
        .into_response();
    }
    if invite.is_expired(chrono::Utc::now()) {
        return render_invalid_invite(&state, &csrf_token, locale.clone(), "Invite expired")
            .into_response();
    }

    let session = match session {
        OptionalSession::Ok { session, .. } => Some(*session),
        _ => None,
    };

    let org = orgs::org_by_id(&state.db, &invite.org_id)
        .await
        .ok()
        .flatten();
    let org_name = org
        .as_ref()
        .map(|o| o.name.clone())
        .unwrap_or_else(|| "this organization".to_string());
    // Token is the auth; colors only, no tenant logo (route 404s for non-members).
    let theme = |chrome: PageChrome| -> PageChrome {
        match &org {
            Some(o) => chrome.with_theme(theming::resolve(
                &theming::overrides_from_org(o),
                &theming::global_overrides(&state.cfg.brand),
            )),
            None => chrome,
        }
    };

    // Anonymous: send to registration, preserve token through finalize.
    let Some(session) = session else {
        let return_to = format!(
            "{}/invite/finalize?token={}",
            state.cfg.self_.url.trim_end_matches('/'),
            token
        );
        let chrome = theme(PageChrome::from_parts(
            &state,
            String::new(),
            None,
            csrf_token.clone(),
            locale.clone(),
        ));
        let sign_in_url = format!(
            "/login?return_to={}&login_hint={}",
            crate::web::urlencode(&return_to),
            crate::web::urlencode(&invite.email)
        );
        let (cta_label, cta_url, sign_in_url) = if state.identity.registration_enabled() {
            let reg_url = state.identity.flow_init_url(
                FlowKind::Registration,
                FlowInit {
                    return_to: Some(&return_to),
                    ..Default::default()
                },
            );
            (chrome.t("auth-login-create-account"), reg_url, sign_in_url)
        } else {
            (
                chrome.t("auth-registration-sign-in-link"),
                sign_in_url,
                String::new(),
            )
        };
        return render(&InviteAcceptTemplate {
            chrome,
            org_name,
            invited_email: invite.email.clone(),
            role: invite.role.clone(),
            cta_label,
            cta_url,
            can_accept_now: false,
            switch_return_to: String::new(),
            token: String::new(),
            sign_in_url,
        });
    };

    let session_email = session.email();
    if session_email.to_lowercase() == invite.email.to_lowercase() {
        // Force email verification before joining any org (spec mitigation #3).
        let addrs = session.addresses();
        if !crate::backend::identity::address_is_verified(addrs, &session_email) {
            // Verify, then land back here: the verified page continues to it.
            let back = format!(
                "{}/invite/accept?token={}",
                state.cfg.self_.url.trim_end_matches('/'),
                crate::web::urlencode(&token)
            );
            return Redirect::to(&format!(
                "/verification?return_to={}",
                crate::web::urlencode(&back)
            ))
            .into_response();
        }
        let chrome = theme(PageChrome::from_parts(
            &state,
            session_email,
            addrs,
            csrf_token.clone(),
            locale.clone(),
        ));
        let cta_label = chrome.tv1("invite-accept-heading", "org", &org_name);
        return render(&InviteAcceptTemplate {
            chrome,
            org_name,
            invited_email: invite.email.clone(),
            role: invite.role.clone(),
            cta_label,
            cta_url: String::new(),
            can_accept_now: true,
            switch_return_to: String::new(),
            token,
            sign_in_url: String::new(),
        });
    }

    // A different account is signed in.
    let chrome = theme(PageChrome::from_parts(
        &state,
        session_email,
        session.addresses(),
        csrf_token,
        locale,
    ));
    let cta_label = chrome.tv1("invite-accept-cta-switch", "email", &invite.email);
    render(&InviteAcceptTemplate {
        chrome,
        org_name,
        invited_email: invite.email.clone(),
        role: invite.role.clone(),
        cta_label,
        cta_url: String::new(),
        can_accept_now: false,
        switch_return_to: format!("/invite/accept?token={}", crate::web::urlencode(&token)),
        token: String::new(),
        sign_in_url: String::new(),
    })
}

#[derive(Debug, Deserialize)]
struct InviteAcceptForm {
    token: String,
}

/// `POST /invite/accept` — explicit confirmation of an invite. Validates
/// CSRF, re-fetches the invite (so a state change between GET render
/// and POST is caught), verifies the session email still matches +
/// verified, then writes the membership row inside a transaction.
async fn invite_accept_post(
    State(state): State<AppState>,
    Csrf(csrf_token): Csrf,
    actx: AuditCtx,
    session: OptionalSession,
    ReqLocale(locale): ReqLocale,
    CsrfForm(form): CsrfForm<InviteAcceptForm>,
) -> Response {
    if form.token.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing token").into_response();
    }
    let Ok(Some(invite)) = orgs::fetch_invite(&state.db, &form.token).await else {
        return render_invalid_invite(&state, &csrf_token, locale, "Invite not found")
            .into_response();
    };
    if invite.is_accepted() {
        return render_invalid_invite(&state, &csrf_token, locale, "Invite already accepted")
            .into_response();
    }
    if invite.is_expired(chrono::Utc::now()) {
        return render_invalid_invite(&state, &csrf_token, locale, "Invite expired")
            .into_response();
    }
    let session = match session {
        OptionalSession::Ok { session, .. } => *session,
        _ => {
            return Redirect::to(&format!(
                "/invite/accept?token={}",
                crate::web::urlencode(&form.token)
            ))
            .into_response();
        }
    };
    let session_email = session.email();
    if session_email.to_lowercase() != invite.email.to_lowercase() {
        return render_invalid_invite(
            &state,
            &csrf_token,
            locale,
            "Sign in as the invited address to accept this invite",
        )
        .into_response();
    }
    let addrs = session.addresses();
    if !crate::backend::identity::address_is_verified(addrs, &session_email) {
        return render_invalid_invite(
            &state,
            &csrf_token,
            locale,
            "Please verify your email before accepting the invite",
        )
        .into_response();
    }
    let identity_id = session
        .identity
        .as_ref()
        .map(|i| i.id.clone())
        .unwrap_or_default();
    finalize_membership(
        &state,
        &csrf_token,
        locale,
        &invite,
        &identity_id,
        &session_email,
        addrs,
        &actx,
    )
    .await
}

#[derive(Debug, Deserialize)]
struct InviteFinalizeQuery {
    token: Option<String>,
}

/// `/invite/finalize?token=...`: landing after Kratos registration. Writes
/// no state; bounces back to the GET confirmation page so the side-effecting
/// accept stays behind an explicit POST.
async fn invite_finalize_get(
    State(_state): State<AppState>,
    Query(q): Query<InviteFinalizeQuery>,
    _headers: HeaderMap,
) -> Response {
    let Some(token) = q.token.filter(|t| !t.is_empty()) else {
        return Redirect::to("/").into_response();
    };
    Redirect::to(&format!(
        "/invite/accept?token={}",
        crate::web::urlencode(&token)
    ))
    .into_response()
}

#[allow(clippy::too_many_arguments)]
async fn finalize_membership(
    state: &AppState,
    csrf_token: &str,
    locale: crate::locale::LanguageIdentifier,
    invite: &orgs::OrgInvite,
    identity_id: &str,
    session_email: &str,
    addrs: Option<&[crate::backend::identity::VerifiableAddress]>,
    actx: &AuditCtx,
) -> Response {
    let role: Role = match invite.role.parse() {
        Ok(r) => r,
        Err(_) => {
            tracing::error!(
                invite_token = %invite.token,
                role = %invite.role,
                "invite carries an unknown role; refusing to finalize",
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::i18n::lookup(&locale, "invite-error-corrupt"),
            )
                .into_response();
        }
    };
    let drop_default = !state.cfg.admin.is_admin_actor(session_email, addrs);
    match crate::orgs::db::finalize_invite_txn(
        &state.db,
        &invite.token,
        &invite.org_id,
        identity_id,
        role,
        drop_default,
    )
    .await
    {
        Ok(crate::orgs::db::InviteFinalizeOutcome::Accepted(change)) => {
            let role_str = role.as_str();
            let _ = audit::log(
                &state.db,
                AuditEvent::new(action::ORG_INVITE_ACCEPTED)
                    .actor_user(identity_id, session_email)
                    .target(target_kind::ORG, invite.org_id.clone())
                    .with_ctx(actx)
                    .metadata(audit_metadata!(
                        "email" => &invite.email,
                        "role" => role_str,
                    )),
            )
            .await;
            let member_event = match change {
                MembershipChange::Added => Some(
                    AuditEvent::new(action::ORG_MEMBER_ADDED).metadata(audit_metadata!(
                        "org_id" => &invite.org_id,
                        "role" => role_str,
                        "via" => "invite",
                    )),
                ),
                MembershipChange::Upgraded => Some(
                    AuditEvent::new(action::ORG_MEMBER_ROLE_CHANGED).metadata(audit_metadata!(
                        "org_id" => &invite.org_id,
                        "new_role" => Role::Owner.as_str(),
                        "via" => "invite",
                    )),
                ),
                MembershipChange::Unchanged => None,
            };
            if let Some(event) = member_event {
                let _ = audit::log(
                    &state.db,
                    event
                        .actor_user(identity_id, session_email)
                        .target(target_kind::IDENTITY, identity_id.to_string())
                        .with_ctx(actx),
                )
                .await;
            }
            Redirect::to("/").into_response()
        }
        Ok(crate::orgs::db::InviteFinalizeOutcome::AlreadyAccepted) => {
            render_invalid_invite(state, csrf_token, locale, "Invite already accepted")
                .into_response()
        }
        Ok(crate::orgs::db::InviteFinalizeOutcome::OrgGone) => render_invalid_invite(
            state,
            csrf_token,
            locale,
            "This organization no longer exists",
        )
        .into_response(),
        Err(e) => {
            tracing::error!(error = ?e, "finalize_membership: txn failed");
            render_invalid_invite(state, csrf_token, locale, "Could not accept invite")
                .into_response()
        }
    }
}

fn random_invite_token() -> String {
    let bytes: [u8; 24] = rand::rng().random();
    hex::encode(bytes)
}

#[derive(Template)]
#[template(path = "invite/invalid.html")]
struct InvalidInviteTemplate {
    chrome: PageChrome,
    message: String,
}

fn render_invalid_invite(
    state: &AppState,
    csrf_token: &str,
    locale: crate::locale::LanguageIdentifier,
    message: &str,
) -> Response {
    render_invalid_invite_themed(state, csrf_token, locale, message, None)
}

/// Like [`render_invalid_invite`] but themed by `org` when the caller already
/// resolved the invite's target org (colors only, no tenant logo).
fn render_invalid_invite_themed(
    state: &AppState,
    csrf_token: &str,
    locale: crate::locale::LanguageIdentifier,
    message: &str,
    org: Option<&orgs::db::Org>,
) -> Response {
    let chrome = PageChrome::from_parts(state, String::new(), None, csrf_token.to_string(), locale);
    let chrome = match org {
        Some(o) => chrome.with_theme(theming::resolve(
            &theming::overrides_from_org(o),
            &theming::global_overrides(&state.cfg.brand),
        )),
        None => chrome,
    };
    render(&InvalidInviteTemplate {
        chrome,
        message: message.to_string(),
    })
}

/// Send the invite mail via polymail. Kratos's admin API has no one-off
/// courier endpoint in v26+ (405), so Forseti mail uses its own `[email]`
/// provider config.
pub async fn send_invite_email(
    mailer: &crate::mailer::Transport,
    recipient: &str,
    accept_url: &str,
    cfg: &crate::config::AppConfig,
    org_name: &str,
    inviter_email: &str,
    role: &str,
) -> anyhow::Result<()> {
    let (subject, body) = build_invite_email(
        &cfg.brand.name,
        org_name,
        inviter_email,
        role,
        accept_url,
        cfg.orgs.invite_ttl_days,
    );
    mailer.send_text(recipient, &subject, &body).await
}

/// Pure `(subject, body)` builder, split from [`send_invite_email`] so tests
/// can lock the strings without an SMTP transport.
pub(crate) fn build_invite_email(
    brand_name: &str,
    org_name: &str,
    inviter_email: &str,
    role: &str,
    accept_url: &str,
    ttl_days: i64,
) -> (String, String) {
    let org_name = crate::mailer::sanitize_line(org_name);
    let inviter_email = crate::mailer::sanitize_line(inviter_email);
    let subject = format!("{inviter_email} invited you to {org_name} on {brand_name}");
    let body = format!(
        "Hello,\n\n{inviter_email} has invited you to join \"{org_name}\" on {brand_name} as {role}.\n\nAccept the invite by visiting:\n\n  {accept_url}\n\nThis invite expires in {ttl_days} days.\n\nIf you weren't expecting this email, you can safely ignore it.\n",
    );
    (subject, body)
}

#[cfg(test)]
mod invite_email_tests {
    //! Locks the invite email's subject + body shape (inviter, org, brand, role).
    use super::build_invite_email;

    #[test]
    fn invite_email_renders_subject_with_all_context() {
        let (subject, _body) = build_invite_email(
            "PortalCo",
            "Acme Engineering",
            "alice@acme.example",
            "owner",
            "https://example.test/invite/accept?token=opaque",
            7,
        );
        assert_eq!(
            subject, "alice@acme.example invited you to Acme Engineering on PortalCo",
            "subject must carry inviter, org name, and brand name",
        );
    }

    #[test]
    fn invite_email_renders_body_with_role_and_accept_url() {
        let (_subject, body) = build_invite_email(
            "PortalCo",
            "Acme Engineering",
            "alice@acme.example",
            "owner",
            "https://example.test/invite/accept?token=opaque",
            7,
        );
        assert!(
            body.contains("alice@acme.example has invited you to join \"Acme Engineering\" on PortalCo as owner"),
            "body must spell out inviter / org / brand / role; got: {body}",
        );
        assert!(
            body.contains("https://example.test/invite/accept?token=opaque"),
            "body must embed the accept URL verbatim; got: {body}",
        );
        assert!(
            body.contains("This invite expires in 7 days"),
            "body must mention the TTL; got: {body}",
        );
    }

    #[test]
    fn invite_email_passes_member_role_through() {
        let (_subject, body) = build_invite_email(
            "PortalCo",
            "Acme",
            "bob@acme.example",
            "member",
            "https://example.test/invite/accept?token=xyz",
            7,
        );
        assert!(
            body.contains("as member"),
            "non-owner role must propagate; got: {body}",
        );
    }

    #[test]
    fn invite_email_strips_newlines_from_org_name() {
        let (subject, body) = build_invite_email(
            "PortalCo",
            "Acme\r\nBcc: x",
            "alice@acme.example\nCc: y",
            "owner",
            "https://example.test/invite/accept?token=opaque",
            7,
        );
        assert!(
            !subject.contains(['\r', '\n']),
            "subject must not carry an injected newline; got: {subject:?}",
        );
        assert!(
            body.contains("join \"Acme  Bcc: x\" on PortalCo"),
            "body must carry the org name on one line; got: {body:?}",
        );
        assert!(
            !body.contains('\r'),
            "body must not carry a CR; got: {body:?}"
        );
        assert!(
            body.contains("alice@acme.example Cc: y has invited you"),
            "inviter email must be on one line; got: {body:?}",
        );
    }
}

#[cfg(test)]
mod accept_tests {
    use axum::http::StatusCode;

    use crate::audit::action;
    use crate::orgs::test_harness::{Actor, OrgHarness};
    use crate::orgs::{self, Role};

    async fn accept(h: &OrgHarness, actor: &Actor, token: &str) {
        let page = h.get(&format!("/invite/accept?token={token}"), actor).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(
            page.body
                .contains(&format!("name=\"token\" value=\"{token}\""))
        );
        let resp = h
            .post_form("/invite/accept", actor, &[("token", token)])
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), Some("/"));
    }

    #[tokio::test]
    async fn accept_audits_added_upgraded_and_unchanged_members() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        let fresh = Actor::new("ident-new", "new@acme.test");
        let member = Actor::new("ident-member", "member@acme.test");
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "acme-id", Role::Member)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        for (token, actor, role) in [
            ("tok-new", &fresh, Role::Member),
            ("tok-member", &member, Role::Owner),
            ("tok-owner", &owner, Role::Member),
        ] {
            orgs::insert_invite(h.db(), token, "acme-id", &actor.email, role, None, 7)
                .await
                .unwrap();
            accept(&h, actor, token).await;
        }

        assert_eq!(h.audit(action::ORG_INVITE_ACCEPTED).await.len(), 3);
        let added = h.audit(action::ORG_MEMBER_ADDED).await;
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].target_id.as_deref(), Some("ident-new"));
        let changed = h.audit(action::ORG_MEMBER_ROLE_CHANGED).await;
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].target_id.as_deref(), Some("ident-member"));
        let meta: serde_json::Value = serde_json::from_str(&changed[0].metadata).unwrap();
        assert_eq!(meta["via"], "invite");
        assert_eq!(meta["new_role"], "owner");
        assert_eq!(meta["org_id"], "acme-id");
        assert_eq!(
            orgs::org_role(h.db(), "ident-owner", "acme-id").await,
            Some(Role::Owner)
        );
    }

    #[tokio::test]
    async fn an_invite_into_a_deleted_org_adds_nobody() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        let actor = Actor::new("ident-new", "new@acme.test");
        orgs::insert_invite(
            h.db(),
            "tok",
            "acme-id",
            &actor.email,
            Role::Member,
            None,
            7,
        )
        .await
        .unwrap();
        h.lose_orgs_at_the_lock().await;

        let resp = h
            .post_form("/invite/accept", &actor, &[("token", "tok")])
            .await;
        assert!(
            resp.body.contains("This organization no longer exists"),
            "{}",
            resp.body
        );
        assert_eq!(
            orgs::org_role(h.db(), &actor.identity_id, "acme-id").await,
            None
        );
        assert!(h.audit(action::ORG_INVITE_ACCEPTED).await.is_empty());
        assert!(h.audit(action::ORG_MEMBER_ADDED).await.is_empty());
    }

    #[tokio::test]
    async fn another_account_signs_out_through_the_account_switch() {
        let h = OrgHarness::new().await;
        anonymous_page(&h).await;
        let other = Actor::new("ident-other", "other@acme.test");
        let page = h.get("/invite/accept?token=tok", &other).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        for part in [
            "Sign out and continue as new@acme.test",
            "action=\"/accounts/switch\"",
            "name=\"identity_id\" value=\"\"",
            "name=\"return_to\" value=\"/invite/accept?token=tok\"",
        ] {
            assert!(page.body.contains(part), "{part}: {}", page.body);
        }
        assert!(!page.body.contains("/logout?"), "{}", page.body);

        #[cfg(feature = "identity-native")]
        {
            let fields = [
                ("identity_id", ""),
                ("return_to", "/invite/accept?token=tok"),
            ];
            let resp = h.post_form("/accounts/switch", &other, &fields).await;
            assert_eq!(
                resp.location(),
                Some("/login?return_to=%2Finvite%2Faccept%3Ftoken%3Dtok")
            );
        }
    }

    const SIGN_IN: &str = "/login?return_to=http%3A%2F%2Flocalhost%3A3000%2Finvite%2Ffinalize%3Ftoken%3Dtok&#38;login_hint=new%40acme.test";

    async fn anonymous_page(h: &OrgHarness) -> String {
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        orgs::insert_invite(
            h.db(),
            "tok",
            "acme-id",
            "new@acme.test",
            Role::Member,
            None,
            7,
        )
        .await
        .unwrap();
        let page = h.get_anonymous("/invite/accept?token=tok").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    }

    #[tokio::test]
    async fn an_anonymous_invitee_is_offered_registration_and_sign_in() {
        let body = anonymous_page(&OrgHarness::new().await).await;
        assert!(body.contains("Create account"), "{body}");
        assert!(body.contains(&format!("href=\"{SIGN_IN}\"")), "{body}");
        assert!(body.contains("Already have an account?"), "{body}");
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn an_anonymous_invitee_only_signs_in_while_registration_is_closed() {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.identity.registration_enabled = false;
        let body = anonymous_page(&OrgHarness::with_config(cfg).await).await;
        assert!(!body.contains("Create account"), "{body}");
        assert!(!body.contains("/registration"), "{body}");
        assert!(!body.contains("Already have an account?"), "{body}");
        assert_eq!(
            body.matches(&format!("href=\"{SIGN_IN}\"")).count(),
            1,
            "{body}"
        );
        assert!(body.contains(">Sign in</a>"), "{body}");
    }
}

#[cfg(test)]
mod invite_post_tests {
    use axum::http::{StatusCode, header};

    use crate::audit::action;
    use crate::config::AppConfig;
    use crate::orgs::db::invite_token_hash;
    use crate::orgs::test_harness::{Actor, OrgHarness};
    use crate::orgs::{self, Role};

    const SEND_FAILED: &str = "Invite email could not be sent";

    /// Creates `org_id` (slug `slug`) with `ident-{slug}` as owner.
    async fn owned_org(h: &OrgHarness, org_id: &str, slug: &str) -> Actor {
        orgs::create_org(h.db(), org_id, slug, slug, None)
            .await
            .unwrap();
        let owner = Actor::new(&format!("ident-{slug}"), &format!("owner@{slug}.test"));
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, org_id, Role::Owner)
            .await
            .unwrap();
        owner
    }

    #[tokio::test]
    async fn invite_is_refused_when_mail_is_off() {
        let h = OrgHarness::new().await;
        assert!(!h.state.mailer.is_enabled());
        let owner = owned_org(&h, "org-mailoff", "mailoff").await;
        let email = "refused@mailoff.test";
        let resp = h
            .post_form(
                "/settings/organizations/mailoff/members/invite",
                &owner,
                &[("email", email), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(
            resp.location(),
            Some("/settings/organizations/mailoff/members")
        );
        assert!(
            orgs::list_org_invites(h.db(), "org-mailoff")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(h.audit(action::ORG_INVITE_CREATED).await.is_empty());
        let page = h.follow(&resp, &owner).await;
        assert!(page.body.contains(SEND_FAILED), "{}", page.body);

        let orgs_cfg = &h.state.cfg.orgs;
        for _ in 0..orgs_cfg.invites_per_recipient_per_hour {
            assert!(h.state.limits.invite_recipient.admit(email));
        }
        for _ in 0..orgs_cfg.invites_per_org_per_hour {
            assert!(h.state.limits.invite_org.admit("org-mailoff"));
        }
    }

    #[tokio::test]
    async fn a_grace_license_refuses_a_named_org_invite() {
        use crate::commercial::license::{Feature, License, LicenseStatus};
        let license = crate::commercial::LicenseHandle::new(
            LicenseStatus::Grace(License {
                license_id: "test".into(),
                customer: "Test Co".into(),
                email: "t@example.com".into(),
                issued_at: chrono::Utc::now() - chrono::Duration::days(40),
                expires_at: Some(chrono::Utc::now() - chrono::Duration::days(1)),
                features: vec![Feature::Orgs],
                max_orgs: None,
                max_seats: None,
            }),
            crate::commercial::GRACE_DAYS,
        );
        let h = OrgHarness::with_license(AppConfig::test_fixture(), license).await;
        let owner = owned_org(&h, "org-grace", "grace").await;
        let resp = h
            .post_form(
                "/settings/organizations/grace/members/invite",
                &owner,
                &[("email", "new@grace.test"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(
            resp.location(),
            Some("/settings/organizations/grace/members")
        );
        assert!(
            orgs::list_org_invites(h.db(), "org-grace")
                .await
                .unwrap()
                .is_empty()
        );
        let page = h.follow(&resp, &owner).await;
        assert!(
            page.body
                .contains("Invites to this organization are paused"),
            "{}",
            page.body
        );

        // The Default org is OSS: grace does not gate its invites.
        orgs::db::add_member_race_safe(
            h.db(),
            &owner.identity_id,
            orgs::DEFAULT_ORG_ID,
            Role::Owner,
        )
        .await
        .unwrap();
        let default = h
            .post_form(
                "/settings/organization/members/invite",
                &owner,
                &[("email", "not-an-address"), ("role", "member")],
            )
            .await;
        let page = h.follow(&default, &owner).await;
        assert!(
            page.body.contains("Enter a valid email address"),
            "{}",
            page.body
        );
    }

    /// Mail is on, every send fails.
    fn unreachable_mail() -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = Some(
            serde_json::from_str(
                r#"{"from_address":"noreply@forseti.test","provider":"smtp","host":"127.0.0.1","port":1,"tls":"none"}"#,
            )
            .unwrap(),
        );
        cfg
    }

    #[tokio::test]
    async fn an_unverified_owner_cannot_invite() {
        let h = OrgHarness::with_config(unreachable_mail()).await;
        let mut owner = owned_org(&h, "org-unv", "unv").await;
        owner.verified = false;
        orgs::db::add_member_race_safe(
            h.db(),
            &owner.identity_id,
            orgs::DEFAULT_ORG_ID,
            Role::Owner,
        )
        .await
        .unwrap();
        for (base, back) in [
            (
                "/settings/organizations/unv/members",
                "%2Fsettings%2Forganizations%2Funv%2Fmembers",
            ),
            (
                "/settings/organization/members",
                "%2Fsettings%2Forganization%2Fmembers",
            ),
        ] {
            let resp = h
                .post_form(
                    &format!("{base}/invite"),
                    &owner,
                    &[("email", "new@unv.test"), ("role", "member")],
                )
                .await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
            assert_eq!(
                resp.location(),
                Some(format!("/verification?return_to={back}").as_str())
            );
        }
        for _ in 0..h.state.cfg.orgs.invites_per_recipient_per_hour {
            assert!(h.state.limits.invite_recipient.admit("new@unv.test"));
        }
    }

    #[tokio::test]
    async fn an_org_over_its_quota_leaves_the_recipients_quota_alone() {
        let mut cfg = unreachable_mail();
        cfg.orgs.invites_per_org_per_hour = 1;
        let h = OrgHarness::with_config(cfg).await;
        let owner = owned_org(&h, "org-quota", "quota").await;
        let second = Actor::new("ident-second", "second-owner@quota.test");
        orgs::db::add_member_race_safe(h.db(), &second.identity_id, "org-quota", Role::Owner)
            .await
            .unwrap();
        let invite = async |by: &Actor, email: &str| {
            h.post_form(
                "/settings/organizations/quota/members/invite",
                by,
                &[("email", email), ("role", "member")],
            )
            .await
        };
        invite(&owner, "first@quota.test").await;
        let refused = invite(&second, "second@quota.test").await;
        let page = h.follow(&refused, &second).await;
        assert!(
            page.body
                .contains("This organization has sent too many invites"),
            "{}",
            page.body
        );
        for _ in 0..h.state.cfg.orgs.invites_per_recipient_per_hour {
            assert!(h.state.limits.invite_recipient.admit("second@quota.test"));
        }
    }

    #[tokio::test]
    async fn invites_from_one_person_across_orgs_share_a_quota() {
        let mut cfg = unreachable_mail();
        cfg.orgs.invites_per_org_per_hour = 2;
        let h = OrgHarness::with_config(cfg).await;
        let owner = owned_org(&h, "org-a", "qa").await;
        let other = owned_org(&h, "org-b", "qb").await;
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "org-b", Role::Owner)
            .await
            .unwrap();
        let invite = async |slug: &str, by: &Actor, email: &str| {
            let uri = format!("/settings/organizations/{slug}/members/invite");
            let fields = [("email", email), ("role", "member")];
            let resp = h.post_form(&uri, by, &fields).await;
            h.follow(&resp, by).await.body
        };
        for email in ["one@q.test", "two@q.test"] {
            let page = invite("qa", &owner, email).await;
            assert!(page.contains(SEND_FAILED), "{page}");
        }
        for _ in 0..2 {
            let page = invite("qb", &owner, "three@q.test").await;
            assert!(page.contains("You have sent too many emails"), "{page}");
        }
        for _ in 0..h.state.cfg.orgs.invites_per_recipient_per_hour {
            assert!(h.state.limits.invite_recipient.admit("three@q.test"));
        }
        for email in ["four@q.test", "five@q.test"] {
            let page = invite("qb", &other, email).await;
            assert!(page.contains(SEND_FAILED), "{page}");
        }
    }

    #[tokio::test]
    async fn an_invite_whose_org_went_away_is_forbidden() {
        let h = OrgHarness::with_config(unreachable_mail()).await;
        let owner = owned_org(&h, "org-late", "late").await;
        h.lose_orgs_at_the_lock().await;
        let resp = h
            .post_form(
                "/settings/organizations/late/members/invite",
                &owner,
                &[("email", "new@late.test"), ("role", "owner")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    }

    /// Mail goes to an SMTP server that accepts everything.
    async fn accepting_mail() -> AppConfig {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read, mut write) = stream.split();
                    let mut lines = BufReader::new(read).lines();
                    let mut in_body = false;
                    write.write_all(b"220 stub\r\n").await.unwrap();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if in_body && line != "." {
                            continue;
                        }
                        in_body = line == "DATA";
                        let reply: &[u8] = if in_body {
                            b"354 go\r\n"
                        } else {
                            b"250 ok\r\n"
                        };
                        if write.write_all(reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let mut cfg = unreachable_mail();
        let email = serde_json::json!({
            "from_address": "noreply@forseti.test",
            "provider": "smtp",
            "host": "127.0.0.1",
            "port": port,
            "tls": "none",
        });
        cfg.email = Some(serde_json::from_value(email).unwrap());
        cfg
    }

    #[tokio::test]
    async fn a_reinvite_replaces_the_older_link_once_its_mail_is_sent() {
        for (cfg, mailed) in [(accepting_mail().await, true), (unreachable_mail(), false)] {
            let h = OrgHarness::with_config(cfg).await;
            let owner = owned_org(&h, "org-re", "re").await;
            let invitee = Actor::new("ident-new", "new@re.test");
            orgs::insert_invite(
                h.db(),
                "raw-old",
                "org-re",
                &invitee.email,
                Role::Owner,
                None,
                7,
            )
            .await
            .unwrap();
            let resp = h
                .post_form(
                    "/settings/organizations/re/members/invite",
                    &owner,
                    &[("email", " New@re.test"), ("role", "member")],
                )
                .await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);

            let pending = orgs::list_org_invites(h.db(), "org-re").await.unwrap();
            let roles: Vec<&str> = pending.iter().map(|i| i.role.as_str()).collect();
            assert_eq!(roles, [if mailed { "member" } else { "owner" }]);
            let page = h.get("/invite/accept?token=raw-old", &invitee).await;
            assert_eq!(
                page.body.contains("Invite not found"),
                mailed,
                "{}",
                page.body
            );
        }
    }

    #[tokio::test]
    async fn invite_is_deleted_when_the_send_fails() {
        let h = OrgHarness::with_config(unreachable_mail()).await;
        let owner = owned_org(&h, "org-sendfail", "sendfail").await;
        let resp = h
            .post_form(
                "/settings/organizations/sendfail/members/invite",
                &owner,
                &[("email", "lost@sendfail.test"), ("role", "owner")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert!(
            orgs::list_org_invites(h.db(), "org-sendfail")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(h.audit(action::ORG_INVITE_CREATED).await.is_empty());
        let page = h.follow(&resp, &owner).await;
        assert!(page.body.contains(SEND_FAILED), "{}", page.body);
    }

    #[tokio::test]
    async fn revoke_removes_a_pending_invite_and_audits() {
        let h = OrgHarness::new().await;
        let owner = owned_org(&h, "org-rev", "rev").await;
        orgs::create_org(h.db(), "org-other", "other", "other", None)
            .await
            .unwrap();
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "org-other", Role::Owner)
            .await
            .unwrap();
        orgs::insert_invite(
            h.db(),
            "raw-rev",
            "org-rev",
            "demoted@rev.test",
            Role::Owner,
            None,
            7,
        )
        .await
        .unwrap();
        orgs::insert_invite(
            h.db(),
            "raw-other",
            "org-other",
            "x@other.test",
            Role::Member,
            None,
            7,
        )
        .await
        .unwrap();
        let hash = invite_token_hash("raw-rev");
        let uri = "/settings/organizations/rev/members/invite/revoke";

        let page = h.get("/settings/organizations/rev/members", &owner).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(page.body.contains("demoted@rev.test"));
        assert!(page.body.contains(&format!("name=\"id\" value=\"{hash}\"")));
        assert!(page.body.contains(uri));
        assert!(!page.body.contains("raw-rev"));

        // The listed id is the stored hash, which the accept path re-hashes.
        let invitee = Actor::new("ident-demoted", "demoted@rev.test");
        let accept = h
            .get(&format!("/invite/accept?token={hash}"), &invitee)
            .await;
        assert!(accept.body.contains("Invite not found"), "{}", accept.body);

        let member = Actor::new("ident-plain", "plain@rev.test");
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "org-rev", Role::Member)
            .await
            .unwrap();
        let forbidden = h.post_form(uri, &member, &[("id", &hash)]).await;
        assert_eq!(forbidden.status, StatusCode::FORBIDDEN);

        let other_hash = invite_token_hash("raw-other");
        for id in ["raw-rev", other_hash.as_str()] {
            let resp = h.post_form(uri, &owner, &[("id", id)]).await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        }
        assert!(
            orgs::fetch_invite(h.db(), "raw-rev")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            orgs::fetch_invite(h.db(), "raw-other")
                .await
                .unwrap()
                .is_some()
        );
        assert!(h.audit(action::ORG_INVITE_REVOKED).await.is_empty());

        let resp = h.post_form(uri, &owner, &[("id", &hash)]).await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), Some("/settings/organizations/rev/members"));
        assert!(
            orgs::fetch_invite(h.db(), "raw-rev")
                .await
                .unwrap()
                .is_none()
        );
        let revoked = h.audit(action::ORG_INVITE_REVOKED).await;
        assert_eq!(revoked.len(), 1);
        assert_eq!(revoked[0].target_id.as_deref(), Some("org-rev"));
        let meta: serde_json::Value = serde_json::from_str(&revoked[0].metadata).unwrap();
        assert_eq!(meta["email"], "demoted@rev.test");
        assert_eq!(meta["role"], "owner");
    }

    #[tokio::test]
    async fn members_page_renders_the_flash() {
        let h = OrgHarness::new().await;
        let owner = Actor::new("ident-default-owner", "owner@default.test");
        orgs::db::add_member_race_safe(
            h.db(),
            &owner.identity_id,
            orgs::DEFAULT_ORG_ID,
            Role::Owner,
        )
        .await
        .unwrap();
        let resp = h
            .post_form(
                "/settings/organization/members/invite",
                &owner,
                &[("email", "not-an-address"), ("role", "member")],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), Some("/settings/organization/members"));

        let page = h.follow(&resp, &owner).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(
            page.body.contains("Enter a valid email address"),
            "{}",
            page.body
        );
        let cleared = page
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.contains("Expires=Thu, 01 Jan 1970"));
        assert!(cleared, "the flash is one-shot");
    }
}
