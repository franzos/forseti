//! Members page — list + role + remove. Includes pending-invites.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::{Deserialize, Serialize};

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireSession};
use crate::identity::delete::identity_verified_emails;
use crate::orgs::{self, MemberWrite, Org, Role};
use crate::page_chrome::{PageChrome, ThemedChrome};
use crate::render::render;
use crate::state::AppState;

use super::{
    OrgSlug, SettingsCtx, build_nav, require_org_license, require_org_owner_with_license,
    resolve_org_or_404, settings_ctx,
};

/// External orgs hard-enforce an admins-only member directory (spec §4); any
/// other visibility is rejected for them. Internal orgs allow any policy.
fn visibility_allowed(
    mode: crate::orgs::AccessMode,
    policy: crate::orgs::visibility::MemberVisibility,
) -> bool {
    match mode {
        crate::orgs::AccessMode::External => {
            policy == crate::orgs::visibility::MemberVisibility::AdminsOnly
        }
        crate::orgs::AccessMode::Internal => true,
    }
}

#[derive(Serialize, Clone)]
struct MemberView {
    identity_id: String,
    email: String,
    /// "First Last" composite. Empty when no `traits.name`; template falls
    /// back to the email.
    display_name: String,
    role: String,
    /// Human-friendly relative timestamp.
    added_at: String,
    /// True for the viewing user's own row. Drives the "(you)" hint.
    is_self: bool,
    /// External avatar URL. Empty falls through to `identicon_svg`.
    avatar_url: String,
    /// Deterministic SVG identicon, inlined via `|safe`. Always present.
    identicon_svg: String,
    /// Member has opted out of the directory; shown to owners as a badge.
    hidden: bool,
}

#[derive(Serialize, Clone)]
struct InviteView {
    /// Stored token hash; the revoke form posts it back.
    id: String,
    email: String,
    role: String,
    expires_at: String,
    invited_at: String,
}

#[derive(Template)]
#[template(path = "orgs/members.html")]
struct MembersTemplate {
    chrome: PageChrome,
    org: Org,
    members: Vec<MemberView>,
    invites: Vec<InviteView>,
    is_default: bool,
    is_owner: bool,
    /// Active directory-visibility policy; drives the policy statement shown
    /// to non-owners.
    visibility: String,
    /// Gates whether the name links to `/users/{id}`; avatar always renders.
    profiles_enabled: bool,
    nav: orgs::nav::OrgNav,
    flash: String,
    /// 1-indexed page of the raw member rows, clamped to `1..=pages`.
    page: i64,
    pages: i64,
    /// Every member of the org, before the visibility filter.
    total: i64,
    /// The member query failed; shown instead of an empty list.
    load_error: bool,
}

const MEMBERS_PAGE_SIZE: i64 = 100;

#[derive(Debug, Deserialize)]
pub(super) struct PageQuery {
    #[serde(default)]
    page: Option<i64>,
}

pub(super) async fn members(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
    sess: RequireSession,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    themed: ThemedChrome,
) -> Response {
    let ctx = settings_ctx(&sess, &themed.chrome.csrf_token, locale);
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    if let Err(r) = require_org_license(&state, &ctx.csrf_token, &ctx.user_email, &target.org.id) {
        return r;
    }
    let role = orgs::org_role(&state.db, &ctx.identity_id, &target.org.id).await;
    let admin_aal2 = state
        .cfg
        .admin
        .is_admin_actor(&ctx.user_email, sess.session.addresses())
        && sess.session.satisfies_aal2();
    if role.is_none() && !admin_aal2 {
        return (StatusCode::NOT_FOUND, "unknown organization").into_response();
    }
    let (flash, clear_flash) = state.take_flash(&headers, &format!("{}/members", target.base_path));
    let resp = render_members(
        &state,
        &headers,
        &ctx,
        target.org,
        role,
        admin_aal2,
        &themed.memberships,
        themed.chrome,
        flash,
        query.page.unwrap_or(1),
    )
    .await;
    crate::flash::attach_set_cookie(resp, clear_flash)
}

#[allow(clippy::too_many_arguments)]
async fn render_members(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &SettingsCtx,
    org: Org,
    role: Option<Role>,
    admin_aal2: bool,
    memberships: &[orgs::Membership],
    chrome: PageChrome,
    flash: String,
    requested_page: i64,
) -> Response {
    let org_id = &org.id;
    let is_owner = role == Some(Role::Owner);
    let policy = crate::orgs::visibility::parse_visibility(&org.member_visibility);
    let co: std::collections::HashSet<String> =
        if policy == crate::orgs::visibility::MemberVisibility::SameGroup {
            crate::orgs::teams::co_team_member_ids(&state.db, &org.id, &ctx.identity_id)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect()
        } else {
            std::collections::HashSet::new()
        };
    // Pages over the raw rows; the visibility filter below can leave a
    // non-owner with a short page.
    let loaded = match orgs::count_members(&state.db, org_id).await {
        Ok(total) => {
            let pages = ((total + MEMBERS_PAGE_SIZE - 1) / MEMBERS_PAGE_SIZE).max(1);
            let page = requested_page.clamp(1, pages);
            let offset = (page - 1) * MEMBERS_PAGE_SIZE;
            orgs::list_member_profiles(
                &state.db,
                &state.identity,
                org_id,
                MEMBERS_PAGE_SIZE,
                offset,
            )
            .await
            .map(|triples| (total, pages, page, triples))
        }
        Err(e) => Err(e),
    };
    let (total, pages, page, triples, load_error) = match loaded {
        Ok((total, pages, page, triples)) => (total, pages, page, triples, false),
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org_id, "members page: member query failed");
            (0, 1, 1, Vec::new(), true)
        }
    };
    let profiles_enabled = state.cfg.profiles.enabled;
    // One query, skipped when profiles are off so OSS doesn't pay for it.
    let profiles_by_id = if profiles_enabled {
        let ids: Vec<&str> = triples
            .iter()
            .map(|(m, _, _)| m.identity_id.as_str())
            .collect();
        crate::profiles::fetch_many(&state.db, &ids)
            .await
            .unwrap_or_default()
    } else {
        std::collections::HashMap::new()
    };
    let mut members: Vec<MemberView> = Vec::with_capacity(triples.len());
    for (m, email, display_name) in triples {
        let is_self = m.identity_id == ctx.identity_id;
        let hidden = m.hidden_from_directory != 0;
        if !crate::orgs::visibility::visible(
            policy,
            is_self,
            is_owner,
            admin_aal2,
            hidden,
            co.contains(&m.identity_id),
        ) {
            continue;
        }
        let avatar_url = profiles_by_id
            .get(&m.identity_id)
            .and_then(|p| p.avatar_url.as_deref())
            .and_then(|u| crate::web::safe_external_uri(u, false))
            .unwrap_or_default();
        let identicon_svg = crate::profiles::identicon::render(&m.identity_id);
        members.push(MemberView {
            is_self,
            identity_id: m.identity_id,
            email,
            display_name,
            role: m.role,
            added_at: crate::format::humanise_timestamp(&ctx.locale, &m.added_at),
            avatar_url,
            identicon_svg,
            hidden,
        });
    }
    // Pending invites are owner-only; non-owners get an empty list.
    let invites: Vec<InviteView> = if is_owner {
        orgs::list_org_invites(&state.db, org_id)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|i| InviteView {
                id: i.token,
                email: i.email,
                role: i.role,
                expires_at: crate::format::humanise_timestamp(&ctx.locale, &i.expires_at),
                invited_at: crate::format::humanise_timestamp(&ctx.locale, &i.created_at),
            })
            .collect()
    } else {
        Vec::new()
    };
    let nav = build_nav(state, headers, &ctx.identity_id, Some(memberships)).await;
    let visibility = policy.as_str().to_string();
    let mut resp = render(&MembersTemplate {
        chrome,
        is_default: org.id == orgs::DEFAULT_ORG_ID,
        org,
        members,
        invites,
        is_owner,
        visibility,
        profiles_enabled,
        nav,
        flash,
        page,
        pages,
        total,
        load_error,
    });
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    resp
}

#[derive(Debug, Deserialize)]
pub(super) struct RoleForm {
    role: String,
}

/// Org slug (`None` for Default) + the member identity being acted on, bundled
/// to keep the handlers under clippy's argument limit. Deserialized from the
/// route path; `slug` is absent on the singular Default-org route.
#[derive(Deserialize)]
pub(super) struct MemberTarget {
    #[serde(default)]
    pub(super) slug: Option<String>,
    pub(super) identity_id: String,
}

/// `None` when the write happened.
fn refused_member_write(
    written: anyhow::Result<MemberWrite>,
    last_owner: &'static str,
) -> Option<Response> {
    let refusal = match written {
        Ok(MemberWrite::Done) => return None,
        Ok(MemberWrite::LastOwner) => (StatusCode::CONFLICT, last_owner),
        Ok(MemberWrite::NotMember | MemberWrite::OrgGone) => (StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::error!(error = ?e, "membership write failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "save failed")
        }
    };
    Some(refusal.into_response())
}

pub(super) async fn members_role(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<RoleForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let Ok(role) = form.role.parse::<Role>() else {
        return (StatusCode::BAD_REQUEST, "invalid role").into_response();
    };
    let written = orgs::update_role(&state.db, org_id, &target_identity, role).await;
    if let Some(refusal) = refused_member_write(written, "cannot demote the last owner") {
        return refusal;
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_MEMBER_ROLE_CHANGED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, target_identity.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
                "new_role" => role.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct VisibilityForm {
    visibility: String,
}

pub(super) async fn members_visibility(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<VisibilityForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let Ok(policy) = form
        .visibility
        .parse::<crate::orgs::visibility::MemberVisibility>()
    else {
        return (StatusCode::BAD_REQUEST, "invalid visibility").into_response();
    };
    // same_group only makes sense once at least one team exists; otherwise
    // it silently hides every peer from every non-owner (no team to share).
    if policy == crate::orgs::visibility::MemberVisibility::SameGroup
        && crate::orgs::teams::list_teams(&state.db, org_id)
            .await
            .unwrap_or_default()
            .is_empty()
    {
        return (
            StatusCode::BAD_REQUEST,
            "create a team before restricting to same-group",
        )
            .into_response();
    }
    let access_mode = crate::orgs::parse_access_mode(&target.org.access_mode);
    if !visibility_allowed(access_mode, policy) {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::ORG_VISIBILITY_CHANGED)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::ORG, org_id.clone())
                .with_ctx(&actx)
                .severity(audit::severity::WARNING)
                .failed("visibility_loosening_blocked")
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                    "attempted_visibility" => policy.as_str(),
                )),
        )
        .await;
        return (
            StatusCode::BAD_REQUEST,
            "external organizations keep the member directory administrators-only",
        )
            .into_response();
    }
    if let Err(e) = orgs::set_member_visibility(&state.db, org_id, policy).await {
        tracing::error!(error = ?e, "set_member_visibility failed");
    } else {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::ORG_VISIBILITY_CHANGED)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::ORG, org_id.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                    "visibility" => policy.as_str(),
                )),
        )
        .await;
    }
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct HiddenForm {
    hidden: String,
}

pub(super) async fn members_hidden(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSession,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<HiddenForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    // Owner may toggle anyone; a non-owner may only toggle their own row.
    let is_owner = orgs::org_role(&state.db, actor, org_id).await == Some(Role::Owner);
    if !is_owner && actor != &target_identity {
        return (StatusCode::FORBIDDEN, "owner role required").into_response();
    }
    if orgs::org_role(&state.db, &target_identity, org_id)
        .await
        .is_none()
    {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }
    let hidden = form.hidden == "true";
    let changed = orgs::set_member_hidden(&state.db, org_id, &target_identity, hidden)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = ?e, "set_member_hidden failed");
            false
        });
    if changed {
        let act = if hidden {
            action::ORG_MEMBER_DIRECTORY_HIDDEN
        } else {
            action::ORG_MEMBER_DIRECTORY_UNHIDDEN
        };
        let _ = audit::log(
            &state.db,
            AuditEvent::new(act)
                .actor_user(actor.as_str(), actor_email.as_str())
                .target(target_kind::IDENTITY, target_identity.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                )),
        )
        .await;
    }
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

pub(super) async fn members_remove(
    State(state): State<AppState>,
    Path(MemberTarget {
        slug,
        identity_id: target_identity,
    }): Path<MemberTarget>,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, actor, actor_email, org_id).await
    {
        return r;
    }
    let written = async {
        let emails = identity_verified_emails(&state.identity, &target_identity).await?;
        orgs::remove_member(&state.db, org_id, &target_identity, &emails).await
    }
    .await;
    if let Some(refusal) = refused_member_write(written, "cannot remove the last owner") {
        return refusal;
    }
    // Floor maintenance: leaving a genuine last non-default org re-homes the
    // ex-member into Default (as Member). No-op for an operator who still
    // holds a Default Owner row (the swallowed duplicate keeps Owner).
    if org_id != orgs::DEFAULT_ORG_ID
        && let Err(e) =
            crate::orgs::db::add_default_floor_member_txn(&state.db, &target_identity).await
    {
        tracing::error!(error = ?e, identity_id = %target_identity, "failed to re-add Default floor on member removal");
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_MEMBER_REMOVED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, target_identity.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/members", target.base_path)).into_response()
}

#[cfg(test)]
mod members_page_tests {
    use axum::http::StatusCode;

    use crate::audit::action;
    use crate::config::AppConfig;
    use crate::orgs::test_harness::{Actor, OrgHarness, insert_bulk_members};
    use crate::orgs::{self, Role};

    #[tokio::test]
    async fn hiding_yourself_again_writes_no_second_audit_row() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "org-1", "acme", "Acme", None)
            .await
            .unwrap();
        let member = Actor::new("ident-1", "u@acme.test");
        orgs::db::add_member_race_safe(h.db(), &member.identity_id, "org-1", Role::Member)
            .await
            .unwrap();
        let uri = "/settings/organizations/acme/members/ident-1/hidden";
        for hidden in ["false", "true", "true", "true", "false", "false"] {
            let resp = h.post_form(uri, &member, &[("hidden", hidden)]).await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        }
        for act in [
            action::ORG_MEMBER_DIRECTORY_HIDDEN,
            action::ORG_MEMBER_DIRECTORY_UNHIDDEN,
        ] {
            assert_eq!(h.audit(act).await.len(), 1, "{act}");
        }
    }

    #[tokio::test]
    async fn members_page_two_lists_the_rest() {
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "org-big", "big", "Big", None)
            .await
            .unwrap();
        insert_bulk_members(h.db(), "org-big", 149).await;
        let owner = Actor::new("ident-owner", "owner@big.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "org-big", Role::Owner)
            .await
            .unwrap();
        let uri = "/settings/organizations/big/members";

        let first = h.get(uri, &owner).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.body);
        assert!(first.body.contains("/members/bulk-0099/role"));
        assert!(!first.body.contains("/members/bulk-0100/role"));
        assert!(first.body.contains("Page 1 of 2"), "{}", first.body);
        assert!(first.body.contains(&format!("{uri}?page=2\"")));

        let second = h.get(&format!("{uri}?page=2"), &owner).await;
        assert_eq!(second.status, StatusCode::OK, "{}", second.body);
        assert!(!second.body.contains("/members/bulk-0099/role"));
        assert!(second.body.contains("/members/bulk-0100/role"));
        assert!(second.body.contains("/members/bulk-0148/role"));
        assert!(second.body.contains("/members/ident-owner/hidden"));
        assert!(second.body.contains("Page 2 of 2"));
        assert!(second.body.contains(&format!("{uri}?page=1\"")));
        assert!(!second.body.contains("?page=3"));

        let clamped = h.get(&format!("{uri}?page=99"), &owner).await;
        assert!(clamped.body.contains("Page 2 of 2"), "{}", clamped.body);
        let low = h.get(&format!("{uri}?page=0"), &owner).await;
        assert!(low.body.contains("Page 1 of 2"), "{}", low.body);
    }

    async fn acme(h: &OrgHarness) -> Actor {
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        owner
    }

    async fn change(h: &OrgHarness, owner: &Actor, target: &str, verb: &str) -> StatusCode {
        let uri = format!("/settings/organizations/acme/members/{target}/{verb}");
        h.post_form(&uri, owner, &[("role", "member")]).await.status
    }

    async fn member_audit_rows(h: &OrgHarness) -> usize {
        h.audit(action::ORG_MEMBER_ROLE_CHANGED).await.len()
            + h.audit(action::ORG_MEMBER_REMOVED).await.len()
    }

    #[tokio::test]
    async fn changing_a_non_member_is_a_404_that_leaves_no_trace() {
        let h = OrgHarness::with_identities(&[]).await;
        let owner = acme(&h).await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "stranger", verb).await,
                StatusCode::NOT_FOUND,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
        assert_eq!(
            orgs::org_role(h.db(), "stranger", orgs::DEFAULT_ORG_ID).await,
            None
        );
    }

    #[tokio::test]
    async fn the_last_owner_stays_and_a_second_one_can_go() {
        let h = OrgHarness::with_identities(&[]).await;
        let owner = acme(&h).await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-owner", verb).await,
                StatusCode::CONFLICT,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);

        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Owner)
            .await
            .unwrap();
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::SEE_OTHER,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 2);
        assert_eq!(
            orgs::org_role(h.db(), "ident-2", orgs::DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn a_member_change_in_a_deleted_org_is_a_404() {
        let h = OrgHarness::with_identities(&[]).await;
        let owner = acme(&h).await;
        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        h.lose_orgs_at_the_lock().await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::NOT_FOUND,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
    }

    #[tokio::test]
    async fn a_failed_member_change_is_a_500() {
        let h = OrgHarness::with_identities(&[]).await;
        let owner = acme(&h).await;
        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        h.sql(
            "CREATE TRIGGER no_update BEFORE UPDATE ON organization_members \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .await;
        h.sql(
            "CREATE TRIGGER no_delete BEFORE DELETE ON organization_members \
             BEGIN SELECT RAISE(ABORT, 'no'); END",
        )
        .await;
        for verb in ["role", "remove"] {
            assert_eq!(
                change(&h, &owner, "ident-2", verb).await,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{verb}"
            );
        }
        assert_eq!(member_audit_rows(&h).await, 0);
    }

    async fn invited_member(h: &OrgHarness) -> Actor {
        let owner = acme(h).await;
        orgs::db::add_member_race_safe(h.db(), "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        for (token, email) in [("own", "two@acme.test"), ("bob", "bob@acme.test")] {
            orgs::insert_invite(h.db(), token, "acme-id", email, Role::Owner, None, 7)
                .await
                .unwrap();
        }
        owner
    }

    async fn pending(h: &OrgHarness) -> Vec<String> {
        let invites = orgs::list_org_invites(h.db(), "acme-id").await.unwrap();
        let mut emails: Vec<String> = invites.into_iter().map(|i| i.email).collect();
        emails.sort();
        emails
    }

    #[tokio::test]
    async fn removal_ends_the_invites_to_the_members_verified_addresses() {
        for (verified, left) in [
            (true, vec!["bob@acme.test"]),
            (false, vec!["bob@acme.test", "two@acme.test"]),
        ] {
            let h = OrgHarness::with_identities(&[("ident-2", "Two@acme.test", verified)]).await;
            let owner = invited_member(&h).await;
            let status = change(&h, &owner, "ident-2", "remove").await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            assert_eq!(orgs::org_role(h.db(), "ident-2", "acme-id").await, None);
            assert_eq!(pending(&h).await, left);
        }
    }

    #[tokio::test]
    async fn a_member_without_an_identity_can_be_removed() {
        let h = OrgHarness::with_identities(&[]).await;
        let owner = invited_member(&h).await;
        let status = change(&h, &owner, "ident-2", "remove").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(orgs::org_role(h.db(), "ident-2", "acme-id").await, None);
        assert_eq!(pending(&h).await.len(), 2);
    }

    #[tokio::test]
    async fn removal_is_refused_while_the_addresses_cant_be_read() {
        #[cfg(feature = "identity-ory")]
        let h = {
            let mut cfg = AppConfig::test_fixture();
            cfg.kratos.admin_url = "http://127.0.0.1:1".into();
            OrgHarness::with_config(cfg).await
        };
        #[cfg(feature = "identity-native")]
        let h = {
            let h = OrgHarness::new().await;
            h.sql("ALTER TABLE identities RENAME TO identities_gone")
                .await;
            h
        };
        let owner = invited_member(&h).await;
        let status = change(&h, &owner, "ident-2", "remove").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            orgs::org_role(h.db(), "ident-2", "acme-id").await,
            Some(Role::Member)
        );
        assert_eq!(pending(&h).await.len(), 2);
        assert_eq!(member_audit_rows(&h).await, 0);
    }

    #[tokio::test]
    async fn members_page_shows_an_error_when_the_query_fails() {
        let mut cfg = AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec!["admin@forseti.test".into()];
        let h = OrgHarness::with_config(cfg).await;
        let mut admin = Actor::new("ident-admin", "admin@forseti.test");
        admin.aal2 = true;
        let dropped: anyhow::Result<usize> = async {
            Ok(crate::db_interact!(h.db(), |conn| {
                use diesel::RunQueryDsl;
                diesel::sql_query("DROP TABLE organization_members").execute(conn)
            })?)
        }
        .await;
        dropped.unwrap();

        let page = h.get("/settings/organization/members", &admin).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(
            page.body.contains("Members could not be loaded"),
            "{}",
            page.body
        );
    }
}

#[cfg(test)]
mod remove_confirm_tests {
    use askama::Template as _;

    use super::{MemberView, MembersTemplate};
    use crate::orgs::{self, Org};
    use crate::page_chrome::PageChrome;

    #[test]
    fn a_member_email_stays_out_of_the_onsubmit_handler() {
        let html = MembersTemplate {
            chrome: PageChrome::from_brand_with_admin(
                crate::config::AppConfig::test_fixture().brand,
                String::new(),
                String::new(),
                false,
                "en".parse().unwrap(),
            ),
            org: Org {
                id: "org-acme".into(),
                slug: "acme".into(),
                name: "Acme".into(),
                logo_url: None,
                support_email: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                created_by: None,
                member_visibility: "all".into(),
                theme_preset: None,
                brand_primary: None,
                brand_on_primary: None,
                brand_secondary: None,
                public_login_enabled: 0,
                has_logo: 0,
                access_mode: "internal".into(),
                domain_join_policy: "invite_only".into(),
            },
            members: vec![MemberView {
                identity_id: "ident-member".into(),
                email: "o'-alert`1`-'@evil.test".into(),
                display_name: String::new(),
                role: "member".into(),
                added_at: String::new(),
                is_self: false,
                avatar_url: String::new(),
                identicon_svg: String::new(),
                hidden: false,
            }],
            invites: Vec::new(),
            is_default: false,
            is_owner: true,
            visibility: "all".into(),
            profiles_enabled: false,
            nav: orgs::nav::OrgNav::default(),
            flash: String::new(),
            page: 1,
            pages: 1,
            total: 1,
            load_error: false,
        }
        .render()
        .unwrap();

        let handlers: Vec<&str> = html
            .split("onsubmit=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .collect();
        assert_eq!(handlers, ["return confirm(this.dataset.confirm)"]);
        assert!(
            html.contains(r#"data-confirm="Remove o&#39;-alert`1`-&#39;@evil.test?""#),
            "{html}"
        );
    }
}

#[cfg(test)]
mod visibility_allowed_tests {
    use super::visibility_allowed;
    use crate::orgs::AccessMode;
    use crate::orgs::visibility::MemberVisibility;

    #[test]
    fn external_admins_only_allowed() {
        assert!(visibility_allowed(
            AccessMode::External,
            MemberVisibility::AdminsOnly
        ));
    }

    #[test]
    fn external_all_rejected() {
        assert!(!visibility_allowed(
            AccessMode::External,
            MemberVisibility::All
        ));
    }

    #[test]
    fn external_same_group_rejected() {
        assert!(!visibility_allowed(
            AccessMode::External,
            MemberVisibility::SameGroup
        ));
    }

    #[test]
    fn internal_all_allowed() {
        assert!(visibility_allowed(
            AccessMode::Internal,
            MemberVisibility::All
        ));
    }

    #[test]
    fn internal_admins_only_allowed() {
        assert!(visibility_allowed(
            AccessMode::Internal,
            MemberVisibility::AdminsOnly
        ));
    }
}
