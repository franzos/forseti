//! Teams page — owner-facing team CRUD + membership management.
//!
//! Teams are commercial everywhere (unlike the OSS members page), so every
//! handler gates on `Feature::Orgs` explicitly: `require_org_owner_with_license`
//! skips the gate for the Default org.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use fluent_templates::fluent_bundle::FluentValue;
use serde::{Deserialize, Serialize};

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireSession, gate_orgs_feature_or_upsell};
use crate::orgs::{self, Org, teams};
use crate::page_chrome::{PageChrome, ThemedChrome};
use crate::render::render;
use crate::state::AppState;

use super::{OrgSlug, SettingsCtx, build_nav, require_org_owner, resolve_org_or_404, settings_ctx};

/// A `team_id` from the path that isn't in the resolved org. Not-found rather
/// than forbidden, so it says nothing about whether the team exists elsewhere.
fn team_not_found() -> Response {
    (StatusCode::NOT_FOUND, "unknown team").into_response()
}

#[derive(Serialize, Clone)]
struct TeamRowView {
    id: String,
    name: String,
    member_count: i64,
}

#[derive(Serialize, Clone)]
struct RosterView {
    identity_id: String,
    email: String,
    display_name: String,
}

#[derive(Template)]
#[template(path = "orgs/teams.html")]
struct TeamsTemplate {
    chrome: PageChrome,
    org: Org,
    is_default: bool,
    nav: orgs::nav::OrgNav,
    teams: Vec<TeamRowView>,
    /// Present when `?team=<id>` selects a team; drives the membership panel.
    selected_team: Option<TeamRowView>,
    /// Members of the selected team.
    members: Vec<RosterView>,
    /// Org members not yet in the selected team (joinable).
    addable: Vec<RosterView>,
    /// The roster row cap, set when the org has more members than it.
    roster_truncated_at: Option<i64>,
    flash: String,
}

/// Owner + `Feature::Orgs` gate (explicit so the Default org isn't skipped).
/// Owner first, then license, so a non-owner sees 403 rather than the upsell.
#[allow(clippy::result_large_err)]
async fn require_team_admin(
    state: &AppState,
    csrf_token: &str,
    identity_id: &str,
    email: &str,
    org_id: &str,
) -> Result<(), Response> {
    require_org_owner(state, identity_id, org_id).await?;
    gate_orgs_feature_or_upsell(state, csrf_token, email)?;
    Ok(())
}

/// Optional `?team=<id>` selection driving the membership-manager panel.
#[derive(Deserialize)]
pub(super) struct TeamSelect {
    #[serde(default)]
    team: Option<String>,
}

pub(super) async fn teams(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    Query(sel): Query<TeamSelect>,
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
    if let Err(r) = require_team_admin(
        &state,
        &ctx.csrf_token,
        &ctx.identity_id,
        &ctx.user_email,
        &target.org.id,
    )
    .await
    {
        return r;
    }
    let (flash, clear_flash) = state.take_flash(&headers, &format!("{}/teams", target.base_path));
    let resp = render_teams(
        &state,
        &headers,
        &ctx,
        target.org,
        sel.team,
        &themed.memberships,
        themed.chrome,
        flash,
    )
    .await;
    crate::flash::attach_set_cookie(resp, clear_flash)
}

#[allow(clippy::too_many_arguments)]
async fn render_teams(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &SettingsCtx,
    org: Org,
    selected: Option<String>,
    memberships: &[orgs::Membership],
    chrome: PageChrome,
    flash: String,
) -> Response {
    let org_id = &org.id;
    let counts = teams::list_teams_with_counts(&state.db, org_id)
        .await
        .unwrap_or_default();
    let team_rows: Vec<TeamRowView> = counts
        .iter()
        .map(|(t, n)| TeamRowView {
            id: t.id.clone(),
            name: t.name.clone(),
            member_count: *n,
        })
        .collect();

    let mut selected_team = None;
    let mut members = Vec::new();
    let mut addable = Vec::new();
    let mut roster_truncated_at = None;
    if let Some(sel) = selected
        && let Some((team, n)) = counts.iter().find(|(t, _)| t.id == sel)
    {
        let roster = orgs::list_member_profiles(
            &state.db,
            &state.identity,
            org_id,
            orgs::db::MAX_ROWS_PER_LIST,
            0,
        )
        .await
        .unwrap_or_default();
        if orgs::count_members(&state.db, org_id)
            .await
            .is_ok_and(|n| n > orgs::db::MAX_ROWS_PER_LIST)
        {
            roster_truncated_at = Some(orgs::db::MAX_ROWS_PER_LIST);
        }
        let member_ids: HashSet<String> = teams::team_member_ids(&state.db, &team.id)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
        for (m, email, display_name) in &roster {
            let view = RosterView {
                identity_id: m.identity_id.clone(),
                email: email.clone(),
                display_name: display_name.clone(),
            };
            if member_ids.contains(&m.identity_id) {
                members.push(view);
            } else {
                addable.push(view);
            }
        }
        selected_team = Some(TeamRowView {
            id: team.id.clone(),
            name: team.name.clone(),
            member_count: *n,
        });
    }

    let nav = build_nav(state, headers, &ctx.identity_id, Some(memberships)).await;
    let mut resp = render(&TeamsTemplate {
        chrome,
        is_default: org.id == orgs::DEFAULT_ORG_ID,
        org,
        nav,
        teams: team_rows,
        selected_team,
        members,
        addable,
        roster_truncated_at,
        flash,
    });
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("private, no-store"),
    );
    resp
}

// --- route-derived path bundles ------------------------------------------

/// `slug` (`None` on the Default route) plus the team being acted on.
/// Deserialized from the route path; `slug` is absent on the singular route.
#[derive(Deserialize)]
pub(super) struct TeamTarget {
    #[serde(default)]
    pub(super) slug: Option<String>,
    pub(super) team_id: String,
}

/// `slug` + team + the identity being added/removed.
#[derive(Deserialize)]
pub(super) struct TeamMemberTarget {
    #[serde(default)]
    pub(super) slug: Option<String>,
    pub(super) team_id: String,
    pub(super) identity_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateForm {
    name: String,
}

pub(super) async fn teams_create(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<CreateForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) = require_team_admin(&state, &csrf.0, actor, actor_email, org_id).await {
        return r;
    }
    match teams::create_team(&state.db, org_id, form.name.trim(), Some(actor)).await {
        Ok(team) => {
            let _ = audit::log(
                &state.db,
                AuditEvent::new(action::ORG_TEAM_CREATED)
                    .actor_user(actor.as_str(), actor_email.as_str())
                    .target(target_kind::TEAM, team.id.clone())
                    .with_ctx(&actx)
                    .metadata(audit_metadata!(
                        "org_id" => org_id.as_str(),
                        "team_name" => team.name.as_str(),
                    )),
            )
            .await;
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("could not create team: {e}"),
            )
                .into_response();
        }
    }
    Redirect::to(&format!("{}/teams", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct RenameForm {
    name: String,
}

pub(super) async fn teams_rename(
    State(state): State<AppState>,
    Path(TeamTarget { slug, team_id }): Path<TeamTarget>,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<RenameForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) = require_team_admin(&state, &csrf.0, actor, actor_email, org_id).await {
        return r;
    }
    let name = form.name.trim();
    match teams::rename_team(&state.db, org_id, &team_id, name).await {
        Ok(true) => {}
        Ok(false) => return team_not_found(),
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("could not rename team: {e}"),
            )
                .into_response();
        }
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_TEAM_RENAMED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::TEAM, team_id.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
                "team_name" => name,
            )),
    )
    .await;
    Redirect::to(&format!("{}/teams", target.base_path)).into_response()
}

pub(super) async fn teams_delete(
    State(state): State<AppState>,
    Path(TeamTarget { slug, team_id }): Path<TeamTarget>,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) = require_team_admin(&state, &csrf.0, actor, actor_email, org_id).await {
        return r;
    }
    match teams::delete_team(&state.db, org_id, &team_id).await {
        Ok(teams::DeleteTeam::Deleted) => {}
        Ok(teams::DeleteTeam::NotFound) => return team_not_found(),
        Ok(teams::DeleteTeam::InUse(hosts)) => {
            let mut args: HashMap<Cow<'static, str>, FluentValue<'_>> = HashMap::new();
            args.insert(Cow::Borrowed("hosts"), FluentValue::from(hosts.join(", ")));
            let msg = crate::i18n::lookup_args(&locale, "org-team-in-use", &args);
            return state.flash_redirect(&format!("{}/teams", target.base_path), &msg);
        }
        Err(e) => {
            tracing::error!(error = ?e, "teams_delete: delete_team failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "delete failed").into_response();
        }
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_TEAM_DELETED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::TEAM, team_id.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/teams", target.base_path)).into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct MemberAddForm {
    identity_id: String,
}

pub(super) async fn teams_member_add(
    State(state): State<AppState>,
    Path(TeamTarget { slug, team_id }): Path<TeamTarget>,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<MemberAddForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    let actor = &sess.identity_id;
    let actor_email = &sess.email;
    if let Err(r) = require_team_admin(&state, &csrf.0, actor, actor_email, org_id).await {
        return r;
    }
    let new_member = form.identity_id.trim();
    // Only org members may be added to a team.
    if orgs::org_role(&state.db, new_member, org_id)
        .await
        .is_none()
    {
        return (StatusCode::BAD_REQUEST, "not a member of this organization").into_response();
    }
    match teams::add_member(&state.db, org_id, &team_id, new_member).await {
        Ok(true) => {}
        Ok(false) => return team_not_found(),
        Err(e) => {
            tracing::error!(error = ?e, "teams_member_add: add_member failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "add failed").into_response();
        }
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_TEAM_MEMBER_ADDED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, new_member.to_string())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
                "team_id" => team_id.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/teams?team={}", target.base_path, team_id)).into_response()
}

pub(super) async fn teams_member_remove(
    State(state): State<AppState>,
    Path(TeamMemberTarget {
        slug,
        team_id,
        identity_id,
    }): Path<TeamMemberTarget>,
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
    if let Err(r) = require_team_admin(&state, &csrf.0, actor, actor_email, org_id).await {
        return r;
    }
    match teams::remove_member(&state.db, org_id, &team_id, &identity_id).await {
        Ok(true) => {}
        Ok(false) => return team_not_found(),
        Err(e) => {
            tracing::error!(error = ?e, "teams_member_remove: remove_member failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "remove failed").into_response();
        }
    }
    let _ = audit::log(
        &state.db,
        AuditEvent::new(action::ORG_TEAM_MEMBER_REMOVED)
            .actor_user(actor.as_str(), actor_email.as_str())
            .target(target_kind::IDENTITY, identity_id.clone())
            .with_ctx(&actx)
            .metadata(audit_metadata!(
                "org_id" => org_id.as_str(),
                "team_id" => team_id.as_str(),
            )),
    )
    .await;
    Redirect::to(&format!("{}/teams?team={}", target.base_path, team_id)).into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::audit::action;
    use crate::orgs::test_harness::{Actor, OrgHarness, insert_bulk_members};
    use crate::orgs::{self, Role, teams};
    use crate::posix::db as posix_db;

    const TRUNCATED: &str = "Only the first 500 members are listed for adding.";

    async fn org_with_team(h: &OrgHarness, bulk: usize) -> (Actor, String) {
        orgs::create_org(h.db(), "org-big", "big", "Big", None)
            .await
            .unwrap();
        insert_bulk_members(h.db(), "org-big", bulk).await;
        let owner = Actor::new("ident-owner", "owner@big.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "org-big", Role::Owner)
            .await
            .unwrap();
        let team = teams::create_team(h.db(), "org-big", "Ops", None)
            .await
            .unwrap();
        (owner, team.id)
    }

    #[tokio::test]
    async fn team_roster_notice_past_500() {
        let h = OrgHarness::new().await;
        let (owner, team) = org_with_team(&h, 500).await;
        let page = h
            .get(
                &format!("/settings/organizations/big/teams?team={team}"),
                &owner,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(page.body.contains(TRUNCATED), "{}", page.body);
        assert!(page.body.contains("value=\"bulk-0499\""));
        assert!(!page.body.contains("value=\"ident-owner\""));
    }

    #[tokio::test]
    async fn team_roster_has_no_notice_at_500() {
        let h = OrgHarness::new().await;
        let (owner, team) = org_with_team(&h, 499).await;
        let page = h
            .get(
                &format!("/settings/organizations/big/teams?team={team}"),
                &owner,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(!page.body.contains(TRUNCATED));
        assert!(page.body.contains("value=\"ident-owner\""));
    }

    #[tokio::test]
    async fn delete_team_refuses_while_a_host_scope_references_it() {
        let h = OrgHarness::new().await;
        let (owner, team) = org_with_team(&h, 1).await;
        teams::add_member(h.db(), "org-big", &team, "ident-owner")
            .await
            .unwrap();
        for (id, name) in [("h-1", "db<1>.example"), ("h-2", "web.example")] {
            posix_db::insert_host(h.db(), id, name, "x", "org-big", false, None)
                .await
                .unwrap();
            posix_db::set_host_allowed_team_ids(h.db(), id, std::slice::from_ref(&team))
                .await
                .unwrap();
        }

        let resp = h
            .post_form(
                &format!("/settings/organizations/big/teams/{team}/delete"),
                &owner,
                &[],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), Some("/settings/organizations/big/teams"));
        let page = h.follow(&resp, &owner).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert!(page.body.contains("db&#60;1&#62;.example"), "{}", page.body);
        assert!(!page.body.contains("db<1>"));
        assert!(page.body.contains("web.example"), "{}", page.body);

        assert!(h.audit(action::ORG_TEAM_DELETED).await.is_empty());
        let left = teams::list_teams(h.db(), "org-big").await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(
            teams::team_member_ids(h.db(), &team).await.unwrap(),
            vec!["ident-owner".to_string()]
        );
        for id in ["h-1", "h-2"] {
            assert_eq!(
                posix_db::host_allowed_team_ids(h.db(), id).await.unwrap(),
                vec![team.clone()]
            );
        }
    }

    #[tokio::test]
    async fn delete_team_without_scopes_still_deletes() {
        let h = OrgHarness::new().await;
        let (owner, team) = org_with_team(&h, 1).await;
        posix_db::insert_host(h.db(), "h-1", "whole.example", "x", "org-big", false, None)
            .await
            .unwrap();

        let resp = h
            .post_form(
                &format!("/settings/organizations/big/teams/{team}/delete"),
                &owner,
                &[],
            )
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), Some("/settings/organizations/big/teams"));
        assert!(
            teams::list_teams(h.db(), "org-big")
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(h.audit(action::ORG_TEAM_DELETED).await.len(), 1);
    }
}
