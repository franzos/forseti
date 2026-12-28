//! Overview page — rename + slug change. Default + named variants share
//! the same view-model and save worker.

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireSession};
use crate::orgs::{self, Org, Role};
use crate::page_chrome::{PageChrome, ThemedChrome};
use crate::render::render;
use crate::state::AppState;

use super::{
    OrgSlug, SettingsCtx, build_nav, require_external_mode_writable, require_org_license,
    require_org_owner_with_license, require_org_read_access, resolve_org_or_404, settings_ctx,
};

#[derive(Template)]
#[template(path = "orgs/overview.html")]
struct OverviewTemplate {
    chrome: PageChrome,
    org: Org,
    is_owner: bool,
    is_default: bool,
    is_external: bool,
    member_count: i64,
    /// Read-only SSO status (operator-managed at `/admin/saml`). `None` when
    /// `[saml]` is unconfigured or the org has no connection.
    sso: Option<SsoStatus>,
    nav: orgs::nav::OrgNav,
    /// Non-empty after a successful save (PRG flash); drives the success banner.
    flash: String,
}

struct SsoStatus {
    display_name: String,
    enabled: bool,
    sso_path: String,
}

/// SSO status shared by the owner + member overviews. `None` when `[saml]` is
/// unconfigured or there's no connection; a lookup failure logs and yields
/// `None` so a DB blip never breaks the page.
async fn sso_status(state: &AppState, org: &Org) -> Option<SsoStatus> {
    state.cfg.saml.as_ref()?;
    match crate::saml::db::get_connection(&state.db, &org.id).await {
        Ok(Some(conn)) => Some(SsoStatus {
            display_name: conn.display_name.clone(),
            enabled: conn.is_enabled(),
            sso_path: format!("/sso/{}", org.slug),
        }),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(error = ?e, org_id = %org.id, "org overview: saml connection lookup failed");
            None
        }
    }
}

pub(super) async fn overview(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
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
    // Non-Default orgs are license-gated for display too. Members still see
    // them if they were already members before the license lapsed.
    if let Err(r) = require_org_license(&state, &ctx.csrf_token, &ctx.user_email, &target.org.id) {
        return r;
    }
    // The management page is owner-only; non-owner members drop to the
    // read-only `/info` mirror rather than seeing edit forms they can't submit.
    if orgs::org_role(&state.db, &ctx.identity_id, &target.org.id).await != Some(Role::Owner) {
        return Redirect::to(&format!("{}/info", target.base_path)).into_response();
    }
    let (flash, clear_flash) = state.take_flash(&headers, &target.base_path);
    let resp = render_overview(
        &state,
        &headers,
        &ctx,
        &target.org,
        &themed.memberships,
        themed.chrome,
        flash,
    )
    .await;
    crate::flash::attach_set_cookie(resp, clear_flash)
}

pub(super) async fn overview_info(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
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
    // Ahead of the license gate, so an unlicensed instance answers a real
    // slug and an unknown one identically instead of showing the upsell page
    // only for orgs that exist.
    if let Err(r) = require_org_read_access(&state, &sess, &ctx, &target.org.id).await {
        return r;
    }
    if let Err(r) = require_org_license(&state, &ctx.csrf_token, &ctx.user_email, &target.org.id) {
        return r;
    }
    render_overview_info(
        &state,
        &headers,
        &ctx,
        target.org,
        &themed.memberships,
        themed.chrome,
    )
    .await
}

/// Read-only mirror of [`render_overview`]. Same data, no edit form,
/// no danger zone, no owner-only quick links. Surfaces the owner emails
/// so members know who manages the org.
async fn render_overview_info(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &SettingsCtx,
    org: Org,
    memberships: &[orgs::Membership],
    chrome: PageChrome,
) -> Response {
    let counted = match orgs::count_members(&state.db, &org.id).await {
        Ok(n) => orgs::list_owners(&state.db, &org.id).await.map(|o| (n, o)),
        Err(e) => Err(e),
    };
    let (member_count, owners) = match counted {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org.id, "org info: member lookup failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "member lookup failed").into_response();
        }
    };
    // One round-trip for all owner identities (avoids an N+1 per owner).
    let owner_ids: Vec<String> = owners.into_iter().map(|m| m.identity_id).collect();
    let mut owner_emails: Vec<String> = if owner_ids.is_empty() {
        Vec::new()
    } else {
        state
            .identity
            .admin_list_identities_by_ids(owner_ids)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| {
                id.traits
                    .and_then(|t| t.get("email").and_then(|v| v.as_str().map(str::to_string)))
            })
            .collect()
    };
    owner_emails.sort();
    let sso = sso_status(state, &org).await;
    let is_external = orgs::parse_access_mode(&org.access_mode).is_external();
    let nav = build_nav(state, headers, &ctx.identity_id, Some(memberships)).await;
    render(&OverviewInfoTemplate {
        chrome,
        is_default: org.id == orgs::DEFAULT_ORG_ID,
        is_external,
        org,
        member_count,
        owner_emails,
        sso,
        nav,
    })
}

#[derive(Template)]
#[template(path = "orgs/overview_info.html")]
struct OverviewInfoTemplate {
    chrome: PageChrome,
    org: Org,
    is_default: bool,
    is_external: bool,
    member_count: i64,
    /// Sorted, unique. Lets members know who to contact without exposing the
    /// full roster.
    owner_emails: Vec<String>,
    /// Same SSO status the owner sees; members log in via `/sso/{slug}`.
    sso: Option<SsoStatus>,
    nav: orgs::nav::OrgNav,
}

async fn render_overview(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &SettingsCtx,
    org: &Org,
    memberships: &[orgs::Membership],
    chrome: PageChrome,
    flash: String,
) -> Response {
    let is_owner = orgs::org_role(&state.db, &ctx.identity_id, &org.id).await == Some(Role::Owner);
    let member_count = match orgs::count_members(&state.db, &org.id).await {
        Ok(n) => n,
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org.id, "org overview: member count failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "member count failed").into_response();
        }
    };
    let sso = sso_status(state, org).await;
    let is_external = orgs::parse_access_mode(&org.access_mode).is_external();
    let nav = build_nav(state, headers, &ctx.identity_id, Some(memberships)).await;
    render(&OverviewTemplate {
        chrome,
        is_default: org.id == orgs::DEFAULT_ORG_ID,
        is_external,
        org: org.clone(),
        is_owner,
        member_count,
        sso,
        nav,
        flash,
    })
}

#[derive(Debug, Deserialize)]
pub(super) struct OverviewForm {
    name: String,
    slug: String,
}

pub(super) async fn overview_save(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<OverviewForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    if let Err(r) =
        require_org_owner_with_license(&state, &csrf.0, &sess.identity_id, &sess.email, org_id)
            .await
    {
        return r;
    }
    let new_name = form.name.trim();
    if new_name != target.org.name {
        // Only a changed name is validated, so an org with a legacy name can still edit its slug.
        if let Err(msg) = orgs::validate_org_name(new_name) {
            return (StatusCode::BAD_REQUEST, msg).into_response();
        }
        if crate::orgs::reserved_names::reserved_name_hit(&state.cfg.orgs.reserved_names, new_name)
            .is_some()
        {
            return (StatusCode::CONFLICT, "that name is not allowed").into_response();
        }
    }
    let new_slug = orgs::slugify(&form.slug);
    // Second slug write-path (after create): guard here too so a rename
    // can't claim a reserved slug the create path already refuses.
    let default_takes_its_own = org_id == orgs::DEFAULT_ORG_ID && new_slug == "default";
    if new_slug != target.org.slug && orgs::is_reserved_slug(&new_slug) && !default_takes_its_own {
        return (StatusCode::CONFLICT, "slug is reserved").into_response();
    }
    match orgs::rename_org(&state.db, org_id, new_name, &new_slug).await {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "unknown organization").into_response(),
        Err(e) if e.is::<orgs::SlugTaken>() => {
            return (StatusCode::CONFLICT, "slug already in use").into_response();
        }
        Err(e) => {
            tracing::error!(error = ?e, "overview_save: rename_org failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "save failed").into_response();
        }
    }
    if new_name != target.org.name || new_slug != target.org.slug {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::ORG_RENAMED)
                .actor_user(sess.identity_id.as_str(), sess.email.as_str())
                .target(target_kind::ORG, org_id.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!(
                    "org_id" => org_id.as_str(),
                    "old_name" => target.org.name.as_str(),
                    "new_name" => new_name,
                    "old_slug" => target.org.slug.as_str(),
                    "new_slug" => new_slug.as_str(),
                )),
        )
        .await;
    }
    // Named orgs land on the renamed slug; the Default route's slug is fixed.
    let redirect_to = match slug {
        Some(_) => format!("/settings/organizations/{new_slug}"),
        None => target.base_path,
    };
    let msg = crate::i18n::lookup(&locale, "flash-org-updated");
    state.flash_redirect(&redirect_to, &msg)
}

#[derive(Debug, Deserialize)]
pub(super) struct AccessModeForm {
    access_mode: String,
}

/// Only an actual change produces an audit action, so a same-mode resubmit
/// is a silent no-op.
fn access_mode_change_action(from: orgs::AccessMode, to: orgs::AccessMode) -> Option<&'static str> {
    (from != to).then_some(action::ORG_ACCESS_MODE_CHANGED)
}

pub(super) async fn access_mode_save(
    State(state): State<AppState>,
    OrgSlug(slug): OrgSlug,
    sess: RequireSession,
    csrf: Csrf,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<AccessModeForm>,
) -> Response {
    let target = match resolve_org_or_404(&state, slug.as_deref()).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let org_id = &target.org.id;
    if let Err(r) =
        require_external_mode_writable(&state, &csrf.0, &sess.identity_id, &sess.email, org_id)
            .await
    {
        return r;
    }
    let requested = match form.access_mode.as_str() {
        "external" => orgs::AccessMode::External,
        "internal" => orgs::AccessMode::Internal,
        _ => return (StatusCode::BAD_REQUEST, "invalid access_mode").into_response(),
    };
    let current = orgs::parse_access_mode(&target.org.access_mode);
    if requested != current {
        if let Err(e) = orgs::db::set_access_mode(&state.db, org_id, requested).await {
            tracing::error!(error = ?e, "access_mode_save: failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "save failed").into_response();
        }
        if let Some(act) = access_mode_change_action(current, requested) {
            let _ = audit::log(
                &state.db,
                AuditEvent::new(act)
                    .actor_user(sess.identity_id.as_str(), sess.email.as_str())
                    .target(target_kind::ORG, org_id.clone())
                    .with_ctx(&actx)
                    .metadata(audit_metadata!(
                        "org_id" => org_id.as_str(),
                        "from" => current.as_str(),
                        "to" => requested.as_str(),
                    )),
            )
            .await;
        }
    }
    Redirect::to(&target.base_path).into_response()
}

#[cfg(test)]
mod tests {
    use crate::orgs;

    /// The rename path slugifies the submitted slug then guards it, same as
    /// create. A submitted "admin" must resolve to a reserved slug and be
    /// rejected rather than shadowing `/admin` and friends.
    #[test]
    fn rename_to_reserved_word_is_flagged() {
        assert!(orgs::is_reserved_slug(&orgs::slugify("Admin")));
        assert!(orgs::is_reserved_slug(&orgs::slugify("login")));
        assert!(!orgs::is_reserved_slug(&orgs::slugify("Acme Corp")));
    }

    #[test]
    fn access_mode_change_action_fires_on_change() {
        use crate::orgs::AccessMode;
        assert_eq!(
            super::access_mode_change_action(AccessMode::Internal, AccessMode::External),
            Some(crate::audit::action::ORG_ACCESS_MODE_CHANGED)
        );
    }

    /// Kratos admin stub answering `GET /admin/identities?ids=..` with
    /// `{id}@stub.test` for every requested id.
    #[cfg(feature = "identity-ory")]
    async fn kratos_identity_echo() -> String {
        let app = axum::Router::new().route(
            "/admin/identities",
            axum::routing::get(
                |axum::extract::RawQuery(q): axum::extract::RawQuery| async move {
                    let found: Vec<serde_json::Value> =
                        url::form_urlencoded::parse(q.unwrap_or_default().as_bytes())
                            .filter(|(k, _)| k == "ids")
                            .map(|(_, id)| {
                                serde_json::json!({
                                    "id": id,
                                    "schema_id": "default",
                                    "schema_url": "",
                                    "traits": { "email": format!("{id}@stub.test") },
                                })
                            })
                            .collect();
                    axum::Json(found)
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        base
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn owner_emails_come_from_list_owners_in_a_large_org() {
        use crate::orgs::Role;
        use crate::orgs::test_harness::{Actor, OrgHarness, insert_bulk_members};

        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.kratos.admin_url = kratos_identity_echo().await;
        let h = OrgHarness::with_config(cfg).await;
        orgs::create_org(h.db(), "org-big", "big", "Big", None)
            .await
            .unwrap();
        insert_bulk_members(h.db(), "org-big", 600).await;
        orgs::db::add_member_race_safe(h.db(), "ident-owner", "org-big", Role::Owner)
            .await
            .unwrap();
        let member = Actor::new("bulk-0000", "bulk-0000@stub.test");

        let page = h.get("/settings/organizations/big/info", &member).await;
        assert_eq!(page.status, axum::http::StatusCode::OK, "{}", page.body);
        assert!(page.body.contains("ident-owner@stub.test"), "{}", page.body);
        assert!(page.body.contains("(601)"), "{}", page.body);
    }

    #[test]
    fn access_mode_change_action_silent_when_unchanged() {
        use crate::orgs::AccessMode;
        assert_eq!(
            super::access_mode_change_action(AccessMode::Internal, AccessMode::Internal),
            None
        );
    }

    #[tokio::test]
    async fn a_released_slug_reads_like_one_in_use() {
        use crate::orgs::Role;
        use crate::orgs::test_harness::{Actor, OrgHarness};
        use axum::http::StatusCode;
        let h = OrgHarness::new().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        for org in ["a", "b", "c"] {
            orgs::create_org(h.db(), org, org, org, None).await.unwrap();
            orgs::db::add_member_race_safe(h.db(), &owner.identity_id, org, Role::Owner)
                .await
                .unwrap();
        }
        assert!(orgs::rename_org(h.db(), "a", "a", "a-new").await.unwrap());

        for uri in [
            "/settings/organizations/b",
            "/settings/organizations/create",
        ] {
            for slug in ["a", "c"] {
                let resp = h
                    .post_form(uri, &owner, &[("name", "B"), ("slug", slug)])
                    .await;
                assert_eq!(resp.status, StatusCode::CONFLICT, "{uri} {slug}");
                assert_eq!(resp.body, "slug already in use", "{uri} {slug}");
            }
        }
        let back = h
            .post_form(
                "/settings/organizations/a-new",
                &owner,
                &[("name", "a"), ("slug", "a")],
            )
            .await;
        assert_eq!(back.status, StatusCode::SEE_OTHER, "{}", back.body);
        assert_eq!(h.audit("org.renamed").await.len(), 1);
    }

    #[tokio::test]
    async fn only_the_default_org_takes_the_default_slug() {
        use crate::orgs::test_harness::{Actor, OrgHarness};
        use crate::orgs::{DEFAULT_ORG_ID, Role};
        use axum::http::StatusCode;
        let h = OrgHarness::new().await;
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        for org in [DEFAULT_ORG_ID, "acme-id"] {
            orgs::db::add_member_race_safe(h.db(), &owner.identity_id, org, Role::Owner)
                .await
                .unwrap();
        }
        for (uri, slug, status) in [
            ("/settings/organization", "main", StatusCode::SEE_OTHER),
            (
                "/settings/organizations/acme",
                "default",
                StatusCode::CONFLICT,
            ),
            (
                "/settings/organizations/create",
                "default",
                StatusCode::CONFLICT,
            ),
            ("/settings/organization", "default", StatusCode::SEE_OTHER),
        ] {
            let resp = h
                .post_form(uri, &owner, &[("name", "Team"), ("slug", slug)])
                .await;
            assert_eq!(resp.status, status, "{uri} {slug}: {}", resp.body);
        }
        let org = orgs::org_by_id(h.db(), DEFAULT_ORG_ID).await.unwrap();
        assert_eq!(org.unwrap().slug, "default");
    }

    #[tokio::test]
    async fn a_rename_is_audited_once_and_a_plain_save_is_not() {
        use crate::orgs::Role;
        use crate::orgs::test_harness::{Actor, OrgHarness};
        let h = OrgHarness::new().await;
        orgs::create_org(h.db(), "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        let owner = Actor::new("ident-owner", "owner@acme.test");
        orgs::db::add_member_race_safe(h.db(), &owner.identity_id, "acme-id", Role::Owner)
            .await
            .unwrap();
        for name in ["Acme", "Acme Labs"] {
            let resp = h
                .post_form(
                    "/settings/organizations/acme",
                    &owner,
                    &[("name", name), ("slug", name)],
                )
                .await;
            assert_eq!(
                resp.status,
                axum::http::StatusCode::SEE_OTHER,
                "{}",
                resp.body
            );
        }

        let rows = h.audit("org.renamed").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].target_id.as_deref(), Some("acme-id"));
        let meta: serde_json::Value = serde_json::from_str(&rows[0].metadata).unwrap();
        assert_eq!(meta["old_name"], "Acme");
        assert_eq!(meta["new_name"], "Acme Labs");
        assert_eq!(meta["old_slug"], "acme");
        assert_eq!(meta["new_slug"], "acme-labs");
    }
}
