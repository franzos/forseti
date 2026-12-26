//! External self-serve join: signup-org resolution and the explicit
//! CSRF-confirmed `/join/confirm` handler.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::identity::FlowInit;
use crate::backend::identity::FlowKind;
use crate::csrf::CsrfForm;
use crate::db::DbPool;
use crate::extractors::{Csrf, OptionalSession};
use crate::orgs::db::Org;
use crate::orgs::{self, Role, parse_access_mode};
use crate::page_chrome::{PageChrome, ReqLocale};
use crate::render::render;
use crate::state::AppState;
use crate::theming;

/// Eligibility for external self-serve signup: `external` access_mode AND
/// `public_login_enabled=1`. Single source of truth for `/join/confirm` and
/// the OAuth pin.
pub(crate) fn is_signup_eligible(org: &Org) -> bool {
    parse_access_mode(&org.access_mode).is_external() && org.public_login_enabled == 1
}

/// Resolve `landing_slug` to an org eligible for external self-serve signup.
pub(crate) async fn resolve_signup_org(db: &DbPool, landing_slug: &str) -> Option<Org> {
    let org = crate::orgs::db::org_by_slug(db, landing_slug)
        .await
        .ok()
        .flatten()?;
    is_signup_eligible(&org).then_some(org)
}

/// Post-action redirect target: the sanitized `return_to`, else `/`.
fn redirect_target(cfg: &crate::config::AppConfig, return_to: Option<&str>) -> String {
    match return_to.filter(|s| !s.is_empty()) {
        Some(rt) => crate::web::safe_return_to(cfg, rt).to_string(),
        None => "/".to_string(),
    }
}

/// "Continue without joining" target: sanitized `return_to` with `skip_org_join` marker; None when there's nothing to decline to.
fn decline_target(cfg: &crate::config::AppConfig, return_to: Option<&str>) -> Option<String> {
    let rt = return_to.filter(|s| !s.is_empty())?;
    let safe = crate::web::safe_return_to(cfg, rt);
    if safe == "/" {
        return None;
    }
    let sep = if safe.contains('?') { '&' } else { '?' };
    Some(format!("{safe}{sep}skip_org_join=1"))
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(
        "/join/confirm",
        get(join_confirm_get).post(join_confirm_post),
    )
}

#[derive(Debug, Deserialize)]
struct JoinConfirmQuery {
    org: Option<String>,
    return_to: Option<String>,
    /// Advisory OAuth client ID (front-channel); marks interstitial joins for audit.
    client_id: Option<String>,
}

#[derive(Template)]
#[template(path = "orgs/join_confirm.html")]
struct JoinConfirmTemplate {
    chrome: PageChrome,
    org_name: String,
    org_slug: String,
    /// `true` renders the CSRF-protected POST form; `false` renders an `<a>`
    /// CTA into Kratos registration (anonymous branch).
    can_join_now: bool,
    register_url: String,
    /// Sanitized `return_to` for the POST form's hidden field ("" when none).
    return_to: String,
    /// "Continue without joining" href ("" when there is nothing to decline to).
    decline_href: String,
    /// Advisory OAuth `client_id` for the POST form's hidden field ("" when none).
    client_id: String,
    /// `/login` back to this page, shown in place of the register CTA while
    /// registration is closed ("" otherwise).
    sign_in_url: String,
}

/// Theme the chrome from `org`'s branding (colors only, no tenant logo — the
/// page renders before the caller is confirmed a member).
fn themed_chrome(state: &AppState, org: &Org, chrome: PageChrome) -> PageChrome {
    chrome.with_theme(theming::resolve(
        &theming::overrides_from_org(org),
        &theming::global_overrides(&state.cfg.brand),
    ))
}

/// `GET /join/confirm?org=<slug>`: idempotent confirmation page only; the
/// membership write is gated behind the POST handler so it's CSRF-protected.
///
/// 1. Unknown/internal/disabled slug -> 404 (anti-enumeration, like `/o/{slug}`).
/// 2. Anonymous -> CTA into Kratos registration, `return_to=/join/confirm?org=<slug>`;
///    into sign-in while registration is closed.
/// 3. Signed in + already a member -> redirect `/`.
/// 4. Signed in + not a member -> CSRF-protected confirm form.
async fn join_confirm_get(
    State(state): State<AppState>,
    Query(q): Query<JoinConfirmQuery>,
    Csrf(csrf_token): Csrf,
    session: OptionalSession,
    ReqLocale(locale): ReqLocale,
) -> Response {
    let Some(slug) = q.org.filter(|s| !s.is_empty()) else {
        return (StatusCode::BAD_REQUEST, "missing org").into_response();
    };
    let Some(org) = resolve_signup_org(&state.db, &slug).await else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    let session = match session {
        OptionalSession::Ok { session, .. } => Some(*session),
        _ => None,
    };

    let Some(session) = session else {
        let mut join_target = format!(
            "{}/join/confirm?org={}",
            state.cfg.self_.url.trim_end_matches('/'),
            crate::web::urlencode(&slug)
        );
        if let Some(rt) = q.return_to.as_deref().filter(|s| !s.is_empty()) {
            let safe = crate::web::safe_return_to(&state.cfg, rt);
            if safe != "/" {
                join_target.push_str(&format!("&return_to={}", crate::web::urlencode(safe)));
            }
        }
        if let Some(cid) = q.client_id.as_deref().filter(|s| !s.is_empty()) {
            join_target.push_str(&format!("&client_id={}", crate::web::urlencode(cid)));
        }
        let (register_url, sign_in_url) = if state.identity.registration_enabled() {
            let url = state.identity.flow_init_url(
                FlowKind::Registration,
                FlowInit {
                    return_to: Some(&join_target),
                    ..Default::default()
                },
            );
            (url, String::new())
        } else {
            (
                String::new(),
                format!("/login?return_to={}", crate::web::urlencode(&join_target)),
            )
        };
        return render(&JoinConfirmTemplate {
            chrome: themed_chrome(
                &state,
                &org,
                PageChrome::from_parts(&state, String::new(), None, csrf_token, locale),
            ),
            org_name: org.name.clone(),
            org_slug: slug,
            can_join_now: false,
            register_url,
            return_to: q.return_to.clone().unwrap_or_default(),
            decline_href: String::new(),
            client_id: q.client_id.clone().unwrap_or_default(),
            sign_in_url,
        });
    };

    let (identity_id, session_email) = session.principal();
    if orgs::org_role(&state.db, &identity_id, &org.id)
        .await
        .is_some()
    {
        return Redirect::to(&redirect_target(&state.cfg, q.return_to.as_deref())).into_response();
    }

    render(&JoinConfirmTemplate {
        chrome: themed_chrome(
            &state,
            &org,
            PageChrome::from_parts(
                &state,
                session_email,
                session.addresses(),
                csrf_token,
                locale,
            ),
        ),
        org_name: org.name.clone(),
        org_slug: slug,
        can_join_now: true,
        register_url: String::new(),
        return_to: q.return_to.clone().unwrap_or_default(),
        decline_href: decline_target(&state.cfg, q.return_to.as_deref()).unwrap_or_default(),
        client_id: q.client_id.clone().unwrap_or_default(),
        sign_in_url: String::new(),
    })
}

#[derive(Debug, Deserialize)]
struct JoinConfirmForm {
    org: String,
    return_to: Option<String>,
    client_id: Option<String>,
}

/// `POST /join/confirm` — explicit confirmation of a self-serve join.
/// Validates CSRF, re-resolves the org (TOCTOU-safe against a mode/toggle
/// flip between GET and POST), then writes the membership row. An unverified
/// address is sent to verify first, the same bar invite acceptance sets.
async fn join_confirm_post(
    State(state): State<AppState>,
    actx: AuditCtx,
    session: OptionalSession,
    CsrfForm(form): CsrfForm<JoinConfirmForm>,
) -> Response {
    if form.org.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing org").into_response();
    }
    let Some(org) = resolve_signup_org(&state.db, &form.org).await else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let session = match session {
        OptionalSession::Ok { session, .. } => *session,
        _ => {
            return Redirect::to(&format!(
                "/join/confirm?org={}",
                crate::web::urlencode(&form.org)
            ))
            .into_response();
        }
    };
    let (identity_id, session_email) = session.principal();
    if orgs::org_role(&state.db, &identity_id, &org.id)
        .await
        .is_some()
    {
        return Redirect::to(&redirect_target(&state.cfg, form.return_to.as_deref()))
            .into_response();
    }
    // Same bar as accepting an invite: an unproven address joins nothing.
    if !crate::backend::identity::address_is_verified(session.addresses(), &session_email) {
        let mut back = format!("/join/confirm?org={}", crate::web::urlencode(&form.org));
        if let Some(rt) = form.return_to.as_deref().filter(|s| !s.is_empty()) {
            back.push_str(&format!("&return_to={}", crate::web::urlencode(rt)));
        }
        return Redirect::to(&format!(
            "/verification?return_to={}",
            crate::web::urlencode(&back)
        ))
        .into_response();
    }

    let drop_default = !state
        .cfg
        .admin
        .is_admin_actor(&session_email, session.addresses());
    let joined = crate::orgs::db::join_org_race_safe(
        &state.db,
        &identity_id,
        &org.id,
        Role::Member,
        drop_default,
    )
    .await;
    match joined {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "not found").into_response(),
        Err(e) => {
            tracing::error!(error = ?e, org_id = %org.id, "join_confirm_post: join_org_race_safe failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, "could not join").into_response();
        }
    }
    let event = AuditEvent::new(action::ORG_MEMBER_ADDED)
        .actor_user(&identity_id, &session_email)
        .target(target_kind::IDENTITY, identity_id.clone())
        .with_ctx(&actx);
    let client_id = form.client_id.as_deref().filter(|s| !s.is_empty());
    let via = if client_id.is_some() {
        "oauth_interstitial"
    } else {
        "self_serve"
    };
    let mut event = event.metadata(audit_metadata!(
        "org_id" => &org.id,
        "role" => Role::Member.as_str(),
        "via" => via,
    ));
    // Straight from the form, so it's bounded before it reaches the owner's audit page.
    if let Some(cid) = client_id.filter(|s| s.chars().count() <= 255) {
        event = event.merge_metadata(audit_metadata!("client_id" => cid));
    }
    let _ = audit::log(&state.db, event).await;
    Redirect::to(&redirect_target(&state.cfg, form.return_to.as_deref())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AdminConfig;
    use crate::orgs::db::{
        add_member_race_safe, create_org, join_org_race_safe, set_access_mode, test_pool,
        update_theme,
    };
    use crate::orgs::{AccessMode, DEFAULT_ORG_ID};

    #[tokio::test]
    async fn resolves_external_enabled_org() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        set_access_mode(&db, "o1", AccessMode::External)
            .await
            .unwrap();
        update_theme(&db, "o1", None, None, None, None, 1)
            .await
            .unwrap();
        assert_eq!(
            resolve_signup_org(&db, "acme").await.map(|o| o.id),
            Some("o1".to_string())
        );
    }

    #[tokio::test]
    async fn rejects_internal_org() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        update_theme(&db, "o1", None, None, None, None, 1)
            .await
            .unwrap();
        assert!(resolve_signup_org(&db, "acme").await.is_none());
    }

    #[tokio::test]
    async fn rejects_disabled_org() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        set_access_mode(&db, "o1", AccessMode::External)
            .await
            .unwrap();
        update_theme(&db, "o1", None, None, None, None, 0)
            .await
            .unwrap();
        assert!(resolve_signup_org(&db, "acme").await.is_none());
    }

    #[tokio::test]
    async fn rejects_unknown_slug() {
        let db = test_pool().await;
        assert!(resolve_signup_org(&db, "nope").await.is_none());
    }

    // Mirrors `join_confirm_post`'s wiring: drop_default = !is_admin(email).
    #[tokio::test]
    async fn self_serve_join_drops_default_for_non_allowlisted() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        let admin = AdminConfig::default();
        let drop_default = !admin.is_admin("user@example.com");
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, drop_default)
            .await
            .unwrap();
        assert_eq!(
            orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
        assert!(
            orgs::org_role(&db, "ident-1", DEFAULT_ORG_ID)
                .await
                .is_none()
        );
    }

    #[test]
    fn redirect_target_sanitizes_or_defaults() {
        let cfg = crate::config::AppConfig::test_fixture();
        assert_eq!(redirect_target(&cfg, None), "/");
        assert_eq!(redirect_target(&cfg, Some("")), "/");
        assert_eq!(
            redirect_target(&cfg, Some("/oauth/login?login_challenge=x")),
            "/oauth/login?login_challenge=x"
        );
        assert_eq!(
            redirect_target(&cfg, Some("https://evil.example/phish")),
            "/"
        ); // open-redirect rejected
    }

    #[test]
    fn decline_target_appends_skip_marker() {
        let cfg = crate::config::AppConfig::test_fixture();
        assert_eq!(decline_target(&cfg, None), None);
        assert_eq!(
            decline_target(&cfg, Some("/oauth/login?login_challenge=x")).as_deref(),
            Some("/oauth/login?login_challenge=x&skip_org_join=1")
        );
    }

    #[tokio::test]
    async fn self_serve_join_keeps_default_for_allowlisted() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "op-1", DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        let admin = AdminConfig {
            allowed_emails: vec!["op@example.com".to_string()],
        };
        let drop_default = !admin.is_admin("op@example.com");
        join_org_race_safe(&db, "op-1", "acme-id", Role::Member, drop_default)
            .await
            .unwrap();
        assert_eq!(
            orgs::org_role(&db, "op-1", DEFAULT_ORG_ID).await,
            Some(Role::Owner)
        );
        assert_eq!(
            orgs::org_role(&db, "op-1", "acme-id").await,
            Some(Role::Member)
        );
    }
}

#[cfg(test)]
mod confirm_page_tests {
    use axum::http::StatusCode;

    use crate::orgs::AccessMode;
    use crate::orgs::db::{create_org, set_access_mode, update_theme};
    use crate::orgs::test_harness::OrgHarness;

    async fn anonymous_page(h: &OrgHarness) -> String {
        create_org(h.db(), "o1", "acme", "Acme", None)
            .await
            .unwrap();
        set_access_mode(h.db(), "o1", AccessMode::External)
            .await
            .unwrap();
        update_theme(h.db(), "o1", None, None, None, None, 1)
            .await
            .unwrap();
        let page = h.get_anonymous("/join/confirm?org=acme").await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    }

    fn render_anonymous(register_url: &str, sign_in_url: &str) -> String {
        use askama::Template;
        super::JoinConfirmTemplate {
            chrome: crate::page_chrome::PageChrome::from_brand_with_admin(
                crate::config::AppConfig::test_fixture().brand,
                String::new(),
                String::new(),
                false,
                "en".parse().unwrap(),
            ),
            org_name: "Acme".into(),
            org_slug: "acme".into(),
            can_join_now: false,
            register_url: register_url.into(),
            return_to: String::new(),
            decline_href: String::new(),
            client_id: String::new(),
            sign_in_url: sign_in_url.into(),
        }
        .render()
        .unwrap()
    }

    #[test]
    fn the_anonymous_cta_follows_registration() {
        let open = render_anonymous("/registration?return_to=x", "");
        assert!(open.contains("href=\"/registration?return_to=x\""));
        assert!(open.contains("Register to join Acme"));
        let closed = render_anonymous("", "/login?return_to=x");
        assert!(closed.contains("href=\"/login?return_to=x\""));
        assert!(closed.contains(">Sign in</a>"));
        assert!(!closed.contains("Register to join"));
        assert!(!closed.contains("/registration"));
    }

    #[tokio::test]
    async fn an_anonymous_visitor_is_offered_registration() {
        let body = anonymous_page(&OrgHarness::new().await).await;
        assert!(body.contains("Register to join Acme"), "{body}");
        assert!(!body.contains("/login?return_to="), "{body}");
    }

    #[cfg(feature = "identity-native")]
    #[tokio::test]
    async fn an_anonymous_visitor_signs_in_while_registration_is_closed() {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.identity.registration_enabled = false;
        let body = anonymous_page(&OrgHarness::with_config(cfg).await).await;
        assert!(!body.contains("Register to join"), "{body}");
        assert!(!body.contains("/registration"), "{body}");
        assert!(
            body.contains(
                "href=\"/login?return_to=http%3A%2F%2Flocalhost%3A3000%2Fjoin%2Fconfirm%3Forg%3Dacme\""
            ),
            "{body}"
        );
        assert!(body.contains(">Sign in</a>"), "{body}");
    }

    #[tokio::test]
    async fn an_oversized_client_id_stays_out_of_the_audit_row() {
        use crate::orgs::test_harness::Actor;
        for (len, kept) in [(255, true), (256, false)] {
            let h = OrgHarness::new().await;
            anonymous_page(&h).await;
            let actor = Actor::new("ident-1", "u@acme.test");
            let client_id = "c".repeat(len);
            let form = [("org", "acme"), ("client_id", client_id.as_str())];
            let resp = h.post_form("/join/confirm", &actor, &form).await;
            assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
            let added = h.audit(crate::audit::action::ORG_MEMBER_ADDED).await;
            let meta: serde_json::Value = serde_json::from_str(&added[0].metadata).unwrap();
            assert_eq!(meta.get("client_id").is_some(), kept, "{len}");
            assert_eq!(meta["via"], "oauth_interstitial", "{len}");
        }
    }

    #[tokio::test]
    async fn joining_a_deleted_org_is_a_404() {
        use crate::orgs::test_harness::Actor;
        let h = OrgHarness::new().await;
        anonymous_page(&h).await;
        let actor = Actor::new("ident-1", "u@acme.test");
        h.lose_orgs_at_the_lock().await;

        let resp = h
            .post_form("/join/confirm", &actor, &[("org", "acme")])
            .await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "{}", resp.body);
        assert_eq!(crate::orgs::org_role(h.db(), "ident-1", "o1").await, None);
        let added = h.audit(crate::audit::action::ORG_MEMBER_ADDED).await;
        assert!(added.is_empty());
    }
}
