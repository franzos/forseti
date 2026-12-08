//! `/admin/license` — view current license, activate a new blob,
//! deactivate the current one. Forseti-owned; no Kratos settings flow
//! involved (the license is per-installation, not per-identity, which
//! is why this lives under `/admin/*` and not `/settings/*` — only the
//! deployment admin should activate or deactivate).
//!
//! The admin sidebar surfaces this link under "License" and the
//! dashboard banner deep-links here when the license is in grace or
//! expired (admins only — non-admins see the banner without the link).

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use crate::admin::AdminSection;
use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::audit_metadata;
use crate::commercial::license::{LicenseStatus, classify};
use crate::commercial::{store, upsell, verify};
use crate::csrf::CsrfForm;
use crate::extractors::Csrf;
use crate::flash;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/license", get(settings_license))
        .route("/admin/license/activate", post(activate))
        .route("/admin/license/deactivate", post(deactivate))
}

/// Rendered view-model. Plain types so the template doesn't have to
/// deal with `Option<DateTime>` directly.
#[derive(Template)]
#[template(path = "commercial/license.html")]
struct LicenseSettingsTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    flash: String,
    /// "Unlicensed" | "Active" | "Grace" | "Expired" — keeps the template
    /// branching on a single string rather than four enum variants.
    state_label: &'static str,
    has_license: bool,
    customer: String,
    email: String,
    tier_label: String,
    issued_at: String,
    expires_at: String,
    is_lifetime: bool,
    features: Vec<String>,
    max_orgs_label: String,
    /// Non-empty when the current status is `Grace` or `Expired` — drives
    /// the colored banner at the top of the page.
    banner_kind: &'static str,
    banner_message: String,
    purchase_url: String,
}

pub(crate) async fn settings_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    admin: crate::extractors::RequireAdmin,
    csrf: Csrf,
) -> Response {
    let (flash_msg, clear_flash) = state.take_flash(&headers, "/admin/license");

    let status = state.license.status();
    let view = view_from_status(&status, &state, &flash_msg);

    let tpl = LicenseSettingsTemplate {
        chrome: PageChrome::from_parts_admin(&state, admin.ctx.email, csrf.0, admin.ctx.locale),
        admin_active: AdminSection::License,
        flash: view.flash,
        state_label: view.state_label,
        has_license: view.has_license,
        customer: view.customer,
        email: view.email,
        tier_label: view.tier_label,
        issued_at: view.issued_at,
        expires_at: view.expires_at,
        is_lifetime: view.is_lifetime,
        features: view.features,
        max_orgs_label: view.max_orgs_label,
        banner_kind: view.banner_kind,
        banner_message: view.banner_message,
        purchase_url: view.purchase_url,
    };

    flash::attach_set_cookie(render(&tpl), clear_flash)
}

struct ViewData {
    flash: String,
    state_label: &'static str,
    has_license: bool,
    customer: String,
    email: String,
    tier_label: String,
    issued_at: String,
    expires_at: String,
    is_lifetime: bool,
    features: Vec<String>,
    max_orgs_label: String,
    banner_kind: &'static str,
    banner_message: String,
    purchase_url: String,
}

fn view_from_status(status: &LicenseStatus, state: &AppState, flash_msg: &str) -> ViewData {
    let purchase_url = upsell::effective_purchase_url(state);

    let (state_label, banner_kind, banner_message): (&'static str, &'static str, String) =
        match status {
            LicenseStatus::Unlicensed => ("Unlicensed", "", String::new()),
            LicenseStatus::Active(_) => ("Active", "", String::new()),
            LicenseStatus::Grace(l) => {
                let days_remaining = days_grace_remaining(l, state.license.grace_days());
                (
                    "Grace",
                    "warning",
                    format!(
                        "Your license expired but is still accepted for {days_remaining} more day{}. Renew before the grace period ends to keep premium features active.",
                        if days_remaining == 1 { "" } else { "s" }
                    ),
                )
            }
            LicenseStatus::Expired(_) => (
                "Expired",
                "danger",
                "Your license has expired and the grace period has ended. Premium features are locked until you renew.".into(),
            ),
        };

    if let Some(l) = status.license() {
        let features = l
            .features
            .iter()
            .map(|f| f.label().to_string())
            .collect::<Vec<_>>();
        ViewData {
            flash: flash_msg.to_string(),
            state_label,
            has_license: true,
            customer: l.customer.clone(),
            email: l.email.clone(),
            tier_label: "Business".to_string(),
            issued_at: l.issued_at.format("%Y-%m-%d").to_string(),
            expires_at: l
                .expires_at
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "Lifetime".into()),
            is_lifetime: l.expires_at.is_none(),
            features,
            max_orgs_label: l
                .max_orgs
                .map_or_else(|| "Unlimited".to_string(), |n| n.to_string()),
            banner_kind,
            banner_message,
            purchase_url,
        }
    } else {
        ViewData {
            flash: flash_msg.to_string(),
            state_label,
            has_license: false,
            customer: String::new(),
            email: String::new(),
            tier_label: String::new(),
            issued_at: String::new(),
            expires_at: String::new(),
            is_lifetime: false,
            features: Vec::new(),
            max_orgs_label: String::new(),
            banner_kind,
            banner_message,
            purchase_url,
        }
    }
}

fn days_grace_remaining(license: &crate::commercial::license::License, grace_days: i64) -> i64 {
    let now = chrono::Utc::now();
    let days_past = license
        .expires_at
        .map(|exp| (now - exp).num_days())
        .unwrap_or(0);
    (grace_days - days_past).max(0)
}

#[derive(Debug, Deserialize)]
struct ActivateForm {
    blob: String,
}

async fn activate(
    State(state): State<AppState>,
    admin: crate::extractors::RequireAdmin,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<ActivateForm>,
) -> Response {
    let actor_id = admin.ctx.identity_id;
    let actor_email = admin.ctx.email;

    let (msg, ok, license_id, tier) = match verify::decode_and_verify(
        state.license.verifier(),
        &form.blob,
    ) {
        Ok(license) => {
            let next = classify(
                license.clone(),
                state.license.grace_days(),
                chrono::Utc::now(),
            );
            match store::save(&state.db, &form.blob, &license).await {
                Ok(()) => {
                    state.license.swap(next);
                    (
                        "License activated.",
                        true,
                        license.license_id.clone(),
                        "business".to_string(),
                    )
                }
                Err(e) => {
                    tracing::error!(error = ?e, "license: persist failed");
                    (
                        "License signature verified, but we couldn't save it. Please try again.",
                        false,
                        String::new(),
                        String::new(),
                    )
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "license: activation rejected");
            (
                verify::user_message(&e),
                false,
                String::new(),
                String::new(),
            )
        }
    };

    if ok {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::LICENSE_ACTIVATED)
                .actor_user(&actor_id, &actor_email)
                .target(target_kind::LICENSE, license_id.clone())
                .with_ctx(&actx)
                .metadata(audit_metadata!("tier" => tier)),
        )
        .await;
    }

    state.flash_redirect("/admin/license", msg)
}

async fn deactivate(
    State(state): State<AppState>,
    admin: crate::extractors::RequireAdmin,
    actx: AuditCtx,
    _: CsrfForm<crate::csrf::NoPayload>,
) -> Response {
    let actor_id = admin.ctx.identity_id;
    let actor_email = admin.ctx.email;
    let prior_id = state
        .license
        .status()
        .license()
        .map(|l| l.license_id.clone())
        .unwrap_or_default();

    let (msg, ok) = match store::clear(&state.db).await {
        Ok(()) => {
            state.license.swap(LicenseStatus::Unlicensed);
            ("License deactivated.", true)
        }
        Err(e) => {
            tracing::error!(error = ?e, "license: deactivate failed");
            ("Could not deactivate the license. Please try again.", false)
        }
    };

    if ok && !prior_id.is_empty() {
        let _ = audit::log(
            &state.db,
            AuditEvent::new(action::LICENSE_DEACTIVATED)
                .actor_user(&actor_id, &actor_email)
                .target(target_kind::LICENSE, prior_id)
                .with_ctx(&actx),
        )
        .await;
    }

    state.flash_redirect("/admin/license", msg)
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use crate::commercial::verify::test_issuer::{TestIssuer, V1_BLOB};
    use crate::commercial::{GRACE_DAYS, LicenseHandle, LicenseStatus, store};
    use crate::config::AppConfig;
    use crate::orgs::test_harness::{Actor, OrgHarness};

    const ADMIN: &str = "admin@example.test";

    async fn harness(issuer: &TestIssuer) -> (OrgHarness, Actor) {
        let mut cfg = AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec![ADMIN.into()];
        let license = LicenseHandle::new(LicenseStatus::Unlicensed, GRACE_DAYS)
            .with_verifier(issuer.verifier());
        let mut admin = Actor::new("admin-id", ADMIN);
        admin.aal2 = true;
        (OrgHarness::with_license(cfg, license).await, admin)
    }

    #[tokio::test]
    async fn a_full_size_license_activates_and_reloads() {
        let issuer = TestIssuer::new();
        let blob = issuer.issue(
            None,
            &["orgs", "saml", "linux_auth", "observability"],
            Some(500),
        );
        assert!(blob.len() > 4_500, "v2 blob is only {} chars", blob.len());
        let (h, admin) = harness(&issuer).await;

        let resp = h
            .post_form("/admin/license/activate", &admin, &[("blob", &blob)])
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        let page = h.follow(&resp, &admin).await;
        assert!(page.body.contains("License activated."), "{}", page.body);
        assert!(matches!(
            *h.state.license.status(),
            LicenseStatus::Active(_)
        ));

        let audit = h.audit(crate::audit::action::LICENSE_ACTIVATED).await;
        assert_eq!(audit.len(), 1);
        assert!(!audit[0].metadata.contains(&blob[..64]));

        let reloaded = store::load(h.db(), &issuer.verifier(), GRACE_DAYS).await;
        let LicenseStatus::Active(license) = reloaded else {
            panic!("stored blob did not reload as active");
        };
        assert_eq!(license.max_seats, Some(500));
    }

    #[tokio::test]
    async fn a_v1_license_is_refused_with_the_format_message() {
        let issuer = TestIssuer::new();
        let (h, admin) = harness(&issuer).await;

        let resp = h
            .post_form("/admin/license/activate", &admin, &[("blob", V1_BLOB)])
            .await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        let page = h.follow(&resp, &admin).await;
        assert!(
            page.body
                .contains("uses an older format that this version of Forseti no longer accepts"),
            "{}",
            page.body
        );
        assert!(matches!(
            *h.state.license.status(),
            LicenseStatus::Unlicensed
        ));
        assert!(
            h.audit(crate::audit::action::LICENSE_ACTIVATED)
                .await
                .is_empty()
        );
    }
}
