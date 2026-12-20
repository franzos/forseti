//! `/admin/trusted-issuers`: the issuers whose assertions the native JWT bearer grant accepts.
//! List, add and delete. Forseti-tier only ([`RequireAdmin`]); `?org=` is not honoured.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use serde::Deserialize;

use crate::admin::{AdminCtx, AdminSection, ConfirmForm, ConfirmTemplate, render_admin_error};
use crate::audit::{self, AuditCtx, SafeMetadata, action, target_kind};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, RequireAdmin};
use crate::format::humanise_timestamp;
use crate::i18n::lookup;
use crate::oauth_native::trusted_issuers::{
    self as store, MAX_TRUST_DAYS, NewTrustedIssuer, Refusal, TrustedIssuer,
};
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

const LIST_PATH: &str = "/admin/trusted-issuers";
const DEFAULT_DAYS: &str = "90";

struct Row {
    id: String,
    issuer: String,
    subject: String,
    any_subject: bool,
    kid: String,
    scope: String,
    expires_at: String,
    expires_pretty: String,
    expired: bool,
    created_at: String,
    created_pretty: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct AddForm {
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    any_subject: Option<String>,
    #[serde(default)]
    jwk: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    days: String,
}

impl AddForm {
    fn any_subject(&self) -> bool {
        self.any_subject.is_some()
    }
}

#[derive(askama::Template)]
#[template(path = "admin/trusted_issuers.html")]
struct TrustedIssuersTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    rows: Vec<Row>,
    error_message: String,
    form: AddForm,
}

fn unavailable(state: &AppState, ctx: &AdminCtx) -> Response {
    render_admin_error(
        state,
        &lookup(&ctx.locale, "admin-trusted-issuers-error-unavailable-title"),
        &lookup(&ctx.locale, "admin-trusted-issuers-error-unavailable-body"),
    )
}

/// The list page with the add form, holding `form` and `error_message`.
async fn page(
    state: &AppState,
    ctx: &AdminCtx,
    csrf: &Csrf,
    form: AddForm,
    error_message: String,
) -> Response {
    let stored = match store::list(&state.db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = ?e, "admin: list trusted issuers failed");
            return unavailable(state, ctx);
        }
    };
    let now = crate::db::now_rfc3339();
    let rows = stored
        .into_iter()
        .map(|r| Row {
            expires_pretty: humanise_timestamp(&ctx.locale, &r.expires_at),
            expired: r.expires_at <= now,
            created_pretty: humanise_timestamp(&ctx.locale, &r.created_at),
            any_subject: r.any_subject(),
            id: r.id,
            issuer: r.issuer,
            subject: r.subject,
            kid: r.kid,
            scope: r.scope,
            expires_at: r.expires_at,
            created_at: r.created_at,
        })
        .collect();
    render(&TrustedIssuersTemplate {
        chrome: ctx.chrome(csrf),
        admin_active: AdminSection::TrustedIssuers,
        rows,
        error_message,
        form,
    })
}

pub async fn list(State(state): State<AppState>, admin: RequireAdmin, csrf: Csrf) -> Response {
    let form = AddForm {
        days: DEFAULT_DAYS.to_string(),
        ..AddForm::default()
    };
    page(&state, &admin.ctx, &csrf, form, String::new()).await
}

fn refusal_message(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Issuer => "admin-trusted-issuers-error-issuer",
        Refusal::OwnIssuer => "admin-trusted-issuers-error-own-issuer",
        Refusal::Subject => "admin-trusted-issuers-error-subject",
        Refusal::Key => "admin-trusted-issuers-error-key",
        Refusal::Scope => "admin-trusted-issuers-error-scope",
        Refusal::Expiry => "admin-trusted-issuers-error-days",
        Refusal::Duplicate => "admin-trusted-issuers-error-duplicate",
    }
}

/// Never the key material beyond its `kid`.
fn audit_metadata(row: &TrustedIssuer) -> SafeMetadata {
    audit_metadata!(
        "trusted_issuer_id" => row.id,
        "issuer" => row.issuer,
        "subject" => row.subject,
        "any_subject" => row.any_subject(),
        "kid" => row.kid,
        "scope" => row.scope,
        "expires_at" => row.expires_at,
    )
}

pub async fn add(
    State(state): State<AppState>,
    actx: AuditCtx,
    admin: RequireAdmin,
    csrf: Csrf,
    CsrfForm(form): CsrfForm<AddForm>,
) -> Response {
    let ctx = admin.ctx;
    let now = Utc::now();
    let days = form
        .days
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|d| (1..=MAX_TRUST_DAYS).contains(d));
    let Some(days) = days else {
        let message = lookup(&ctx.locale, refusal_message(Refusal::Expiry));
        return page(&state, &ctx, &csrf, form, message).await;
    };
    let new = NewTrustedIssuer {
        issuer: form.issuer.trim(),
        subject: form.subject.trim(),
        any_subject: form.any_subject(),
        jwk: form.jwk.trim(),
        scope: &form.scope,
        expires_at: now + chrono::Duration::days(days),
    };
    let row = match store::add(&state.db, &new, state.oauth.issuer(), &ctx.identity_id, now).await {
        Ok(Ok(row)) => row,
        Ok(Err(refusal)) => {
            let message = lookup(&ctx.locale, refusal_message(refusal));
            return page(&state, &ctx, &csrf, form, message).await;
        }
        Err(e) => {
            tracing::error!(error = ?e, "admin: add trusted issuer failed");
            return unavailable(&state, &ctx);
        }
    };
    let _ = audit::log(
        &state.db,
        ctx.audit_event(action::ADMIN_TRUSTED_ISSUER_ADDED, &actx)
            .target(target_kind::TRUSTED_ISSUER, row.id.clone())
            .metadata(audit_metadata(&row))
            .critical(),
    )
    .await;
    Redirect::to(LIST_PATH).into_response()
}

pub async fn delete_confirm(
    State(state): State<AppState>,
    Path(id): Path<String>,
    admin: RequireAdmin,
    csrf: Csrf,
) -> Response {
    let ctx = admin.ctx;
    let row = match store::get(&state.db, &id).await {
        Ok(Some(row)) => row,
        Ok(None) => return Redirect::to(LIST_PATH).into_response(),
        Err(e) => {
            tracing::error!(error = ?e, "admin: trusted issuer lookup failed");
            return unavailable(&state, &ctx);
        }
    };
    render(&ConfirmTemplate {
        chrome: ctx.chrome(&csrf),
        admin_active: AdminSection::TrustedIssuers,
        title: lookup(&ctx.locale, "admin-trusted-issuers-delete-title"),
        body: crate::i18n::lookup_2s(
            &ctx.locale,
            "admin-trusted-issuers-delete-body",
            "kid",
            &row.kid,
            "issuer",
            &row.issuer,
        ),
        action_url: format!("{LIST_PATH}/{}/delete", crate::web::urlencode(&id)),
        cancel_url: LIST_PATH.to_string(),
        submit_label: lookup(&ctx.locale, "admin-trusted-issuers-delete-submit"),
    })
}

pub async fn delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    actx: AuditCtx,
    admin: RequireAdmin,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    let ctx = admin.ctx;
    if let Some(r) = form.bounce_unless_confirmed(LIST_PATH) {
        return r;
    }
    let row = match store::get(&state.db, &id).await {
        Ok(Some(row)) => row,
        Ok(None) => return Redirect::to(LIST_PATH).into_response(),
        Err(e) => {
            tracing::error!(error = ?e, "admin: trusted issuer lookup failed");
            return unavailable(&state, &ctx);
        }
    };
    match store::delete(&state.db, &id).await {
        Ok(true) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_TRUSTED_ISSUER_DELETED, &actx)
                    .target(target_kind::TRUSTED_ISSUER, id)
                    .metadata(audit_metadata(&row))
                    .critical(),
            )
            .await;
        }
        Ok(false) => {}
        Err(e) => {
            tracing::error!(error = ?e, "admin: delete trusted issuer failed");
            return unavailable(&state, &ctx);
        }
    }
    Redirect::to(LIST_PATH).into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt as _;

    use super::*;
    use crate::backend::identity::{Aal, Identity, Session, VerifiableAddress, WhoamiOutcome};

    const EMAIL: &str = "admin@example.test";
    const CSRF: &str = "csrf-token";
    /// RFC 7517 appendix A.1's EC key, as a signing key.
    const JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"sig","kid":"idp-key-1"}"#;

    async fn state() -> AppState {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.admin.allowed_emails = vec![EMAIL.into()];
        let secret = [0x42; 32];
        let db = crate::db::test_pool().await;
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
        AppState::for_test(cfg, db, identity, &secret)
    }

    /// `req` through the admin router as a signed-in AAL2 allowlisted admin.
    async fn as_admin(state: &AppState, mut req: Request<Body>) -> (StatusCode, String) {
        let session = Session {
            id: "sess-admin".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal2),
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
        req.headers_mut().insert(
            header::COOKIE,
            format!("{}={CSRF}", crate::csrf::CSRF_COOKIE_NAME)
                .parse()
                .unwrap(),
        );
        let resp = crate::admin::router()
            .with_state(state.clone())
            .oneshot(req)
            .await
            .unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn post(path: &str, pairs: &[(&str, &str)]) -> Request<Body> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    async fn audit_rows(db: &crate::db::DbPool) -> Vec<crate::audit::AuditRow> {
        use crate::schema::audit_events;
        use diesel::prelude::*;
        let load = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                audit_events::table
                    .select(crate::audit::AuditRow::as_select())
                    .order(audit_events::created_at)
                    .load(c)
            })?)
        };
        load.await.unwrap()
    }

    #[tokio::test]
    async fn trusted_issuer_add_and_delete_are_audited() {
        let state = state().await;
        let (status, body) =
            as_admin(&state, Request::get(LIST_PATH).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("href=\"/admin/trusted-issuers\""), "nav link");

        let fields = |csrf: &'static str| {
            vec![
                ("_csrf", csrf),
                ("issuer", "https://idp.example"),
                ("subject", ""),
                ("any_subject", "1"),
                ("jwk", JWK),
                ("scope", "read write"),
                ("days", "30"),
            ]
        };
        // A wrong CSRF token changes nothing.
        let (status, _) = as_admin(&state, post(LIST_PATH, &fields("forged"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(store::list(&state.db).await.unwrap().is_empty());

        let (status, body) = as_admin(&state, post(LIST_PATH, &fields(CSRF))).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        let rows = store::list(&state.db).await.unwrap();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!((row.kid.as_str(), row.any_subject()), ("idp-key-1", true));
        let id = row.id.clone();
        let db = &state.db;
        let created_by = async {
            use crate::schema::oauth_trusted_issuers as t;
            use diesel::prelude::*;
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                t::table.find(id).select(t::created_by).first::<String>(c)
            })?)
        };
        assert_eq!(created_by.await.unwrap(), "admin-id");

        // The same issuer, subject and kid again is a form error, not a second row.
        let (status, body) = as_admin(&state, post(LIST_PATH, &fields(CSRF))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(&lookup(
            &crate::locale::default_locale(),
            "admin-trusted-issuers-error-duplicate"
        )));
        let own_issuer = state.oauth.issuer().to_string();
        let own: Vec<(&str, &str)> = fields(CSRF)
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    if k == "issuer" {
                        own_issuer.as_str()
                    } else {
                        v
                    },
                )
            })
            .collect();
        let (_, body) = as_admin(&state, post(LIST_PATH, &own)).await;
        let message = lookup(
            &crate::locale::default_locale(),
            "admin-trusted-issuers-error-own-issuer",
        );
        // The page escapes the apostrophe.
        assert!(
            message.split('\'').all(|part| body.contains(part)),
            "{body}"
        );
        assert_eq!(store::list(&state.db).await.unwrap().len(), 1);
        let mut both = fields(CSRF);
        both[2] = ("subject", "user-1");
        let (_, body) = as_admin(&state, post(LIST_PATH, &both)).await;
        assert!(body.contains(&lookup(
            &crate::locale::default_locale(),
            "admin-trusted-issuers-error-subject"
        )));

        let (status, body) = as_admin(
            &state,
            Request::get(format!("{LIST_PATH}/{}/delete", row.id))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("idp-key-1"));
        let delete_path = format!("{LIST_PATH}/{}/delete", row.id);
        let (status, _) = as_admin(&state, post(&delete_path, &[("_csrf", CSRF)])).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(store::list(&state.db).await.unwrap().len(), 1);
        let (status, _) = as_admin(
            &state,
            post(&delete_path, &[("_csrf", CSRF), ("confirm", "yes")]),
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(store::list(&state.db).await.unwrap().is_empty());

        let audited = audit_rows(&state.db).await;
        let actions: Vec<&str> = audited.iter().map(|r| r.action.as_str()).collect();
        assert_eq!(
            actions,
            [
                action::ADMIN_TRUSTED_ISSUER_ADDED,
                action::ADMIN_TRUSTED_ISSUER_DELETED
            ]
        );
        for r in &audited {
            assert_eq!(r.actor_id.as_deref(), Some("admin-id"));
            assert_eq!(r.target_kind.as_deref(), Some(target_kind::TRUSTED_ISSUER));
            assert_eq!(r.target_id.as_deref(), Some(row.id.as_str()));
            let md: serde_json::Value = serde_json::from_str(&r.metadata).unwrap();
            assert_eq!(md["issuer"], "https://idp.example");
            assert_eq!(md["subject"], "");
            assert_eq!(md["any_subject"], true);
            assert_eq!(md["kid"], "idp-key-1");
            assert_eq!(md["scope"], "read write");
            assert_eq!(md["expires_at"], row.expires_at.as_str());
            assert!(!r.metadata.contains("MKBCTNIc"), "no key material");
        }
    }
}
