//! `/error?id=<error_id>` — landing page for Kratos self-service errors that
//! have no flow context (stale links, already-consumed flows, etc.). Also
//! Hydra's `urls.error` (`?error=&error_description=`), for OAuth errors it
//! can't redirect back to the client; the native OAuth server sends its own
//! here the same way. `?error=request_expired` is Forseti's, with a fixed text.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;

use crate::backend::IdentityBackend;
use crate::backend::identity::HookRefusal;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate {
    chrome: PageChrome,
    error_title: String,
    error_message: String,
    error_reason: String,
    error_id: String,
    cta_href: String,
    cta_label: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ErrorQuery {
    id: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub(crate) async fn error_page(
    State(state): State<AppState>,
    Query(query): Query<ErrorQuery>,
    Chrome(chrome): Chrome,
) -> Response {
    if let Some(code) = query.error.filter(|s| !s.is_empty()) {
        let title = chrome.t("error-page-oauth-title");
        let cta_label = chrome.t("error-boundary-cta-back-to-dashboard");
        let (message, reason) = if code == "request_expired" {
            (chrome.t("error-page-request-expired-body"), String::new())
        } else {
            let message = query
                .error_description
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| chrome.t("error-page-default-message"));
            (message, code)
        };
        return render(&ErrorTemplate {
            chrome,
            error_title: title,
            error_message: message,
            error_reason: reason,
            error_id: String::new(),
            cta_href: "/".to_string(),
            cta_label,
        });
    }
    let error_id = query.id.unwrap_or_default();
    let locale = &chrome.locale;
    let (title, message, reason) = if error_id.is_empty() {
        (
            crate::i18n::lookup(locale, "error-page-generic-title"),
            crate::i18n::lookup(locale, "error-page-generic-body"),
            String::new(),
        )
    } else {
        match state.identity.get_self_service_error(&error_id).await {
            Ok(Some(err)) => error_strings(&err, locale),
            Ok(None) => (
                crate::i18n::lookup(locale, "error-page-link-expired-title"),
                crate::i18n::lookup(locale, "error-page-link-expired-body"),
                String::new(),
            ),
            Err(e) => {
                tracing::error!(error = ?e, error_id, "failed to fetch Kratos self-service error");
                (
                    crate::i18n::lookup(locale, "error-page-generic-title"),
                    crate::i18n::lookup(locale, "error-boundary-auth-unavailable-body"),
                    String::new(),
                )
            }
        }
    };

    let cta_label = chrome.t("error-cta-back-to-sign-in");
    render(&ErrorTemplate {
        chrome,
        error_title: title,
        error_message: message,
        error_reason: reason,
        error_id,
        cta_href: "/login".to_string(),
        cta_label,
    })
}

/// The error page of a flow a hook stopped: `403` with its messages, `502` when it failed.
pub(crate) fn hook_refusal_page(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    refusal: &HookRefusal,
) -> Response {
    let chrome = PageChrome::from_parts(state, String::new(), None, String::new(), locale.clone());
    let (status, (title, message, reason), error_id) = match refusal {
        HookRefusal::Interrupted(texts) => (
            StatusCode::FORBIDDEN,
            (
                crate::i18n::lookup(locale, "error-page-generic-title"),
                texts.join(" "),
                String::new(),
            ),
            String::new(),
        ),
        HookRefusal::Failed(err) => (
            StatusCode::BAD_GATEWAY,
            error_strings(err, locale),
            err.id.clone().unwrap_or_default(),
        ),
    };
    let cta_label = chrome.t("error-cta-back-to-sign-in");
    let mut resp = render(&ErrorTemplate {
        chrome,
        error_title: title,
        error_message: message,
        error_reason: reason,
        error_id,
        cta_href: "/login".to_string(),
        cta_label,
    });
    *resp.status_mut() = status;
    resp
}

fn error_strings(
    err: &crate::backend::identity::SelfServiceError,
    locale: &crate::locale::LanguageIdentifier,
) -> (String, String, String) {
    let title_key = match err.id.as_deref() {
        Some("self_service_flow_expired") => "error-page-link-expired-title",
        Some("security_csrf_violation") => "error-page-security-title",
        Some("session_already_available") => "error-page-already-signed-in-title",
        _ => "error-page-generic-title",
    };
    let title = crate::i18n::lookup(locale, title_key);
    // `message` is Kratos's own localized error text; only the absent case
    // falls back to a Forseti string.
    let message = err
        .message
        .clone()
        .unwrap_or_else(|| crate::i18n::lookup(locale, "error-page-default-message"));
    let reason = err.reason.clone().unwrap_or_default();
    (title, message, reason)
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt as _;

    use super::*;

    async fn page(uri: &str) -> String {
        let mut cfg = crate::config::AppConfig::test_fixture();
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url = "http://127.0.0.1:1".to_string();
            cfg.kratos.admin_url = "http://127.0.0.1:1".to_string();
        }
        cfg.brand.name = "Example".to_string();
        let db = crate::db::test_pool().await;
        let secret = crate::secrets::Secrets::single(&[0x42; 32]);
        let identity = crate::backend::build_identity(&cfg, &db, &secret);
        let app = axum::Router::new()
            .route("/error", axum::routing::get(error_page))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
        let resp = app
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn an_oauth_error_is_shown_escaped_and_its_hint_is_not() {
        let body = page(
            "/error?error=%3Cimg%20src%3Dx%3E&error_description=%3Cscript%3Ealert(1)%3C/script%3E\
             &error_hint=hinted",
        )
        .await;
        assert!(body.contains("&#60;img src=x&#62;"), "{body}");
        assert!(body.contains("&#60;script&#62;alert(1)"), "{body}");
        for raw in ["<img src=x", "<script>alert", "hinted"] {
            assert!(!body.contains(raw), "{raw}: {body}");
        }
    }

    #[tokio::test]
    async fn an_expired_request_shows_only_the_translated_text() {
        for (lang, text) in [
            (
                "en",
                "This sign-in request has expired. Go back to the app and start again.",
            ),
            ("de", "Diese Anmeldeanfrage ist abgelaufen."),
        ] {
            let body = page(&format!(
                "/error?error=request_expired&error_description=Call%20us&lang={lang}"
            ))
            .await;
            assert!(body.contains(text), "{lang}: {body}");
            assert!(!body.contains("Call us"), "{lang}: {body}");
            assert!(!body.contains(">request_expired<"), "{lang}: {body}");
        }
    }
}
