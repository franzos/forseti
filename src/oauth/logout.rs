//! `/oauth/logout` — Hydra's RP-initiated logout landing. The GET renders a
//! confirmation page; the POST performs the Kratos session tear-down and
//! accepts the Hydra logout challenge.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::backend::IdentityBackend;
#[cfg(feature = "oauth-native")]
use crate::backend::OAuthBackend;
use crate::backend::oauth::LogoutRequest;
use crate::csrf::CsrfForm;

use crate::cookies;
use crate::extractors::OptionalSession;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthLogoutQuery {
    logout_challenge: String,
}

#[derive(Template)]
#[template(path = "oauth_logout_confirm.html")]
struct OAuthLogoutConfirmTemplate {
    chrome: PageChrome,
    logout_challenge: String,
    /// A client named itself on the logout request (`id_token_hint` or
    /// `client_id`), so "the app that asked" is true.
    app_initiated: bool,
    cancel_url: String,
}

/// `/oauth/logout?logout_challenge=...` — Hydra's RP-initiated logout
/// landing. Renders a confirmation page; the tear-down happens on POST so a
/// malicious link can't sign a user out without their consent.
pub(crate) async fn oauth_logout(
    State(state): State<AppState>,
    Query(query): Query<OAuthLogoutQuery>,
    Chrome(chrome): Chrome,
) -> Response {
    let challenge = query.logout_challenge;

    // Validate the challenge before rendering: there's no recovery from a
    // confirm-then-submit on a stale challenge.
    let req = match state.oauth.get_logout_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = ?e, "hydra get_logout_request failed");
            return Redirect::to("/error").into_response();
        }
    };

    render(&OAuthLogoutConfirmTemplate {
        chrome,
        logout_challenge: challenge,
        app_initiated: req.client.is_some(),
        cancel_url: cancel_target(&req),
    })
}

/// Where declining returns: the request's `post_logout_redirect_uri` while the
/// client registers it, otherwise the portal. No `state`: the logout didn't happen.
fn cancel_target(req: &LogoutRequest) -> String {
    req.post_logout_redirect_uri
        .as_deref()
        .filter(|uri| crate::oauth::continue_nav::is_http_url(uri))
        .filter(|uri| {
            req.client
                .iter()
                .flat_map(|c| c.post_logout_redirect_uris.iter().flatten())
                .any(|registered| registered == uri)
        })
        .map_or_else(|| "/".to_string(), str::to_string)
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthLogoutForm {
    logout_challenge: String,
}

/// POST handler for the `/oauth/logout` confirmation page. Performs the
/// Kratos session tear-down + Hydra accept-logout.
pub(crate) async fn oauth_logout_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    session: OptionalSession,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<OAuthLogoutForm>,
) -> Response {
    let challenge = form.logout_challenge;

    let req = match state.oauth.get_logout_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = ?e, "hydra get_logout_request failed");
            return Redirect::to("/error").into_response();
        }
    };
    match caller_may_end(&state, &session, &req).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("refused a logout challenge for a session this browser doesn't hold");
            return Redirect::to("/error").into_response();
        }
        Err(e) => {
            tracing::error!(error = %e, "checking a logout challenge's session failed");
            return Redirect::to("/error").into_response();
        }
    }

    // Best-effort Kratos teardown; the user may already be signed out.
    let cookie = cookies::cookie_header(&headers);
    state.identity.tear_down_session(&cookie).await;

    match state.oauth.accept_logout_request(&challenge).await {
        Ok(redirect) => crate::oauth::continue_nav::continue_to(&redirect.redirect_to, &locale),
        Err(e) => {
            tracing::error!(error = ?e, "hydra accept_logout_request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// Whether this browser may end the OP session `req` names. Hydra skips its
/// own browser check for RP-initiated logout, so the binding happens here.
async fn caller_may_end(
    state: &AppState,
    session: &OptionalSession,
    req: &LogoutRequest,
) -> anyhow::Result<bool> {
    // Hydra copies the subject from a confirmed login session, so it's never empty.
    let Some(subject) = req.subject.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if let Some(caller) = session.identity_id() {
        return Ok(caller == subject);
    }
    if req.rp_initiated != Some(true) {
        return Ok(true);
    }
    // No session here: only a sid whose own Kratos session is already gone,
    // the same rule `/oauth/login` applies to a stale remembered sid.
    match req.sid.as_deref().filter(|s| !s.is_empty()) {
        Some(sid) => super::login::stale_sid_is_abandoned(state, sid, subject).await,
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::oauth::OAuthClient;

    fn request(uri: Option<&str>, registered: &[&str]) -> LogoutRequest {
        LogoutRequest {
            client: Some(OAuthClient {
                post_logout_redirect_uris: Some(registered.iter().map(|u| u.to_string()).collect()),
                ..Default::default()
            }),
            post_logout_redirect_uri: uri.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn cancel_returns_to_a_registered_post_logout_uri_only() {
        let app = "https://app.example/logged-out";
        assert_eq!(cancel_target(&request(Some(app), &[app])), app);
        assert_eq!(
            cancel_target(&request(Some("https://evil.example/"), &[app])),
            "/"
        );
        assert_eq!(cancel_target(&request(None, &[app])), "/");
        let js = "javascript:alert(1)";
        assert_eq!(cancel_target(&request(Some(js), &[js])), "/");
        let no_client = LogoutRequest {
            post_logout_redirect_uri: Some(app.into()),
            ..Default::default()
        };
        assert_eq!(cancel_target(&no_client), "/");
    }
}
