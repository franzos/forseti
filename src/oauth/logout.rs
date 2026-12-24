//! `/oauth/logout` — Hydra's RP-initiated logout landing. The GET renders a
//! confirmation page; the POST performs the Kratos session tear-down and
//! accepts the Hydra logout challenge.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::backend::IdentityBackend;
use crate::backend::OAuthBackend;
use crate::backend::oauth::{LogoutAccepted, LogoutRequest};
use crate::csrf::CsrfForm;
use crate::locale::LanguageIdentifier;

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

/// The request's `post_logout_redirect_uri` while it is http(s) and the client registers it,
/// byte for byte.
fn registered_redirect(req: &LogoutRequest) -> Option<&str> {
    req.post_logout_redirect_uri
        .as_deref()
        .filter(|uri| crate::oauth::continue_nav::is_http_url(uri))
        .filter(|uri| {
            req.client
                .iter()
                .flat_map(|c| c.post_logout_redirect_uris.iter().flatten())
                .any(|registered| registered == uri)
        })
}

/// Where declining returns: [`registered_redirect`], otherwise the portal. No `state`: the
/// logout didn't happen.
fn cancel_target(req: &LogoutRequest) -> String {
    registered_redirect(req).map_or_else(|| "/".to_string(), str::to_string)
}

/// Where a stale hint continues: [`registered_redirect`] with `state` appended, otherwise the
/// portal, since the browser is still signed in.
fn stale_target(req: &LogoutRequest) -> String {
    let Some(uri) = registered_redirect(req) else {
        return "/".to_string();
    };
    let Some(state) = &req.state else {
        return uri.to_string();
    };
    match url::Url::parse(uri) {
        Ok(mut url) => {
            url.query_pairs_mut().append_pair("state", state);
            url.into()
        }
        Err(_) => "/".to_string(),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthLogoutForm {
    logout_challenge: String,
}

/// POST handler for the `/oauth/logout` confirmation page. Performs the
/// Kratos session tear-down + Hydra accept-logout, then ends the other OP sessions this browser
/// signed in.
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
            #[cfg(feature = "oauth-native")]
            if crate::oauth_native::challenge_used(&e) {
                return Redirect::to("/signed-out").into_response();
            }
            tracing::error!(error = ?e, "hydra get_logout_request failed");
            return Redirect::to("/error").into_response();
        }
    };
    match caller_may_end(&state, &session, &req).await {
        Ok(Ending::May) => {}
        Ok(Ending::MayNot) => {
            tracing::warn!("refused a logout challenge for a session this browser doesn't hold");
            return Redirect::to("/error").into_response();
        }
        Ok(Ending::StaleHint) => {
            return continue_stale_hint(&state, &challenge, &req, &locale).await;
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
        Ok(accepted) => {
            if let (Some(subject), Some(browser)) = (session.identity_id(), session.ok()) {
                super::op_sessions::end_other_op_sessions_for_browser(
                    &state.db,
                    &state.oauth,
                    subject,
                    &browser.id,
                    req.sid.as_deref(),
                )
                .await;
            }
            crate::oauth::continue_nav::continue_after_logout(&accepted, &locale)
        }
        Err(e) => {
            #[cfg(feature = "oauth-native")]
            if crate::oauth_native::challenge_used(&e) {
                return Redirect::to("/signed-out").into_response();
            }
            tracing::error!(error = ?e, "hydra accept_logout_request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// Resolves the request without touching this browser's sessions or cookies, then continues to
/// [`stale_target`]: the client through the continue page, the portal by a redirect.
async fn continue_stale_hint(
    state: &AppState,
    challenge: &str,
    req: &LogoutRequest,
    locale: &LanguageIdentifier,
) -> Response {
    if let Err(e) = state.oauth.reject_logout_request(challenge).await {
        tracing::error!(error = ?e, "rejecting a stale-hint logout challenge failed");
        return Redirect::to("/error").into_response();
    }
    let client_id = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.as_deref())
        .unwrap_or_default();
    tracing::info!(
        client_id,
        "continued a logout whose hinted session is gone; this browser's session stays"
    );
    let target = stale_target(req);
    if !crate::oauth::continue_nav::is_http_url(&target) {
        return Redirect::to(&target).into_response();
    }
    crate::oauth::continue_nav::continue_after_logout(
        &LogoutAccepted {
            redirect_to: target,
            frontchannel_logout_urls: Vec::new(),
        },
        locale,
    )
}

/// What the browser confirming a logout request may do with it.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    May,
    MayNot,
    /// Another subject is signed in here and the hinted session is abandoned: continue without
    /// ending anything.
    StaleHint,
}

/// Hydra skips its own browser check for RP-initiated logout, so the binding happens here.
async fn caller_may_end(
    state: &AppState,
    session: &OptionalSession,
    req: &LogoutRequest,
) -> anyhow::Result<Ending> {
    ending(
        session.identity_id(),
        req,
        async |sid: &str, subject: &str| {
            super::login::stale_sid_is_abandoned(state, sid, subject).await
        },
    )
    .await
}

/// [`caller_may_end`] for signed-in identity `caller`; `abandoned(sid, subject)` is the rule
/// `/oauth/login` applies to a stale remembered sid.
async fn ending(
    caller: Option<&str>,
    req: &LogoutRequest,
    abandoned: impl AsyncFnOnce(&str, &str) -> anyhow::Result<bool>,
) -> anyhow::Result<Ending> {
    // Hydra copies the subject from a confirmed login session, so it's never empty.
    let Some(subject) = req.subject.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(Ending::MayNot);
    };
    if caller == Some(subject) {
        return Ok(Ending::May);
    }
    if req.rp_initiated != Some(true) {
        return Ok(if caller.is_none() {
            Ending::May
        } else {
            Ending::MayNot
        });
    }
    let Some(sid) = req.sid.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(Ending::MayNot);
    };
    if !abandoned(sid, subject).await? {
        return Ok(Ending::MayNot);
    }
    Ok(if caller.is_none() {
        Ending::May
    } else {
        Ending::StaleHint
    })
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

    #[test]
    fn a_stale_hint_continues_to_the_registered_uri_with_state_or_the_portal() {
        let app = "https://app.example/logged-out";
        let with_state = |uri: &str, registered: &[&str], state: Option<&str>| LogoutRequest {
            state: state.map(str::to_string),
            ..request(Some(uri), registered)
        };
        assert_eq!(
            stale_target(&with_state(app, &[app], Some("a b&c"))),
            "https://app.example/logged-out?state=a+b%26c"
        );
        assert_eq!(stale_target(&with_state(app, &[app], None)), app);
        let query = "https://app.example/out?tenant=1";
        assert_eq!(
            stale_target(&with_state(query, &[query], Some("s"))),
            "https://app.example/out?tenant=1&state=s"
        );
        let evil = "https://evil.example/";
        assert_eq!(stale_target(&with_state(evil, &[app], Some("s"))), "/");
        let trailing = "https://app.example/logged-out/";
        assert_eq!(stale_target(&with_state(trailing, &[app], Some("s"))), "/");
        let js = "javascript:alert(1)";
        assert_eq!(stale_target(&with_state(js, &[js], Some("s"))), "/");
        let no_uri = LogoutRequest {
            state: Some("s".into()),
            ..request(None, &[app])
        };
        assert_eq!(stale_target(&no_uri), "/");
        let no_client = LogoutRequest {
            post_logout_redirect_uri: Some(app.into()),
            state: Some("s".into()),
            ..Default::default()
        };
        assert_eq!(stale_target(&no_client), "/");
    }

    fn hinted(subject: &str, sid: Option<&str>, rp_initiated: bool) -> LogoutRequest {
        LogoutRequest {
            subject: Some(subject.into()),
            sid: sid.map(str::to_string),
            rp_initiated: Some(rp_initiated),
            ..Default::default()
        }
    }

    async fn decide(caller: Option<&str>, req: &LogoutRequest, abandoned: bool) -> Ending {
        ending(caller, req, async |sid: &str, subject: &str| {
            assert_eq!((sid, subject), ("sid-b", "bob"));
            Ok(abandoned)
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn another_signed_in_subject_gets_the_stale_outcome_only_for_an_abandoned_hint() {
        let rp = hinted("bob", Some("sid-b"), true);
        assert_eq!(decide(Some("alice"), &rp, true).await, Ending::StaleHint);
        assert_eq!(decide(Some("alice"), &rp, false).await, Ending::MayNot);
        assert_eq!(decide(Some("bob"), &rp, false).await, Ending::May);
        assert_eq!(decide(None, &rp, true).await, Ending::May);
        assert_eq!(decide(None, &rp, false).await, Ending::MayNot);

        let op = hinted("bob", Some("sid-b"), false);
        assert_eq!(decide(Some("alice"), &op, true).await, Ending::MayNot);
        assert_eq!(decide(None, &op, false).await, Ending::May);

        let no_sid = hinted("bob", None, true);
        assert_eq!(decide(Some("alice"), &no_sid, true).await, Ending::MayNot);
        assert_eq!(decide(None, &no_sid, true).await, Ending::MayNot);

        let no_subject = hinted("", Some("sid-b"), true);
        assert_eq!(
            decide(Some("alice"), &no_subject, true).await,
            Ending::MayNot
        );
    }

    #[tokio::test]
    async fn a_failed_session_check_is_an_error() {
        let rp = hinted("bob", Some("sid-b"), true);
        let failed = ending(Some("alice"), &rp, async |_: &str, _: &str| {
            Err(anyhow::anyhow!("kratos down"))
        })
        .await;
        assert!(failed.is_err());
    }

    /// `alice` confirms a logout of `sid-asked` in browser `ks-1`, which also signed in as
    /// `sid-same`; the `sid`s revoked at Hydra by the end.
    #[cfg(feature = "oauth-ory")]
    async fn revoked_by_confirming(accepts: bool) -> Vec<String> {
        use axum::http::{Method, StatusCode, Uri};
        let revoked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = revoked.clone();
        let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
            let resp = match (method, uri.path()) {
                (Method::GET, "/admin/oauth2/auth/requests/logout") => axum::Json(
                    serde_json::json!({"subject": "alice", "sid": "sid-asked", "rp_initiated": true}),
                )
                .into_response(),
                (Method::PUT, "/admin/oauth2/auth/requests/logout/accept") if accepts => {
                    axum::Json(serde_json::json!({"redirect_to": "https://hydra.example.com/x"}))
                        .into_response()
                }
                (Method::DELETE, "/admin/oauth2/auth/sessions/login") => {
                    let query = uri.query().unwrap_or_default().to_string();
                    seen.lock().unwrap().push(query);
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
            async move { resp }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.hydra.admin_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let db = crate::db::test_pool().await;
        for (sid, subject, browser) in [
            ("sid-asked", "alice", "ks-1"),
            ("sid-same", "alice", "ks-1"),
            ("sid-other", "alice", "ks-2"),
        ] {
            crate::oauth::op_sessions::record(&db, sid, subject, browser, 86_400)
                .await
                .unwrap();
        }
        let secrets = crate::secrets::Secrets::single(&[0x42; 32]);
        let identity = crate::backend::build_identity(&cfg, &db, &secrets);
        oauth_logout_submit(
            State(AppState::for_test(cfg, db, identity, &[0x42; 32])),
            HeaderMap::new(),
            OptionalSession::Ok {
                session: Box::new(crate::backend::identity::Session {
                    id: "ks-1".to_string(),
                    ..Default::default()
                }),
                identity_id: "alice".to_string(),
                email: "alice@example.com".to_string(),
            },
            crate::page_chrome::ReqLocale(crate::locale::default_locale()),
            CsrfForm(OAuthLogoutForm {
                logout_challenge: "ch".to_string(),
            }),
        )
        .await;
        revoked.lock().unwrap().clone()
    }

    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn an_accepted_logout_ends_the_browsers_other_sids() {
        assert_eq!(revoked_by_confirming(true).await, ["sid=sid-same"]);
        assert!(revoked_by_confirming(false).await.is_empty());
    }
}
