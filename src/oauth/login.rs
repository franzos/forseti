//! `/oauth/login` — Hydra's "who is this user?" redirect target.

use axum::extract::{Query, State};
use axum::http::{HeaderMap, Uri};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::backend::IdentityBackend;
use crate::backend::OAuthBackend;
use crate::backend::identity::{Aal, WhoamiOutcome, address_is_verified};
use crate::backend::oauth::{LoginAccept, LoginRequest};
use crate::db::DbPool;
use crate::extractors::OptionalSession;
use crate::oauth::claims_request::effective_scope;
use crate::signed_cookie::unix_seconds_now;
use crate::state::AppState;

use super::reauth::{self, ReauthAsk, ReauthDecision};

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthLoginQuery {
    login_challenge: String,
    #[serde(default)]
    skip_org_join: Option<String>,
    #[serde(default)]
    skip_username: Option<String>,
}

/// `/oauth/login?login_challenge=...` — Hydra's "who is this user?" redirect
/// target. Resolves the Kratos session, checks the requested ACR, and either
/// accepts the challenge or bounces to `/login` with a `return_to` back here.
pub(crate) async fn oauth_login(
    State(state): State<AppState>,
    Query(query): Query<OAuthLoginQuery>,
    uri: Uri,
    headers: HeaderMap,
    session: OptionalSession,
) -> Response {
    let skip_org_join = query.skip_org_join.is_some();
    let skipped_username_now = query.skip_username.is_some();
    let challenge = query.login_challenge;
    let req = match state.oauth.get_login_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            if let Some(gone) = e.downcast_ref::<crate::backend::oauth::ChallengeGone>() {
                return Redirect::to(&gone.redirect_to).into_response();
            }
            tracing::error!(error = ?e, "hydra get_login_request failed");
            return Redirect::to("/error").into_response();
        }
    };

    // OIDC Core 3.1.2.1: `none` stands alone, and with it no page may be shown.
    let prompts = req
        .oidc_context
        .as_ref()
        .map_or(&[][..], |c| c.prompt.as_slice());
    let prompt_none = prompts.iter().any(|p| p == "none");
    if prompt_none && prompts.len() > 1 {
        return reject(
            &state,
            &challenge,
            "invalid_request",
            "prompt=none can't be combined with other values.",
        )
        .await;
    }

    // Hydra snapshotted a remembered login for a subject this browser is no
    // longer signed in as. Accepting it for anyone else makes Hydra restart
    // the flow with `prompt=login` (a second sign-in), so end that session
    // and restart the authorize request on a clean slate instead.
    if req.skip
        && session.identity_id() != Some(req.subject.as_str())
        && !matches!(session, OptionalSession::InsufficientAal)
    {
        // `OptionalSession::None` also covers a Kratos transport error; ending
        // a still-valid session over a network blip would sign the user out
        // of every app, so confirm the session is really gone first.
        if matches!(session, OptionalSession::None)
            && !matches!(
                state
                    .identity
                    .whoami(Some(&crate::cookies::cookie_header(&headers)))
                    .await,
                Ok(WhoamiOutcome::None)
            )
        {
            return reject(
                &state,
                &challenge,
                "temporarily_unavailable",
                "The sign-in service is unavailable.",
            )
            .await;
        }
        let Some(sid) = req.session_id.as_deref().filter(|s| !s.is_empty()) else {
            return reject(
                &state,
                &challenge,
                "server_error",
                "The remembered sign-in can't be ended.",
            )
            .await;
        };
        // Only a `sid` whose own Kratos session is gone is ours to end; a live
        // one belongs to someone else, so this browser signs in afresh.
        match stale_sid_is_abandoned(&state, sid, &req.subject).await {
            Ok(true) => {}
            Ok(false) => {
                let hint = req
                    .oidc_context
                    .as_ref()
                    .and_then(|c| c.id_token_hint.as_deref());
                #[cfg(feature = "oauth-native")]
                let hinted_subject = match hint {
                    Some(h) => state.oauth.hint_subject(h).await,
                    None => None,
                };
                // Hydra answers a hint for another user itself; one that gets here names `req.subject`.
                #[cfg(not(feature = "oauth-native"))]
                let hinted_subject: Option<String> = None;
                if let Some(url) = restart_or_reject(
                    &req.request_url,
                    prompts,
                    hint,
                    hinted_subject.as_deref(),
                    &req.subject,
                ) {
                    return Redirect::to(&url).into_response();
                }
                return reject(
                    &state,
                    &challenge,
                    "login_required",
                    "The remembered sign-in belongs to another browser.",
                )
                .await;
            }
            Err(e) => {
                tracing::error!(error = %e, "checking a stale hydra login session failed");
                return reject(
                    &state,
                    &challenge,
                    "temporarily_unavailable",
                    "The sign-in service is unavailable.",
                )
                .await;
            }
        }
        if let Err(e) = super::op_sessions::end_sid(
            &state.db,
            &state.oauth,
            sid,
            super::op_sessions::GrantRevocation::Keep,
        )
        .await
        {
            tracing::error!(error = %e, "ending a stale hydra login session failed");
            return reject(
                &state,
                &challenge,
                "temporarily_unavailable",
                "The sign-in service is unavailable.",
            )
            .await;
        }
        return Redirect::to(req.request_url.as_str()).into_response();
    }

    let self_login_url = format!(
        "{}/oauth/login?login_challenge={}",
        state.cfg.self_.url.trim_end_matches('/'),
        crate::web::urlencode(&challenge),
    );

    // Resolve the display locale for the login surface honoring ui_locales (D1).
    // Passed as ?lang= to the /login redirect so the Kratos login page renders
    // in the right language without the login handler needing the challenge.
    let ui_locales: Option<Vec<String>> = req
        .oidc_context
        .as_ref()
        .and_then(|ctx| ctx.ui_locales.clone());
    let headers_for_reauth = headers.clone();
    let login_locale = {
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers;
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };

    let session = match session {
        OptionalSession::Ok { session, .. } => *session,
        // InsufficientAal: we don't know the client's ACR ask yet, but the
        // outcome is the same either way (re-auth at AAL2), so route there.
        OptionalSession::InsufficientAal if prompt_none => {
            return reject(
                &state,
                &challenge,
                "login_required",
                "Step-up authentication is required.",
            )
            .await;
        }
        OptionalSession::InsufficientAal => {
            return Redirect::to(&crate::auth::aal2_step_up_url(&self_login_url)).into_response();
        }
        OptionalSession::None if prompt_none => {
            return reject(
                &state,
                &challenge,
                "login_required",
                "The user is not signed in.",
            )
            .await;
        }
        OptionalSession::None => {
            let idp_hint = idp_hint(&state, &req).await;
            let url = anonymous_login_redirect_url(
                "/login",
                &self_login_url,
                login_locale.language.as_str(),
                req.request_url.as_str(),
                login_hint(&req),
                idp_hint.as_deref(),
            );
            return Redirect::to(&url).into_response();
        }
    };

    // RP-driven re-authentication (OIDC Core 3.1.2.1). Hydra acts on neither
    // `prompt=login` nor `max_age`: it stamps `auth_time` when we accept, so
    // without this an RP asking for a fresh authentication gets a "fresh" token
    // off a days-old session.
    let reauth_cookie = reauth::reauth_mark_cookie(state.cfg.self_.is_https());
    let ask = ReauthAsk::from_context(req.oidc_context.as_ref());
    let auth_time = reauth::session_auth_time(&session);
    let mut clear_reauth_mark = false;
    if !ask.is_empty() {
        let now_secs = unix_seconds_now();
        let now = chrono::Utc::now();
        let secure = state.cfg.self_.is_https();
        let mark = reauth::read_mark(
            &state.cookie_secret,
            &headers_for_reauth,
            secure,
            &challenge,
            now_secs,
        );
        match reauth::decide(&ask, auth_time, now, mark) {
            ReauthDecision::Reauthenticate if prompt_none => {
                return reject(
                    &state,
                    &challenge,
                    "login_required",
                    "Re-authentication is required.",
                )
                .await;
            }
            ReauthDecision::Reauthenticate => {
                let set_mark = reauth::mark_set_cookie(
                    &state.cookie_secret,
                    secure,
                    &challenge,
                    auth_time,
                    now,
                    now_secs,
                );
                let url = format!(
                    "/login?refresh=true&return_to={}&lang={}",
                    crate::web::urlencode(&self_login_url),
                    login_locale.language.as_str(),
                );
                let mut resp = Redirect::to(&url).into_response();
                crate::web::append_set_cookie(&mut resp, Some(set_mark));
                return resp;
            }
            // The ask is satisfied; drop the mark once this flow finishes so
            // a later one on the same browser can't ride it. The in-flow
            // detours below (AAL2 step-up, the org-join interstitial) come
            // back to this same challenge, so they deliberately keep it —
            // clearing there would cost the user a second bounce.
            ReauthDecision::Proceed => clear_reauth_mark = mark.is_some(),
        }
    }

    // ACR / AAL step-up. `acr_values` is a preference list, so an `aal1`
    // session already satisfies `aal1 aal2`; only a list the session meets
    // nowhere, and that names `aal2`, forces a fresh login at AAL2.
    let requested_acrs: Vec<String> = req
        .oidc_context
        .as_ref()
        .and_then(|ctx| ctx.acr_values.clone())
        .unwrap_or_default();
    let session_is_aal2 = session.satisfies_aal2();
    let session_aal = session.aal_string();
    if acr_values_need_aal2_step_up(&requested_acrs, session_is_aal2) {
        if prompt_none {
            return reject(
                &state,
                &challenge,
                "login_required",
                "Step-up authentication is required.",
            )
            .await;
        }
        return Redirect::to(&crate::auth::aal2_step_up_url(&self_login_url)).into_response();
    }

    let subject = session
        .identity
        .as_ref()
        .map(|id| id.id.clone())
        .unwrap_or_default();
    if subject.is_empty() {
        tracing::error!("session missing identity.id");
        let mut resp = reject(
            &state,
            &challenge,
            "server_error",
            "The session has no identity.",
        )
        .await;
        if clear_reauth_mark {
            crate::web::append_set_cookie(&mut resp, Some(reauth_cookie.clear_header()));
        }
        return resp;
    }

    // Map Kratos's method names onto RFC 8176 so relying parties reading
    // `amr` get the registered values.
    let kratos_methods: Vec<(&str, Option<Aal>)> = session
        .authentication_methods
        .iter()
        .flatten()
        .filter_map(|m| Some((m.method.as_deref()?, m.aal)))
        .collect();
    let amr = amr_for(&kratos_methods);

    // Optional `organization_id` (id or slug) from Hydra's `request_url`.
    // Members: pre-select via the active-org cookie. Eligible non-members:
    // redirect to the one-time /join/confirm interstitial (the write lives
    // there, behind CSRF), unless the user already declined this flow.
    let mut set_org_cookie: Option<String> = None;
    if let Some(raw) =
        parse_organization_id_param(req.request_url.as_str()).filter(|s| !s.is_empty())
    {
        match resolve_pin_action(&state.db, &subject, &raw, skip_org_join).await {
            PinAction::Cookie(org_id) => {
                set_org_cookie = Some(crate::orgs::cookie::set_active_org_pin_for_flow(
                    &state.cookie_secret,
                    state.cfg.orgs.active_org_cookie_ttl_seconds,
                    &org_id,
                    state.cfg.self_.is_https(),
                ));
            }
            // Rejecting would tell any client whether the user could join
            // that org, so the pin is dropped as if the org were unknown.
            PinAction::Interstitial { .. } if prompt_none => tracing::info!(
                subject = %subject,
                organization_id = %raw,
                "oauth login: organization_id ignored under prompt=none",
            ),
            PinAction::Interstitial { slug } => {
                let mut url = format!(
                    "/join/confirm?org={}&return_to={}",
                    crate::web::urlencode(&slug),
                    crate::web::urlencode(&self_login_url),
                );
                // Advisory attribution: the OAuth client that routed the user here
                // (`req.client` is non-optional on the login request; `client_id`
                // is `Option<String>`).
                if let Some(cid) = req.client.client_id.as_deref().filter(|s| !s.is_empty()) {
                    url.push_str(&format!("&client_id={}", crate::web::urlencode(cid)));
                }
                return Redirect::to(&url).into_response();
            }
            PinAction::Ignore => tracing::info!(
                subject = %subject,
                organization_id = %raw,
                "oauth login: organization_id not applied (unknown, ineligible, or declined)",
            ),
        }
    }

    // An app that asked for `email` gets `email_verified: false` for an
    // unproven address and has to drop it, so the user verifies here first and
    // comes back; the alternative is an account the app cannot match by email.
    let gate_scope = gate_scope(&req);
    let email = session.email();
    if wants_email(Some(&gate_scope))
        && !email.is_empty()
        && !address_is_verified(session.addresses(), &email)
    {
        if prompt_none {
            return reject(
                &state,
                &challenge,
                "interaction_required",
                "Verifying the email address needs the user.",
            )
            .await;
        }
        return Redirect::to(&format!(
            "/verification?return_to={}",
            crate::web::urlencode(&self_login_url)
        ))
        .into_response();
    }

    // A new account on its way into an app that reads `preferred_username`
    // gets one chance to pick a handle first; otherwise apps like Forgejo ask
    // for one themselves. A skip is remembered for the account on this
    // browser, so the next app doesn't ask again.
    let skip_username = skipped_username_now
        || crate::cookies::read_cookie(&headers_for_reauth, USERNAME_SKIPPED_COOKIE).as_deref()
            == Some(subject.as_str());
    if !skip_username
        && wants_profile(Some(&gate_scope))
        && session.is_new_account(chrono::Utc::now())
        && crate::profiles::fetch(&state.db, &subject)
            .await
            .ok()
            .and_then(|p| p.username)
            .is_none()
    {
        if prompt_none {
            return reject(
                &state,
                &challenge,
                "interaction_required",
                "Choosing a username needs the user.",
            )
            .await;
        }
        let mut back = self_login_url.clone();
        if skip_org_join {
            back.push_str("&skip_org_join=1");
        }
        return Redirect::to(&format!(
            "/onboarding/username?return_to={}",
            crate::web::urlencode(&back)
        ))
        .into_response();
    }

    let remember_for = state.cfg.oauth.login_session_remember_for.unwrap_or(86400);
    // An unrecorded `sid` is one logout can't find, so the login fails instead.
    if let Some(sid) = req.session_id.as_deref().filter(|s| !s.is_empty())
        && let Err(e) =
            super::op_sessions::record(&state.db, sid, &subject, &session.id, remember_for).await
    {
        tracing::error!(error = %e, "recording the hydra login session failed");
        return reject(
            &state,
            &challenge,
            "temporarily_unavailable",
            "The sign-in service is unavailable.",
        )
        .await;
    }

    match state
        .oauth
        .accept_login_request(
            &challenge,
            LoginAccept {
                subject: subject.clone(),
                remember: true,
                remember_for,
                amr,
                acr: Some(session_aal),
                auth_time: auth_time.unwrap_or_else(chrono::Utc::now),
            },
        )
        .await
    {
        Ok(redirect) => {
            let mut resp = Redirect::to(&redirect.redirect_to).into_response();
            if skipped_username_now {
                let secure = if state.cfg.self_.is_https() {
                    "; Secure"
                } else {
                    ""
                };
                crate::web::append_set_cookie(
                    &mut resp,
                    Some(format!(
                        "{USERNAME_SKIPPED_COOKIE}={subject}; Path=/oauth/login; Max-Age=3600; HttpOnly; SameSite=Lax{secure}"
                    )),
                );
            }
            if let Some(cookie) = set_org_cookie
                && let Ok(v) = axum::http::HeaderValue::from_str(&cookie)
            {
                resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
            }
            if clear_reauth_mark {
                crate::web::append_set_cookie(&mut resp, Some(reauth_cookie.clear_header()));
            }
            resp
        }
        Err(e) => {
            tracing::error!(error = ?e, "hydra accept_login_request failed");
            let mut resp = reject(
                &state,
                &challenge,
                "server_error",
                "The sign-in couldn't be completed.",
            )
            .await;
            if clear_reauth_mark {
                crate::web::append_set_cookie(&mut resp, Some(reauth_cookie.clear_header()));
            }
            resp
        }
    }
}

/// Reject the challenge back to the relying party (OIDC Core 3.1.2.6), or land
/// on `/error` when Hydra can't take the rejection either.
async fn reject(state: &AppState, challenge: &str, error: &str, description: &str) -> Response {
    match state
        .oauth
        .reject_login_request(challenge, error, description)
        .await
    {
        Ok(r) => Redirect::to(&r.redirect_to).into_response(),
        Err(e) => {
            tracing::error!(error = ?e, "hydra reject_login_request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// The requested scope plus the covering scope of each name the `claims` parameter requests.
fn gate_scope(req: &LoginRequest) -> Vec<String> {
    let requested = req.requested_scope.as_deref().unwrap_or_default();
    req.oidc_context.as_ref().map_or_else(
        || requested.to_vec(),
        |c| effective_scope(requested, &c.claims.extra_names(requested)),
    )
}

/// `preferred_username` rides the `profile` scope; without it the handle
/// would never reach the app, so there's nothing to ask for.
fn wants_profile(scopes: Option<&[String]>) -> bool {
    scopes.is_some_and(|s| s.iter().any(|x| x == "profile"))
}

fn wants_email(scopes: Option<&[String]>) -> bool {
    scopes.is_some_and(|s| s.iter().any(|x| x == "email"))
}

/// Identity that skipped the username step on this browser. Lives as long as
/// the step is offered at all (an account's first hour).
const USERNAME_SKIPPED_COOKIE: &str = "forseti_username_skipped";

/// The request's OIDC `login_hint`, when it's an email worth showing.
fn login_hint(req: &LoginRequest) -> Option<&str> {
    req.oidc_context
        .as_ref()
        .and_then(|c| c.login_hint.as_deref())
        .and_then(crate::auth::email_login_hint)
}

/// The request's `idp_hint`. One missing from the cached provider list is
/// still forwarded: the flow's own provider nodes decide, so a newly enabled
/// provider works before the cache refreshes.
async fn idp_hint(state: &AppState, req: &LoginRequest) -> Option<String> {
    let hint = parse_idp_hint_param(req.request_url.as_str())?;
    if !state.idp_provider_ids().await.contains(&hint) {
        let client_id = req.client.client_id.as_deref().unwrap_or_default();
        tracing::warn!(client_id, hint, "idp_hint not in cached provider list");
    }
    Some(hint)
}

/// Build the `/login` (or `/registration`) redirect for an anonymous visitor,
/// forwarding `organization_id` (if present on the original `/oauth2/auth`
/// request) so the page can theme itself from the org's public branding, an
/// email `login_hint` to prefill, and the `idp_hint` to hand off to.
fn anonymous_login_redirect_url(
    page: &str,
    self_login_url: &str,
    lang: &str,
    request_url: &str,
    login_hint: Option<&str>,
    idp_hint: Option<&str>,
) -> String {
    let org_q = parse_organization_id_param(request_url)
        .filter(|id: &String| !id.is_empty())
        .map(|id| format!("&organization_id={}", crate::web::urlencode(&id)))
        .unwrap_or_default();
    let hint_q = login_hint
        .map(|h| format!("&login_hint={}", crate::web::urlencode(h)))
        .unwrap_or_default();
    let idp_q = idp_hint
        .map(|h| format!("&idp_hint={}", crate::web::urlencode(h)))
        .unwrap_or_default();
    format!(
        "{page}?return_to={}&lang={}{}{}{}",
        crate::web::urlencode(self_login_url),
        lang,
        org_q,
        hint_q,
        idp_q,
    )
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthRegisterQuery {
    login_challenge: String,
}

/// `/oauth/register?login_challenge=...` — Hydra's `urls.registration`, the
/// target of `prompt=create` (Initiating User Registration 1.0). Sends the
/// visitor to sign-up with the challenge preserved: registration →
/// verification → Continue returns to `/oauth/login`, which finishes the flow.
pub(crate) async fn oauth_register(
    State(state): State<AppState>,
    Query(query): Query<OAuthRegisterQuery>,
    uri: Uri,
    headers: HeaderMap,
    session: OptionalSession,
) -> Response {
    let challenge = query.login_challenge;
    let req = match state.oauth.get_login_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            if let Some(gone) = e.downcast_ref::<crate::backend::oauth::ChallengeGone>() {
                return Redirect::to(&gone.redirect_to).into_response();
            }
            tracing::error!(error = ?e, "hydra get_login_request failed");
            return Redirect::to("/error").into_response();
        }
    };
    let self_login_url = format!(
        "{}/oauth/login?login_challenge={}",
        state.cfg.self_.url.trim_end_matches('/'),
        crate::web::urlencode(&challenge),
    );
    // Already signed in: there's nothing to register; carry on as a login.
    if !matches!(session, OptionalSession::None) {
        return Redirect::to(&self_login_url).into_response();
    }
    let ui_locales = req.oidc_context.as_ref().and_then(|c| c.ui_locales.clone());
    let locale = {
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers;
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };
    let idp_hint = idp_hint(&state, &req).await;
    Redirect::to(&anonymous_login_redirect_url(
        "/registration",
        &self_login_url,
        locale.language.as_str(),
        req.request_url.as_str(),
        login_hint(&req),
        idp_hint.as_deref(),
    ))
    .into_response()
}

/// The deduplicated `amr` for a session's Kratos methods. Empty means the
/// claim is left out (an upstream provider's own methods are unknown here).
fn amr_for(kratos_methods: &[(&str, Option<Aal>)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in kratos_methods
        .iter()
        .flat_map(|&(method, aal)| amr_values(method, aal))
    {
        if !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// Map a Kratos authentication-method name, at the AAL its session entry
/// reports, onto RFC 8176 `amr` values.
///
/// Kratos's names are its own (`password`, `lookup_secret`, `code`); RFC 8176
/// defines the registered ones an RP can actually interpret. A method may
/// yield more than one value — a passkey is both possession-based and, in
/// practice, user-verifying, and `mfa` is what an RP checks for.
///
/// An unrecognised method passes through verbatim rather than being dropped:
/// a future Kratos method should be visible to the RP, not silently absent.
///
/// `mfa` marks a genuine second factor, and the PAM `force_mfa` allowlist
/// (`posix::device::SECOND_FACTOR_AMR`) reads these values off the id_token
/// Forseti mints here — so the two have to move together.
fn amr_values(kratos_method: &str, aal: Option<Aal>) -> Vec<String> {
    let mapped: &[&str] = match kratos_method {
        "password" => &["pwd"],
        // RFC 8176 has no "federated" value, and the upstream's own methods
        // aren't known here, so a provider login contributes nothing.
        "oidc" => &[],
        // Same for an assertion relayed from a SAML IdP.
        "saml" => &[],
        "totp" | "totp_v2" => &["otp", "mfa"],
        "lookup_secret" => &["otp", "mfa"],
        "webauthn" | "webauthn_v2" => &["hwk", "user", "mfa"],
        // A passkey is a primary credential here, not a step-up, so no `mfa`.
        "passkey" => &["hwk", "user"],
        "code" if aal == Some(Aal::Aal2) => &["otp", "mfa"],
        "code" | "code_recovery" | "link_recovery" => &["otp"],
        _ => return vec![kratos_method.to_string()],
    };
    mapped.iter().map(|s| s.to_string()).collect()
}

/// Pull `organization_id=<id>` out of Hydra's `request_url` (the verbatim
/// `/oauth2/auth` URL the downstream app called).
pub(crate) fn parse_organization_id_param(request_url: &str) -> Option<String> {
    request_url_param(request_url, "organization_id")
}

/// A syntactically valid `idp_hint=<provider id>` from Hydra's `request_url`.
pub(crate) fn parse_idp_hint_param(request_url: &str) -> Option<String> {
    request_url_param(request_url, "idp_hint").filter(|h| crate::auth::idp_hint::parse(h).is_some())
}

/// The first `key=<value>` in `request_url`'s query, percent-decoded.
pub(crate) fn request_url_param(request_url: &str, key: &str) -> Option<String> {
    url::Url::parse(request_url)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// The authorize request restarted with `prompt=login`, or `None` when the flow must end in
/// `login_required`: `prompt=none` shows no page, an `id_token_hint` naming the remembered user
/// (or one whose verified `hinted_subject` is unknown) keeps the error, and a request object's
/// `prompt` overrides the query (OIDC Core 3.1.2.1, 6.1).
fn restart_or_reject(
    request_url: &str,
    prompts: &[String],
    id_token_hint: Option<&str>,
    hinted_subject: Option<&str>,
    remembered_subject: &str,
) -> Option<String> {
    if prompts.iter().any(|p| p == "none")
        || (id_token_hint.is_some() && hinted_subject.is_none_or(|s| s == remembered_subject))
        || request_url_param(request_url, "request").is_some()
        || request_url_param(request_url, "request_uri").is_some()
        // A form-POST request's parameters are not in Hydra's request URL.
        || request_url_param(request_url, "client_id").is_none()
    {
        return None;
    }
    let login_hint = request_url_param(request_url, "login_hint");
    super::consent::with_prompt_login(request_url, login_hint.as_deref())
}

/// Whether a remembered `sid` has lost the Kratos session it was recorded
/// against. A `sid` without one (no row, or a row without a session) counts as
/// abandoned, as before the table existed.
pub(super) async fn stale_sid_is_abandoned(
    state: &AppState,
    sid: &str,
    subject: &str,
) -> anyhow::Result<bool> {
    use super::op_sessions::RecordedKratosSession;
    match super::op_sessions::recorded_kratos_session(&state.db, sid).await? {
        RecordedKratosSession::Unknown | RecordedKratosSession::None => Ok(true),
        RecordedKratosSession::Some(ksid) => {
            Ok(!state.identity.is_session_active(subject, &ksid).await?)
        }
    }
}

/// What the `organization_id` pin resolves to for a signed-in subject.
enum PinAction {
    /// Already a member; set the active-org cookie for this org id.
    Cookie(String),
    /// Eligible external+public org, not yet a member: send to `/join/confirm`.
    Interstitial { slug: String },
    /// Unknown ref, ineligible non-member, or a declined pin: ignore.
    Ignore,
}

/// Resolve the pin (id or slug). Members -> cookie pre-select. Eligible
/// non-members -> the one-time join interstitial, unless `skip_join` (the
/// user already declined this flow). Everything else -> ignore. No write here.
async fn resolve_pin_action(db: &DbPool, subject: &str, raw: &str, skip_join: bool) -> PinAction {
    let Some(org) = crate::orgs::db::org_by_ref(db, raw).await.ok().flatten() else {
        return PinAction::Ignore;
    };
    if crate::orgs::is_member(db, subject, &org.id).await {
        return PinAction::Cookie(org.id);
    }
    if skip_join || !crate::orgs::join::is_signup_eligible(&org) {
        return PinAction::Ignore;
    }
    PinAction::Interstitial { slug: org.slug }
}

/// OIDC Core 3.1.2.1 lists `acr_values` in order of preference and lets the
/// OP answer with whichever listed value it met. A session that satisfies any
/// requested value needs no step-up; unknown values are ignored.
fn acr_values_need_aal2_step_up(requested: &[String], session_is_aal2: bool) -> bool {
    let satisfied = requested
        .iter()
        .any(|acr| acr == "aal1" || (acr == "aal2" && session_is_aal2));
    !satisfied && requested.iter().any(|acr| acr == "aal2")
}

#[cfg(test)]
mod tests {
    use super::{
        acr_values_need_aal2_step_up, anonymous_login_redirect_url, parse_idp_hint_param,
        parse_organization_id_param, request_url_param, restart_or_reject, wants_email,
        wants_profile,
    };

    #[test]
    fn acr_values_is_a_preference_list() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(acr_values_need_aal2_step_up(&s(&["aal2"]), false));
        assert!(!acr_values_need_aal2_step_up(&s(&["aal2"]), true));
        assert!(!acr_values_need_aal2_step_up(&s(&["aal1", "aal2"]), false));
        assert!(!acr_values_need_aal2_step_up(&s(&["aal2", "aal1"]), false));
        assert!(!acr_values_need_aal2_step_up(
            &s(&["urn:example:other"]),
            false
        ));
        assert!(!acr_values_need_aal2_step_up(&s(&[]), false));
    }

    #[test]
    fn username_step_needs_the_profile_scope() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(wants_profile(Some(&s(&["openid", "profile"]))));
        assert!(!wants_profile(Some(&s(&["openid", "email"]))));
        assert!(!wants_profile(None));
    }

    #[test]
    fn verification_step_needs_the_email_scope() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(wants_email(Some(&s(&["openid", "email"]))));
        assert!(!wants_email(Some(&s(&["openid", "profile"]))));
        assert!(!wants_email(None));
    }

    #[test]
    fn parses_valid_organization_id() {
        let url = "https://hydra.example.com/oauth2/auth?client_id=x&organization_id=acme";
        assert_eq!(parse_organization_id_param(url), Some("acme".to_string()));
    }

    #[test]
    fn missing_param_returns_none() {
        let url = "https://hydra.example.com/oauth2/auth?client_id=x";
        assert_eq!(parse_organization_id_param(url), None);
    }

    #[test]
    fn invalid_url_returns_none() {
        assert_eq!(parse_organization_id_param("not a url"), None);
        assert_eq!(parse_organization_id_param(""), None);
    }

    #[test]
    fn a_foreign_remembered_login_restarts_with_prompt_login() {
        let url = "https://h.example/oauth2/auth?client_id=x&prompt=consent";
        let restarted =
            restart_or_reject(url, &["consent".into()], None, None, "a").expect("restart");
        let prompt = request_url_param(&restarted, "prompt").unwrap_or_default();
        let mut prompts: Vec<&str> = prompt.split(' ').collect();
        prompts.sort_unstable();
        assert_eq!(prompts, ["consent", "login"]);
        assert_eq!(
            request_url_param(&restarted, "client_id").as_deref(),
            Some("x")
        );
        assert!(restarted.starts_with("https://h.example/oauth2/auth?"));
        assert_eq!(restart_or_reject("", &[], None, None, "a"), None);

        let hinted = format!("{url}&login_hint=b%40example.com");
        let restarted = restart_or_reject(&hinted, &[], None, None, "a").expect("restart");
        assert_eq!(
            request_url_param(&restarted, "login_hint").as_deref(),
            Some("b@example.com")
        );
    }

    #[test]
    fn a_foreign_remembered_login_is_rejected_when_a_restart_cannot_help() {
        let url = "https://h.example/oauth2/auth?client_id=x";
        assert_eq!(
            restart_or_reject(url, &["none".into()], None, None, "a"),
            None
        );
        assert_eq!(restart_or_reject(url, &[], Some("hint"), None, "a"), None);
        assert_eq!(
            restart_or_reject(url, &[], Some("hint"), Some("a"), "a"),
            None
        );
        assert_eq!(
            restart_or_reject(url, &["none".into()], Some("hint"), Some("b"), "a"),
            None
        );
        assert_eq!(
            restart_or_reject(
                "https://h.example/oauth2/auth?prompt=consent",
                &[],
                None,
                None,
                "a"
            ),
            None
        );
        for object in ["&request=eyJ", "&request_uri=urn%3Ax"] {
            assert_eq!(
                restart_or_reject(&format!("{url}{object}"), &[], None, None, "a"),
                None
            );
        }
    }

    #[test]
    fn a_hint_for_another_user_than_the_remembered_one_restarts() {
        let url = "https://h.example/oauth2/auth?client_id=x&id_token_hint=eyJ.e30.sig";
        let restarted =
            restart_or_reject(url, &[], Some("eyJ.e30.sig"), Some("b"), "a").expect("restart");
        assert_eq!(
            request_url_param(&restarted, "prompt").as_deref(),
            Some("login")
        );
        assert_eq!(
            request_url_param(&restarted, "id_token_hint").as_deref(),
            Some("eyJ.e30.sig")
        );
    }

    #[test]
    fn request_url_param_takes_the_first_decoded_value() {
        let url = "https://h.example/oauth2/auth?a=1&b=x%20y&a=2";
        assert_eq!(request_url_param(url, "a").as_deref(), Some("1"));
        assert_eq!(request_url_param(url, "b").as_deref(), Some("x y"));
        assert_eq!(request_url_param(url, "c"), None);
        assert_eq!(request_url_param("not a url", "a"), None);
    }

    #[test]
    fn parses_idp_hint_and_drops_malformed_values() {
        let base = "https://h.example/oauth2/auth?client_id=x&idp_hint=";
        assert_eq!(
            parse_idp_hint_param(&format!("{base}playground")).as_deref(),
            Some("playground")
        );
        assert_eq!(parse_idp_hint_param(&format!("{base}git%20hub")), None);
        assert_eq!(parse_idp_hint_param(base), None);
        assert_eq!(
            parse_idp_hint_param(&format!("{base}{}", "x".repeat(65))),
            None
        );
        assert_eq!(parse_idp_hint_param("https://h.example/oauth2/auth"), None);
    }

    #[test]
    fn handles_percent_encoded_values() {
        let url = "https://hydra.example.com/oauth2/auth?organization_id=acme%2Dco";
        assert_eq!(
            parse_organization_id_param(url),
            Some("acme-co".to_string())
        );
    }

    #[test]
    fn amr_maps_kratos_methods_onto_rfc_8176() {
        use super::amr_values;
        use crate::backend::identity::Aal;
        assert_eq!(amr_values("password", None), vec!["pwd"]);
        assert!(amr_values("oidc", None).is_empty());
        assert_eq!(amr_values("totp", None), vec!["otp", "mfa"]);
        assert_eq!(amr_values("lookup_secret", None), vec!["otp", "mfa"]);
        assert_eq!(amr_values("webauthn", None), vec!["hwk", "user", "mfa"]);
        assert_eq!(amr_values("code", None), vec!["otp"]);
        assert_eq!(amr_values("code", Some(Aal::Aal1)), vec!["otp"]);
        assert_eq!(amr_values("code", Some(Aal::Aal2)), vec!["otp", "mfa"]);
        assert_eq!(amr_values("code_recovery", Some(Aal::Aal2)), vec!["otp"]);
        assert_eq!(amr_values("password", Some(Aal::Aal1)), vec!["pwd"]);
        assert_eq!(amr_values("totp", Some(Aal::Aal2)), vec!["otp", "mfa"]);
    }

    #[test]
    fn amr_omitted_for_federated_only() {
        use super::amr_for;
        use crate::backend::identity::Aal;
        let m = |v: &[&'static str]| v.iter().map(|&s| (s, None)).collect::<Vec<_>>();
        assert!(amr_for(&m(&["oidc"])).is_empty());
        assert!(amr_for(&m(&["saml"])).is_empty());
        assert!(amr_for(&m(&["saml", "oidc"])).is_empty());
        assert_eq!(amr_for(&m(&["saml", "totp"])), vec!["otp", "mfa"]);
        assert_eq!(
            amr_for(&m(&["password", "totp", "password"])),
            vec!["pwd", "otp", "mfa"]
        );
        assert_eq!(amr_for(&m(&["oidc", "totp"])), vec!["otp", "mfa"]);
        assert_eq!(
            amr_for(&[("code", Some(Aal::Aal1)), ("code", Some(Aal::Aal2))]),
            vec!["otp", "mfa"]
        );
        assert_eq!(
            amr_for(&[("password", Some(Aal::Aal1)), ("code", Some(Aal::Aal2))]),
            vec!["pwd", "otp", "mfa"]
        );
    }

    #[test]
    fn a_passkey_is_not_marked_as_a_second_factor() {
        use super::amr_values;
        // It is a primary credential in this flow; `mfa` would let a passkey
        // login satisfy a `force_mfa` host on its own.
        assert!(!amr_values("passkey", None).contains(&"mfa".to_string()));
    }

    #[test]
    fn an_unknown_method_passes_through_rather_than_vanishing() {
        use super::amr_values;
        assert_eq!(
            amr_values("some_future_method", None),
            vec!["some_future_method"]
        );
    }

    #[test]
    fn every_second_factor_method_yields_the_pam_allowlist_marker() {
        use super::amr_values;
        use crate::backend::identity::Aal;
        // The PAM `force_mfa` allowlist reads these values off the id_token,
        // so the mapping and the allowlist have to agree.
        for (method, aal) in [
            ("totp", None),
            ("totp_v2", None),
            ("lookup_secret", None),
            ("webauthn", None),
            ("webauthn_v2", None),
            ("code", Some(Aal::Aal2)),
        ] {
            let values = amr_values(method, aal);
            assert!(
                values
                    .iter()
                    .any(|v| crate::posix::device_second_factor_amr().contains(&v.as_str())),
                "{method} at {aal:?} -> {values:?} satisfies no entry of SECOND_FACTOR_AMR"
            );
        }
    }

    #[test]
    fn anonymous_redirect_forwards_organization_id() {
        let request_url =
            "https://hydra.example.com/oauth2/auth?client_id=x&organization_id=acme-id";
        let url = anonymous_login_redirect_url(
            "/login",
            "https://self/oauth/login",
            "en",
            request_url,
            None,
            None,
        );
        assert!(url.starts_with("/login?return_to="));
        assert!(url.contains("organization_id=acme-id"));
    }

    #[test]
    fn anonymous_redirect_forwards_the_login_hint_to_either_page() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
        let url = anonymous_login_redirect_url(
            "/registration",
            "https://self/oauth/login",
            "en",
            request_url,
            Some("a+b@example.com"),
            None,
        );
        assert!(url.starts_with("/registration?return_to="));
        assert!(url.ends_with("&login_hint=a%2Bb%40example.com"));
    }

    #[test]
    fn only_email_shaped_hints_are_used() {
        use crate::auth::email_login_hint;
        assert_eq!(email_login_hint("a@example.com"), Some("a@example.com"));
        assert_eq!(
            email_login_hint("5f0c6a4e-1d2b-4c1e-9f7a-0a1b2c3d4e5f"),
            None
        );
        assert_eq!(email_login_hint("a b@example.com"), None);
        assert_eq!(email_login_hint("a;b@example.com"), None);
    }

    #[test]
    fn anonymous_redirect_forwards_the_idp_hint_only_when_given() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
        let url = anonymous_login_redirect_url(
            "/login",
            "https://self/oauth/login",
            "en",
            request_url,
            None,
            Some("playground"),
        );
        assert!(url.ends_with("&idp_hint=playground"));
        let url = anonymous_login_redirect_url(
            "/login",
            "https://self/oauth/login",
            "en",
            request_url,
            None,
            None,
        );
        assert!(!url.contains("idp_hint"));
    }

    #[test]
    fn anonymous_redirect_omits_organization_id_when_absent() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
        let url = anonymous_login_redirect_url(
            "/login",
            "https://self/oauth/login",
            "en",
            request_url,
            None,
            None,
        );
        assert!(!url.contains("organization_id"));
    }
}

#[cfg(test)]
mod pin_tests {
    use super::{PinAction, resolve_pin_action};
    use crate::orgs::db::{
        add_member_race_safe, create_org, set_access_mode, test_pool, update_theme,
    };
    use crate::orgs::{AccessMode, Role};

    async fn eligible_org(db: &crate::db::DbPool) {
        create_org(db, "o1", "acme", "Acme", None).await.unwrap();
        set_access_mode(db, "o1", AccessMode::External)
            .await
            .unwrap();
        update_theme(db, "o1", None, None, None, None, 1)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn member_yields_cookie() {
        let db = test_pool().await;
        eligible_org(&db).await;
        add_member_race_safe(&db, "ident-1", "o1", Role::Member)
            .await
            .unwrap();
        assert!(
            matches!(resolve_pin_action(&db, "ident-1", "acme", false).await, PinAction::Cookie(id) if id == "o1")
        );
    }

    #[tokio::test]
    async fn eligible_nonmember_yields_interstitial() {
        let db = test_pool().await;
        eligible_org(&db).await;
        assert!(
            matches!(resolve_pin_action(&db, "ident-2", "o1", false).await, PinAction::Interstitial { slug } if slug == "acme")
        );
    }

    #[tokio::test]
    async fn skip_marker_ignores() {
        let db = test_pool().await;
        eligible_org(&db).await;
        assert!(matches!(
            resolve_pin_action(&db, "ident-3", "acme", true).await,
            PinAction::Ignore
        ));
    }

    #[tokio::test]
    async fn internal_org_ignored() {
        let db = test_pool().await;
        create_org(&db, "o2", "corp", "Corp", None).await.unwrap();
        update_theme(&db, "o2", None, None, None, None, 1)
            .await
            .unwrap();
        assert!(matches!(
            resolve_pin_action(&db, "ident-4", "corp", false).await,
            PinAction::Ignore
        ));
    }

    #[tokio::test]
    async fn unknown_ref_ignored() {
        let db = test_pool().await;
        assert!(matches!(
            resolve_pin_action(&db, "ident-5", "ghost", false).await,
            PinAction::Ignore
        ));
    }
}

#[cfg(all(test, feature = "oauth-ory"))]
mod handled_challenge_tests {
    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, StatusCode, Uri, header};
    use axum::response::{IntoResponse, Response};

    use super::{OAuthLoginQuery, OAuthRegisterQuery, oauth_login, oauth_register};
    use crate::extractors::OptionalSession;
    use crate::state::AppState;

    const GONE_URL: &str = "https://hydra.test/oauth2/auth?client_id=c&state=s";

    /// State whose Hydra admin answers every request with a 410 for a handled challenge.
    async fn state() -> AppState {
        let app = axum::Router::new().fallback(|| async {
            (
                StatusCode::GONE,
                axum::Json(serde_json::json!({ "redirect_to": GONE_URL })),
            )
                .into_response()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.hydra.admin_url = base;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        AppState::for_test(cfg, db, identity, &[0x42; 32])
    }

    fn location(resp: &Response) -> &str {
        resp.headers()[header::LOCATION].to_str().unwrap()
    }

    #[tokio::test]
    async fn a_handled_challenge_sends_login_and_register_back_to_the_request_url() {
        let state = state().await;
        let resp = oauth_login(
            State(state.clone()),
            Query(OAuthLoginQuery {
                login_challenge: "used".into(),
                skip_org_join: None,
                skip_username: None,
            }),
            Uri::from_static("/oauth/login?login_challenge=used"),
            HeaderMap::new(),
            OptionalSession::None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), GONE_URL);

        let resp = oauth_register(
            State(state),
            Query(OAuthRegisterQuery {
                login_challenge: "used".into(),
            }),
            Uri::from_static("/oauth/register?login_challenge=used"),
            HeaderMap::new(),
            OptionalSession::None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&resp), GONE_URL);
    }
}
