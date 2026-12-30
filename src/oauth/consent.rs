//! `/oauth/consent` — Hydra's consent challenge handler (GET renders or
//! auto-grants; POST processes the allow/deny decision and folds identity
//! traits into the id_token claims).

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, severity, target_kind};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::OAuthBackend;
use crate::backend::identity::{Identity, WhoamiOutcome};
use crate::backend::oauth::GrantPath;
use crate::csrf::CsrfForm;
use crate::extractors::{Csrf, OptionalSession};
use crate::locale::LanguageIdentifier;
use crate::oauth::claims_request::{ClaimNames, ClaimsRequest, GrantedClaims, effective_scope};
use crate::oauth::continue_nav;
use crate::oauth_client_metadata;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

/// One audience the token will be addressed to: its registered name when
/// there is one, with the raw identifier alongside.
struct AudienceView {
    name: String,
    id: String,
}

/// The display name an operator registered for an audience in the resource
/// registry. Never a client-chosen name: this line is what tells the user who
/// the token is for.
async fn audience_name(state: &AppState, audience: &str) -> Option<String> {
    crate::resource_registry::find_by_resource(&state.db, audience)
        .await
        .ok()
        .flatten()
        .map(|row| row.display_name)
        .filter(|n| !n.is_empty())
}

/// View-model for a single requested OAuth2 scope on the consent screen.
struct ConsentScopeView {
    name: String,
    description: String,
    /// `true` when un-checking would break the protocol (only `openid`); the
    /// template disables the checkbox and emits a hidden duplicate so it's
    /// still POSTed.
    required: bool,
    /// A covering scope shown for the `claims` names in `claims` only; it posts
    /// `grant_claim_scope`, never `grant_scope`.
    claims_only: bool,
    claims: Vec<String>,
}

/// One remembered account offered in the consent-screen chooser.
struct ConsentAccountView {
    id: String,
    label: String,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentTemplate {
    chrome: PageChrome,
    consent_intro: String,
    client_name: String,
    challenge: String,
    scopes: Vec<ConsentScopeView>,
    /// True only when a Forseti OPERATOR vouched for the client
    /// (`source = admin`) or reviewed its CIMD row, verification on. Drives
    /// the "Reviewed by your administrator" checkmark only, never the policy.
    /// A missing metadata row is not trusted.
    verified: bool,
    /// The owning org vouched for it, but no operator did, and its word counts
    /// for the subject (see [`org_label_applies`]). Display only.
    org_vouched: bool,
    /// The audiences the access token will carry, resolved by the same
    /// function the grant uses. Empty for the common no-audience consent.
    granted_audience: Vec<AudienceView>,
    /// Client id, for the logo URL. Empty when Hydra didn't give us one,
    /// which also forces `has_logo` false.
    client_id: String,
    /// True when an operator uploaded a logo for this client. Independent of
    /// `verified`: an unverified client still shows its logo, the caution
    /// banner carries the trust signal.
    has_logo: bool,
    /// Other accounts remembered on this device (current subject excluded);
    /// each offers a one-click switch via the OAuth restart.
    known_accounts: Vec<ConsentAccountView>,
    /// The client_id URL's host for a `source='cimd'` client — the primary
    /// identity (`client_name` then carries it too). Empty for non-CIMD
    /// clients or when the client_id fails URL parse; both render as before.
    cimd_host: String,
    /// Show "remember my decision": only where a remembered consent is
    /// honoured (operator- or org-vouched, non-CIMD clients).
    can_remember: bool,
    /// The CIMD document's self-asserted `client_name`, demoted to a
    /// secondary line. Empty when absent or outside the CIMD rendering.
    cimd_client_name: String,
    /// A device flow outside the PAM client, whose verify page names the host.
    is_device: bool,
    /// Offer the account switch; see [`may_switch_account`].
    can_switch_account: bool,
    /// Where the response goes; `None` leaves the line out.
    return_to: Option<RedirectTarget>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthConsentQuery {
    consent_challenge: String,
}

pub(crate) async fn oauth_consent(
    State(state): State<AppState>,
    Query(query): Query<OAuthConsentQuery>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    csrf: Csrf,
    session: OptionalSession,
    actx: AuditCtx,
) -> Response {
    let challenge = query.consent_challenge;
    let req = match state.oauth.get_consent_request(&challenge).await {
        Ok(r) => r,
        Err(e) => {
            if let Some(gone) = e.downcast_ref::<crate::backend::oauth::ChallengeGone>() {
                return Redirect::to(&gone.redirect_to).into_response();
            }
            return super::unreadable_challenge(&e, "hydra get_consent_request failed");
        }
    };

    // Compute display locale honoring ui_locales (D1): ?lang= > ui_locales > cookie > trait > Accept-Language > en.
    let ui_locales: Option<Vec<String>> = req
        .oidc_context
        .as_ref()
        .and_then(|ctx| ctx.ui_locales.clone());
    let locale = {
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers.clone();
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };

    let requested_scope = req.requested_scope.clone().unwrap_or_default();
    let requested_audience = req
        .requested_access_token_audience
        .clone()
        .unwrap_or_default();
    let subject = req.subject.clone().unwrap_or_default();
    let claims_request = claims_request_of(&req);
    let extra_claims = claims_request.extra_names(&requested_scope);

    let client_skip_consent = req
        .client
        .as_ref()
        .and_then(|c| c.skip_consent)
        .unwrap_or(false);
    let hydra_skip = req.skip.unwrap_or(false);

    // Verification lookup must run before the auto-grant decision: an
    // unverified client shows the caution banner on every consent, so neither
    // Hydra `skip` nor client-side `skip_consent` may bypass it. Only an
    // operator's word (`source = admin`) counts as verified; an org owner's
    // gets a weaker label, and a missing row is not trusted at all. A
    // reviewed CIMD row only changes what the page shows.
    let client_id_lookup = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.as_deref())
        .unwrap_or_default();
    let (admin_vouched, org_vouched, is_cimd, reviewed_cimd, client_org) = if client_id_lookup
        .is_empty()
    {
        (false, false, false, false, String::new())
    } else {
        match oauth_client_metadata::get(&state.db, client_id_lookup).await {
            Ok(Some(row)) => (
                row.is_admin_vouched(),
                row.is_org_vouched(),
                row.source == oauth_client_metadata::source::CIMD,
                row.is_reviewed_cimd(),
                row.org_id,
            ),
            // A client Hydra knows but Forseti has no row for is NOT trusted.
            // Hydra's `/oauth2/register` is publicly routed in this
            // deployment, so "no row" includes "registered itself a minute
            // ago". Existing operator clients are stamped by the one-shot
            // `reconcile-client-metadata` verb before this ships.
            Ok(None) => (false, false, false, false, String::new()),
            Err(e) => {
                // Fail closed: a DB blip must not silently auto-grant a
                // DCR-registered client that hasn't been admin-reviewed.
                tracing::error!(
                    error = ?e,
                    client_id = %client_id_lookup,
                    "consent: oauth_client_metadata lookup failed; treating client as unverified"
                );
                let ev = AuditEvent::new(action::CONSENT_VERIFICATION_LOOKUP_FAILED)
                    .target(target_kind::OAUTH_CLIENT, client_id_lookup.to_string())
                    .with_ctx(&actx)
                    .severity(severity::WARNING)
                    .failed(e.to_string());
                let _ = audit::log(&state.db, ev).await;
                (false, false, false, false, String::new())
            }
        }
    };

    let is_pam_client =
        !client_id_lookup.is_empty() && client_id_lookup == state.cfg.posix.pam_client_id;
    let request_url = req.request_url.as_deref().unwrap_or_default();
    let is_device = request_is_device(request_url);

    let ConsentPolicy {
        can_remember,
        auto_grant,
    } = consent_policy(
        is_pam_client || !request_may_skip(request_url),
        is_cimd,
        admin_vouched,
        org_vouched,
        hydra_skip,
        client_skip_consent,
    );
    // The consent screen and an auto-grant both belong to the challenge's
    // subject only; the page would otherwise show their email and the
    // requested scopes to whoever holds the challenge.
    if let Some(rejected) = reject_unless_session_subject(&subject, &session) {
        return rejected;
    }
    let audience_approved = auto_grant
        && ((admin_vouched && client_skip_consent)
            || audience_already_approved(
                &state,
                client_id_lookup,
                &subject,
                &requested_audience,
                request_url,
            )
            .await);
    if audience_approved {
        let requested_org_id =
            crate::oauth::login::parse_organization_id_param(request_url).filter(|s| !s.is_empty());
        return finalize_consent(
            &state,
            ConsentGrant {
                challenge: &challenge,
                client_id: client_id_lookup,
                subject: &subject,
                grant_scope: requested_scope,
                requested_audience,
                request_url,
                path: GrantPath::Auto,
                headers: &headers,
                requested_org_id: requested_org_id.as_deref(),
                consent_locale: locale,
                login_session_id: req.login_session_id.as_deref(),
                consent_request_id: req.consent_request_id.as_deref(),
                claims: &claims_request,
                granted_claims: extra_claims,
            },
        )
        .await
        .into_response();
    }

    // Past the auto-grant, consent needs the user, which `prompt=none` rules out.
    if req
        .oidc_context
        .as_ref()
        .is_some_and(|c| c.prompt.iter().any(|p| p == "none"))
    {
        return reject_to_client(
            &state,
            &challenge,
            "consent_required",
            "The user has not consented to this client.",
            &locale,
        )
        .await;
    }

    // Hydra never lists a consent given on a skipped request, so the page alone would show every time.
    if auto_grant && let Some(target) = with_prompt_consent(request_url) {
        tracing::info!(
            client_id = %client_id_lookup,
            "consent: audience not approved by this user; restarting with prompt=consent"
        );
        return Redirect::to(&target).into_response();
    }

    let self_asserted_name = req
        .client
        .as_ref()
        .and_then(|c| c.client_name.clone().filter(|n| !n.is_empty()));
    // A parse failure falls back to the regular rendering.
    let cimd_host = if is_cimd {
        crate::oauth::cimd::cimd_host(client_id_lookup).unwrap_or_default()
    } else {
        String::new()
    };
    let (client_name, cimd_client_name) = if cimd_host.is_empty() {
        (
            self_asserted_name
                .or_else(|| req.client.as_ref().and_then(|c| c.client_id.clone()))
                .unwrap_or_else(|| "this application".to_string()),
            String::new(),
        )
    } else {
        (cimd_host.clone(), self_asserted_name.unwrap_or_default())
    };
    let return_to = if is_device || is_pam_client {
        None
    } else {
        let registered = req
            .client
            .as_ref()
            .and_then(|c| c.redirect_uris.as_deref())
            .unwrap_or_default();
        consent_redirect_target(request_url, registered)
    };

    // Resolved before the scope list, so the page never shows a registry
    // scope the grant would drop for this audience.
    let request_url = req.request_url.as_deref().unwrap_or_default();
    let client_audience =
        client_audience_if_requested(&state, client_id_lookup, &requested_audience, request_url)
            .await;
    let resolved_audience = resolve_consent_audience(
        &state,
        client_id_lookup,
        &requested_audience,
        request_url,
        &client_audience,
    )
    .await;
    let shown_scope = downscope_for_audience(
        &state,
        client_id_lookup,
        requested_scope,
        &resolved_audience,
    )
    .await;
    let mut scopes: Vec<ConsentScopeView> = shown_scope
        .iter()
        .map(|s| ConsentScopeView {
            name: s.clone(),
            description: scope_description(&state, &locale, s),
            // `openid` is mandatory: Hydra rejects the accept if it's missing
            // from `grant_scope`, so the template disables the checkbox and
            // emits a hidden duplicate to keep it in the POST.
            required: s == "openid",
            claims_only: false,
            claims: Vec::new(),
        })
        .collect();
    scopes.extend(
        claim_rows(&extra_claims)
            .into_iter()
            .map(|(scope, claims)| ConsentScopeView {
                name: scope.to_string(),
                description: scope_description(&state, &locale, scope),
                required: false,
                claims_only: true,
                claims,
            }),
    );

    // Operator-uploaded, so it's safe to show before the user has decided;
    // a probe failure just falls back to the generic icon.
    let has_logo = !client_id_lookup.is_empty()
        && crate::client_logo::exists(&state.db, client_id_lookup)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    error = ?e,
                    client_id = %client_id_lookup,
                    "consent: client logo probe failed; falling back to the generic icon"
                );
                false
            });

    let known_ids = crate::accounts::cookie::remove(
        crate::accounts::cookie::read_known_account_ids(
            &headers,
            &state.cookie_secret,
            state.cfg.accounts.known_accounts_cookie_ttl_seconds,
        ),
        &subject,
    );
    let known_accounts: Vec<ConsentAccountView> = crate::accounts::resolve(&state, &known_ids)
        .await
        .into_iter()
        .map(|a| ConsentAccountView {
            id: a.id,
            label: if a.email.is_empty() {
                a.display_name.clone()
            } else {
                a.email.clone()
            },
        })
        .collect();

    // Theme from the active-org cookie, same source `finalize_consent` reads
    // for the `org` claim; falls back to the global theme when absent or the
    // org hasn't opted in (enabled), gated by `public_branding_by_ref`.
    let active_org_id = crate::orgs::cookie::read_active_org_cookie(
        &headers,
        &state.cookie_secret,
        state.cfg.orgs.active_org_cookie_ttl_seconds,
    );
    let chrome = crate::theming::theme_chrome_for_org_ref(
        &state.db,
        &state.cfg.brand,
        PageChrome::from_parts(
            &state,
            session.email().unwrap_or_default().to_string(),
            session.addresses(),
            csrf.0,
            locale,
        ),
        active_org_id.as_deref(),
    )
    .await;

    // Show what the token will actually be addressed to. An RP can request an
    // audience the user never sees otherwise, and "approve" should not mean
    // approving an unnamed third party.
    let audience_ids = third_party_audience(resolved_audience, client_id_lookup);
    let mut granted_audience = Vec::with_capacity(audience_ids.len());
    for id in audience_ids {
        let name = audience_name(&state, &id)
            .await
            .unwrap_or_else(|| id.clone());
        granted_audience.push(AudienceView { name, id });
    }

    let consent_intro = if state.cfg.brand.consent_intro.is_empty() {
        chrome.t("consent-intro-default")
    } else {
        state.cfg.brand.consent_intro.clone()
    };
    let org_label = org_vouched && org_label_applies(&state.db, &subject, &client_org).await;
    render(&ConsentTemplate {
        chrome,
        granted_audience,
        consent_intro,
        client_name,
        challenge,
        scopes,
        verified: admin_vouched || reviewed_cimd,
        org_vouched: org_label,
        client_id: client_id_lookup.to_string(),
        has_logo,
        known_accounts,
        cimd_host,
        cimd_client_name,
        can_remember,
        is_device: is_device && !is_pam_client,
        can_switch_account: may_switch_account(is_pam_client, request_url),
        return_to,
    })
}

/// Anyone can own a named org, so its word counts for its own members only.
async fn org_label_applies(db: &crate::db::DbPool, subject: &str, client_org: &str) -> bool {
    client_org == crate::orgs::DEFAULT_ORG_ID
        || crate::orgs::is_member(db, subject, client_org).await
}

/// The scope's operator-supplied description, else its translated built-in one, else its name.
fn scope_description(state: &AppState, locale: &LanguageIdentifier, scope: &str) -> String {
    state
        .cfg
        .oauth
        .scope_descriptions
        .get(scope)
        .cloned()
        .or_else(|| {
            // Built-in scope: look up the locale-aware description.
            // Unknown scopes (no default_scope_description entry) fall through to the raw name.
            // Operator-supplied scope_descriptions (above) stay English per spec decision D3.
            super::default_scope_description(scope)
                .map(|_| crate::i18n::lookup(locale, &format!("consent-scope-{scope}")))
        })
        .unwrap_or_else(|| scope.to_string())
}

/// The request's `claims` parameter; always empty on the Ory build.
fn claims_request_of(req: &crate::backend::oauth::ConsentRequest) -> ClaimsRequest {
    req.oidc_context
        .as_ref()
        .map(|c| c.claims.clone())
        .unwrap_or_default()
}

/// `extra`'s names of either target grouped by covering scope, in [`SCOPE_CLAIMS`] order.
fn claim_rows(extra: &ClaimNames) -> Vec<(&'static str, Vec<String>)> {
    SCOPE_CLAIMS
        .iter()
        .filter_map(|(scope, names)| {
            let named: Vec<String> = names
                .iter()
                .filter(|n| {
                    extra
                        .id_token
                        .iter()
                        .chain(&extra.userinfo)
                        .any(|e| e == *n)
                })
                .map(|n| (*n).to_string())
                .collect();
            (!named.is_empty()).then_some((*scope, named))
        })
        .collect()
}

#[derive(Debug, Deserialize)]
pub(crate) struct OAuthConsentForm {
    consent_challenge: String,
    // Defaulted so a body without a submitter (e.g. the switch-account form
    // posted with no button) yields a friendly error, not a raw 422.
    #[serde(default)]
    decision: String,
    /// `Vec` because the field repeats once per granted scope.
    #[serde(default, rename = "grant_scope")]
    grant_scope: Vec<String>,
    /// The covering scopes of the ticked `claims` rows; only a filter over the stored request.
    #[serde(default)]
    grant_claim_scope: Vec<String>,
    remember: Option<String>,
    remember_account: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ConsentSwitchForm {
    consent_challenge: String,
    identity_id: String,
}

/// Restart the same OAuth flow with prompt=login so the downstream app still completes after a session switch.
pub(crate) async fn consent_switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    session: OptionalSession,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<ConsentSwitchForm>,
) -> Response {
    switch_account(
        &state,
        &headers,
        &session,
        &actx,
        &form.consent_challenge,
        Some(&form.identity_id),
    )
    .await
}

pub(crate) async fn oauth_consent_submit(
    State(state): State<AppState>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    session: OptionalSession,
    actx: AuditCtx,
    crate::page_chrome::ReqLocale(req_locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<OAuthConsentForm>,
) -> Response {
    if form.decision == "switch_account" {
        return switch_account(
            &state,
            &headers,
            &session,
            &actx,
            &form.consent_challenge,
            None,
        )
        .await;
    }

    // The browser's session must own the challenge before any decision on it,
    // deny included.
    let req = match state
        .oauth
        .get_consent_request(&form.consent_challenge)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return super::unreadable_challenge(
                &e,
                "hydra get_consent_request failed during submit",
            );
        }
    };
    let subject = req.subject.clone().unwrap_or_default();
    if let Some(rejected) = reject_unless_session_subject(&subject, &session) {
        return rejected;
    }

    // A device flow is never remembered, so its grant can't skip a later consent.
    let remember = form.remember.as_deref() == Some("true")
        && request_may_skip(req.request_url.as_deref().unwrap_or_default());

    if form.decision == "deny" {
        let client_id = req
            .client
            .as_ref()
            .and_then(|c| c.client_id.clone())
            .unwrap_or_default();
        match state
            .oauth
            .reject_consent_request(
                &form.consent_challenge,
                "access_denied",
                "The resource owner denied the request.",
            )
            .await
        {
            Ok(redirect) => {
                let mut ev = AuditEvent::new(action::OAUTH_CONSENT_DENIED).with_ctx(&actx);
                if !subject.is_empty() {
                    ev = ev.actor_user(&subject, session.email().unwrap_or_default());
                }
                if !client_id.is_empty() {
                    ev = ev.target(target_kind::OAUTH_CLIENT, client_id);
                }
                let _ = audit::log(&state.db, ev).await;
                return continue_nav::continue_to(&redirect.redirect_to, &req_locale);
            }
            Err(e) => {
                tracing::error!(error = ?e, "hydra reject_consent_request failed");
                return Redirect::to("/error").into_response();
            }
        }
    }

    // Only "accept" reaches the grant path; "deny" and "switch_account" are
    // handled above. Anything else (empty from a submitterless POST, or a
    // tampered value) is a friendly error, never an implicit grant.
    if form.decision != "accept" {
        tracing::warn!(decision = %form.decision, "consent: unrecognized decision; rejecting");
        return reject_to_client(
            &state,
            &form.consent_challenge,
            "server_error",
            "The consent form was incomplete.",
            &req_locale,
        )
        .await;
    }

    let client_id = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.clone())
        .unwrap_or_default();
    let requested_audience = req
        .requested_access_token_audience
        .clone()
        .unwrap_or_default();
    // Snapshot for the lazy `resource_url` capture below. `request_url` is
    // the original `/oauth2/auth` URL where RFC 8707 clients send
    // `?resource=<url>`; `requested_audience` is the fallback for clients
    // that used Hydra's non-standard `audience=` param instead.
    let request_url = req.request_url.clone().unwrap_or_default();
    let captured_audience = requested_audience.clone();
    let requested_scope = req.requested_scope.clone().unwrap_or_default();
    let grant_scope = intersect_requested_scope(form.grant_scope, &requested_scope);
    let claims_request = claims_request_of(&req);
    let granted_claims =
        ticked_claim_names(&claims_request, &requested_scope, &form.grant_claim_scope);

    // Re-compute the consent locale from the same inputs the GET handler used
    // so the locale claim fallback is consistent between both code paths.
    let consent_locale = {
        let ui_locales: Option<Vec<String>> = req
            .oidc_context
            .as_ref()
            .and_then(|ctx| ctx.ui_locales.clone());
        let (mut p, _) = axum::http::Request::new(()).into_parts();
        p.uri = uri;
        p.headers = headers.clone();
        crate::page_chrome::resolve_locale_for_flow(&p, &session, ui_locales.as_deref())
    };

    let requested_org_id =
        crate::oauth::login::parse_organization_id_param(&request_url).filter(|s| !s.is_empty());
    let outcome = finalize_consent(
        &state,
        ConsentGrant {
            challenge: &form.consent_challenge,
            client_id: &client_id,
            subject: &subject,
            grant_scope,
            requested_audience,
            request_url: &request_url,
            path: GrantPath::Interactive { remember },
            headers: &headers,
            requested_org_id: requested_org_id.as_deref(),
            consent_locale,
            login_session_id: req.login_session_id.as_deref(),
            consent_request_id: req.consent_request_id.as_deref(),
            claims: &claims_request,
            granted_claims,
        },
    )
    .await;

    let (mut redirect, granted_scope, granted_names, groups_count, groups_truncated) = match outcome
    {
        FinalizeOutcome::Granted {
            redirect,
            scope,
            claims,
            groups_count,
            groups_truncated,
        } => (redirect, scope, claims, groups_count, groups_truncated),
        FinalizeOutcome::Rejected { redirect } => return redirect,
    };

    if form.remember_account.as_deref() == Some("true") && !subject.is_empty() {
        let ttl = state.cfg.accounts.known_accounts_cookie_ttl_seconds;
        let ids =
            crate::accounts::cookie::read_known_account_ids(&headers, &state.cookie_secret, ttl);
        let next = crate::accounts::cookie::add_mru(
            ids,
            &subject,
            crate::accounts::cookie::KNOWN_ACCOUNTS_CAP,
        );
        let set_cookie = crate::accounts::cookie::set_known_accounts_cookie(
            &state.cookie_secret,
            ttl,
            &next,
            state.cfg.self_.is_https(),
        );
        crate::web::append_set_cookie(&mut redirect, Some(set_cookie));
    }

    let mut metadata = audit_metadata!(
        "scope" => granted_scope.join(" "),
        "remember" => remember,
        "groups_count" => groups_count as i64,
        "groups_truncated" => groups_truncated,
    );
    if !granted_names.is_empty() {
        metadata = metadata.merge(audit_metadata!("claims" => granted_names));
    }
    let mut ev = AuditEvent::new(action::OAUTH_CONSENT_GRANTED)
        .actor_user(&subject, session.email().unwrap_or_default())
        .with_ctx(&actx)
        .metadata(metadata);
    if !client_id.is_empty() {
        ev = ev.target(target_kind::OAUTH_CLIENT, client_id.clone());
    }
    let _ = audit::log(&state.db, ev).await;

    // Lazy provenance: record the resource URL being granted, if any, when
    // the row doesn't already carry one. First-writer-wins (see
    // `upsert_resource_url_if_missing`). Fires for every client.
    if !client_id.is_empty()
        && let Some(url) = extract_resource_url(request_url.as_str(), captured_audience.as_slice())
        && let Err(e) =
            oauth_client_metadata::upsert_resource_url_if_missing(&state.db, &client_id, &url).await
    {
        tracing::error!(
            error = ?e,
            client_id = %client_id,
            "consent: failed to capture resource_url provenance",
        );
    }
    redirect
}

/// `who` ticks `scope` and clicks Allow on the consent screen of `challenge`.
#[cfg(test)]
pub(crate) async fn allow(
    state: &AppState,
    challenge: &str,
    who: &str,
    scope: &[&str],
) -> Response {
    let form = serde_json::json!({
        "consent_challenge": challenge,
        "decision": "accept",
        "grant_scope": scope,
    });
    oauth_consent_submit(
        State(state.clone()),
        axum::http::Uri::from_static("/oauth/consent"),
        HeaderMap::new(),
        OptionalSession::Ok {
            session: Box::default(),
            identity_id: who.to_string(),
            email: format!("{who}@example.com"),
        },
        AuditCtx::default(),
        crate::page_chrome::ReqLocale(crate::locale::default_locale()),
        CsrfForm(serde_json::from_value(form).expect("a consent form")),
    )
    .await
}

struct ConsentPolicy {
    /// A remembered consent takes effect, so offer the checkbox.
    can_remember: bool,
    /// Grant without showing the consent screen, given [`audience_already_approved`].
    auto_grant: bool,
}

/// Operator-vouched clients skip consent on `skip_consent` or a remembered
/// consent; org-vouched ones only on a consent the user chose to remember.
/// Unverified clients never skip, and neither do CIMD clients, whatever
/// their verification: their identity is a fetched URL, so the host must be
/// shown on every consent (spec invariant D.5). `never_skip` (a device flow,
/// RFC 8628 sections 3.3 and 5.4, or the PAM client) always shows the screen.
fn consent_policy(
    never_skip: bool,
    is_cimd: bool,
    verified: bool,
    org_vouched: bool,
    hydra_skip: bool,
    client_skip_consent: bool,
) -> ConsentPolicy {
    let can_remember = !never_skip && !is_cimd && (verified || org_vouched);
    let auto_grant = can_remember
        && ((verified && (hydra_skip || client_skip_consent)) || (org_vouched && hydra_skip));
    ConsentPolicy {
        can_remember,
        auto_grant,
    }
}

/// Whether `request_url` is a device flow's verification URL: `/oauth/device`
/// on the built-in server, `/oauth2/device/verify` on Hydra.
fn request_is_device(request_url: &str) -> bool {
    url::Url::parse(request_url).is_ok_and(|u| is_device_path(u.path()))
}

/// Whether consent for `request_url` may be skipped or remembered at all. An
/// unreadable URL may not: it can't be told apart from a device flow.
fn request_may_skip(request_url: &str) -> bool {
    url::Url::parse(request_url).is_ok_and(|u| !is_device_path(u.path()))
}

/// A device flow's restart lands on its already used user code, a dead end.
fn may_switch_account(is_pam_client: bool, request_url: &str) -> bool {
    !is_pam_client && !request_is_device(request_url)
}

fn is_device_path(path: &str) -> bool {
    path.ends_with("/oauth/device") || path.ends_with("/oauth2/device/verify")
}

/// Where a redirect URI sends the user, as the consent screen names it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RedirectTarget {
    /// An app on the user's own device, over `localhost` or a loopback IP.
    Loopback,
    /// A private-use URI scheme (RFC 8252 section 7.1).
    Scheme(String),
    /// `scheme://host[:port]`, the host in its ASCII (punycode) form.
    Origin(String),
}

fn redirect_target(raw: &str) -> Option<RedirectTarget> {
    let url = url::Url::parse(raw).ok()?;
    match url.scheme() {
        "http" | "https" => {
            if crate::oauth::cimd::is_loopback_host(url.host_str()?) {
                Some(RedirectTarget::Loopback)
            } else {
                Some(RedirectTarget::Origin(url.origin().ascii_serialization()))
            }
        }
        scheme => Some(RedirectTarget::Scheme(scheme.to_string())),
    }
}

/// Where this request's response goes, `None` unless the request URL alone settles it.
fn consent_redirect_target(request_url: &str, registered: &[String]) -> Option<RedirectTarget> {
    let url = url::Url::parse(request_url).ok()?;
    let mut sent = Vec::new();
    let mut has_client_id = false;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "redirect_uri" => sent.push(value),
            "client_id" => has_client_id = true,
            // Hydra lets a request object override `redirect_uri`; a form-POST's isn't in the URL.
            "request" | "request_uri" => return None,
            _ => {}
        }
    }
    if !has_client_id {
        return None;
    }
    match (sent.as_slice(), registered) {
        ([only], _) => redirect_target(only),
        ([], [only]) => redirect_target(only),
        _ => None,
    }
}

/// Reject the consent challenge back to the relying party (OIDC Core
/// 3.1.2.6), or land on `/error` when Hydra can't take the rejection either.
async fn reject_to_client(
    state: &AppState,
    challenge: &str,
    error: &str,
    description: &str,
    locale: &LanguageIdentifier,
) -> Response {
    match state
        .oauth
        .reject_consent_request(challenge, error, description)
        .await
    {
        Ok(redirect) => continue_nav::continue_to(&redirect.redirect_to, locale),
        Err(e) => {
            tracing::error!(error = ?e, "hydra reject_consent_request failed");
            Redirect::to("/error").into_response()
        }
    }
}

/// Gate the consent page, every consent decision and the account switch on
/// "the consent subject IS the signed-in identity": a consent link bound to one subject and opened by another would
/// otherwise mint tokens for the link's owner while the clicking user believes
/// they authorised their own account (CWE-384 at the relying party). Returns a
/// redirect to `/error` on mismatch and leaves the challenge untouched, so the
/// owner's browser can still decide it; `None` when the decision may proceed.
/// An empty subject never passes.
fn reject_unless_session_subject(subject: &str, session: &OptionalSession) -> Option<Response> {
    // InsufficientAal means a session exists we couldn't read here; treating
    // it as "no subject" keeps the mismatch check conservative.
    let session_subject = session.identity_id().unwrap_or_default();
    if subject_is_signed_in(session_subject, subject) {
        return None;
    }
    tracing::warn!(
        consent_subject = %subject,
        session_subject = %session_subject,
        "rejecting consent: session subject mismatch"
    );
    Some(Redirect::to("/error").into_response())
}

/// The grant predicate behind [`reject_unless_session_subject`]: an empty
/// consent subject, or one that isn't the session's identity, never grants.
fn subject_is_signed_in(session_subject: &str, consent_subject: &str) -> bool {
    !consent_subject.is_empty() && session_subject == consent_subject
}

/// Drop granted scopes the client never asked for. The consent checkboxes are
/// only a UI affordance, so a tampered POST must not widen the grant past the
/// challenge's `requested_scope` (RFC 6749 §3.3).
fn intersect_requested_scope(granted: Vec<String>, requested: &[String]) -> Vec<String> {
    granted
        .into_iter()
        .filter(|s| requested.iter().any(|r| r == s))
        .collect()
}

/// The stored request's extra claim names whose covering scope the user ticked.
fn ticked_claim_names(
    claims: &ClaimsRequest,
    requested_scope: &[String],
    ticked: &[String],
) -> ClaimNames {
    claims.extra_names(requested_scope).within(ticked)
}

/// Tear down the Kratos session and restart the OAuth flow with
/// `prompt=login` so the user lands on `/login` to authenticate as someone
/// else. Only the challenge's subject may switch: the restart URL carries the
/// owner's authorize parameters. A device flow is refused with `/error` and
/// keeps its challenge. Teardown is best-effort.
async fn switch_account(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    session: &OptionalSession,
    actx: &AuditCtx,
    challenge: &str,
    login_hint: Option<&str>,
) -> Response {
    let req = match state.oauth.get_consent_request(challenge).await {
        Ok(r) => r,
        Err(e) => {
            return super::unreadable_challenge(
                &e,
                "hydra get_consent_request failed during account switch",
            );
        }
    };
    let subject = req.subject.clone().unwrap_or_default();
    if let Some(rejected) = reject_unless_session_subject(&subject, session) {
        return rejected;
    }
    let client_id = req
        .client
        .as_ref()
        .and_then(|c| c.client_id.clone())
        .unwrap_or_default();
    let request_url = req.request_url.clone().unwrap_or_default();
    let is_pam_client = !client_id.is_empty() && client_id == state.cfg.posix.pam_client_id;
    if !may_switch_account(is_pam_client, &request_url) {
        tracing::warn!(client_id = %client_id, "consent: refusing an account switch on a device flow");
        return Redirect::to("/error").into_response();
    }

    let cookie = crate::cookies::cookie_header(headers);
    let kratos_session_id = match state.identity.whoami(Some(&cookie)).await {
        Ok(WhoamiOutcome::Ok(s)) => Some(s.id.clone()),
        _ => None,
    };
    state.identity.tear_down_session(&cookie).await;
    if !subject.is_empty()
        && let Some(ksid) = &kratos_session_id
    {
        super::op_sessions::end_op_sessions_for_browser(
            &state.db,
            &state.oauth,
            &subject,
            ksid,
            super::op_sessions::GrantRevocation::Keep,
        )
        .await;
    }

    let mut ev = AuditEvent::new(action::OAUTH_ACCOUNT_SWITCH).with_ctx(actx);
    if !subject.is_empty() {
        ev = ev.actor_user(&subject, session.email().unwrap_or_default());
    }
    if !client_id.is_empty() {
        ev = ev.target(target_kind::OAUTH_CLIENT, client_id);
    }
    let _ = audit::log(&state.db, ev).await;

    match with_prompt_login(&request_url, login_hint).and_then(|u| without_idp_hint(&u)) {
        Some(target) => Redirect::to(&target).into_response(),
        None => Redirect::to("/login").into_response(),
    }
}

/// Pick a single resource-URL to stamp on
/// `oauth_client_metadata.resource_url`. RFC 8707 clients send
/// `?resource=<url>` on the auth URL (Hydra's `request_url`); others use
/// Hydra's non-standard `audience=`, which falls back to the first
/// `requested_access_token_audience` entry. `None` when neither yields a
/// value. Not normalised or validated: this is "what we observed".
fn extract_resource_url(request_url: &str, requested_audience: &[String]) -> Option<String> {
    resource_params(request_url).into_iter().next().or_else(|| {
        requested_audience
            .iter()
            .map(|s| s.trim())
            .find(|s| !s.is_empty())
            .map(str::to_string)
    })
}

/// Every RFC 8707 `resource` value on the original `/oauth2/auth` URL, in the
/// order the client sent them (§2 permits more than one). Trimmed but
/// otherwise verbatim — canonicalisation is the caller's business.
fn resource_params(request_url: &str) -> Vec<String> {
    let Ok(url) = url::Url::parse(request_url) else {
        return Vec::new();
    };
    url.query_pairs()
        .filter(|(k, _)| k == "resource")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}

/// The audiences a consent is allowed to grant, from the union of both
/// carriers: Hydra/fosite fills `requested_access_token_audience` from its
/// non-standard `audience=` form parameter, and RFC 8707 clients put
/// `resource=` on the auth URL (which fosite ignores entirely, so an MCP client
/// would otherwise get `aud: []`).
///
/// A requested value is granted when it is on `allowed` — the enabled
/// `resource_registry` rows (see [`crate::resource_registry::list_enabled`]) —
/// or on `registered` — the client's own registered `audience`, passed in only
/// when Forseti knows an operator wrote that record (see
/// [`ClientAudience::policy`]). Default deny: everything else is dropped.
///
/// Both arms compare verbatim first, because an audience is an opaque
/// identifier and need not be a URI (Stackpit's web SSO uses a bare hostname,
/// which no amount of canonicalisation can match). The canonical comparison is
/// the fallback, so an RFC 8707 §2 resource still matches its allow-list entry
/// across a trailing slash or fragment.
fn resolve_granted_audience(
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
    allowed: &[String],
    registered: &[String],
) -> Vec<String> {
    let allowed_canonical: Vec<String> = allowed
        .iter()
        .filter_map(|a| crate::oauth::canonical_resource(a))
        .collect();
    let mut granted: Vec<String> = Vec::new();
    for raw in requested_audience
        .iter()
        .cloned()
        .chain(resource_params(request_url))
    {
        let raw = raw.trim();
        let permitted_verbatim =
            registered.iter().any(|r| r == raw) || allowed.iter().any(|a| a.trim() == raw);
        let resolved = if permitted_verbatim {
            raw.to_string()
        } else {
            match crate::oauth::canonical_resource(raw) {
                Some(resource) if allowed_canonical.contains(&resource) => resource,
                _ => {
                    tracing::warn!(
                        client_id,
                        requested = %raw,
                        "consent: dropping requested audience; neither operator-registered on the \
                         client nor an enabled resource registry entry",
                    );
                    continue;
                }
            }
        };
        if !granted.contains(&resolved) {
            tracing::info!(client_id, audience = %resolved, "consent: granting access-token audience");
            granted.push(resolved);
        }
    }
    granted
}

/// The granted audiences worth showing the user: a client addressing tokens
/// to itself (its own `client_id` as audience) is not a third party, and its
/// id is an opaque string the user can't act on.
fn third_party_audience(granted: Vec<String>, client_id: &str) -> Vec<String> {
    granted.into_iter().filter(|a| a != client_id).collect()
}

/// Resolve the audiences this consent would grant, for both the interactive
/// page and the grant itself, so the two cannot disagree about what the user
/// is being asked to approve. Costs nothing when no audience was requested.
async fn resolve_consent_audience(
    state: &AppState,
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
    client_audience: &ClientAudience,
) -> Vec<String> {
    if !audience_requested(requested_audience, request_url) {
        return Vec::new();
    }
    // Fail closed: an unreadable registry denies every requested audience.
    let allowed = crate::resource_registry::list_enabled(&state.db)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: resource registry read failed; denying all requested audiences",
            );
            Vec::new()
        });
    resolve_granted_audience(
        client_id,
        requested_audience,
        request_url,
        &allowed,
        &client_audience.policy,
    )
}

/// Whether every audience the page would show is in a consent `subject` gave `client_id` and
/// chose to remember, or was written on the client by an operator. A registry row on the client,
/// disabled ones included, proves neither: consent puts it there for any user. Fails closed.
async fn audience_already_approved(
    state: &AppState,
    client_id: &str,
    subject: &str,
    requested_audience: &[String],
    request_url: &str,
) -> bool {
    if !audience_requested(requested_audience, request_url) {
        return true;
    }
    let rows = match crate::resource_registry::list_all(&state.db).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = ?e, client_id, "consent: resource registry read failed; audience counts as not approved");
            return false;
        }
    };
    let (enabled, disabled): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.enabled);
    let mut registry: Vec<String> = enabled.into_iter().map(|r| r.resource).collect();
    let policy = read_client_audience(state, client_id).await.policy;
    let resolved = resolve_granted_audience(
        client_id,
        requested_audience,
        request_url,
        &registry,
        &policy,
    );
    registry.extend(disabled.into_iter().map(|r| r.resource));
    let mut unapproved = third_party_audience(resolved, client_id);
    unapproved
        .retain(|a| !policy.contains(a) || crate::oauth::held_audience(&registry, a).is_some());
    if unapproved.is_empty() {
        return true;
    }
    let sessions = match state.oauth.list_consent_sessions_by_subject(subject).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = ?e, client_id, "consent: listing consents failed; audience counts as not approved");
            return false;
        }
    };
    let approved: Vec<String> = sessions
        .into_iter()
        .filter(|s| {
            s.remember == Some(true)
                && s.consent_request
                    .as_ref()
                    .and_then(|r| r.client.as_ref()?.client_id.as_deref())
                    == Some(client_id)
        })
        .flat_map(|s| s.grant_access_token_audience.unwrap_or_default())
        .collect();
    unapproved
        .iter()
        .all(|a| crate::oauth::held_audience(&approved, a).is_some())
}

/// One read of the client's Hydra `audience`, split by what a caller may do
/// with it. The two are not interchangeable: only `policy` may grant, only
/// `on_record` may dedup.
#[derive(Default)]
struct ClientAudience {
    /// The array as Hydra stores it, whoever wrote it. Dedup and cap
    /// accounting for the write-back, never grounds for a grant.
    on_record: Vec<String>,
    /// The same array, but only for a client Forseti knows an operator created
    /// (`oauth_client_metadata.source = 'admin'`). Empty for anything else,
    /// which leaves the allow-list as the only policy.
    policy: Vec<String>,
}

impl ClientAudience {
    /// `operator_written` is the only thing that turns a record into policy.
    fn split(on_record: Vec<String>, operator_written: bool) -> Self {
        Self {
            policy: if operator_written {
                on_record.clone()
            } else {
                Vec::new()
            },
            on_record,
        }
    }
}

fn audience_requested(requested_audience: &[String], request_url: &str) -> bool {
    !requested_audience.is_empty() || !resource_params(request_url).is_empty()
}

/// [`read_client_audience`], skipped when nothing was requested so a consent
/// with no audience carrier costs no extra round-trips.
async fn client_audience_if_requested(
    state: &AppState,
    client_id: &str,
    requested_audience: &[String],
    request_url: &str,
) -> ClientAudience {
    if client_id.is_empty() || !audience_requested(requested_audience, request_url) {
        ClientAudience::default()
    } else {
        read_client_audience(state, client_id).await
    }
}

/// Read the client's `audience` once and split it (see [`ClientAudience`]).
///
/// A CIMD or DCR client can rewrite its own Hydra record — including
/// `audience` — so `source = 'cimd'`/`'dcr'` is caller-controlled. A client
/// with no row at all is ambiguous: it may be an operator's out-of-band
/// `hydra create client`, or it may have registered straight at Hydra's own
/// `/oauth2/register`, which is publicly routed in this deployment and equally
/// caller-controlled. Forseti can't tell those apart, so it doesn't guess.
/// Operators of out-of-band clients register the audience at
/// `/admin/resources` instead.
async fn read_client_audience(state: &AppState, client_id: &str) -> ClientAudience {
    let on_record = match state.oauth.get_client(client_id).await {
        Ok(c) => c.audience.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(
                error = ?e,
                client_id,
                "consent: client lookup failed; falling back to the resource allow-list alone",
            );
            // Writing blind risks one duplicate entry; not writing breaks the
            // refresh grant for good.
            Vec::new()
        }
    };
    let operator_written = match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(Some(row)) => row.source == oauth_client_metadata::source::ADMIN,
        Ok(None) => false,
        Err(e) => {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: client metadata lookup failed; ignoring the client's registered audience",
            );
            false
        }
    };
    ClientAudience::split(on_record, operator_written)
}

/// Rebuild the original `/oauth2/auth` URL forcing `prompt=login` (merged into
/// any existing space-delimited `prompt`, deduped) so the restarted flow
/// re-authenticates, optionally adding `login_hint`. `None` if `request_url` is
/// empty or unparseable.
pub(super) fn with_prompt_login(request_url: &str, login_hint: Option<&str>) -> Option<String> {
    if request_url.is_empty() {
        return None;
    }
    let mut url = url::Url::parse(request_url).ok()?;

    let mut prompts: Vec<String> = Vec::new();
    let mut preserved: Vec<(String, String)> = Vec::new();
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "prompt" => prompts.extend(v.split(' ').filter(|s| !s.is_empty()).map(str::to_string)),
            "login_hint" => {} // replaced below when a hint is supplied
            _ => preserved.push((k.into_owned(), v.into_owned())),
        }
    }
    // `none` can't sit beside `login` (OIDC Core 3.1.2.1).
    prompts.retain(|p| p != "none");
    if !prompts.iter().any(|p| p == "login") {
        prompts.push("login".to_string());
    }

    {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        qp.extend_pairs(preserved);
        qp.append_pair("prompt", &prompts.join(" "));
        if let Some(hint) = login_hint.filter(|h| !h.is_empty()) {
            qp.append_pair("login_hint", hint);
        }
    }
    Some(url.into())
}

/// `request_url` without `idp_hint`: the provider would sign the same account in again, and on the
/// native build its origin would end a form submission `form-action` doesn't allow.
fn without_idp_hint(request_url: &str) -> Option<String> {
    let mut url = url::Url::parse(request_url).ok()?;
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != "idp_hint")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.query_pairs_mut().clear().extend_pairs(kept);
    Some(url.into())
}

/// The original `/oauth2/auth` URL with `prompt=consent`, without `none` and `login`. `None` where
/// a restart can't work (a request object, no `client_id`) or already happened.
fn with_prompt_consent(request_url: &str) -> Option<String> {
    let mut url = url::Url::parse(request_url).ok()?;
    let mut prompts: Vec<String> = Vec::new();
    let mut preserved: Vec<(String, String)> = Vec::new();
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "request" | "request_uri" => return None,
            "prompt" => prompts.extend(v.split_whitespace().map(str::to_string)),
            // The user has just signed in for this request, and 0 would ask for it again.
            "max_age" if v == "0" => {}
            _ => preserved.push((k.into_owned(), v.into_owned())),
        }
    }
    if !preserved.iter().any(|(k, _)| k == "client_id") || prompts.iter().any(|p| p == "consent") {
        return None;
    }
    prompts.retain(|p| p != "none" && p != "login");
    prompts.push("consent".to_string());
    url.query_pairs_mut()
        .clear()
        .extend_pairs(preserved)
        .append_pair("prompt", &prompts.join(" "));
    Some(url.into())
}

/// Scopes that apply to every audience: base and supported scopes,
/// `[oauth].scope_descriptions` keys and `[oauth.cimd].client_scope_extra`.
fn global_scopes(oauth: &crate::config::OAuthConfig) -> std::collections::HashSet<&str> {
    super::CIMD_BASE_SCOPES
        .iter()
        .chain(SUPPORTED_SCOPES.iter())
        .copied()
        .chain(oauth.scope_descriptions.keys().map(String::as_str))
        .chain(
            oauth
                .cimd
                .client_scope_extra
                .iter()
                .flat_map(|e| e.split_whitespace()),
        )
        .collect()
}

/// RFC 8707 §2.2 downscoping: a scope learned only from registry metadata
/// stays when a counted row in the granted audience lists it. Global scopes
/// and scopes in no registry list (a client's own) pass through.
fn downscope_registry(
    grant: Vec<String>,
    global: &std::collections::HashSet<&str>,
    reg: &crate::resource_registry::RegistryScopes,
    audience: &[String],
) -> Vec<String> {
    let rows: Vec<&crate::resource_registry::ScopeRow> = audience
        .iter()
        .filter_map(|a| crate::resource_registry::match_counted(&reg.counted, a))
        .collect();
    grant
        .into_iter()
        .filter(|s| {
            global.contains(s.as_str())
                || !reg.all_listed.contains(s)
                || rows.iter().any(|r| r.scopes.contains(s))
        })
        .collect()
}

/// [`downscope_registry`] against the live registry; reads it only when a
/// scope outside the global set is present. An unreadable registry keeps the
/// global scopes only.
async fn downscope_for_audience(
    state: &AppState,
    client_id: &str,
    grant: Vec<String>,
    audience: &[String],
) -> Vec<String> {
    let global = global_scopes(&state.cfg.oauth);
    if grant.iter().all(|s| global.contains(s.as_str())) {
        return grant;
    }
    match crate::resource_registry::load_registry_scopes(&state.db).await {
        Ok(reg) => downscope_registry(grant, &global, &reg, audience),
        Err(e) => {
            tracing::error!(
                error = ?e,
                client_id,
                "consent: resource registry read failed; granting global scopes only",
            );
            grant
                .into_iter()
                .filter(|s| global.contains(s.as_str()))
                .collect()
        }
    }
}

/// Tagged result of `finalize_consent`: the caller must know whether Hydra
/// accepted before emitting `OAUTH_CONSENT_GRANTED` or capturing provenance.
enum FinalizeOutcome {
    Granted {
        redirect: Response,
        /// The scopes Hydra was told to grant, after downscoping.
        scope: Vec<String>,
        claims: ClaimNames,
        groups_count: usize,
        groups_truncated: bool,
    },
    Rejected {
        redirect: Response,
    },
}

impl FinalizeOutcome {
    fn into_response(self) -> Response {
        match self {
            FinalizeOutcome::Granted { redirect, .. } => redirect,
            FinalizeOutcome::Rejected { redirect } => redirect,
        }
    }
}

/// Which of the subject's orgs a client's `orgs`, `org` and `groups` claims draw on.
#[derive(Debug, PartialEq)]
enum ClaimOrgScope {
    /// Not operator-written: all three are held to the client's own org.
    OwnOrg(String),
    /// `orgs` lists every org, `org` and `groups` come from this one alone.
    Bound(String),
    /// `orgs` lists every org, `org` follows the pin or the active org, `groups` covers all.
    AllOrgs,
}

/// The claim orgs of `client_id`. A rowless client is held to Default like an unconfirmed one.
async fn claim_org_scope(state: &AppState, client_id: &str) -> anyhow::Result<ClaimOrgScope> {
    let row = if client_id.is_empty() {
        None
    } else {
        oauth_client_metadata::get(&state.db, client_id).await?
    };
    let default = || crate::orgs::DEFAULT_ORG_ID.to_string();
    Ok(match row {
        Some(row) if row.source == oauth_client_metadata::source::ADMIN => match row.claim_org {
            Some(org) if org == oauth_client_metadata::CLAIM_ALL_ORGS => ClaimOrgScope::AllOrgs,
            org => ClaimOrgScope::Bound(org.unwrap_or_else(default)),
        },
        Some(row) => ClaimOrgScope::OwnOrg(row.org_id),
        None => ClaimOrgScope::OwnOrg(default()),
    })
}

/// What the `orgs`, `org` and `groups` claims are built from.
#[derive(Debug, Default)]
struct OrgClaims {
    memberships: Vec<crate::orgs::Membership>,
    orgs_truncated: bool,
    org: Option<crate::orgs::Membership>,
    groups: Vec<String>,
    groups_truncated: bool,
    /// `None` when no org claim is released.
    claim_scope: Option<ClaimOrgScope>,
}

/// The org claims of `subject` for `client_id`; empty when `scope` releases none of them. An
/// error must fail the consent: RPs like Forgejo read `groups: []` as "remove from every group".
async fn org_claims(
    state: &AppState,
    client_id: &str,
    subject: &str,
    scope: &[String],
    headers: &axum::http::HeaderMap,
    requested_org_id: Option<&str>,
) -> anyhow::Result<OrgClaims> {
    use crate::orgs::nav::ORGS_CLAIM_CAP;
    use crate::orgs::teams;

    if !scope
        .iter()
        .any(|s| s == "org" || s == "orgs" || s == "groups")
    {
        return Ok(OrgClaims::default());
    }
    let claim_scope = claim_org_scope(state, client_id).await?;
    let mut memberships = match &claim_scope {
        // Capping first could drop the one membership it is allowed to see.
        ClaimOrgScope::OwnOrg(org_id) => {
            let mut all = crate::orgs::list_memberships(&state.db, subject).await?;
            all.retain(|m| m.org_id == *org_id);
            all
        }
        ClaimOrgScope::Bound(_) | ClaimOrgScope::AllOrgs => {
            crate::orgs::list_memberships_limited(&state.db, subject, ORGS_CLAIM_CAP as i64 + 1)
                .await?
        }
    };
    let orgs_truncated = memberships.len() > ORGS_CLAIM_CAP;
    memberships.truncate(ORGS_CLAIM_CAP);
    if orgs_truncated {
        tracing::warn!(
            subject,
            kept = memberships.len(),
            "consent: orgs claim truncated to cap"
        );
    }

    let org = match &claim_scope {
        ClaimOrgScope::Bound(org_id) => crate::orgs::list_memberships(&state.db, subject)
            .await?
            .into_iter()
            .find(|m| m.org_id == *org_id),
        ClaimOrgScope::OwnOrg(_) | ClaimOrgScope::AllOrgs => {
            active_claim_org(state, subject, headers, requested_org_id, &memberships).await?
        }
    };

    let slugs = match (&claim_scope, &org) {
        _ if !scope.iter().any(|s| s == "groups") => Vec::new(),
        (ClaimOrgScope::AllOrgs, _) => {
            teams::qualified_group_slugs_for_identity(&state.db, subject).await?
        }
        (_, Some(m)) => teams::group_slugs_for_identity(&state.db, &m.org_id, subject).await?,
        (_, None) => Vec::new(),
    };
    let (groups, groups_truncated) = project_group_slugs(slugs, teams::GROUPS_CLAIM_CAP);
    if groups_truncated {
        tracing::warn!(
            subject,
            kept = groups.len(),
            "consent: groups claim truncated to cap"
        );
    }
    Ok(OrgClaims {
        memberships,
        orgs_truncated,
        org,
        groups,
        groups_truncated,
        claim_scope: Some(claim_scope),
    })
}

/// The membership the request's `organization_id` pins, else the active-org cookie's, else the
/// first.
async fn active_claim_org(
    state: &AppState,
    subject: &str,
    headers: &axum::http::HeaderMap,
    requested_org_id: Option<&str>,
    memberships: &[crate::orgs::Membership],
) -> anyhow::Result<Option<crate::orgs::Membership>> {
    let cookie_choice = crate::orgs::active_org(
        memberships,
        &state.cookie_secret,
        state.cfg.orgs.active_org_cookie_ttl_seconds,
        headers,
    );
    let requested_org_id = requested_org_id.filter(|s| !s.is_empty());
    // The pin may be an id or a slug; resolve to a canonical id so the org/
    // groups claims match either form. No membership write here.
    let canonical_pin = match requested_org_id {
        Some(raw) => crate::orgs::db::org_by_ref(&state.db, raw)
            .await?
            .map(|o| o.id),
        None => None,
    };
    let active = resolve_claim_active_org(
        canonical_pin.as_deref(),
        memberships,
        cookie_choice.as_ref(),
    );
    if let Some(req_org) = requested_org_id
        && active.is_none()
    {
        tracing::info!(
            subject,
            organization_id = %req_org,
            "consent: requested organization_id is not a membership; suppressing org claim",
        );
    }
    Ok(active)
}

/// Resolve the active-org membership for the id_token claims. A pinned
/// `requested_org_id` (from the auth request's `organization_id`) wins: the
/// matching membership if the subject has one, else `None` (suppress the
/// `org`/`groups` claims rather than assert a different tenant). Without a
/// pin, `cookie_choice` (active-org cookie ∩ memberships, else first) is used.
fn resolve_claim_active_org(
    requested_org_id: Option<&str>,
    memberships: &[crate::orgs::Membership],
    cookie_choice: Option<&crate::orgs::Membership>,
) -> Option<crate::orgs::Membership> {
    match requested_org_id {
        Some(req_org) if !req_org.is_empty() => {
            memberships.iter().find(|m| m.org_id == req_org).cloned()
        }
        _ => cookie_choice.cloned(),
    }
}

/// Inputs to [`finalize_consent`].
struct ConsentGrant<'a> {
    challenge: &'a str,
    client_id: &'a str,
    subject: &'a str,
    grant_scope: Vec<String>,
    requested_audience: Vec<String>,
    /// The original `/oauth2/auth` URL, the carrier of RFC 8707 `resource=`.
    request_url: &'a str,
    path: GrantPath,
    headers: &'a axum::http::HeaderMap,
    /// The auth request's `organization_id`, if any; see [`active_claim_org`].
    requested_org_id: Option<&'a str>,
    consent_locale: LanguageIdentifier,
    /// Hydra's ids for this consent, recorded so revoking the session can
    /// revoke the grant.
    login_session_id: Option<&'a str>,
    consent_request_id: Option<&'a str>,
    /// The request's `claims` parameter, for the `value`/`values` of each granted name.
    claims: &'a ClaimsRequest,
    /// The names of `claims` granted beyond what `grant_scope` releases.
    granted_claims: ClaimNames,
}

/// Build the id_token claims from identity traits + granted scopes, then
/// accept the consent challenge. Shared by the auto-grant and Allow paths.
/// The audience policy lives here so no grant path can miss it.
async fn finalize_consent(state: &AppState, grant: ConsentGrant<'_>) -> FinalizeOutcome {
    let ConsentGrant {
        challenge,
        client_id,
        subject,
        grant_scope,
        requested_audience,
        request_url,
        path,
        headers,
        requested_org_id,
        consent_locale,
        login_session_id,
        consent_request_id,
        claims,
        granted_claims,
    } = grant;
    let client_audience =
        client_audience_if_requested(state, client_id, &requested_audience, request_url).await;
    let grant_audience = resolve_consent_audience(
        state,
        client_id,
        &requested_audience,
        request_url,
        &client_audience,
    )
    .await;
    let grant_scope = downscope_for_audience(state, client_id, grant_scope, &grant_audience).await;
    // Hydra refuses a refresh whose granted audience is not on the client.
    if !client_id.is_empty()
        && !grant_audience.is_empty()
        && let Err(e) = state
            .oauth
            .add_client_audiences(client_id, &client_audience.on_record, &grant_audience)
            .await
    {
        tracing::error!(
            error = ?e,
            client_id,
            "consent: could not register the granted audience on the client; the refresh grant will fail",
        );
    }
    // What the identity is read for; `release` narrows the result to `grant_scope` and the names.
    let read_scope = effective_scope(&grant_scope, &granted_claims);
    let (identity_res, org_claims) = tokio::join!(
        state.identity.admin_get_identity(subject),
        org_claims(
            state,
            client_id,
            subject,
            &read_scope,
            headers,
            requested_org_id,
        ),
    );
    let org_claims = match org_claims {
        Ok(claims) => claims,
        Err(e) => {
            tracing::error!(error = ?e, subject, client_id, "consent: org claims lookup failed; rejecting");
            return FinalizeOutcome::Rejected {
                redirect: reject_to_client(
                    state,
                    challenge,
                    "temporarily_unavailable",
                    "Organization memberships are unavailable.",
                    &consent_locale,
                )
                .await,
            };
        }
    };
    let identity = match identity_res {
        Ok(id) => Some(id),
        Err(e) => {
            tracing::warn!(error = ?e, subject, "admin_get_identity failed; id_token will be minimal");
            None
        }
    };

    // Pre-fetch the Forseti-owned profile only when a consuming scope is
    // granted; skips the DB hit otherwise. With the feature off, `profile`
    // still carries the handle, and nothing else from the row.
    let profiles_enabled = state.cfg.profiles.enabled;
    let profile_needed = read_scope
        .iter()
        .any(|s| s == "profile" || (profiles_enabled && s == "extended_profile"));
    let profile = if profile_needed {
        let p = crate::profiles::fetch(&state.db, subject)
            .await
            .unwrap_or_default();
        Some(if profiles_enabled { p } else { p.handle_only() })
    } else {
        None
    };

    let all_claims = build_id_token_claims(
        identity.as_ref(),
        &read_scope,
        &org_claims.memberships,
        org_claims.org.as_ref(),
        profile.as_ref(),
        &org_claims.groups,
        org_claims.groups_truncated,
        org_claims.orgs_truncated,
        &consent_locale,
    );
    let (id_token_session, granted_claims) =
        released_for_grant(claims, all_claims, &grant_scope, granted_claims);

    let claim_keys = access_token_claim_keys(state, &grant_audience).await;
    let access_token_session = build_access_token_claims(identity.as_ref(), &claim_keys);
    let granted_names = granted_claims.names.clone();

    // Before the accept: without the row, a later deletion would never reach the app.
    if !client_id.is_empty()
        && let Err(e) = super::app_authorizations::record(&state.db, subject, client_id).await
    {
        tracing::error!(error = ?e, client_id, "consent: recording the authorized app failed; rejecting");
        return FinalizeOutcome::Rejected {
            redirect: reject_to_client(
                state,
                challenge,
                "temporarily_unavailable",
                "The consent couldn't be recorded.",
                &consent_locale,
            )
            .await,
        };
    }

    let accepted = state
        .oauth
        .accept_consent_request(
            challenge,
            grant_scope.clone(),
            grant_audience,
            path,
            id_token_session,
            access_token_session,
            granted_claims,
        )
        .await;
    match accepted {
        Ok(redirect) => {
            // Saving a claim org ends the client's grants, but came too early for this one.
            if let Some(read) = &org_claims.claim_scope
                && !matches!(claim_org_scope(state, client_id).await, Ok(scope) if scope == *read)
            {
                tracing::warn!(
                    client_id,
                    "consent: the claim org changed during the consent; dropping the grant"
                );
                if let Some(crid) = consent_request_id
                    && let Err(e) = state
                        .oauth
                        .revoke_consent_sessions_by_request_id(crid)
                        .await
                {
                    tracing::error!(error = ?e, client_id, "consent: dropping the grant failed");
                }
                // The accept's redirect stays here, so no code is ever issued.
                return FinalizeOutcome::Rejected {
                    redirect: Redirect::to("/error").into_response(),
                };
            }
            match (login_session_id, consent_request_id) {
                (Some(sid), Some(crid)) => {
                    if let Err(e) =
                        super::op_sessions::record_consent(&state.db, crid, sid, subject, client_id)
                            .await
                    {
                        tracing::warn!(error = %e, "consent grant record failed");
                    }
                }
                _ => tracing::warn!(
                    client_id,
                    "consent: no login session or consent request id; grant isn't revocable per session",
                ),
            }
            FinalizeOutcome::Granted {
                redirect: continue_nav::continue_to(&redirect.redirect_to, &consent_locale),
                scope: grant_scope,
                claims: granted_names,
                groups_count: org_claims.groups.len(),
                groups_truncated: org_claims.groups_truncated,
            }
        }
        Err(e) => {
            tracing::error!(error = ?e, "hydra accept_consent_request failed");
            FinalizeOutcome::Rejected {
                redirect: reject_to_client(
                    state,
                    challenge,
                    "server_error",
                    "The consent couldn't be recorded.",
                    &consent_locale,
                )
                .await,
            }
        }
    }
}

/// The ID token snapshot out of `all`, and the names with the `/userinfo` values the grant records.
fn released_for_grant(
    claims: &ClaimsRequest,
    all: serde_json::Value,
    grant_scope: &[String],
    names: ClaimNames,
) -> (serde_json::Value, GrantedClaims) {
    let (id_token, userinfo) = claims.release(all, grant_scope, &names);
    (id_token, GrantedClaims { names, userinfo })
}

/// Cap, then sort, the unique team slugs for the `groups` claim: the first `cap` are the ones
/// kept. Also returns whether the input exceeded `cap` (drives `groups_truncated`).
fn project_group_slugs(mut slugs: Vec<String>, cap: usize) -> (Vec<String>, bool) {
    let truncated = slugs.len() > cap;
    slugs.truncate(cap);
    slugs.sort();
    (slugs, truncated)
}

pub(crate) use forseti_common::SUPPORTED_SCOPES;

/// Claim keys of the registry rows whose resource is a granted audience,
/// matched verbatim or canonically like [`resolve_granted_audience`].
fn claim_keys_for_audience(rows: &[(String, Vec<String>)], granted: &[String]) -> Vec<String> {
    let granted_canonical: Vec<String> = granted
        .iter()
        .filter_map(|g| crate::oauth::canonical_resource(g))
        .collect();
    let mut keys: Vec<String> = Vec::new();
    for (resource, claims) in rows {
        let matched = granted.iter().any(|g| g == resource)
            || crate::oauth::canonical_resource(resource)
                .is_some_and(|r| granted_canonical.contains(&r));
        if !matched {
            continue;
        }
        for claim in claims {
            if !keys.contains(claim) {
                keys.push(claim.clone());
            }
        }
    }
    keys
}

/// Registry claim keys for this consent's granted audiences. A failed read
/// issues the token without them: a missing claim only ever narrows access.
async fn access_token_claim_keys(state: &AppState, granted: &[String]) -> Vec<String> {
    if granted.is_empty() {
        return Vec::new();
    }
    match crate::resource_registry::list_enabled_claims(&state.db).await {
        Ok(rows) => claim_keys_for_audience(&rows, granted),
        Err(e) => {
            tracing::error!(error = ?e, "consent: resource registry claims read failed; issuing the token without them");
            Vec::new()
        }
    }
}

/// The given keys present in the identity's `metadata_admin`, which only
/// admins can write. Absent or null keys are left out.
fn build_access_token_claims(
    identity: Option<&Identity>,
    keys: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    let Some(metadata) = identity
        .and_then(|i| i.metadata_admin.as_ref())
        .and_then(|m| m.as_object())
    else {
        return serde_json::Map::new();
    };
    keys.iter()
        .filter_map(|k| {
            metadata
                .get(k)
                .filter(|v| !v.is_null())
                .map(|v| (k.clone(), v.clone()))
        })
        .collect()
}

/// The claims each scope releases, for the ID token and `/userinfo` alike.
/// A claim missing here never leaves the server.
pub(crate) const SCOPE_CLAIMS: &[(&str, &[&str])] = &[
    ("email", &["email", "email_verified"]),
    (
        "profile",
        &[
            "name",
            "given_name",
            "family_name",
            "picture",
            "website",
            "preferred_username",
            "updated_at",
            "locale",
        ],
    ),
    ("extended_profile", &["bio", "pronouns", "links"]),
    ("org", &["org"]),
    ("orgs", &["orgs", "orgs_truncated"]),
    ("groups", &["groups", "groups_truncated"]),
];

/// The entries of `claims` that a `scope` value releases per [`SCOPE_CLAIMS`].
pub(crate) fn claims_for_scope<'a>(
    mut claims: serde_json::Map<String, serde_json::Value>,
    scope: impl IntoIterator<Item = &'a str>,
) -> serde_json::Map<String, serde_json::Value> {
    let scope: std::collections::HashSet<&str> = scope.into_iter().collect();
    let released: std::collections::HashSet<&str> = SCOPE_CLAIMS
        .iter()
        .filter(|(s, _)| scope.contains(s))
        .flat_map(|(_, keys)| keys.iter().copied())
        .collect();
    claims.retain(|k, _| released.contains(k.as_str()));
    claims
}

fn released_claims(
    claims: serde_json::Map<String, serde_json::Value>,
    scopes: std::collections::HashSet<&str>,
) -> serde_json::Value {
    let emitted = claims.len();
    let claims = claims_for_scope(claims, scopes);
    debug_assert_eq!(
        claims.len(),
        emitted,
        "a claim is missing from SCOPE_CLAIMS"
    );
    serde_json::Value::Object(claims)
}

/// Fold identity traits into id_token claims, scoped by granted scope through
/// [`SCOPE_CLAIMS`]. `org` adds the claim-org object; `orgs` adds the (capped)
/// membership list; `groups` adds the team slugs.
#[allow(clippy::too_many_arguments)]
fn build_id_token_claims(
    identity: Option<&Identity>,
    grant_scope: &[String],
    memberships: &[crate::orgs::Membership],
    active_org: Option<&crate::orgs::Membership>,
    profile: Option<&crate::profiles::Profile>,
    group_slugs: &[String],
    groups_truncated: bool,
    orgs_truncated: bool,
    consent_locale: &LanguageIdentifier,
) -> serde_json::Value {
    let scopes: std::collections::HashSet<&str> = grant_scope.iter().map(String::as_str).collect();
    let mut claims = serde_json::Map::new();

    if scopes.contains("org")
        && let Some(m) = active_org
    {
        if let Ok(role) = m.role.parse::<crate::orgs::Role>() {
            claims.insert(
                "org".to_string(),
                serde_json::json!({
                    "id": m.org_id,
                    "slug": m.slug,
                    "role": role.as_str(),
                    "name": m.name,
                }),
            );
        } else {
            tracing::warn!(
                org_id = %m.org_id,
                role = %m.role,
                "consent: skipping `org` claim for membership with unknown role",
            );
        }
    }
    if scopes.contains("orgs") {
        let arr: Vec<serde_json::Value> = memberships
            .iter()
            .filter_map(|m| {
                let role = m
                    .role
                    .parse::<crate::orgs::Role>()
                    .map_err(|_| {
                        tracing::warn!(
                            org_id = %m.org_id,
                            role = %m.role,
                            "consent: skipping `orgs[]` entry for membership with unknown role",
                        );
                    })
                    .ok()?;
                Some(serde_json::json!({
                    "id": m.org_id,
                    "slug": m.slug,
                    "role": role.as_str(),
                    "name": m.name,
                }))
            })
            .collect();
        claims.insert("orgs".to_string(), serde_json::Value::Array(arr));
        if orgs_truncated {
            claims.insert("orgs_truncated".to_string(), serde_json::Value::Bool(true));
        }
    }

    if scopes.contains("groups") {
        claims.insert(
            "groups".to_string(),
            serde_json::Value::Array(
                group_slugs
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );
        if groups_truncated {
            claims.insert(
                "groups_truncated".to_string(),
                serde_json::Value::Bool(true),
            );
        }
    }

    let Some(identity) = identity else {
        return released_claims(claims, scopes);
    };
    let traits = identity.traits.as_ref();

    if scopes.contains("email") {
        if let Some(email) = traits.and_then(|t| t.get("email")).and_then(|v| v.as_str()) {
            claims.insert(
                "email".to_string(),
                serde_json::Value::String(email.to_string()),
            );
        }
        if let Some(addrs) = identity.verifiable_addresses.as_ref() {
            // Verified if any verifiable address matching traits.email is
            // verified; falls back to `false` when unclear.
            let email = traits.and_then(|t| t.get("email")).and_then(|v| v.as_str());
            let verified = match email {
                Some(e) => addrs
                    .iter()
                    .any(|a| a.value.eq_ignore_ascii_case(e) && a.verified),
                None => addrs.iter().any(|a| a.verified),
            };
            claims.insert(
                "email_verified".to_string(),
                serde_json::Value::Bool(verified),
            );
        }
    }

    if scopes.contains("profile") {
        if let Some(name) = traits.and_then(|t| t.get("name")) {
            // Identity schema stores `name` as a string or `{first, last}`;
            // flatten both into a `name` claim.
            if let Some(s) = name.as_str() {
                if !s.is_empty() {
                    claims.insert("name".to_string(), serde_json::Value::String(s.to_string()));
                }
            } else if let Some(obj) = name.as_object() {
                let first = obj.get("first").and_then(|v| v.as_str()).unwrap_or("");
                let last = obj.get("last").and_then(|v| v.as_str()).unwrap_or("");
                let joined = format!("{first} {last}").trim().to_string();
                if !joined.is_empty() {
                    claims.insert("name".to_string(), serde_json::Value::String(joined));
                }
                if !first.is_empty() {
                    claims.insert(
                        "given_name".to_string(),
                        serde_json::Value::String(first.to_string()),
                    );
                }
                if !last.is_empty() {
                    claims.insert(
                        "family_name".to_string(),
                        serde_json::Value::String(last.to_string()),
                    );
                }
            }
        }
        if let Some(p) = profile {
            // An https URL on a public host only: RPs fetch it.
            if let Some(url) = p
                .avatar_url
                .as_deref()
                .and_then(|u| crate::web::safe_external_uri(u, false))
            {
                claims.insert("picture".to_string(), serde_json::Value::String(url));
            }
            if let Some(w) = p.website.as_deref().filter(|s| !s.is_empty()) {
                claims.insert(
                    "website".to_string(),
                    serde_json::Value::String(w.to_string()),
                );
            }
            // Omitted rather than defaulted when unset: OIDC Core 5.3.2 wants
            // an absent claim over an empty one, and synthesising the email
            // here would leak it past the `email` scope and hand RPs an
            // email-shaped value they'd key accounts on.
            if let Some(u) = p.username.as_deref().filter(|s| !s.is_empty()) {
                claims.insert(
                    "preferred_username".to_string(),
                    serde_json::Value::String(u.to_string()),
                );
            }
            // Drift signal for RPs that cached an earlier handle.
            if let Ok(t) = chrono::DateTime::parse_from_rfc3339(&p.updated_at) {
                claims.insert(
                    "updated_at".to_string(),
                    serde_json::Value::Number(t.timestamp().into()),
                );
            }
        }
        // locale claim (D2): preferred_language trait if supported, else the
        // negotiated consent locale. Emitted deliberately here; not forwarded
        // by the Kratos->Hydra mapper.
        let locale_val = traits
            .and_then(|t| t.get("preferred_language"))
            .and_then(|v| v.as_str())
            .and_then(crate::locale::from_query_or_cookie)
            .map(|l| l.to_string())
            .unwrap_or_else(|| consent_locale.to_string());
        claims.insert("locale".to_string(), serde_json::Value::String(locale_val));
    }

    if scopes.contains("extended_profile")
        && let Some(p) = profile
    {
        if let Some(bio) = p.bio.as_deref().filter(|s| !s.is_empty()) {
            claims.insert(
                "bio".to_string(),
                serde_json::Value::String(bio.to_string()),
            );
        }
        if let Some(pronouns) = p.pronouns.as_deref().filter(|s| !s.is_empty()) {
            claims.insert(
                "pronouns".to_string(),
                serde_json::Value::String(pronouns.to_string()),
            );
        }
        if !p.links.is_empty() {
            let arr: Vec<serde_json::Value> = p
                .links
                .iter()
                .map(|l| serde_json::json!({"label": l.label, "url": l.url}))
                .collect();
            claims.insert("links".to_string(), serde_json::Value::Array(arr));
        }
    }

    released_claims(claims, scopes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn grant_path_derives_remember() {
        use super::GrantPath;
        assert!(GrantPath::Auto.remember());
        for remember in [true, false] {
            let path = GrantPath::Interactive { remember };
            assert_eq!(path.remember(), remember);
        }
    }

    #[test]
    fn consent_hides_the_clients_own_id_from_the_audience_list() {
        let granted = vec![
            "client-1".to_string(),
            "https://api.example.com".to_string(),
        ];
        assert_eq!(
            super::third_party_audience(granted, "client-1"),
            vec!["https://api.example.com".to_string()]
        );
    }

    use super::{
        ClientAudience, build_access_token_claims, build_id_token_claims, claim_keys_for_audience,
        extract_resource_url, intersect_requested_scope, project_group_slugs,
        resolve_claim_active_org, resolve_granted_audience, resource_params, subject_is_signed_in,
        with_prompt_consent, with_prompt_login,
    };
    use crate::backend::identity::Identity;

    fn en() -> crate::locale::LanguageIdentifier {
        crate::locale::default_locale()
    }

    fn de() -> crate::locale::LanguageIdentifier {
        "de".parse().unwrap()
    }

    fn prompt_values(url: &str) -> Vec<String> {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .filter(|(k, _)| k == "prompt")
            .flat_map(|(_, v)| v.split(' ').map(str::to_string).collect::<Vec<_>>())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn query_value(url: &str, key: &str) -> Option<String> {
        url::Url::parse(url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// The consent page for `openid email` plus `extra` rows.
    fn consent_html(extra: &crate::oauth::claims_request::ClaimNames) -> String {
        consent_html_for(extra, "", false, origin("https://app.example.com"))
    }

    fn origin(o: &str) -> Option<super::RedirectTarget> {
        Some(super::RedirectTarget::Origin(o.to_string()))
    }

    /// [`consent_html`] for a verified client, CIMD-rendered when `cimd_host` is set.
    fn consent_html_for(
        extra: &crate::oauth::claims_request::ClaimNames,
        cimd_host: &str,
        is_device: bool,
        return_to: Option<super::RedirectTarget>,
    ) -> String {
        askama::Template::render(&consent_page(extra, cimd_host, is_device, return_to)).unwrap()
    }

    fn consent_page(
        extra: &crate::oauth::claims_request::ClaimNames,
        cimd_host: &str,
        is_device: bool,
        return_to: Option<super::RedirectTarget>,
    ) -> super::ConsentTemplate {
        let chrome = crate::page_chrome::PageChrome::from_brand_with_admin(
            crate::config::AppConfig::test_fixture().brand,
            "a@example.com".to_string(),
            "csrf".to_string(),
            false,
            en(),
        );
        let mut scopes: Vec<super::ConsentScopeView> = ["openid", "email"]
            .iter()
            .map(|s| super::ConsentScopeView {
                name: (*s).to_string(),
                description: format!("desc {s}"),
                required: *s == "openid",
                claims_only: false,
                claims: Vec::new(),
            })
            .collect();
        scopes.extend(super::claim_rows(extra).into_iter().map(|(s, claims)| {
            super::ConsentScopeView {
                name: s.to_string(),
                description: format!("desc {s}"),
                required: false,
                claims_only: true,
                claims,
            }
        }));
        super::ConsentTemplate {
            chrome,
            consent_intro: "intro".to_string(),
            client_name: "App".to_string(),
            challenge: "ch".to_string(),
            scopes,
            verified: true,
            org_vouched: false,
            granted_audience: Vec::new(),
            client_id: "c".to_string(),
            has_logo: false,
            known_accounts: Vec::new(),
            cimd_host: cimd_host.to_string(),
            can_remember: true,
            cimd_client_name: String::new(),
            is_device,
            can_switch_account: !is_device,
            return_to,
        }
    }

    #[test]
    fn a_reviewed_cimd_client_wears_the_badge_without_the_warning() {
        let page = consent_html_for(&Default::default(), "app.example.com", false, None);
        assert!(page.contains("Reviewed by your administrator"), "{page}");
        assert!(
            !page.contains("This application has not been reviewed by an administrator."),
            "{page}"
        );
    }

    #[test]
    fn the_consent_page_shows_claims_rows_and_is_unchanged_without_them() {
        let plain = consent_html(&Default::default());
        let list: String = [
            r#"      <ul class="flex flex-col gap-stack-sm">"#,
            "        ",
            r#"          <li class="flex items-start gap-stack-sm">"#,
            "            ",
            "            ",
            r#"              <input type="hidden" name="grant_scope" value="openid">"#,
            r#"              <input type="checkbox""#,
            r#"                     id="scope-openid""#,
            "                     checked",
            "                     disabled",
            r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary disabled:opacity-60">"#,
            r#"              <label for="scope-openid""#,
            r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">"#,
            "                desc openid",
            r#"                <span class="block font-label-sm text-label-sm text-on-surface-variant""#,
            r#"                      title="Required for sign-in">Required for sign-in</span>"#,
            "              </label>",
            "            ",
            "          </li>",
            "        ",
            r#"          <li class="flex items-start gap-stack-sm">"#,
            "            ",
            "            ",
            r#"              <input type="checkbox""#,
            r#"                     id="scope-email""#,
            r#"                     name="grant_scope""#,
            r#"                     value="email""#,
            "                     checked",
            r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary">"#,
            r#"              <label for="scope-email""#,
            r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">desc email</label>"#,
            "            ",
            "          </li>",
            "        ",
            "      </ul>",
        ]
        .join("\n");
        assert!(plain.contains(&list), "{plain}");
        assert!(!plain.contains("grant_claim_scope"));
        let return_to = [
            r#"    <p class="font-body-sm text-body-sm text-on-surface-variant">You&#39;ll be sent back to https://app.example.com.</p>"#,
            "  ",
            "",
            r#"  <div class="flex flex-col gap-stack-sm">"#,
        ]
        .join("\n");
        assert!(plain.contains(&return_to), "{plain}");

        let extra = crate::oauth::claims_request::ClaimNames {
            id_token: vec!["name".to_string()],
            userinfo: vec!["given_name".to_string(), "name".to_string()],
        };
        let with = consent_html(&extra);
        let row = [
            r#"              <input type="checkbox""#,
            r#"                     id="claim-scope-profile""#,
            r#"                     name="grant_claim_scope""#,
            r#"                     value="profile""#,
            "                     checked",
            r#"                     class="mt-0.5 rounded border-outline-variant text-primary focus:ring-primary">"#,
            r#"              <label for="claim-scope-profile""#,
            r#"                     class="flex-1 font-body-sm text-body-sm text-on-surface">"#,
            "                desc profile",
            r#"                <span class="block font-label-sm text-label-sm text-on-surface-variant">name, given_name</span>"#,
            "              </label>",
        ]
        .join("\n");
        assert!(with.contains(&row), "{with}");
        assert_eq!(with.matches("<li ").count(), 3);
        assert!(!with.contains(
            r#"name="grant_scope"
                     value="profile""#
        ));
    }

    #[test]
    fn claim_rows_group_both_targets_by_covering_scope_once() {
        let extra = crate::oauth::claims_request::ClaimNames {
            id_token: vec!["email".to_string(), "name".to_string()],
            userinfo: vec!["groups".to_string(), "name".to_string()],
        };
        assert_eq!(
            super::claim_rows(&extra),
            vec![
                ("email", vec!["email".to_string()]),
                ("profile", vec!["name".to_string()]),
                ("groups", vec!["groups".to_string()]),
            ]
        );
        assert!(super::claim_rows(&Default::default()).is_empty());
    }

    /// A request naming `id_token` and `userinfo` claims with null specs.
    fn claims_request(
        id_token: &[&str],
        userinfo: &[&str],
    ) -> crate::oauth::claims_request::ClaimsRequest {
        let target = |names: &[&str]| {
            names
                .iter()
                .map(|n| ((*n).to_string(), Default::default()))
                .collect()
        };
        crate::oauth::claims_request::ClaimsRequest {
            id_token: target(id_token),
            userinfo: target(userinfo),
        }
    }

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn forged_grant_claim_scope_cannot_widen_the_request() {
        let request = claims_request(&["sub"], &["email", "name"]);
        let ticked = |scope: &[&str], ticked: &[&str]| {
            super::ticked_claim_names(&request, &strings(scope), &strings(ticked))
        };
        let all = ticked(
            &["openid"],
            &["openid", "email", "profile", "groups", "orgs", "admin"],
        );
        assert!(all.id_token.is_empty());
        assert_eq!(all.userinfo, strings(&["email", "name"]));
        assert_eq!(
            ticked(&["openid"], &["email"]).userinfo,
            strings(&["email"])
        );
        assert!(
            ticked(&["openid"], &["groups", "admin", "sub"])
                .userinfo
                .is_empty()
        );
        // A requested scope releases its own claims; its name is not an extra one to tick.
        assert_eq!(
            ticked(&["openid", "profile"], &["email", "profile"]).userinfo,
            strings(&["email"])
        );
        let none = super::ticked_claim_names(
            &Default::default(),
            &strings(&["openid"]),
            &strings(&["email", "profile"]),
        );
        assert_eq!(none, Default::default());
    }

    #[test]
    fn auto_grant_records_every_extra_name_and_userinfo_values() {
        let mut request = claims_request(&["email", "acr"], &["name", "orgs", "website"]);
        request.userinfo.get_mut("name").unwrap().value = Some(serde_json::json!("Someone Else"));
        let requested = strings(&["openid"]);
        let names = request.extra_names(&requested);
        let all = serde_json::json!({
            "email": "x@example.com",
            "email_verified": true,
            "name": "Jo Doe",
            "given_name": "Jo",
            "orgs": [],
        });
        let (id_token, granted) = super::released_for_grant(&request, all, &requested, names);
        assert_eq!(granted.names.id_token, strings(&["email"]));
        assert_eq!(
            granted.names.userinfo,
            strings(&["name", "orgs", "website"])
        );
        assert_eq!(
            serde_json::Value::Object(granted.userinfo),
            serde_json::json!({"orgs": []})
        );
        assert_eq!(id_token, serde_json::json!({"email": "x@example.com"}));
    }

    #[test]
    fn a_claims_release_trips_no_debug_assert() {
        use crate::oauth::claims_request::{ClaimNames, effective_scope};
        let grant_scope = strings(&["openid"]);
        let names = ClaimNames {
            id_token: strings(&["email", "org"]),
            userinfo: strings(&["name", "bio", "groups", "orgs"]),
        };
        let request = claims_request(&["email", "org"], &["name", "bio", "groups", "orgs"]);
        let read = effective_scope(&grant_scope, &names);
        let read: Vec<&str> = read.iter().map(String::as_str).collect();
        let all = full_claims(&read);
        let (id_token, granted) = super::released_for_grant(&request, all, &grant_scope, names);
        let keys = |m: &serde_json::Map<String, serde_json::Value>| -> Vec<String> {
            let mut k: Vec<String> = m.keys().cloned().collect();
            k.sort();
            k
        };
        assert_eq!(
            keys(id_token.as_object().unwrap()),
            strings(&["email", "org"])
        );
        assert_eq!(
            keys(&granted.userinfo),
            strings(&["bio", "groups", "name", "orgs"])
        );
    }

    #[test]
    fn subject_matches_signed_in_identity() {
        assert!(subject_is_signed_in("id-1", "id-1"));
    }

    #[test]
    fn foreign_consent_subject_is_rejected() {
        // Victim signed in as id-2 clicking Allow on a challenge bound to id-1.
        assert!(!subject_is_signed_in("id-2", "id-1"));
    }

    #[test]
    fn anonymous_caller_never_grants() {
        assert!(!subject_is_signed_in("", "id-1"));
    }

    #[test]
    fn empty_consent_subject_never_grants() {
        assert!(!subject_is_signed_in("", ""));
        assert!(!subject_is_signed_in("id-1", ""));
    }

    fn signed_in(identity_id: &str) -> crate::extractors::OptionalSession {
        crate::extractors::OptionalSession::Ok {
            session: Box::default(),
            identity_id: identity_id.to_string(),
            email: format!("{identity_id}@example.com"),
        }
    }

    #[test]
    fn session_gate_passes_the_consent_subject() {
        assert!(super::reject_unless_session_subject("id-1", &signed_in("id-1")).is_none());
    }

    #[test]
    fn session_gate_sends_every_other_browser_to_the_error_page() {
        use crate::extractors::OptionalSession;
        for session in [
            signed_in("id-2"),
            OptionalSession::None,
            OptionalSession::InsufficientAal,
        ] {
            let resp = super::reject_unless_session_subject("id-1", &session)
                .expect("a foreign browser is refused");
            assert_eq!(resp.status(), axum::http::StatusCode::SEE_OTHER);
            assert_eq!(
                resp.headers().get(axum::http::header::LOCATION).unwrap(),
                "/error"
            );
        }
        assert!(super::reject_unless_session_subject("", &signed_in("")).is_some());
    }

    #[test]
    fn downscope_registry_keeps_registry_scopes_for_their_audience_only() {
        use crate::resource_registry::{RegistryScopes, ScopeRow};
        let mut oauth = crate::config::OAuthConfig::default();
        oauth
            .scope_descriptions
            .insert("cfg:read".to_string(), "Read".to_string());
        let global = super::global_scopes(&oauth);
        let a = "https://a.example.com/mcp".to_string();
        let b = "https://b.example.com/mcp".to_string();
        let reg = RegistryScopes {
            counted: vec![
                ScopeRow {
                    id: 1,
                    resource: a.clone(),
                    scopes: vec!["a:read".to_string(), "cfg:read".to_string()],
                },
                ScopeRow {
                    id: 2,
                    resource: b.clone(),
                    scopes: vec!["b:read".to_string()],
                },
            ],
            // `off:read` belongs to a disabled row: listed, never counted.
            all_listed: ["a:read", "b:read", "cfg:read", "off:read"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            budget_cut: false,
        };
        let grant = || {
            [
                "openid",
                "email",
                "cfg:read",
                "a:read",
                "off:read",
                "own:scope",
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        };
        let down = |aud: &[String]| super::downscope_registry(grant(), &global, &reg, aud);

        assert_eq!(
            down(&[format!("{a}/")]),
            vec!["openid", "email", "cfg:read", "a:read", "own:scope"]
        );
        assert_eq!(
            down(std::slice::from_ref(&b)),
            vec!["openid", "email", "cfg:read", "own:scope"]
        );
        assert_eq!(down(&[]), vec!["openid", "email", "cfg:read", "own:scope"]);
    }

    #[test]
    fn grant_scope_drops_unrequested_scopes() {
        let requested = vec!["openid".to_string(), "email".to_string()];
        let granted = vec![
            "openid".to_string(),
            "email".to_string(),
            "offline_access".to_string(),
        ];
        assert_eq!(
            intersect_requested_scope(granted, &requested),
            vec!["openid".to_string(), "email".to_string()]
        );
    }

    #[test]
    fn grant_scope_keeps_a_subset() {
        let requested = vec!["openid".to_string(), "email".to_string()];
        assert_eq!(
            intersect_requested_scope(vec!["openid".to_string()], &requested),
            vec!["openid".to_string()]
        );
    }

    #[test]
    fn grant_scope_empty_stays_empty() {
        let requested = vec!["openid".to_string()];
        assert!(intersect_requested_scope(Vec::new(), &requested).is_empty());
        assert!(intersect_requested_scope(vec!["openid".to_string()], &[]).is_empty());
    }

    #[test]
    fn with_prompt_login_appends_when_absent() {
        let out = with_prompt_login("https://h/oauth2/auth?client_id=x", None).unwrap();
        assert_eq!(prompt_values(&out), vec!["login".to_string()]);
        assert_eq!(query_value(&out, "login_hint"), None);
    }

    #[test]
    fn with_prompt_login_preserves_other_prompts() {
        let out = with_prompt_login("https://h/oauth2/auth?prompt=consent", None).unwrap();
        let mut got = prompt_values(&out);
        got.sort();
        assert_eq!(got, vec!["consent".to_string(), "login".to_string()]);
    }

    #[test]
    fn with_prompt_login_dedups_existing_login() {
        let out = with_prompt_login("https://h/oauth2/auth?prompt=login", None).unwrap();
        assert_eq!(prompt_values(&out), vec!["login".to_string()]);
    }

    #[test]
    fn with_prompt_login_appends_login_hint() {
        let out = with_prompt_login("https://h/oauth2/auth?client_id=x", Some("uuid-123")).unwrap();
        assert_eq!(query_value(&out, "login_hint").as_deref(), Some("uuid-123"));
        assert_eq!(prompt_values(&out), vec!["login".to_string()]);
    }

    #[test]
    fn remember_and_auto_grant_follow_who_vouched() {
        use super::consent_policy;
        // (never_skip, cimd, verified, org_vouched, hydra_skip, skip_consent) -> (remember, auto)
        let p = |a, b, c, d, e, f| {
            let r = consent_policy(a, b, c, d, e, f);
            (r.can_remember, r.auto_grant)
        };
        assert_eq!(p(false, false, true, false, false, true), (true, true));
        assert_eq!(p(false, false, true, false, true, false), (true, true));
        assert_eq!(p(false, false, false, true, true, false), (true, true));
        assert_eq!(p(false, false, false, true, false, true), (true, false));
        assert_eq!(p(false, false, false, false, true, true), (false, false));
        assert_eq!(p(false, true, true, false, true, true), (false, false));
        assert_eq!(p(true, false, true, false, true, true), (false, false));
    }

    #[test]
    fn a_device_flow_never_skips_or_remembers_for_a_vouched_skip_client() {
        use super::{consent_policy, request_is_device};
        let hydra =
            "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=2f4d650a";
        let r = consent_policy(request_is_device(hydra), false, true, true, true, true);
        assert_eq!((r.can_remember, r.auto_grant), (false, false));
    }

    #[test]
    fn request_is_device_reads_the_path_only() {
        use super::request_is_device;
        assert!(request_is_device(
            "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=2f4d650a"
        ));
        assert!(request_is_device("https://id.example.com/oauth/device"));
        assert!(!request_is_device(
            "https://id.example.com/oauth2/auth?client_id=a&redirect_uri=https%3A%2F%2Fa.example%2Fcb"
        ));
        assert!(!request_is_device(
            "https://id.example.com/oauth2/authorize?client_id=a&response_type=code"
        ));
        assert!(!request_is_device(
            "https://id.example.com/oauth2/auth?redirect_uri=https%3A%2F%2Fa.example%2Foauth2%2Fdevice%2Fverify&state=/oauth/device"
        ));
        assert!(!request_is_device(
            "https://id.example.com/oauth/device/done"
        ));
        assert!(!request_is_device(""));
        assert!(!request_is_device("/oauth/device"));
    }

    #[test]
    fn only_a_readable_non_device_request_may_skip_consent() {
        use super::request_may_skip;
        assert!(request_may_skip(
            "https://id.example.com/oauth2/auth?client_id=a&state=/oauth/device"
        ));
        assert!(!request_may_skip("https://id.example.com/oauth/device"));
        assert!(!request_may_skip(
            "http://host.containers.internal:3000/hydra/oauth2/device/verify?client_id=a"
        ));
        assert!(!request_may_skip(""));
        assert!(!request_may_skip("/oauth2/auth?client_id=a"));
    }

    #[test]
    fn redirect_target_names_origin_device_or_scheme() {
        use super::{RedirectTarget, redirect_target};
        let scheme = |s: &str| Some(RedirectTarget::Scheme(s.to_string()));
        for (raw, want) in [
            (
                "https://u:p@App.Example:8443/cb?x=1",
                origin("https://app.example:8443"),
            ),
            ("https://app.example:443/cb", origin("https://app.example")),
            ("http://app.example:80/cb", origin("http://app.example")),
            (
                "https://bücher.example/cb",
                origin("https://xn--bcher-kva.example"),
            ),
            ("http://192.0.2.7:8080/cb", origin("http://192.0.2.7:8080")),
            (
                "http://localhost:3000/callback",
                Some(RedirectTarget::Loopback),
            ),
            ("https://localhost/cb", Some(RedirectTarget::Loopback)),
            ("http://127.0.0.1:5555/cb", Some(RedirectTarget::Loopback)),
            ("http://[::1]:1/cb", Some(RedirectTarget::Loopback)),
            ("com.example.app:/cb", scheme("com.example.app")),
            ("com.example.app://cb", scheme("com.example.app")),
            ("not a url", None),
            ("", None),
            ("https://", None),
        ] {
            assert_eq!(redirect_target(raw), want, "{raw}");
        }
    }

    #[test]
    fn consent_redirect_target_reads_only_an_unambiguous_request() {
        use super::consent_redirect_target;
        let one = vec!["https://one.example/cb".to_string()];
        let two = vec![
            "https://one.example/cb".to_string(),
            "https://two.example/cb".to_string(),
        ];
        let base = "https://h.example/oauth2/auth?client_id=c";
        let sent = format!("{base}&redirect_uri=https%3A%2F%2Ftwo.example%2Fcb");
        assert_eq!(
            consent_redirect_target(&sent, &two),
            origin("https://two.example")
        );
        assert_eq!(
            consent_redirect_target(base, &one),
            origin("https://one.example")
        );
        assert_eq!(consent_redirect_target(base, &two), None);
        assert_eq!(consent_redirect_target(base, &[]), None);
        for extra in [
            "&redirect_uri=https%3A%2F%2Fone.example%2Fcb",
            "&request=eyJ",
            "&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Ax",
        ] {
            assert_eq!(
                consent_redirect_target(&format!("{sent}{extra}"), &two),
                None
            );
        }
        let form_post = "https://h.example/oauth2/auth";
        assert_eq!(consent_redirect_target(form_post, &one), None);
        assert_eq!(consent_redirect_target("", &one), None);
    }

    #[test]
    fn the_consent_page_names_where_the_user_is_sent_back_to() {
        use super::RedirectTarget;
        let line = |target| consent_html_for(&Default::default(), "", false, target);
        let page = line(origin("https://app.example:8443"));
        assert!(
            page.contains("be sent back to https://app.example:8443."),
            "{page}"
        );
        let page = line(Some(RedirectTarget::Loopback));
        assert!(
            page.contains("be sent back to an app on this device."),
            "{page}"
        );
        let page = line(Some(RedirectTarget::Scheme("com.example.app".to_string())));
        assert!(
            page.contains("be sent back to the app that opens com.example.app links."),
            "{page}"
        );
        let page = line(origin("https://a.example/<b>"));
        assert!(page.contains("https://a.example/&#60;b&#62;"), "{page}");
        let page = line(None);
        assert!(!page.contains("be sent back to"), "{page}");
    }

    #[test]
    fn a_device_flow_shows_the_device_notice() {
        let notice = "authorizing a device to sign in as you";
        let page = consent_html_for(&Default::default(), "", true, None);
        assert!(page.contains(notice), "{page}");
        let page = consent_html_for(&Default::default(), "", false, None);
        assert!(!page.contains(notice), "{page}");
    }

    #[test]
    fn only_a_non_device_consent_offers_the_account_switch() {
        let html = |is_device, is_pam_client, request_url| {
            let mut page = consent_page(&Default::default(), "", is_device, None);
            page.can_switch_account = super::may_switch_account(is_pam_client, request_url);
            page.known_accounts = vec![super::ConsentAccountView {
                id: "id-2".to_string(),
                label: "b@example.com".to_string(),
            }];
            askama::Template::render(&page).unwrap()
        };
        let offers_switch = |page: &str| {
            let switch = page.contains("Not you? Use a different account")
                && page.contains(r#"value="switch_account""#);
            let chooser = page.contains("/oauth/consent/switch") && page.contains("b@example.com");
            assert_eq!(switch, chooser, "{page}");
            switch
        };
        let auth = "https://id.example.com/oauth2/auth?client_id=c";
        let device = "https://id.example.com/oauth/device";
        assert!(offers_switch(&html(false, false, auth)));
        let page = html(true, false, device);
        assert!(!offers_switch(&page));
        assert!(page.contains("Signed in as"), "{page}");
        assert!(page.contains("authorizing a device to sign in as you"));
        let page = html(false, true, device);
        assert!(!offers_switch(&page));
        assert!(!page.contains("authorizing a device to sign in as you"));
    }

    #[test]
    fn a_device_flow_or_the_pam_client_may_not_switch_account() {
        use super::may_switch_account;
        assert!(may_switch_account(
            false,
            "https://id.example.com/oauth2/auth?client_id=c"
        ));
        assert!(!may_switch_account(
            false,
            "https://id.example.com/oauth/device?user_code=BCDF-GHJK"
        ));
        assert!(!may_switch_account(
            false,
            "https://hydra.example.com/oauth2/device/verify?device_challenge=x"
        ));
        assert!(!may_switch_account(
            true,
            "https://id.example.com/oauth2/auth?client_id=c"
        ));
    }

    #[test]
    fn a_client_that_cannot_remember_never_yields_remember() {
        use super::{GrantPath, consent_policy};
        assert!(GrantPath::Auto.remember());
        for bits in 0u8..64 {
            let b = |i: u8| bits & (1 << i) != 0;
            let r = consent_policy(b(0), b(1), b(2), b(3), b(4), b(5));
            assert!(r.can_remember || !r.auto_grant, "{bits:06b}");
        }
    }

    #[test]
    fn an_account_switch_drops_the_idp_hint_only() {
        let out = super::without_idp_hint(
            "https://h/oauth2/auth?client_id=x&idp_hint=google&state=a%26b",
        )
        .unwrap();
        assert_eq!(out, "https://h/oauth2/auth?client_id=x&state=a%26b");
    }

    #[test]
    fn with_prompt_login_never_produces_none_login() {
        let out = with_prompt_login("https://h/oauth2/auth?prompt=none", None).unwrap();
        assert_eq!(prompt_values(&out), vec!["login".to_string()]);
    }

    #[test]
    fn with_prompt_login_empty_returns_none() {
        assert_eq!(with_prompt_login("", None), None);
    }

    #[test]
    fn with_prompt_login_unparseable_returns_none() {
        assert_eq!(with_prompt_login("not a url", None), None);
    }

    #[test]
    fn with_prompt_consent_replaces_none_and_login_and_keeps_the_rest() {
        for (query, want) in [
            ("client_id=x", "consent"),
            ("client_id=x&prompt=none", "consent"),
            ("client_id=x&prompt=login", "consent"),
            (
                "client_id=x&prompt=login+select_account",
                "select_account consent",
            ),
        ] {
            let out = with_prompt_consent(&format!("https://h/oauth2/auth?{query}")).unwrap();
            assert_eq!(
                query_value(&out, "prompt").as_deref(),
                Some(want),
                "{query}"
            );
        }

        let out = with_prompt_consent(
            "https://h/oauth2/auth?client_id=x&state=a%26b&login_hint=u%40x.test\
             &resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example&max_age=60",
        )
        .unwrap();
        assert!(out.starts_with("https://h/oauth2/auth?"), "{out}");
        for (key, want) in [
            ("state", "a&b"),
            ("login_hint", "u@x.test"),
            ("max_age", "60"),
        ] {
            assert_eq!(query_value(&out, key).as_deref(), Some(want), "{out}");
        }
        assert_eq!(
            super::resource_params(&out),
            ["https://a.example", "https://b.example"]
        );

        let out = with_prompt_consent("https://h/oauth2/auth?client_id=x&max_age=0").unwrap();
        assert_eq!(query_value(&out, "max_age"), None, "{out}");
    }

    #[test]
    fn with_prompt_consent_refuses_a_url_it_cannot_restart() {
        for url in [
            "",
            "not a url",
            "https://h/oauth2/auth",
            "https://h/oauth2/auth?state=s",
            "https://h/oauth2/auth?client_id=x&request=a.b.c",
            "https://h/oauth2/auth?client_id=x&request_uri=https%3A%2F%2Fa.example%2Fr",
            "https://h/oauth2/auth?client_id=x&prompt=consent",
            "https://h/oauth2/auth?client_id=x&prompt=login+consent",
        ] {
            assert_eq!(with_prompt_consent(url), None, "{url}");
        }
    }

    #[test]
    fn extract_resource_url_picks_rfc8707_resource_param() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x&resource=https%3A%2F%2Fapi.example.com";
        let audience = vec![];
        assert_eq!(
            extract_resource_url(request_url, &audience),
            Some("https://api.example.com".to_string())
        );
    }

    #[test]
    fn extract_resource_url_falls_back_to_requested_audience() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
        let audience = vec!["https://api.example.com".to_string()];
        assert_eq!(
            extract_resource_url(request_url, &audience),
            Some("https://api.example.com".to_string())
        );
    }

    #[test]
    fn extract_resource_url_prefers_resource_when_both_present() {
        let request_url = "https://hydra.example.com/oauth2/auth?resource=https%3A%2F%2Fa.example";
        let audience = vec!["https://b.example".to_string()];
        assert_eq!(
            extract_resource_url(request_url, &audience),
            Some("https://a.example".to_string())
        );
    }

    #[test]
    fn extract_resource_url_neither_present_returns_none() {
        let request_url = "https://hydra.example.com/oauth2/auth?client_id=x";
        let audience: Vec<String> = vec![];
        assert_eq!(extract_resource_url(request_url, &audience), None);
    }

    #[test]
    fn extract_resource_url_empty_request_url_uses_audience() {
        let audience = vec!["https://api.example.com".to_string()];
        assert_eq!(
            extract_resource_url("", &audience),
            Some("https://api.example.com".to_string())
        );
    }

    #[test]
    fn extract_resource_url_skips_empty_audience_entries() {
        let audience = vec!["".to_string(), "  ".to_string(), "https://api".to_string()];
        assert_eq!(
            extract_resource_url("", &audience),
            Some("https://api".to_string())
        );
    }

    #[test]
    fn extract_resource_url_handles_unparseable_url() {
        // Non-URL request_url with no `resource=` falls through to audience.
        let audience = vec!["https://api".to_string()];
        assert_eq!(
            extract_resource_url("garbage", &audience),
            Some("https://api".to_string())
        );
    }

    #[test]
    fn extract_resource_url_trims_resource_value() {
        let request_url =
            "https://hydra.example.com/oauth2/auth?resource=%20%20https%3A%2F%2Fapi%20";
        assert_eq!(
            extract_resource_url(request_url, &[]),
            Some("https://api".to_string())
        );
    }

    const MCP: &str = "https://stackpit.gofranz.com/mcp";

    fn auth_url(query: &str) -> String {
        format!("https://hydra.example.com/oauth2/auth?client_id=x&{query}")
    }

    fn resource_query(resource: &str) -> String {
        let encoded: String = url::form_urlencoded::byte_serialize(resource.as_bytes()).collect();
        format!("resource={encoded}")
    }

    #[test]
    fn resource_params_returns_every_value_in_order() {
        let url = auth_url(&format!(
            "{}&{}",
            resource_query("https://a.example/x"),
            resource_query("https://b.example/y")
        ));
        assert_eq!(
            resource_params(&url),
            vec![
                "https://a.example/x".to_string(),
                "https://b.example/y".to_string()
            ]
        );
    }

    #[test]
    fn resource_params_drops_blanks_and_unparseable_urls() {
        assert!(resource_params(&auth_url("resource=&resource=%20%20")).is_empty());
        assert!(resource_params("").is_empty());
        assert!(resource_params("garbage").is_empty());
    }

    /// A client with nothing on its registered `audience` — the allow-list is
    /// the only policy in play.
    fn granted(requested_audience: &[&str], query: &str, allowed: &[&str]) -> Vec<String> {
        granted_for(requested_audience, query, allowed, &[])
    }

    fn granted_for(
        requested_audience: &[&str],
        query: &str,
        allowed: &[&str],
        registered: &[&str],
    ) -> Vec<String> {
        let owned = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<String>>();
        resolve_granted_audience(
            "client-1",
            &owned(requested_audience),
            &auth_url(query),
            &owned(allowed),
            &owned(registered),
        )
    }

    #[test]
    fn allowed_resource_is_granted_as_audience() {
        assert_eq!(granted(&[], &resource_query(MCP), &[MCP]), vec![MCP]);
    }

    #[test]
    fn unlisted_resource_is_ignored() {
        assert!(
            granted(&[], &resource_query("https://evil.example/mcp"), &[MCP]).is_empty(),
            "attacker-chosen audience must not be minted"
        );
    }

    #[test]
    fn resource_is_ignored_when_no_allow_list_is_configured() {
        assert!(granted(&[], &resource_query(MCP), &[]).is_empty());
    }

    #[test]
    fn multiple_resources_grant_only_the_allowed_ones() {
        let query = format!(
            "{}&{}&{}",
            resource_query(MCP),
            resource_query("https://evil.example/mcp"),
            resource_query("https://other.example/api")
        );
        assert_eq!(
            granted(&[], &query, &[MCP, "https://other.example/api"]),
            vec![MCP.to_string(), "https://other.example/api".to_string()]
        );
    }

    #[test]
    fn trailing_slash_matches_either_side_and_grants_the_bare_form() {
        // Client sends the slash, operator configured it without.
        assert_eq!(
            granted(
                &[],
                &resource_query("https://stackpit.gofranz.com/mcp/"),
                &[MCP]
            ),
            vec![MCP]
        );
        // ...and the other way round.
        assert_eq!(
            granted(
                &[],
                &resource_query(MCP),
                &["https://stackpit.gofranz.com/mcp/"]
            ),
            vec![MCP]
        );
    }

    #[test]
    fn unlisted_audience_parameter_is_dropped() {
        // Hydra's non-standard `audience=` arrives as
        // `requested_access_token_audience`; with anonymous DCR the caller also
        // writes the client record fosite validates it against, so it is not a
        // permission.
        assert!(
            granted(
                &["https://not-on-the-allowlist.example.com/mcp"],
                "scope=openid",
                &[MCP]
            )
            .is_empty()
        );
    }

    #[test]
    fn audience_parameter_is_dropped_when_no_allow_list_is_configured() {
        assert!(granted(&["https://stackpit.gofranz.com"], "scope=openid", &[]).is_empty());
    }

    #[test]
    fn allowed_audience_parameter_is_granted() {
        assert_eq!(granted(&[MCP], "scope=openid", &[MCP]), vec![MCP]);
    }

    #[test]
    fn a_self_written_record_dedups_the_write_but_is_never_policy() {
        // The two uses of one record, which the audience-duplication bug
        // conflated: dedup material for the write-back, and never a grant.
        let self_written = "http://127.0.0.1:3333/mcp";
        let audience = ClientAudience::split(vec![self_written.to_string()], false);
        assert!(audience.policy.is_empty());
        assert_eq!(audience.on_record, vec![self_written.to_string()]);
        assert!(
            resolve_granted_audience(
                "client-1",
                &[self_written.to_string()],
                &auth_url("scope=openid"),
                &[MCP.to_string()],
                &audience.policy,
            )
            .is_empty(),
            "an unregistered resource must stay denied even when it sits on the client record"
        );
    }

    #[test]
    fn an_operator_written_record_is_policy_and_write_state_alike() {
        let audience = ClientAudience::split(vec!["stackpit-web".to_string()], true);
        assert_eq!(audience.policy, audience.on_record);
    }

    #[test]
    fn a_dcr_clients_own_record_is_never_policy() {
        // `read_client_audience` hands the resolver an empty `policy` for every
        // client Forseti didn't see an operator create, so a record the client
        // wrote itself (RFC 7592 PUT with its registration access token, or a
        // registration straight at Hydra) buys it nothing.
        let self_written = "http://127.0.0.1:3333/mcp";
        assert!(
            granted_for(&[self_written], "scope=openid", &[MCP], &[]).is_empty(),
            "a self-written audience must not be minted"
        );
        assert!(
            granted_for(&[], &resource_query(self_written), &[MCP], &[]).is_empty(),
            "...by either carrier"
        );
    }

    #[test]
    fn non_uri_allow_list_entry_is_matched_verbatim() {
        // The remedy for a client created outside Forseti: an audience
        // identifier that isn't a URI can still be listed by the operator.
        assert_eq!(
            granted_for(&["stackpit-web"], "scope=openid", &["stackpit-web"], &[]),
            vec!["stackpit-web"]
        );
    }

    #[test]
    fn bare_hostname_audience_registered_on_the_client_is_granted() {
        // Stackpit's web SSO sends `audience=stackpit.gofranz.com` — an
        // identifier, not a URI, so it never survives canonicalisation. An
        // operator-created client carries it on its record, which is the grant.
        assert_eq!(
            granted_for(
                &["stackpit.gofranz.com"],
                "scope=openid",
                &[],
                &["stackpit.gofranz.com"]
            ),
            vec!["stackpit.gofranz.com"]
        );
        assert_eq!(
            granted_for(&["stackpit-web"], "scope=openid", &[], &["stackpit-web"]),
            vec!["stackpit-web"]
        );
    }

    #[test]
    fn bare_hostname_audience_is_dropped_when_not_registered() {
        assert!(
            granted_for(
                &["stackpit.gofranz.com"],
                "scope=openid",
                &[MCP],
                &["something-else"]
            )
            .is_empty()
        );
    }

    #[test]
    fn registered_audience_is_compared_verbatim() {
        // No canonicalisation on this arm, so a near-miss is still a miss.
        assert!(
            granted_for(&["stackpit-web "], "scope=openid", &[], &["stackpit-webb"]).is_empty()
        );
        // ...and the trimmed form of the same request matches.
        assert_eq!(
            granted_for(&["stackpit-web "], "scope=openid", &[], &["stackpit-web"]),
            vec!["stackpit-web"]
        );
    }

    #[test]
    fn registered_audience_grants_a_uri_the_allow_list_omits() {
        // An operator-written record is policy in its own right; fosite already
        // refuses any `audience=` outside it.
        assert_eq!(
            granted_for(
                &["https://internal.example/api"],
                "scope=openid",
                &[MCP],
                &["https://internal.example/api"]
            ),
            vec!["https://internal.example/api"]
        );
    }

    #[test]
    fn registered_resource_is_granted_via_the_rfc_8707_carrier() {
        assert_eq!(
            granted_for(&[], &resource_query(MCP), &[], &[MCP]),
            vec![MCP]
        );
    }

    #[test]
    fn allow_list_still_grants_what_the_record_does_not_carry_yet() {
        // The DCR path: first consent grants from the allow-list, and the
        // record is patched afterwards so the refresh grant keeps working.
        assert_eq!(
            granted_for(&[], &resource_query(MCP), &[MCP], &[]),
            vec![MCP]
        );
    }

    #[test]
    fn both_carriers_are_unioned_and_filtered() {
        let query = format!(
            "{}&{}",
            resource_query(MCP),
            resource_query("https://evil.example/mcp")
        );
        assert_eq!(
            granted(
                &["https://other.example/api", "https://evil.example/api"],
                &query,
                &[MCP, "https://other.example/api"]
            ),
            vec!["https://other.example/api".to_string(), MCP.to_string()]
        );
    }

    #[test]
    fn repeated_resource_is_granted_once() {
        let query = format!(
            "{}&{}",
            resource_query(MCP),
            resource_query("https://stackpit.gofranz.com/mcp/")
        );
        assert_eq!(granted(&[MCP], &query, &[MCP]), vec![MCP]);
    }

    #[test]
    fn unparseable_requested_audience_is_dropped() {
        assert!(granted(&["not a uri", ""], "scope=openid", &[MCP]).is_empty());
    }

    #[test]
    fn project_group_slugs_keeps_the_first_ones_and_sorts_them() {
        let slugs = strings(&["sre", "platform"]);
        let (out, truncated) = project_group_slugs(slugs, 10);
        assert_eq!(out, ["platform", "sre"]);
        assert!(!truncated);

        let slugs = strings(&["default/ops", "default/admins", "acme/admins"]);
        let (capped, truncated) = project_group_slugs(slugs, 2);
        assert_eq!(capped, ["default/admins", "default/ops"]);
        assert!(truncated);
    }

    #[test]
    fn groups_claim_absent_without_scope() {
        let v = build_id_token_claims(
            None,
            &["openid".to_string()],
            &[],
            None,
            None,
            &["platform".to_string()],
            false,
            false,
            &en(),
        );
        assert!(v.get("groups").is_none());
    }

    #[test]
    fn groups_claim_empty_array_when_granted_no_teams() {
        let v = build_id_token_claims(
            None,
            &["openid".to_string(), "groups".to_string()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &en(),
        );
        assert_eq!(v.get("groups").unwrap(), &serde_json::json!([]));
        assert!(v.get("groups_truncated").is_none());
    }

    #[test]
    fn groups_claim_emits_slugs_and_truncation_flag() {
        let slugs = vec!["platform".to_string(), "sre".to_string()];
        let v = build_id_token_claims(
            None,
            &["groups".to_string()],
            &[],
            None,
            None,
            &slugs,
            true,
            false,
            &en(),
        );
        assert_eq!(
            v.get("groups").unwrap(),
            &serde_json::json!(["platform", "sre"])
        );
        assert_eq!(
            v.get("groups_truncated").unwrap(),
            &serde_json::Value::Bool(true)
        );
    }

    fn sample_memberships(n: usize) -> Vec<crate::orgs::Membership> {
        (0..n)
            .map(|i| crate::orgs::Membership {
                org_id: format!("org-{i}"),
                slug: format!("org-{i}"),
                name: format!("Org {i}"),
                role: "member".to_string(),
                theme_preset: None,
                brand_primary: None,
                brand_on_primary: None,
                brand_secondary: None,
                has_logo: 0,
            })
            .collect()
    }

    fn mem(org_id: &str) -> crate::orgs::Membership {
        crate::orgs::Membership {
            org_id: org_id.to_string(),
            slug: org_id.to_string(),
            name: org_id.to_string(),
            role: "member".to_string(),
            theme_preset: None,
            brand_primary: None,
            brand_on_primary: None,
            brand_secondary: None,
            has_logo: 0,
        }
    }

    #[test]
    fn pinned_org_selects_matching_membership() {
        let ms = vec![mem("a"), mem("b")];
        let got = resolve_claim_active_org(Some("b"), &ms, Some(&ms[0]));
        assert_eq!(got.map(|m| m.org_id), Some("b".to_string()));
    }

    #[test]
    fn pinned_org_not_a_member_suppresses_claim() {
        let ms = vec![mem("a"), mem("b")];
        // requested "z": not a member -> None, even though a cookie_choice exists.
        assert!(resolve_claim_active_org(Some("z"), &ms, Some(&ms[0])).is_none());
    }

    #[test]
    fn no_pin_uses_cookie_choice() {
        let ms = vec![mem("a"), mem("b")];
        let got = resolve_claim_active_org(None, &ms, Some(&ms[1]));
        assert_eq!(got.map(|m| m.org_id), Some("b".to_string()));
    }

    #[test]
    fn empty_pin_uses_cookie_choice() {
        let ms = vec![mem("a")];
        let got = resolve_claim_active_org(Some(""), &ms, Some(&ms[0]));
        assert_eq!(got.map(|m| m.org_id), Some("a".to_string()));
    }

    #[test]
    fn resolve_claim_active_org_pins_by_canonical_id() {
        let m = mem("o1");
        assert_eq!(
            super::resolve_claim_active_org(Some("o1"), std::slice::from_ref(&m), None)
                .map(|x| x.org_id),
            Some("o1".to_string())
        );
        // An unresolved slug would not match an id -> suppressed:
        assert!(
            super::resolve_claim_active_org(Some("acme"), std::slice::from_ref(&m), None).is_none()
        );
    }

    #[test]
    fn member_less_identity_suppresses_org_claim() {
        // A brand-new identity can hit consent before the floor middleware adds
        // Default: zero memberships must suppress `org`, not default or panic.
        let active = resolve_claim_active_org(None, &[], None);
        assert!(active.is_none());
        let v = build_id_token_claims(
            None,
            &["openid".to_string(), "org".to_string(), "orgs".to_string()],
            &[],
            active.as_ref(),
            None,
            &[],
            false,
            false,
            &en(),
        );
        assert!(v.get("org").is_none());
        assert_eq!(v.get("orgs").unwrap(), &serde_json::json!([]));
    }

    #[test]
    fn orgs_truncated_absent_when_under_cap() {
        let memberships = sample_memberships(3);
        let v = build_id_token_claims(
            None,
            &["orgs".into()],
            &memberships,
            None,
            None,
            &[],
            false,
            false,
            &en(),
        );
        assert!(v.get("orgs_truncated").is_none());
        assert_eq!(v["orgs"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn orgs_truncated_true_when_over_cap() {
        let v = build_id_token_claims(
            None,
            &["orgs".into()],
            &[],
            None,
            None,
            &[],
            false,
            true,
            &en(),
        );
        assert_eq!(
            v.get("orgs_truncated").unwrap(),
            &serde_json::Value::Bool(true)
        );
    }

    fn bare_identity() -> Identity {
        Identity {
            id: "id".to_string(),
            traits: Some(serde_json::json!({"email": "x@example.com"})),
            ..Default::default()
        }
    }

    #[test]
    fn preferred_username_omitted_when_unset() {
        // Absent, not defaulted to the email: a synthesised email-shaped
        // handle is what RPs key accounts on (OIDC Core 5.7).
        let profile = crate::profiles::Profile {
            updated_at: "2026-07-31T10:00:00+00:00".to_string(),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&bare_identity()),
            &["openid".to_string(), "profile".to_string()],
            &[],
            None,
            Some(&profile),
            &[],
            false,
            false,
            &en(),
        );
        assert!(v.get("preferred_username").is_none());
        assert_eq!(v.get("updated_at").unwrap(), &serde_json::json!(1785492000));
    }

    #[test]
    fn picture_requires_https() {
        let claims_for = |avatar: &str| {
            let profile = crate::profiles::Profile {
                avatar_url: Some(avatar.to_string()),
                ..Default::default()
            };
            build_id_token_claims(
                Some(&bare_identity()),
                &["openid".to_string(), "profile".to_string()],
                &[],
                None,
                Some(&profile),
                &[],
                false,
                false,
                &en(),
            )
        };
        assert_eq!(
            claims_for("https://cdn.example.com/me.png")["picture"],
            serde_json::json!("https://cdn.example.com/me.png")
        );
        for unsafe_url in [
            "http://cdn.example.com/me.png",
            "https://127.0.0.1/me.png",
            "https://intranet.local/me.png",
            "javascript:alert(1)",
        ] {
            assert!(
                claims_for(unsafe_url).get("picture").is_none(),
                "{unsafe_url}"
            );
        }
    }

    #[test]
    fn preferred_username_emitted_under_profile_scope() {
        let profile = crate::profiles::Profile {
            username: Some("j.doe".to_string()),
            updated_at: "2026-07-31T10:00:00+00:00".to_string(),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&bare_identity()),
            &["openid".to_string(), "profile".to_string()],
            &[],
            None,
            Some(&profile),
            &[],
            false,
            false,
            &en(),
        );
        assert_eq!(
            v.get("preferred_username").unwrap(),
            &serde_json::json!("j.doe")
        );
    }

    #[test]
    fn preferred_username_absent_without_profile_scope() {
        let profile = crate::profiles::Profile {
            username: Some("j.doe".to_string()),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&bare_identity()),
            &["openid".to_string(), "email".to_string()],
            &[],
            None,
            Some(&profile),
            &[],
            false,
            false,
            &en(),
        );
        assert!(v.get("preferred_username").is_none());
        assert!(v.get("updated_at").is_none());
    }

    #[test]
    fn access_token_claims_copy_only_listed_metadata_admin_keys() {
        let identity = Identity {
            id: "id".to_string(),
            metadata_admin: Some(serde_json::json!({
                "forgejo_aud": "u:1:abc",
                "note": "operator only",
                "cleared": null,
            })),
            metadata_public: Some(serde_json::json!({"forgejo_aud": "u:2:public"})),
            ..Default::default()
        };
        let keys = [
            "forgejo_aud".to_string(),
            "cleared".to_string(),
            "missing".to_string(),
        ];
        let claims = build_access_token_claims(Some(&identity), &keys);
        assert_eq!(
            serde_json::Value::Object(claims),
            serde_json::json!({"forgejo_aud": "u:1:abc"})
        );
        assert!(build_access_token_claims(Some(&identity), &[]).is_empty());
        assert!(build_access_token_claims(None, &keys).is_empty());

        let no_metadata = Identity {
            id: "id".to_string(),
            ..Default::default()
        };
        assert!(build_access_token_claims(Some(&no_metadata), &keys).is_empty());
        let not_an_object = Identity {
            metadata_admin: Some(serde_json::json!(["forgejo_aud"])),
            ..no_metadata.clone()
        };
        assert!(build_access_token_claims(Some(&not_an_object), &keys).is_empty());
    }

    #[test]
    fn claim_keys_follow_only_granted_registry_resources() {
        let rows = vec![
            (
                "https://mcp.git.example.com/mcp".to_string(),
                vec!["forgejo_aud".to_string()],
            ),
            (
                "https://other.example.com/mcp".to_string(),
                vec!["other".to_string(), "forgejo_aud".to_string()],
            ),
            ("bare-identifier".to_string(), vec!["bare".to_string()]),
        ];
        let granted = |g: &[&str]| g.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert!(claim_keys_for_audience(&rows, &[]).is_empty());
        assert_eq!(
            claim_keys_for_audience(&rows, &granted(&["https://mcp.git.example.com/mcp"])),
            vec!["forgejo_aud".to_string()]
        );
        // Canonical match across a trailing slash, as the audience resolver does.
        assert_eq!(
            claim_keys_for_audience(&rows, &granted(&["https://mcp.git.example.com/mcp/"])),
            vec!["forgejo_aud".to_string()]
        );
        assert_eq!(
            claim_keys_for_audience(
                &rows,
                &granted(&[
                    "https://mcp.git.example.com/mcp",
                    "https://other.example.com/mcp"
                ])
            ),
            vec!["forgejo_aud".to_string(), "other".to_string()]
        );
        assert_eq!(
            claim_keys_for_audience(&rows, &granted(&["bare-identifier"])),
            vec!["bare".to_string()]
        );
        assert!(
            claim_keys_for_audience(&rows, &granted(&["https://unlisted.example.com/mcp"]))
                .is_empty()
        );
        assert!(claim_keys_for_audience(&rows, &granted(&["client-id"])).is_empty());
    }

    #[test]
    fn locale_claim_absent_without_profile_scope() {
        // identity with preferred_language set, but profile not granted
        let mut traits = serde_json::Map::new();
        traits.insert("preferred_language".to_string(), serde_json::json!("de"));
        let identity = Identity {
            id: "id".to_string(),
            traits: Some(serde_json::Value::Object(traits)),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&identity),
            &["openid".to_string(), "email".to_string()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &en(),
        );
        assert!(v.get("locale").is_none());
    }

    #[test]
    fn locale_claim_from_preferred_language_trait() {
        // preferred_language="de" wins over consent_locale="en"
        let mut traits = serde_json::Map::new();
        traits.insert("email".to_string(), serde_json::json!("x@example.com"));
        traits.insert("preferred_language".to_string(), serde_json::json!("de"));
        let identity = Identity {
            id: "id".to_string(),
            traits: Some(serde_json::Value::Object(traits)),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&identity),
            &["openid".to_string(), "profile".to_string()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &en(),
        );
        assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
    }

    #[test]
    fn locale_claim_falls_back_to_consent_locale() {
        // no preferred_language trait; consent_locale="de" is used
        let mut traits = serde_json::Map::new();
        traits.insert("email".to_string(), serde_json::json!("x@example.com"));
        let identity = Identity {
            id: "id".to_string(),
            traits: Some(serde_json::Value::Object(traits)),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&identity),
            &["openid".to_string(), "profile".to_string()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &de(),
        );
        assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
    }

    #[test]
    fn locale_claim_unsupported_trait_falls_back_to_consent_locale() {
        // preferred_language="ja" is not supported; consent_locale="de" is used
        let mut traits = serde_json::Map::new();
        traits.insert("preferred_language".to_string(), serde_json::json!("ja"));
        let identity = Identity {
            id: "id".to_string(),
            traits: Some(serde_json::Value::Object(traits)),
            ..Default::default()
        };
        let v = build_id_token_claims(
            Some(&identity),
            &["profile".to_string()],
            &[],
            None,
            None,
            &[],
            false,
            false,
            &de(),
        );
        assert_eq!(v.get("locale").unwrap().as_str().unwrap(), "de");
    }

    /// Claim keys for `scope` from an identity, profile and org fixture that fills every claim.
    fn full_claim_keys(scope: &[&str]) -> std::collections::BTreeSet<String> {
        full_claims(scope)
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    /// The claims for `scope` from an identity, profile and org fixture that fills every claim.
    fn full_claims(scope: &[&str]) -> serde_json::Value {
        let identity = Identity {
            id: "id".to_string(),
            traits: Some(serde_json::json!({
                "email": "x@example.com",
                "name": {"first": "Jo", "last": "Doe"},
                "preferred_language": "de",
            })),
            verifiable_addresses: Some(vec![crate::backend::identity::VerifiableAddress {
                value: "x@example.com".to_string(),
                verified: true,
                ..Default::default()
            }]),
            ..Default::default()
        };
        let profile = crate::profiles::Profile {
            bio: Some("bio".to_string()),
            pronouns: Some("they/them".to_string()),
            website: Some("https://example.com".to_string()),
            avatar_url: Some("https://cdn.example.com/me.png".to_string()),
            links: vec![crate::profiles::ProfileLink {
                label: "Home".to_string(),
                url: "https://example.com".to_string(),
            }],
            updated_at: "2026-07-31T10:00:00+00:00".to_string(),
            username: Some("j.doe".to_string()),
            ..Default::default()
        };
        let memberships = sample_memberships(2);
        let scope: Vec<String> = scope.iter().map(|s| (*s).to_string()).collect();
        build_id_token_claims(
            Some(&identity),
            &scope,
            &memberships,
            memberships.first(),
            Some(&profile),
            &["platform".to_string()],
            true,
            true,
            &en(),
        )
    }

    #[test]
    fn every_emitted_claim_has_a_scope() {
        let all: Vec<&str> = super::SCOPE_CLAIMS.iter().map(|(s, _)| *s).collect();
        let mut sets: Vec<Vec<&str>> = all.iter().map(|s| vec!["openid", s]).collect();
        sets.push([&["openid"][..], &all].concat());
        for scope in sets {
            let released: std::collections::BTreeSet<String> = super::SCOPE_CLAIMS
                .iter()
                .filter(|(s, _)| scope.contains(s))
                .flat_map(|(_, keys)| keys.iter().map(|k| (*k).to_string()))
                .collect();
            assert_eq!(full_claim_keys(&scope), released, "{scope:?}");
        }
    }

    #[test]
    fn id_token_claim_keys_per_scope() {
        let keys = |k: &[&str]| -> std::collections::BTreeSet<String> {
            k.iter().map(|s| (*s).to_string()).collect()
        };
        assert!(full_claim_keys(&["openid"]).is_empty());
        assert_eq!(
            full_claim_keys(&["openid", "email"]),
            keys(&["email", "email_verified"])
        );
        assert_eq!(
            full_claim_keys(&["openid", "profile"]),
            keys(&[
                "name",
                "given_name",
                "family_name",
                "picture",
                "website",
                "preferred_username",
                "updated_at",
                "locale",
            ])
        );
        assert_eq!(
            full_claim_keys(&["openid", "extended_profile", "org", "groups"]),
            keys(&[
                "bio",
                "pronouns",
                "links",
                "org",
                "groups",
                "groups_truncated"
            ])
        );
        assert_eq!(
            full_claim_keys(&["orgs", "unknown"]),
            keys(&["orgs", "orgs_truncated"])
        );
    }

    #[test]
    fn claims_for_scope_keeps_only_released_keys() {
        let snapshot = serde_json::json!({
            "email": "x@example.com",
            "email_verified": true,
            "name": "Jo",
            "org": {"id": "o"},
            "custom": 1,
        });
        let serde_json::Value::Object(m) = snapshot else {
            unreachable!()
        };
        assert_eq!(
            serde_json::Value::Object(super::claims_for_scope(
                m.clone(),
                "openid email".split(' ')
            )),
            serde_json::json!({"email": "x@example.com", "email_verified": true})
        );
        assert!(super::claims_for_scope(m, ["openid"]).is_empty());
    }
}

#[cfg(test)]
mod org_claims_tests {
    use axum::http::{HeaderMap, header};

    use super::{OrgClaims, org_claims};
    use crate::oauth_client_metadata::{self, CLAIM_ALL_ORGS, source};
    use crate::orgs::nav::ORGS_CLAIM_CAP;
    use crate::orgs::test_harness::OrgHarness;
    use crate::orgs::{self, DEFAULT_ORG_ID, Role, teams};

    const WHO: &str = "mallory";
    /// Mallory's own org, with a team "Admins".
    const OWN: &str = "own-id";
    /// The operator's org, with a team "Staff" mallory is in.
    const ACME: &str = "acme-id";
    const CLIENT: &str = "c";

    async fn join(h: &OrgHarness, org: &str) {
        orgs::db::add_member_race_safe(h.db(), WHO, org, Role::Member)
            .await
            .unwrap();
    }

    async fn add_to_team(h: &OrgHarness, org: &str, name: &str) {
        let team = teams::create_team(h.db(), org, name, None).await.unwrap();
        teams::add_member(h.db(), org, &team.id, WHO).await.unwrap();
    }

    /// Mallory in their own org and in acme, not in Default, and `CLIENT` with this `source`.
    async fn harness(client_source: &str) -> OrgHarness {
        let h = OrgHarness::new().await;
        for (org, slug, team) in [(OWN, "own", "Admins"), (ACME, "acme", "Staff")] {
            orgs::create_org(h.db(), org, slug, slug, None)
                .await
                .unwrap();
            join(&h, org).await;
            add_to_team(&h, org, team).await;
        }
        let now = chrono::Utc::now();
        let by = "op@example.com";
        oauth_client_metadata::insert_form_created(
            h.db(),
            CLIENT,
            by,
            ACME,
            None,
            client_source,
            now,
        )
        .await
        .unwrap();
        h
    }

    async fn bind(h: &OrgHarness, claim_org: &str) {
        oauth_client_metadata::set_claim_org(h.db(), CLIENT, claim_org, false)
            .await
            .unwrap();
    }

    async fn claims(
        h: &OrgHarness,
        client: &str,
        active: Option<&str>,
        pin: Option<&str>,
    ) -> anyhow::Result<OrgClaims> {
        let mut headers = HeaderMap::new();
        if let Some(org) = active {
            let cookie = orgs::cookie::set_active_org_cookie(
                &h.state.cookie_secret,
                h.state.cfg.orgs.active_org_cookie_ttl_seconds,
                org,
                h.state.cfg.self_.is_https(),
            );
            headers.insert(header::COOKIE, cookie.parse().unwrap());
        }
        let scope = ["openid", "org", "orgs", "groups"].map(String::from);
        org_claims(&h.state, client, WHO, &scope, &headers, pin).await
    }

    fn org_of(c: &OrgClaims) -> Option<&str> {
        c.org.as_ref().map(|m| m.org_id.as_str())
    }

    fn orgs_of(c: &OrgClaims) -> Vec<&str> {
        c.memberships.iter().map(|m| m.org_id.as_str()).collect()
    }

    /// Active org and `organization_id`, by id and by slug.
    const CHOICES: [(Option<&str>, Option<&str>); 6] = [
        (None, None),
        (Some(OWN), None),
        (Some(ACME), None),
        (Some(OWN), Some(OWN)),
        (Some(OWN), Some("own")),
        (Some(ACME), Some("acme")),
    ];

    #[tokio::test]
    async fn an_unconfirmed_client_gets_no_groups_from_a_strangers_own_org() {
        let h = harness(source::ADMIN).await;
        for (active, pin) in CHOICES {
            let c = claims(&h, CLIENT, active, pin).await.unwrap();
            assert!(c.groups.is_empty(), "{active:?} {pin:?}: {:?}", c.groups);
            assert_eq!(org_of(&c), None, "{active:?} {pin:?}");
            assert_eq!(orgs_of(&c), [ACME, OWN], "{active:?} {pin:?}");
        }

        join(&h, DEFAULT_ORG_ID).await;
        add_to_team(&h, DEFAULT_ORG_ID, "Readers").await;
        for (active, pin) in CHOICES {
            let c = claims(&h, CLIENT, active, pin).await.unwrap();
            assert_eq!(c.groups, ["readers"], "{active:?} {pin:?}");
            assert_eq!(org_of(&c), Some(DEFAULT_ORG_ID), "{active:?} {pin:?}");
        }
    }

    #[tokio::test]
    async fn a_bound_client_follows_neither_the_active_org_nor_the_pin() {
        let h = harness(source::ADMIN).await;
        bind(&h, ACME).await;
        for (active, pin) in CHOICES {
            let c = claims(&h, CLIENT, active, pin).await.unwrap();
            assert_eq!(c.groups, ["staff"], "{active:?} {pin:?}");
            assert_eq!(org_of(&c), Some(ACME), "{active:?} {pin:?}");
            assert_eq!(orgs_of(&c), [ACME, OWN], "{active:?} {pin:?}");
        }
        // The team row outlives the membership.
        h.sql("DELETE FROM organization_members WHERE org_id = 'acme-id'")
            .await;
        let c = claims(&h, CLIENT, Some(ACME), None).await.unwrap();
        assert!(c.groups.is_empty(), "{:?}", c.groups);
        assert_eq!(org_of(&c), None);
    }

    #[tokio::test]
    async fn all_orgs_lists_the_same_groups_whatever_org_is_active() {
        let h = harness(source::ADMIN).await;
        bind(&h, CLAIM_ALL_ORGS).await;
        for (active, pin) in CHOICES {
            let c = claims(&h, CLIENT, active, pin).await.unwrap();
            assert_eq!(c.groups, ["acme/staff", "own/admins"], "{active:?} {pin:?}");
            assert_eq!(orgs_of(&c), [ACME, OWN], "{active:?} {pin:?}");
            let own = pin.or(active).is_some_and(|o| o.starts_with("own"));
            let want = if own { OWN } else { ACME };
            assert_eq!(org_of(&c), Some(want), "{active:?} {pin:?}");
        }
        h.sql("DELETE FROM organization_members WHERE org_id = 'acme-id'")
            .await;
        let c = claims(&h, CLIENT, None, None).await.unwrap();
        assert_eq!(c.groups, ["own/admins"]);
    }

    #[tokio::test]
    async fn another_orgs_teams_never_push_out_defaults() {
        let h = harness(source::ADMIN).await;
        bind(&h, CLAIM_ALL_ORGS).await;
        join(&h, DEFAULT_ORG_ID).await;
        add_to_team(&h, DEFAULT_ORG_ID, "Zebras").await;
        for i in 0..teams::GROUPS_CLAIM_CAP {
            add_to_team(&h, ACME, &format!("T {i}")).await;
        }
        let c = claims(&h, CLIENT, None, None).await.unwrap();
        assert!(c.groups_truncated);
        assert_eq!(c.groups.len(), teams::GROUPS_CLAIM_CAP);
        assert!(c.groups.contains(&"default/zebras".to_string()));
        assert!(!c.groups.contains(&"own/admins".to_string()));
    }

    #[tokio::test]
    async fn a_claim_org_past_the_membership_cap_resolves_and_orgs_stays_the_same() {
        let h = harness(source::ADMIN).await;
        for i in 0..ORGS_CLAIM_CAP + 5 {
            let id = format!("org-{i:02}");
            orgs::create_org(h.db(), &id, &id, &id, None).await.unwrap();
            join(&h, &id).await;
        }
        let last = "last-id";
        orgs::create_org(h.db(), last, "last", "Last", None)
            .await
            .unwrap();
        join(&h, last).await;
        add_to_team(&h, last, "Late").await;
        // What the claim listed for an operator client without a binding.
        let mut want = orgs::list_memberships_limited(h.db(), WHO, ORGS_CLAIM_CAP as i64 + 1)
            .await
            .unwrap();
        want.truncate(ORGS_CLAIM_CAP);
        let want: Vec<&str> = want.iter().map(|m| m.org_id.as_str()).collect();
        assert!(!want.contains(&last));
        for claim_org in [None, Some(CLAIM_ALL_ORGS), Some(last)] {
            if let Some(org) = claim_org {
                bind(&h, org).await;
            }
            let c = claims(&h, CLIENT, None, None).await.unwrap();
            assert_eq!(orgs_of(&c), want, "{claim_org:?}");
            assert!(c.orgs_truncated, "{claim_org:?}");
        }
        let c = claims(&h, CLIENT, Some(OWN), None).await.unwrap();
        assert_eq!(org_of(&c), Some(last));
        assert_eq!(c.groups, ["late"]);
    }

    #[tokio::test]
    async fn a_deleted_claim_org_yields_no_groups_and_no_org() {
        let h = harness(source::ADMIN).await;
        bind(&h, ACME).await;
        assert!(orgs::db::delete_org(h.db(), ACME).await.unwrap());
        for (active, pin) in CHOICES {
            let c = claims(&h, CLIENT, active, pin).await.unwrap();
            assert!(c.groups.is_empty(), "{active:?} {pin:?}: {:?}", c.groups);
            assert_eq!(org_of(&c), None, "{active:?} {pin:?}");
            assert_eq!(orgs_of(&c), [OWN], "{active:?} {pin:?}");
        }
    }

    #[tokio::test]
    async fn a_client_no_operator_wrote_is_held_to_its_own_org() {
        for src in [source::ORG, source::CIMD, source::DCR] {
            let h = harness(src).await;
            // Ignored on such a client, however it got there.
            h.sql("UPDATE oauth_client_metadata SET claim_org = '*'")
                .await;
            for (active, pin) in CHOICES {
                let c = claims(&h, CLIENT, active, pin).await.unwrap();
                assert_eq!(orgs_of(&c), [ACME], "{src} {active:?} {pin:?}");
                let elsewhere = pin.is_some_and(|p| p.starts_with("own"));
                let want = (!elsewhere).then_some(ACME);
                assert_eq!(org_of(&c), want, "{src} {active:?} {pin:?}");
                let groups: &[&str] = if elsewhere { &[] } else { &["staff"] };
                assert_eq!(c.groups, groups, "{src} {active:?} {pin:?}");
            }
            let c = claims(&h, "rowless", Some(OWN), None).await.unwrap();
            assert!(c.memberships.is_empty() && c.org.is_none() && c.groups.is_empty());
        }
    }

    #[tokio::test]
    async fn a_failed_binding_or_membership_lookup_is_an_error() {
        for table in [
            "DROP TABLE oauth_client_metadata",
            "DROP TABLE organization_members",
            "DROP TABLE org_team_members",
        ] {
            let h = harness(source::ADMIN).await;
            bind(&h, ACME).await;
            h.sql(table).await;
            assert!(claims(&h, CLIENT, None, None).await.is_err(), "{table}");
        }
    }

    /// The claims and the refusals as Hydra gets them.
    #[cfg(feature = "oauth-ory")]
    #[tokio::test]
    async fn hydra_gets_the_bound_claims_or_a_refusal() {
        use std::sync::{Arc, Mutex};

        use axum::http::{Method, Uri};
        use serde_json::{Value, json};

        let acme = json!({ "id": ACME, "slug": "acme", "role": "member", "name": "acme" });
        for (claim_org, broken, want) in [
            (None, None, Some(json!({ "groups": [] }))),
            (
                Some(ACME),
                None,
                Some(json!({ "org": acme, "groups": ["staff"] })),
            ),
            (None, Some("DROP TABLE oauth_client_metadata"), None),
            (None, Some("DROP TABLE organization_members"), None),
            (None, Some("DROP TABLE app_authorizations"), None),
        ] {
            let puts = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
            let seen = puts.clone();
            let app = axum::Router::new().fallback(
                move |method: Method, uri: Uri, body: axum::body::Bytes| {
                    if method == Method::PUT {
                        let end = uri.path().rsplit('/').next().unwrap().to_string();
                        let body = serde_json::from_slice(&body).unwrap();
                        seen.lock().unwrap().push((end, body));
                    }
                    async {
                        axum::Json(json!({
                            "subject": WHO,
                            "request_url": "https://hydra.example.com/oauth2/auth?client_id=c\
                                            &organization_id=own",
                            "requested_scope": ["openid", "org", "groups"],
                            "client": { "client_id": CLIENT },
                            "redirect_to": "https://app.example/cb",
                        }))
                    }
                },
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

            let h = harness(source::ADMIN).await;
            if let Some(org) = claim_org {
                bind(&h, org).await;
            }
            if let Some(statement) = broken {
                h.sql(statement).await;
            }
            let mut cfg = crate::config::AppConfig::test_fixture();
            #[cfg(feature = "identity-ory")]
            {
                cfg.kratos.admin_url.clone_from(&base);
            }
            cfg.hydra.admin_url = base;
            let secrets = crate::secrets::Secrets::single(&[0x42; 32]);
            let identity = crate::backend::build_identity(&cfg, h.db(), &secrets);
            let state =
                crate::state::AppState::for_test(cfg, h.db().clone(), identity, &[0x42; 32]);
            super::allow(&state, "ch", WHO, &["openid", "org", "groups"]).await;
            let puts = puts.lock().unwrap().clone();
            assert_eq!(puts.len(), 1, "{puts:?}");
            let (end, body) = &puts[0];
            match want {
                Some(claims) => {
                    assert_eq!(end, "accept", "{claim_org:?}");
                    assert_eq!(body["session"]["id_token"], claims, "{claim_org:?}");
                }
                None => {
                    assert_eq!(end, "reject", "{broken:?}");
                    assert_eq!(body["error"], "temporarily_unavailable", "{broken:?}");
                }
            }
        }
    }
}

#[cfg(all(test, feature = "oauth-ory"))]
mod handler_tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::State;
    use axum::http::{HeaderMap, Uri, header};
    use axum::response::{IntoResponse, Response};

    use super::{OAuthConsentForm, oauth_consent_submit};
    use crate::audit::AuditCtx;
    use crate::csrf::CsrfForm;
    use crate::extractors::OptionalSession;
    use crate::page_chrome::ReqLocale;
    use crate::state::AppState;

    const AUTH: &str = "https://hydra.example.com/oauth2/auth?client_id=c&response_type=code";
    const CONSENT: &str = "GET /admin/oauth2/auth/requests/consent";

    /// State whose Hydra admin serves one consent request for `alice`, and whose Kratos admin
    /// knows every id as `<id>@kratos.test`; both record every call.
    async fn state(client_id: &str, request_url: &str) -> (AppState, Arc<Mutex<Vec<String>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let consent = serde_json::json!({
            "subject": "alice",
            "request_url": request_url,
            "client": { "client_id": client_id },
            "redirect_to": "https://app.example/cb",
        });
        let seen = calls.clone();
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let seen = seen.clone();
            let consent = consent.clone();
            async move {
                let path = req.uri().path();
                seen.lock()
                    .unwrap()
                    .push(format!("{} {path}", req.method()));
                let body = match path.strip_prefix("/admin/identities/") {
                    Some(id) => serde_json::json!({
                        "id": id,
                        "schema_id": "default",
                        "schema_url": "",
                        "traits": { "email": format!("{id}@kratos.test") },
                    }),
                    None => consent,
                };
                axum::Json(body).into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut cfg = crate::config::AppConfig::test_fixture();
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url.clone_from(&base);
            cfg.kratos.admin_url.clone_from(&base);
        }
        cfg.hydra.admin_url = base;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        (AppState::for_test(cfg, db, identity, &[0x42; 32]), calls)
    }

    fn alice() -> OptionalSession {
        OptionalSession::Ok {
            session: Box::default(),
            identity_id: "alice".to_string(),
            email: "alice@example.com".to_string(),
        }
    }

    async fn submit(state: &AppState, decision: &str) -> Response {
        oauth_consent_submit(
            State(state.clone()),
            Uri::from_static("/oauth/consent"),
            HeaderMap::new(),
            alice(),
            AuditCtx::default(),
            ReqLocale(crate::locale::default_locale()),
            CsrfForm(OAuthConsentForm {
                consent_challenge: "ch".to_string(),
                decision: decision.to_string(),
                grant_scope: Vec::new(),
                grant_claim_scope: Vec::new(),
                remember: None,
                remember_account: None,
            }),
        )
        .await
    }

    fn location(resp: &Response) -> &str {
        resp.headers()[header::LOCATION].to_str().unwrap()
    }

    #[tokio::test]
    async fn a_device_consent_refuses_the_account_switch_and_keeps_its_challenge() {
        let device = "https://hydra.example.com/oauth2/device/verify?device_challenge=x";
        for (client_id, request_url) in [("c", device), ("forseti-linux-pam", AUTH)] {
            let (state, calls) = state(client_id, request_url).await;
            let resp = submit(&state, "switch_account").await;
            assert_eq!(location(&resp), "/error", "{client_id}");
            assert_eq!(*calls.lock().unwrap(), [CONSENT], "{client_id}");
        }

        let (state, _) = state("c", AUTH).await;
        let resp = submit(&state, "switch_account").await;
        let to = location(&resp);
        assert!(
            to.starts_with("https://hydra.example.com/oauth2/auth?") && to.contains("prompt=login"),
            "{to}"
        );
    }

    #[cfg(feature = "identity-ory")]
    mod kratos_reads {
        use axum::extract::Query;

        use super::super::{OAuthConsentQuery, oauth_consent};
        use super::*;
        use crate::audit::{AuditFilter, action};
        use crate::extractors::Csrf;

        #[tokio::test]
        async fn the_page_reads_only_the_other_accounts_from_kratos() {
            let (state, calls) = state("c", AUTH).await;
            let cookie = crate::accounts::cookie::set_known_accounts_cookie(
                &state.cookie_secret,
                state.cfg.accounts.known_accounts_cookie_ttl_seconds,
                &["alice".to_string(), "bob".to_string()],
                false,
            );
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookie.parse().unwrap());
            let resp = oauth_consent(
                State(state),
                Query(OAuthConsentQuery {
                    consent_challenge: "ch".to_string(),
                }),
                Uri::from_static("/oauth/consent"),
                headers,
                Csrf("t".to_string()),
                alice(),
                AuditCtx::default(),
            )
            .await;
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert_eq!(
                *calls.lock().unwrap(),
                [CONSENT, "GET /admin/identities/bob"]
            );
            assert!(body.contains("<bdi>alice@example.com</bdi>"), "{body}");
            assert_eq!(body.matches(r#"name="identity_id""#).count(), 1, "{body}");
            assert!(body.contains("bob@kratos.test"), "{body}");
        }

        #[tokio::test]
        async fn a_decision_is_audited_with_the_sessions_email() {
            const GRANT_READ: &[&str] = &["GET /admin/identities/alice"];
            for (decision, action, reads) in [
                ("accept", action::OAUTH_CONSENT_GRANTED, GRANT_READ),
                ("deny", action::OAUTH_CONSENT_DENIED, &[]),
                ("switch_account", action::OAUTH_ACCOUNT_SWITCH, &[]),
            ] {
                let (state, calls) = state("c", AUTH).await;
                submit(&state, decision).await;
                let mut calls = calls.lock().unwrap().clone();
                calls.retain(|c| c.contains("/admin/identities/"));
                assert_eq!(calls, reads, "{decision}");
                let filter = AuditFilter {
                    action_exact: Some(action.to_string()),
                    limit: 10,
                    ..Default::default()
                };
                let (rows, _) = crate::audit::query(&state.db, filter).await.unwrap();
                assert_eq!(rows.len(), 1, "{decision}");
                let actor = (rows[0].actor_id.as_deref(), rows[0].actor_email.as_deref());
                assert_eq!(
                    actor,
                    (Some("alice"), Some("alice@example.com")),
                    "{decision}"
                );
            }
        }
    }
}

#[cfg(all(test, feature = "oauth-ory"))]
mod audience_approval_tests {
    use std::sync::{Arc, Mutex};

    use axum::extract::{Query, State};
    use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
    use axum::response::IntoResponse;
    use serde_json::{Value, json};

    use super::{OAuthConsentQuery, oauth_consent};
    use crate::extractors::{Csrf, OptionalSession};
    use crate::oauth_client_metadata::{self, source};
    use crate::orgs::{self, DEFAULT_ORG_ID};
    use crate::state::AppState;

    const AUTH: &str = "https://hydra.example.com/oauth2/auth";
    const MCP: &str = "https://mcp.example.com/mcp";
    const MCP_QUERY: &str = "client_id=c&state=s&resource=https%3A%2F%2Fmcp.example.com%2Fmcp";
    const CONSENTS: &str = "GET /admin/oauth2/auth/sessions/consent";

    /// What Hydra lists as the consent sessions of `bob`.
    enum Listing {
        Pages(Vec<Value>),
        /// Every page links to a next one.
        Endless(Value),
        Broken,
    }

    /// An authorize request of `bob` whose consent Hydra reports as skipped.
    struct Case {
        query: &'static str,
        skip_consent: bool,
        source: &'static str,
        org_id: &'static str,
        /// Whether `bob` belongs to `org_id`, when it isn't the Default org.
        member: bool,
        /// The `audience` on the client's Hydra record.
        record: &'static [&'static str],
        registry: &'static [&'static str],
        registry_enabled: bool,
        listing: Listing,
    }

    impl Default for Case {
        fn default() -> Self {
            Self {
                query: MCP_QUERY,
                skip_consent: false,
                source: source::ADMIN,
                org_id: DEFAULT_ORG_ID,
                member: false,
                record: &[MCP],
                registry: &[MCP],
                registry_enabled: true,
                listing: Listing::Pages(vec![json!([])]),
            }
        }
    }

    #[derive(Debug, PartialEq)]
    enum Outcome {
        Granted,
        Restarted(String),
        Page { org_label: bool },
        Rejected(String),
    }

    fn consent_session(client_id: &str, audience: &[&str], remember: bool) -> Value {
        json!({
            "consent_request": { "client": { "client_id": client_id } },
            "grant_access_token_audience": audience,
            "remember": remember,
        })
    }

    fn listed(sessions: &[Value]) -> Listing {
        Listing::Pages(vec![json!(sessions)])
    }

    fn param(url: &str, key: &str) -> Option<String> {
        let url = url::Url::parse(url).unwrap();
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    }

    /// `GET /oauth/consent` as `bob`, and every call Hydra's admin API got.
    async fn run(case: Case) -> (Outcome, Vec<String>) {
        let request_url = format!("{AUTH}?{}", case.query);
        let requested: Vec<String> = param(&request_url, "audience").into_iter().collect();
        let client = json!({
            "client_id": "c",
            "audience": case.record,
            "skip_consent": case.skip_consent,
        });
        let consent = json!({
            "subject": "bob",
            "skip": true,
            "request_url": request_url,
            "requested_scope": ["openid"],
            "requested_access_token_audience": requested,
            "client": client,
        });
        let calls = Arc::new(Mutex::new(Vec::new()));
        let rejected = Arc::new(Mutex::new(None));
        let (seen, refused) = (calls.clone(), rejected.clone());
        let listing = Arc::new(case.listing);
        let app = axum::Router::new().fallback(
            move |method: Method, uri: Uri, body: axum::body::Bytes| {
                let call = format!("{method} {}", uri.path());
                seen.lock().unwrap().push(call.clone());
                let next = |n: usize| {
                    let link = format!("<{}?page_token={n}>; rel=\"next\"", uri.path());
                    [(header::LINK, link)]
                };
                let resp = match call.as_str() {
                    "GET /admin/oauth2/auth/requests/consent" => {
                        axum::Json(consent.clone()).into_response()
                    }
                    "GET /admin/clients/c" | "PATCH /admin/clients/c" => {
                        axum::Json(client.clone()).into_response()
                    }
                    CONSENTS => match &*listing {
                        Listing::Broken => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        Listing::Endless(page) => {
                            (next(1), axum::Json(page.clone())).into_response()
                        }
                        Listing::Pages(pages) => {
                            let at = param(&format!("http://h{uri}"), "page_token")
                                .map_or(0, |t| t.parse::<usize>().unwrap());
                            let page = axum::Json(pages[at].clone());
                            if at + 1 < pages.len() {
                                (next(at + 1), page).into_response()
                            } else {
                                page.into_response()
                            }
                        }
                    },
                    "PUT /admin/oauth2/auth/requests/consent/accept" => {
                        axum::Json(json!({"redirect_to": "https://app.example/cb"})).into_response()
                    }
                    "PUT /admin/oauth2/auth/requests/consent/reject" => {
                        let body: Value = serde_json::from_slice(&body).unwrap();
                        *refused.lock().unwrap() = body["error"].as_str().map(str::to_string);
                        axum::Json(json!({"redirect_to": "https://app.example/cb"})).into_response()
                    }
                    other => panic!("unexpected call {other}"),
                };
                async move { resp }
            },
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.hydra.admin_url = base;
        // Refused at once, so the identity lookup does not wait on DNS.
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url = "http://127.0.0.1:1".to_string();
            cfg.kratos.admin_url = "http://127.0.0.1:1".to_string();
        }
        let db = crate::db::test_pool().await;
        let now = chrono::Utc::now();
        oauth_client_metadata::insert_form_created(
            &db,
            "c",
            "op@example.com",
            case.org_id,
            None,
            case.source,
            now,
        )
        .await
        .unwrap();
        if case.org_id != DEFAULT_ORG_ID {
            orgs::create_org(&db, case.org_id, "acme", "Acme", None)
                .await
                .unwrap();
        }
        if case.member {
            orgs::db::add_member_race_safe(&db, "bob", case.org_id, orgs::Role::Member)
                .await
                .unwrap();
        }
        for resource in case.registry {
            crate::resource_registry::insert(
                &db,
                crate::resource_registry::NewResource {
                    resource: (*resource).to_string(),
                    display_name: "MCP".to_string(),
                    org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
                    created_by: "op@example.com".to_string(),
                },
            )
            .await
            .unwrap();
        }
        for row in crate::resource_registry::list_all(&db).await.unwrap() {
            crate::resource_registry::set_enabled(&db, row.id, case.registry_enabled)
                .await
                .unwrap();
        }
        let secrets = crate::secrets::Secrets::single(&[0x42; 32]);
        let identity = crate::backend::build_identity(&cfg, &db, &secrets);
        let state = AppState::for_test(cfg, db, identity, &[0x42; 32]);

        let resp = oauth_consent(
            State(state),
            Query(OAuthConsentQuery {
                consent_challenge: "ch".to_string(),
            }),
            Uri::from_static("/oauth/consent"),
            HeaderMap::new(),
            Csrf("t".to_string()),
            OptionalSession::Ok {
                session: Box::default(),
                identity_id: "bob".to_string(),
                email: "bob@example.com".to_string(),
            },
            crate::audit::AuditCtx::default(),
        )
        .await;
        let location = resp
            .headers()
            .get(header::LOCATION)
            .map(|l| l.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        let calls = calls.lock().unwrap().clone();
        let rejected = rejected.lock().unwrap().clone();
        let accepted = calls.iter().any(|c| c.ends_with("/consent/accept"));
        let outcome = match (rejected, location) {
            _ if accepted => Outcome::Granted,
            (Some(error), _) => Outcome::Rejected(error),
            (_, Some(to)) => Outcome::Restarted(to),
            _ if body.contains(r#"name="consent_challenge""#) => Outcome::Page {
                org_label: body.contains("Added by your organization"),
            },
            _ => panic!("{body}"),
        };
        (outcome, calls)
    }

    async fn assert_restarts(what: &str, case: Case) {
        let (outcome, _) = run(case).await;
        let Outcome::Restarted(to) = outcome else {
            panic!("{what}: {outcome:?}");
        };
        assert!(to.starts_with(&format!("{AUTH}?")), "{what}: {to}");
        for (key, want) in [("prompt", "consent"), ("state", "s"), ("resource", MCP)] {
            assert_eq!(param(&to, key).as_deref(), Some(want), "{what}: {to}");
        }
    }

    #[tokio::test]
    async fn an_audience_this_user_never_approved_restarts_with_prompt_consent() {
        // On the client's record since another user's consent.
        assert_restarts(
            "remembered without it",
            Case {
                listing: listed(&[consent_session("c", &[], true)]),
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "a disabled resource another user's consent put on the client",
            Case {
                registry_enabled: false,
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "org-vouched",
            Case {
                source: source::ORG,
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "org-vouched with skip_consent",
            Case {
                source: source::ORG,
                skip_consent: true,
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "approved but not remembered",
            Case {
                listing: listed(&[consent_session("c", &[MCP], false)]),
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "approved for another client",
            Case {
                listing: listed(&[consent_session("other", &[MCP], true)]),
                ..Case::default()
            },
        )
        .await;
    }

    #[tokio::test]
    async fn a_failed_or_truncated_listing_approves_nothing() {
        assert_restarts(
            "failed",
            Case {
                listing: Listing::Broken,
                ..Case::default()
            },
        )
        .await;
        assert_restarts(
            "truncated",
            Case {
                listing: Listing::Endless(json!([consent_session("c", &[], true)])),
                ..Case::default()
            },
        )
        .await;
    }

    #[tokio::test]
    async fn an_approved_audience_is_granted_silently() {
        for (what, sessions) in [
            ("one consent", vec![consent_session("c", &[MCP], true)]),
            (
                "an older consent",
                vec![
                    consent_session("c", &[], true),
                    consent_session("c", &["https://other.example.com", MCP], true),
                ],
            ),
        ] {
            let case = Case {
                listing: listed(&sessions),
                ..Case::default()
            };
            assert_eq!(run(case).await.0, Outcome::Granted, "{what}");
        }

        let trailing_slash = Case {
            query: "client_id=c&resource=https%3A%2F%2Fmcp.example.com%2Fmcp%2F",
            listing: listed(&[consent_session("c", &[MCP], true)]),
            ..Case::default()
        };
        assert_eq!(run(trailing_slash).await.0, Outcome::Granted);

        let second_page = Case {
            listing: Listing::Pages(vec![
                json!([consent_session("other", &[], true)]),
                json!([consent_session("c", &[MCP], true)]),
            ]),
            ..Case::default()
        };
        assert_eq!(run(second_page).await.0, Outcome::Granted);
    }

    #[tokio::test]
    async fn the_operators_word_or_no_audience_needs_no_listing() {
        for (what, case) in [
            (
                "skip_consent",
                Case {
                    skip_consent: true,
                    ..Case::default()
                },
            ),
            (
                "an audience the operator wrote",
                Case {
                    query: "client_id=c&audience=stackpit-web",
                    record: &["stackpit-web", MCP],
                    ..Case::default()
                },
            ),
            (
                "the client's own id",
                Case {
                    query: "client_id=c&audience=c",
                    record: &["c"],
                    ..Case::default()
                },
            ),
            (
                "none requested",
                Case {
                    query: "client_id=c",
                    ..Case::default()
                },
            ),
            (
                "an audience consent drops",
                Case {
                    record: &[],
                    registry: &[],
                    ..Case::default()
                },
            ),
        ] {
            let (outcome, calls) = run(case).await;
            assert_eq!(outcome, Outcome::Granted, "{what}");
            assert!(!calls.iter().any(|c| c == CONSENTS), "{what}: {calls:?}");
        }
    }

    #[tokio::test]
    async fn an_unapproved_audience_under_prompt_none_is_consent_required() {
        let case = Case {
            query: "client_id=c&prompt=none&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            ..Case::default()
        };
        assert_eq!(
            run(case).await.0,
            Outcome::Rejected("consent_required".to_string())
        );
    }

    #[tokio::test]
    async fn an_unapproved_audience_shows_the_page_where_no_restart_works() {
        for query in [
            "client_id=c&request=a.b.c&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            "client_id=c&request_uri=x&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            "resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
            "client_id=c&prompt=consent&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
        ] {
            let case = Case {
                query,
                ..Case::default()
            };
            let page = Outcome::Page { org_label: false };
            assert_eq!(run(case).await.0, page, "{query}");
        }
    }

    #[tokio::test]
    async fn the_org_label_shows_to_members_and_for_the_default_org() {
        for (org_id, member, org_label) in [
            ("acme-id", false, false),
            ("acme-id", true, true),
            (DEFAULT_ORG_ID, false, true),
        ] {
            let case = Case {
                query: "client_id=c&prompt=consent&resource=https%3A%2F%2Fmcp.example.com%2Fmcp",
                source: source::ORG,
                org_id,
                member,
                ..Case::default()
            };
            assert_eq!(
                run(case).await.0,
                Outcome::Page { org_label },
                "{org_id} member={member}"
            );
        }
    }

    #[tokio::test]
    async fn a_non_members_remembered_consent_skips() {
        let case = Case {
            query: "client_id=c",
            source: source::ORG,
            org_id: "acme-id",
            ..Case::default()
        };
        assert_eq!(run(case).await.0, Outcome::Granted);
    }
}
