//! `GET /admin/clients/{id}` (detail) and `POST /admin/clients/{id}` (update).

use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use serde::Deserialize;

use crate::admin::with_org;
use crate::admin::{AdminSection, render_scoped_error};
use crate::audit::{self, AuditCtx, action, target_kind};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::csrf::CsrfForm;
use crate::extractors::Csrf;
use crate::flash::{self, SecretReveal, attach_set_cookie};
use crate::oauth_client_metadata;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

use crate::admin::clients::form::{
    BadLifespanLine, ClientForm, ID_TOKEN_ALG, JWKS, JWKS_URI, REQUEST_URIS, check_keys,
    check_redirect_uris, lifespans_text, lists_auth_method,
};
use crate::admin::clients::projection::{
    ClientRow, project_row, read_client_type, read_require_pkce,
};
use crate::admin::clients::scope::{
    ClaimOrgOption, RequireClientInScope, claim_org_change, claim_org_options, client_org,
    constrain_org_scoped_client, drop_operator_mark, end_outdated_grants, may_set_claim_org,
    save_claim_org,
};

/// Provider-wide OIDC endpoints shown on the "Connection details" card.
/// An empty doc (cold discovery failure) yields all-empty fields, which the
/// template hides per-row — so a failed fetch never shows a wrong issuer.
#[derive(Default)]
struct ConnectionDetails {
    issuer: String,
    discovery_url: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
    end_session_endpoint: String,
}

impl ConnectionDetails {
    fn from_discovery(d: crate::backend::oauth::OidcDiscovery) -> Self {
        Self {
            discovery_url: if d.issuer.is_empty() {
                String::new()
            } else {
                format!(
                    "{}/.well-known/openid-configuration",
                    d.issuer.trim_end_matches('/')
                )
            },
            issuer: d.issuer,
            authorization_endpoint: d.authorization_endpoint,
            token_endpoint: d.token_endpoint,
            userinfo_endpoint: d.userinfo_endpoint,
            jwks_uri: d.jwks_uri,
            end_session_endpoint: d.end_session_endpoint,
        }
    }
}

#[derive(askama::Template)]
#[template(path = "admin/client_show.html")]
struct ClientShowTemplate {
    chrome: PageChrome,
    admin_active: AdminSection,
    row: ClientRow,
    scope: String,
    response_types: String,
    post_logout_redirect_uris: String,
    /// OIDC back-channel logout URI — read-only for the show-page row;
    /// editable via the embedded edit form below.
    backchannel_logout_uri: String,
    backchannel_logout_session_required: bool,
    frontchannel_logout_uri: String,
    frontchannel_logout_session_required: bool,
    /// Shows the fields only the native OAuth backend accepts.
    native_oauth: bool,
    token_endpoint_auth_method: String,
    /// Native OAuth only; empty selects RS256.
    id_token_signed_response_alg: String,
    /// The client's public JWK Set, pretty-printed.
    jwks: String,
    /// Native OAuth only: the URL of the client's JWK Set.
    jwks_uri: String,
    /// Native OAuth only: the registered `request_uris`, one per line.
    request_uris: String,
    skip_consent: bool,
    skip_username_prompt: bool,
    /// Selected grant types (for the embedded edit form's checkbox state).
    grant_types_selected: Vec<String>,
    /// Audience allow-list, newline-joined for the textarea.
    audience: String,
    /// The token lifespans the client sets, one `field=value` per line.
    token_lifespans: String,
    require_pkce: bool,
    /// Phase 1: `client.metadata.forseti.account_deletion_url`. Empty
    /// string when not configured. Forseti signs the SET fan-out
    /// with its own RSA key (see `src/webhook.rs`); no per-client
    /// secret to mint.
    account_deletion_url: String,
    /// Empty when the actor may not set the client's claim org.
    claim_org_options: Vec<ClaimOrgOption>,
    grants_outdated: bool,
    /// Scopes registered on this client that have no entry in
    /// `config.oauth.scope_descriptions`. Shown as a warning banner so
    /// the operator knows the consent screen will fall back to the raw
    /// scope name for those.
    missing_scope_descriptions: Vec<String>,
    /// One-time reveal: shown only when redirected here from create /
    /// rotate-secret. The handler reads `?secret_revealed=1` and looks up
    /// the most-recent secret out-of-band (we don't persist it ourselves —
    /// Hydra returns it in the response body of create/patch).
    secret_revealed: Option<String>,
    registration_access_token: Option<String>,
    /// Required post-create step from the app template (audience step etc.).
    /// Empty for non-template or note-less creations.
    setup_note: String,
    /// One-shot informational banner (e.g. "Client verified.") set by a
    /// redirect from the verify / unverify handler. Empty when no flash
    /// is pending.
    flash: String,
    /// `oauth_client_metadata.audience` — the DCR caller-declared
    /// audience string captured at registration. Empty when the row
    /// has none (operator-created clients, or DCR clients that
    /// didn't send `audience: [...]`).
    provenance_audience: String,
    /// `oauth_client_metadata.resource_url` — the first observed
    /// `resource=` URL (or fallback audience) seen at consent time.
    /// Empty when never captured.
    provenance_resource_url: String,
    /// True when a `client_logos` row exists — drives the preview + remove
    /// checkbox on the logo card.
    has_logo: bool,
    /// Provider endpoints for the integrator-facing connection card.
    conn: ConnectionDetails,
    /// False only on a cold discovery failure (no cached doc) → the card
    /// hides the endpoints and shows the "couldn't reach Hydra" note. A
    /// stale-but-cached doc still counts as true (the values stay valid).
    discovery_ok: bool,
}

impl ClientShowTemplate {
    fn has_grant(&self, name: &str) -> bool {
        self.grant_types_selected.iter().any(|s| s == name)
    }

    fn auth_method_unlisted(&self) -> bool {
        !lists_auth_method(&self.token_endpoint_auth_method)
    }

    fn claim_org(&self) -> Option<&str> {
        self.claim_org_options
            .iter()
            .find(|o| o.selected)
            .map(|o| o.label.as_str())
    }
}

#[derive(Debug, Deserialize)]
pub struct ShowQuery {
    /// Opaque token for a one-shot secret reveal (`flash::take_secret_reveal`).
    /// Replaces the previous `?secret=...&rat=...` URL hand-off which leaked
    /// credentials into browser history and server logs.
    #[serde(default)]
    reveal: Option<String>,
}

pub async fn show(
    State(state): State<AppState>,
    Query(query): Query<ShowQuery>,
    headers: HeaderMap,
    client_in_scope: RequireClientInScope,
    csrf: Csrf,
) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;

    let client = match state.oauth.get_client(&id).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: get_client failed");
            return render_scoped_error(
                &state,
                &scope,
                "Client unavailable",
                "We couldn't load that OAuth2 client. It may have been deleted.",
            );
        }
    };

    let meta = match oauth_client_metadata::get(&state.db, &id).await {
        Ok(m) => m,
        Err(e) => {
            // Render the page as if the row were missing rather than 500ing on
            // a DB hiccup — operators still want to inspect the Hydra
            // side of a client they're trying to triage.
            tracing::error!(error = ?e, id, "admin: oauth_client_metadata lookup failed for show; rendering without the row");
            None
        }
    };

    let grants_outdated = meta
        .as_ref()
        .is_some_and(|m| m.grants_outdated.is_some() && may_set_claim_org(&scope, Some(&m.source)));
    let claim_org_options = match &meta {
        Some(m) if may_set_claim_org(&scope, Some(&m.source)) => {
            claim_org_options(
                &state,
                &ctx.locale,
                m.claim_org.as_deref().unwrap_or_default(),
            )
            .await
        }
        _ => Vec::new(),
    };

    let reveal = match query.reveal.as_deref().filter(|s| !s.is_empty()) {
        Some(token) => {
            flash::take_secret_reveal(&state.db, state.cfg.flash.reveal_ttl_seconds, token).await
        }
        None => None,
    };

    let show_path = format!("/admin/clients/{}", crate::web::urlencode(&id));
    let (flash_msg, clear_flash) = state.take_flash(&headers, &show_path);

    let has_logo = crate::client_logo::exists(&state.db, &id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = ?e, id, "admin: client logo probe failed; hiding preview");
            false
        });

    let chrome = ctx.chrome(&csrf);
    let (disc, discovery_ok) = state.openid_configuration().await;
    let tpl = build_show_view(
        client,
        meta,
        reveal,
        &state.cfg.oauth.scope_descriptions,
        chrome,
        flash_msg,
        disc,
        discovery_ok,
        has_logo,
        claim_org_options,
        grants_outdated,
    );
    let resp = render(&tpl);
    attach_set_cookie(resp, clear_flash)
}

/// Pure projection from Hydra client + Forseti metadata row + reveal flash
/// into the show-page view-model. No DB / no cookies / no AppState.
// Flat arg list keeps this a pure, easily-tested projection — a params
// struct would only exist to dodge the lint.
#[allow(clippy::too_many_arguments)]
fn build_show_view(
    client: crate::backend::oauth::OAuthClient,
    meta: Option<oauth_client_metadata::Row>,
    reveal: Option<SecretReveal>,
    scope_descriptions: &std::collections::HashMap<String, String>,
    chrome: PageChrome,
    flash_msg: String,
    discovery: crate::backend::oauth::OidcDiscovery,
    discovery_ok: bool,
    has_logo: bool,
    claim_org_options: Vec<ClaimOrgOption>,
    grants_outdated: bool,
) -> ClientShowTemplate {
    // Lift provenance off the metadata row before `project_row` discards it;
    // the show page is the only consumer.
    let (provenance_audience, provenance_resource_url) = match meta.as_ref() {
        Some(m) => (
            m.audience.clone().unwrap_or_default(),
            m.resource_url.clone().unwrap_or_default(),
        ),
        None => (String::new(), String::new()),
    };
    let row = project_row(&chrome.locale, &client, meta.as_ref());
    let scope_str = client.scope.clone().unwrap_or_default();
    let response_types = client.response_types.clone().unwrap_or_default().join(", ");
    let post_logout_redirect_uris = client
        .post_logout_redirect_uris
        .clone()
        .unwrap_or_default()
        .join(", ");
    let backchannel_logout_uri = client.backchannel_logout_uri.clone().unwrap_or_default();
    let backchannel_logout_session_required =
        client.backchannel_logout_session_required.unwrap_or(false);
    let frontchannel_logout_uri = client.frontchannel_logout_uri.clone().unwrap_or_default();
    let frontchannel_logout_session_required =
        client.frontchannel_logout_session_required.unwrap_or(false);
    let token_endpoint_auth_method = client
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_default();
    let id_token_signed_response_alg = client
        .extra
        .get(ID_TOKEN_ALG)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    // Hydra reports an unset set as `{}`.
    let jwks = client
        .extra
        .get(JWKS)
        .filter(|v| !v.is_null() && v.as_object().is_none_or(|o| !o.is_empty()))
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            v => serde_json::to_string_pretty(v).unwrap_or_default(),
        })
        .unwrap_or_default();
    let jwks_uri = client
        .extra
        .get(JWKS_URI)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let request_uris = client
        .extra
        .get(REQUEST_URIS)
        .and_then(serde_json::Value::as_array)
        .map(|uris| {
            uris.iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let skip_consent = client.skip_consent.unwrap_or(false);
    let skip_username_prompt = client.skips_username_prompt();
    let grant_types_selected = client.grant_types.clone().unwrap_or_default();
    // One URI per line, matching the textarea format the edit form posts.
    let audience = client.audience.clone().unwrap_or_default().join("\n");
    let require_pkce = read_require_pkce(&client);
    // Scopes with no description show as raw strings on the consent screen;
    // surface them so the operator knows. Sorted + deduped for stable render.
    let mut missing_scope_descriptions: Vec<String> = scope_str
        .split_whitespace()
        .filter(|s| {
            !s.is_empty()
                && !scope_descriptions.contains_key(*s)
                && crate::oauth::default_scope_description(s).is_none()
        })
        .map(str::to_string)
        .collect();
    missing_scope_descriptions.sort();
    missing_scope_descriptions.dedup();

    // create + rotate-secret share the `?reveal=` channel; match the variant
    // so the template sees only the fields for the flow that minted it.
    let (secret_revealed, registration_access_token, setup_note) = match reveal {
        Some(SecretReveal::ClientCreated {
            secret,
            registration_access_token,
            setup_note,
        }) => (
            Some(secret).filter(|s| !s.is_empty()),
            Some(registration_access_token).filter(|s| !s.is_empty()),
            setup_note,
        ),
        Some(SecretReveal::ClientSecretRotated { secret }) => {
            (Some(secret).filter(|s| !s.is_empty()), None, String::new())
        }
        _ => (None, None, String::new()),
    };

    let account_deletion_url = client
        .metadata
        .as_ref()
        .and_then(|m| m.get("forseti"))
        .and_then(|p| p.get("account_deletion_url"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let conn = ConnectionDetails::from_discovery(discovery);

    ClientShowTemplate {
        chrome,
        admin_active: AdminSection::Clients,
        row,
        scope: scope_str,
        response_types,
        post_logout_redirect_uris,
        backchannel_logout_uri,
        backchannel_logout_session_required,
        frontchannel_logout_uri,
        frontchannel_logout_session_required,
        native_oauth: cfg!(feature = "oauth-native"),
        token_endpoint_auth_method,
        id_token_signed_response_alg,
        jwks,
        jwks_uri,
        request_uris,
        skip_consent,
        skip_username_prompt,
        grant_types_selected,
        audience,
        token_lifespans: lifespans_text(&client),
        require_pkce,
        account_deletion_url,
        claim_org_options,
        grants_outdated,
        missing_scope_descriptions,
        secret_revealed,
        registration_access_token,
        setup_note,
        flash: flash_msg,
        provenance_audience,
        provenance_resource_url,
        has_logo,
        conn,
        discovery_ok,
    }
}

pub async fn update(
    State(state): State<AppState>,
    client_in_scope: RequireClientInScope,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<ClientForm>,
) -> Response {
    let RequireClientInScope { id, ctx, scope } = client_in_scope;

    if let Err(e) = crate::webhook::validate_webhook_url(&form.account_deletion_url) {
        return render_scoped_error(
            &state,
            &scope,
            "Account-deletion URL rejected",
            &format!("The webhook URL was not accepted: {e}"),
        );
    }

    let meta = match oauth_client_metadata::get(&state.db, &id).await {
        Ok(meta) => meta,
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: oauth_client_metadata lookup for update failed");
            return render_scoped_error(
                &state,
                &scope,
                "Client unavailable",
                "We couldn't load that client's settings. Please try again in a moment.",
            );
        }
    };
    let may_set = may_set_claim_org(&scope, meta.as_ref().map(|m| m.source.as_str()));
    // With grants left to end, the stored value counts as a change and is saved again.
    let stored = meta
        .as_ref()
        .filter(|m| m.grants_outdated.is_none())
        .and_then(|m| m.claim_org.as_deref());
    let claim_org = match claim_org_change(&state, may_set, &form.claim_org, stored).await {
        Ok(claim_org) => claim_org,
        Err(msg) => return render_scoped_error(&state, &scope, "Client not saved", &msg),
    };

    // Round-trip the current client so we don't blow away unrelated fields.
    let existing = match state.oauth.get_client(&id).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: get_client for update failed");
            return render_scoped_error(
                &state,
                &scope,
                "Client unavailable",
                "We couldn't load that OAuth2 client. It may have been deleted.",
            );
        }
    };
    let mut payload = match form.to_oauth2_client(Some(existing.clone())) {
        Ok(c) => c,
        Err(BadLifespanLine(line)) => {
            return render_scoped_error(
                &state,
                &scope,
                "Client not saved",
                &super::create::lookup_with_error(
                    &ctx.locale,
                    "flash-client-token-lifespans-rejected",
                    &line,
                ),
            );
        }
    };
    if let Err(msg) =
        constrain_org_scoped_client(&state, &scope, &mut payload, Some((&id, &existing))).await
    {
        return render_scoped_error(&state, &scope, "Client not saved", &msg);
    }
    // The native store checks the keys and redirect URIs itself.
    if cfg!(feature = "oauth-ory")
        && let Err(e) = check_keys(&payload, existing.extra.get(JWKS)).and_then(|()| {
            check_redirect_uris(&payload, state.cfg.oauth.cimd.allow_private_targets)
        })
    {
        return render_scoped_error(
            &state,
            &scope,
            "Update failed",
            &format!("Could not update client: {e}"),
        );
    }

    // Checked on the merged payload, not the raw form: an empty field means
    // "leave alone", so only the effective value says whether this edit
    // actually downgrades the client.
    if id == state.cfg.posix.pam_client_id
        && !crate::oauth::device::is_confidential_auth_method(
            payload
                .token_endpoint_auth_method
                .as_deref()
                .unwrap_or_default(),
        )
    {
        tracing::warn!(client_id = %id, "admin: refused to make the PAM device-auth client public");
        return render_scoped_error(
            &state,
            &scope,
            "Client must stay confidential",
            "This is the OAuth client Forseti drives Linux PAM device auth as. Forseti redeems \
             its device codes on every enrolled host's behalf, so a token endpoint that needs no \
             credential would let anyone who obtained one of those codes complete a login. Pick \
             client_secret_basic or client_secret_post.",
        );
    }

    // Read the client_type back off the payload so the audit row matches
    // what actually got persisted (handles legacy edits where the form
    // didn't carry a `client_type` input).
    let client_type = read_client_type(&payload);
    // Before the write, so a failure can't leave the mark on an edited client.
    if let Err(resp) = drop_operator_mark(&state, &scope, &ctx, &actx, &id).await {
        return resp;
    }
    match state.oauth.update_client(&id, payload).await {
        Ok(_) => {
            let _ = audit::log(
                &state.db,
                ctx.audit_event(action::ADMIN_CLIENT_UPDATED, &actx)
                    .target(target_kind::OAUTH_CLIENT, id.clone())
                    .org(client_org(&state, &id).await)
                    .metadata(audit_metadata!("client_type" => client_type)),
            )
            .await;
            if let Some(claim_org) = &claim_org {
                if let Err(e) = save_claim_org(&state, &ctx, &actx, &id, claim_org, true).await {
                    tracing::error!(error = ?e, id, "admin: saving the client's claim org failed");
                    return render_scoped_error(
                        &state,
                        &scope,
                        "Client partly saved",
                        "The organization for the groups and org claims wasn't saved. The other \
                         changes were. Please try again in a moment.",
                    );
                }
                // After the store, or a consent in between leaves a grant with the old claims.
                if let Err(e) = end_outdated_grants(&state, &ctx, &actx, &id).await {
                    tracing::error!(error = ?e, id, "admin: ending the client's grants failed");
                    return render_scoped_error(
                        &state,
                        &scope,
                        "Client partly saved",
                        "The client was saved, but not all of its users were signed out. They may \
                         keep groups and org claims from the previous organization. Save the \
                         client again to finish.",
                    );
                }
            }
            Redirect::to(&with_org(
                &format!("/admin/clients/{}", crate::web::urlencode(&id)),
                &scope,
            ))
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = ?e, id, "admin: update_client failed");
            render_scoped_error(
                &state,
                &scope,
                "Update failed",
                &format!("Could not update client: {e}"),
            )
        }
    }
}

#[cfg(test)]
mod connection_tests {
    use super::*;
    use crate::backend::oauth::OidcDiscovery;

    #[test]
    fn from_discovery_populates_endpoints_and_derives_discovery_url() {
        let disc = OidcDiscovery {
            issuer: "https://auth.example.com".to_string(),
            authorization_endpoint: "https://auth.example.com/oauth2/auth".to_string(),
            token_endpoint: "https://auth.example.com/oauth2/token".to_string(),
            userinfo_endpoint: "https://auth.example.com/userinfo".to_string(),
            jwks_uri: "https://auth.example.com/.well-known/jwks.json".to_string(),
            end_session_endpoint: "https://auth.example.com/oauth2/sessions/logout".to_string(),
            ..Default::default()
        };
        let conn = ConnectionDetails::from_discovery(disc);
        assert_eq!(conn.issuer, "https://auth.example.com");
        assert_eq!(conn.token_endpoint, "https://auth.example.com/oauth2/token");
        assert_eq!(
            conn.discovery_url,
            "https://auth.example.com/.well-known/openid-configuration"
        );
    }

    #[test]
    fn from_discovery_empty_doc_yields_all_empty_so_rows_hide() {
        // Cold-failure fallback: empty doc → every endpoint blank → the
        // template's per-row `{% if !conn.x.is_empty() %}` guards hide them.
        let conn = ConnectionDetails::from_discovery(OidcDiscovery::default());
        assert!(conn.issuer.is_empty());
        assert!(conn.discovery_url.is_empty());
        assert!(conn.token_endpoint.is_empty());
    }
}
