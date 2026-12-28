//! Org-scope helpers specific to `/admin/clients/*` handlers.
//!
//! See [`crate::orgs::AdminScope`] for the precedence rules; this file
//! exposes the client-specific glue (scope-belongs check, create-time
//! target resolution). Generic query-string threading lives in
//! [`crate::admin::with_org`].

use std::collections::HashSet;

use axum::extract::{FromRef, FromRequestParts, Path, State};
use axum::http::HeaderMap;
use axum::http::request::Parts;
use axum::response::Response;

use crate::admin::clients::form::lifespans_text;
use crate::admin::{AdminCtx, render_scoped_error};
use crate::audit::{self, AuditCtx, action, target_kind};
use crate::audit_metadata;
use crate::backend::OAuthBackend;
use crate::backend::oauth::OAuthClient;
use crate::extractors::RequireAdminScoped;
use crate::oauth::app_authorizations;
use crate::oauth_client_metadata;
use crate::orgs::AdminScope;
use crate::state::AppState;

/// Enforce that `client_id` belongs to the org named by `scope`. Forseti
/// admins bypass entirely; org-scoped admins get a 404 (rather than 403
/// — we prefer to expose nothing about the existence of sibling-org
/// clients to an org-scoped caller). An orphan row (no Forseti metadata)
/// is treated as Default and is therefore invisible to non-Default
/// org-scoped views; see the module doc on `oauth_client_metadata` for
/// why orphans default to Default.
pub(super) async fn ensure_client_in_scope(
    state: &AppState,
    scope: &AdminScope,
    client_id: &str,
) -> Result<(), Response> {
    let AdminScope::Org { id: scope_org, .. } = scope else {
        return Ok(());
    };
    let row = match oauth_client_metadata::get(&state.db, client_id).await {
        Ok(row) => row,
        Err(e) => {
            tracing::error!(error = ?e, client_id, "admin: org-scope check failed to fetch metadata");
            return Err(render_scoped_error(
                state,
                scope,
                "Client unavailable",
                "We couldn't verify access to that client. Please try again in a moment.",
            ));
        }
    };
    let client_org = row
        .map(|r| r.org_id)
        .unwrap_or_else(|| crate::orgs::DEFAULT_ORG_ID.to_string());
    if &client_org != scope_org {
        return Err(render_scoped_error(
            state,
            scope,
            "Not found",
            "We couldn't find that client in this organization.",
        ));
    }
    Ok(())
}

/// Org-scoped admin gate + path-id + scope-belongs check rolled into one
/// extractor. Collapses the `RequireAdminScoped` + `Path(id)` +
/// `ensure_client_in_scope` triad that fronted every `/admin/clients/{id}/*`
/// handler. Only gates — handlers still call their own `get_client` loader
/// because callers vary in what they need (include-secret, audit-only name
/// lookup, etc.).
pub(crate) struct RequireClientInScope {
    pub(crate) id: String,
    pub(crate) ctx: AdminCtx,
    pub(crate) scope: AdminScope,
}

impl<S> FromRequestParts<S> for RequireClientInScope
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let State(app_state) = State::<AppState>::from_request_parts(parts, state)
            .await
            .expect("AppState extractor is infallible");
        let RequireAdminScoped { ctx, scope } =
            RequireAdminScoped::from_request_parts(parts, state).await?;
        let Path(id) = Path::<String>::from_request_parts(parts, state)
            .await
            .map_err(axum::response::IntoResponse::into_response)?;
        ensure_client_in_scope(&app_state, &scope, &id).await?;
        Ok(RequireClientInScope { id, ctx, scope })
    }
}

/// A named org's owner may not be an operator; whoever passes the gate for the Default org is one.
pub(super) fn is_named_org(scope: &AdminScope) -> bool {
    scope
        .org_id()
        .is_some_and(|id| id != crate::orgs::DEFAULT_ORG_ID)
}

/// The metadata row when an operator created the client and a named org's scope acts on it.
async fn operator_row(
    state: &AppState,
    scope: &AdminScope,
    client_id: &str,
) -> anyhow::Result<Option<oauth_client_metadata::Row>> {
    if !is_named_org(scope) {
        return Ok(None);
    }
    let row = oauth_client_metadata::get(&state.db, client_id).await?;
    Ok(row.filter(|r| r.source == oauth_client_metadata::source::ADMIN))
}

/// The org of the client's metadata row, for tagging audit rows. Read it before a delete.
pub(super) async fn client_org(state: &AppState, client_id: &str) -> Option<String> {
    oauth_client_metadata::get(&state.db, client_id)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = ?e, client_id, "admin: client org lookup failed; audit row stays untagged");
            None
        })
        .map(|row| row.org_id)
}

/// Takes an operator's verification off a client an org owner is about to edit.
pub(super) async fn drop_operator_mark(
    state: &AppState,
    scope: &AdminScope,
    ctx: &AdminCtx,
    actx: &AuditCtx,
    client_id: &str,
) -> Result<(), Response> {
    let dropped = async {
        let row = operator_row(state, scope, client_id).await?;
        if !row.is_some_and(|r| r.is_admin_vouched()) {
            return Ok(None);
        }
        oauth_client_metadata::mark_unverified(
            &state.db,
            client_id,
            &ctx.email,
            oauth_client_metadata::source::ADMIN,
        )
        .await
        .map(Some)
    }
    .await;
    let prior = match dropped {
        Ok(Some(prior)) => prior,
        Ok(None) => return Ok(()),
        Err(e) => {
            tracing::error!(error = ?e, client_id, "admin: dropping the operator's verification failed");
            return Err(render_scoped_error(
                state,
                scope,
                "Client not saved",
                "We couldn't update the client's verification. Please try again in a moment.",
            ));
        }
    };
    let _ = audit::log(
        &state.db,
        ctx.audit_event(action::ADMIN_CLIENT_UNVERIFIED, actx)
            .target(target_kind::OAUTH_CLIENT, client_id.to_string())
            .org(client_org(state, client_id).await)
            .metadata(audit_metadata!("previous_state" => prior))
            .critical(),
    )
    .await;
    Ok(())
}

/// Whether the actor may set the claim org of a client with this metadata `source`.
pub(super) fn may_set_claim_org(scope: &AdminScope, source: Option<&str>) -> bool {
    !is_named_org(scope) && source == Some(oauth_client_metadata::source::ADMIN)
}

pub(super) struct ClaimOrgOption {
    pub(super) value: String,
    pub(super) label: String,
    pub(super) selected: bool,
}

/// The claim org select with `selected` chosen; an empty `selected` adds the option that leaves
/// the setting unconfirmed. Empty, which hides the select, when the orgs can't be read.
pub(super) async fn claim_org_options(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    selected: &str,
) -> Vec<ClaimOrgOption> {
    let orgs = match crate::orgs::db::list_org_choices(&state.db).await {
        Ok(orgs) => orgs,
        Err(e) => {
            tracing::error!(error = ?e, "admin/clients: org list for the claim org select failed");
            return Vec::new();
        }
    };
    let mut options: Vec<(String, String)> = orgs
        .into_iter()
        .map(|(id, slug, name)| (id, format!("{name} ({slug})")))
        .collect();
    options.push((
        oauth_client_metadata::CLAIM_ALL_ORGS.to_string(),
        crate::i18n::lookup(locale, "admin-client-claim-org-all"),
    ));
    // Without an option of its own, the browser would post the first one on the next save.
    if !options.iter().any(|(value, _)| value == selected) {
        let label = if selected.is_empty() {
            crate::i18n::lookup(locale, "admin-client-claim-org-unconfirmed")
        } else {
            let unknown = crate::i18n::lookup(locale, "admin-client-claim-org-unknown");
            format!("{unknown} ({selected})")
        };
        options.insert(0, (selected.to_string(), label));
    }
    options
        .into_iter()
        .map(|(value, label)| ClaimOrgOption {
            selected: value == selected,
            value,
            label,
        })
        .collect()
}

/// The claim org to save out of the `posted` value: `None` when it is empty or already `stored`.
/// The Err variant is the message to show.
pub(super) async fn claim_org_change(
    state: &AppState,
    allowed: bool,
    posted: &str,
    stored: Option<&str>,
) -> Result<Option<String>, String> {
    let posted = posted.trim();
    if posted.is_empty() {
        return Ok(None);
    }
    if !allowed {
        return Err(
            "Only a Forseti operator can set the organization for a client's groups and org \
             claims, and only on a client an operator created."
                .to_string(),
        );
    }
    if Some(posted) == stored {
        return Ok(None);
    }
    if posted != oauth_client_metadata::CLAIM_ALL_ORGS {
        let org = crate::orgs::db::org_by_id(&state.db, posted)
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, "admin/clients: claim org lookup failed");
                "We couldn't check the organization for the groups and org claims. Please try \
                 again in a moment."
                    .to_string()
            })?;
        if org.is_none() {
            return Err(
                "The organization for the groups and org claims doesn't exist.".to_string(),
            );
        }
    }
    Ok(Some(posted.to_string()))
}

/// Saves a client's claim org and audits the change. The setting is written nowhere else. For a
/// client that `has_grants`, [`end_outdated_grants`] must follow.
pub(super) async fn save_claim_org(
    state: &AppState,
    ctx: &AdminCtx,
    actx: &AuditCtx,
    client_id: &str,
    claim_org: &str,
    has_grants: bool,
) -> anyhow::Result<()> {
    let previous =
        oauth_client_metadata::set_claim_org(&state.db, client_id, claim_org, has_grants).await?;
    if previous.as_deref() == Some(claim_org) {
        return Ok(());
    }
    // Without an org tag: the values name orgs the client's owner may not see.
    let _ = audit::log(
        &state.db,
        ctx.audit_event(action::ADMIN_CLIENT_CLAIM_ORG_CHANGED, actx)
            .target(target_kind::OAUTH_CLIENT, client_id.to_string())
            .metadata(audit_metadata!("previous" => previous, "claim_org" => claim_org)),
    )
    .await;
    Ok(())
}

/// Ends the client's grants, whose claims a refresh would repeat. Safe to run twice at once.
pub(super) async fn end_outdated_grants(
    state: &AppState,
    ctx: &AdminCtx,
    actx: &AuditCtx,
    client_id: &str,
) -> anyhow::Result<()> {
    let ended = end_grants(state, client_id).await;
    let mut event = ctx
        .audit_event(action::ADMIN_CLIENT_GRANTS_ENDED, actx)
        .target(target_kind::OAUTH_CLIENT, client_id.to_string())
        .org(client_org(state, client_id).await)
        .metadata(audit_metadata!("reason" => "claim_org"));
    if ended.is_err() {
        // The client's org owner reads this row; the caller logs the error itself.
        event = event.failed("not every grant was ended");
    }
    let _ = audit::log(&state.db, event).await;
    ended
}

async fn end_grants(state: &AppState, client_id: &str) -> anyhow::Result<()> {
    // Read before the revokes, so the mark of a save in between stays.
    let mark = oauth_client_metadata::get(&state.db, client_id)
        .await?
        .and_then(|row| row.grants_outdated);
    if !state
        .oauth
        .revoke_consent_sessions_of_client(client_id)
        .await?
    {
        let ids = crate::identity::all_identity_ids(&state.identity).await?;
        let mut subjects: HashSet<String> = ids.into_iter().collect();
        subjects.extend(app_authorizations::subjects_of_client(&state.db, client_id).await?);
        app_authorizations::end_grants_per_subject(&state.db, &state.oauth, client_id, subjects)
            .await?;
    }
    if let Some(mark) = mark {
        oauth_client_metadata::clear_grants_outdated(&state.db, client_id, &mark).await?;
    }
    Ok(())
}

/// Constrain a client payload to what an org owner may ask for; Forseti-wide
/// scope is a no-op. An org owner is not an operator, so these are Forseti's
/// to refuse:
///
///   * `skip_consent` - a silent-grant client would issue tokens for any user
///     who follows an authorize link, without a consent screen.
///   * `audience` - an entry is only allowed when it is an enabled resource
///     registered to this same org, so a client can't be pointed at another
///     tenant's resource server. An unchanged list passes.
///   * `grant_types`/`response_types`/`scope` - the code flow only, and only
///     scopes the operator describes; `orgs`/`groups` stay operator-only.
///   * token lifespans - in a named org, only the stored ones pass.
///
/// `existing` is the pre-edit client and its id: a device-grant client keeps
/// that grant without an owner being able to introduce it, and the audience of
/// an operator-created client, which consent reads as policy, can't change.
/// The Err variant is the message to show on the re-rendered form.
pub(super) async fn constrain_org_scoped_client(
    state: &AppState,
    scope: &AdminScope,
    payload: &mut OAuthClient,
    existing: Option<(&str, &OAuthClient)>,
) -> Result<(), String> {
    let AdminScope::Org { id: org_id, .. } = scope else {
        return Ok(());
    };
    payload.skip_consent = Some(false);
    let stored_lifespans = existing.map(|(_, c)| lifespans_text(c)).unwrap_or_default();
    if is_named_org(scope) && lifespans_text(payload) != stored_lifespans {
        return Err(
            "Only a Forseti operator can set or change a client's token lifetimes. \
             Ask an administrator."
                .to_string(),
        );
    }
    check_org_client_protocol(
        payload,
        existing.and_then(|(_, c)| c.grant_types.as_deref()),
        &state.cfg.oauth.scope_descriptions,
    )?;

    // Consent adds audiences to the client on its own, so an unchanged list is saved as it is.
    let changed = existing.is_none_or(|(_, before)| {
        payload.audience.as_deref().unwrap_or_default()
            != before.audience.as_deref().unwrap_or_default()
    });
    if changed && let Some((client_id, _)) = existing {
        let operators = operator_row(state, scope, client_id).await.map_err(|e| {
            tracing::error!(error = ?e, client_id, "admin/clients: audience owner lookup failed");
            "We couldn't check who set the audience. Please try again in a moment.".to_string()
        })?;
        if operators.is_some() {
            return Err(
                "Only a Forseti operator can change the audience of this client.".to_string(),
            );
        }
    }

    let added = if changed {
        payload.audience.as_deref().unwrap_or_default()
    } else {
        &[]
    };
    for raw in added {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        let canonical =
            crate::oauth::canonical_resource(entry).unwrap_or_else(|| entry.to_string());
        let row = crate::resource_registry::find_by_resource(&state.db, &canonical)
            .await
            .map_err(|e| {
                tracing::error!(error = ?e, resource = %canonical, "admin/clients: audience lookup failed");
                "We couldn't check the audience against the resource registry. \
                 Please try again in a moment."
                    .to_string()
            })?;
        match row {
            Some(r) if r.enabled && r.org_id == *org_id => {}
            _ => {
                return Err(format!(
                    "\"{entry}\" is not an enabled resource of your organization. \
                     Register it under Resources first."
                ));
            }
        }
    }
    // Save-time check only: Hydra resolves the back-channel host again when it calls it on logout.
    for (field, raw) in [
        (
            "Back-channel logout URI",
            payload.backchannel_logout_uri.as_deref(),
        ),
        (
            "Front-channel logout URI",
            payload.frontchannel_logout_uri.as_deref(),
        ),
    ] {
        let Some(uri) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Err(e) = crate::webhook::validate_webhook_url(uri) {
            return Err(format!("{field}: {e}"));
        }
    }

    Ok(())
}

pub(super) const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Scopes an org owner may never request, whatever the operator describes.
const OPERATOR_ONLY_SCOPES: &[&str] = &["orgs", "groups"];

fn check_org_client_protocol(
    payload: &OAuthClient,
    existing_grant_types: Option<&[String]>,
    scope_descriptions: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let had_device = existing_grant_types
        .unwrap_or_default()
        .iter()
        .any(|g| g == DEVICE_CODE_GRANT);
    for grant in payload.grant_types.as_deref().unwrap_or_default() {
        let allowed = matches!(grant.as_str(), "authorization_code" | "refresh_token")
            || (grant == DEVICE_CODE_GRANT && had_device);
        if !allowed {
            return Err(format!(
                "The \"{grant}\" grant type is not available to organization clients."
            ));
        }
    }
    for rt in payload.response_types.as_deref().unwrap_or_default() {
        if rt != "code" {
            return Err(format!(
                "The \"{rt}\" response type is not available to organization clients; use \"code\"."
            ));
        }
    }
    for s in payload
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
    {
        let described = scope_descriptions.contains_key(s)
            || crate::oauth::default_scope_description(s).is_some()
            || matches!(s, "offline" | "extended_profile");
        if OPERATOR_ONLY_SCOPES.contains(&s) || !described {
            return Err(format!(
                "The \"{s}\" scope is not available to organization clients. Ask an administrator."
            ));
        }
    }
    Ok(())
}

/// Pick the `org_id` to stamp on a newly-created client's Forseti
/// metadata row. The non-obvious bit is the Forseti-scope license re-check
/// that defends against a Forseti admin whose `active_org` cookie targets
/// a non-Default org which the current license no longer covers.
pub(super) async fn resolve_create_target_org(
    state: &AppState,
    headers: &HeaderMap,
    ctx: &crate::admin::AdminCtx,
    scope: &AdminScope,
) -> String {
    if let AdminScope::Org { id, .. } = scope {
        return id.clone();
    }
    let memberships = crate::orgs::memberships_or_empty(
        crate::orgs::list_memberships(&state.db, &ctx.identity_id).await,
    );
    let active = crate::orgs::active_org(
        &memberships,
        &state.cookie_secret,
        state.cfg.orgs.active_org_cookie_ttl_seconds,
        headers,
    )
    .map(|m| m.org_id);
    match active {
        Some(org_id) if org_id != crate::orgs::DEFAULT_ORG_ID => {
            // Re-gate non-Default targets on the Orgs license. A Forseti
            // admin can still create clients without an active license,
            // but they land in Default rather than in a locked org.
            // TODO(extractor sweep): stays inline because Locked here
            // logs + falls back to Default rather than rendering upsell —
            // distinct from `gate_orgs_feature_or_upsell`'s semantics.
            let feat = state
                .license
                .feature(crate::commercial::license::Feature::Orgs);
            if matches!(feat, crate::commercial::FeatureStatus::Locked) {
                tracing::warn!(
                    target_org = %org_id,
                    "admin: create_client active-org cookie names a non-Default org but Orgs feature is locked; falling back to Default",
                );
                crate::orgs::DEFAULT_ORG_ID.to_string()
            } else {
                org_id
            }
        }
        Some(org_id) => org_id,
        None => crate::orgs::DEFAULT_ORG_ID.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::clients::form::ClientForm;

    const ACCESS_LIFESPAN: &str = "authorization_code_grant_access_token_lifespan";

    fn lifespans_form(text: &str) -> ClientForm {
        serde_json::from_value(serde_json::json!({
            "name": "App",
            "grant_types": ["authorization_code"],
            "response_types": "code",
            "scope": "openid",
            "redirect_uris": "https://app.example/cb",
            "post_logout_redirect_uris": "",
            "token_endpoint_auth_method": "client_secret_basic",
            "token_lifespans": text,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn token_lifespans_change_outside_a_named_org_only() {
        let h = crate::orgs::test_harness::OrgHarness::new().await;
        let org = |id: &str| AdminScope::Org {
            id: id.into(),
            slug: id.into(),
        };
        let (named, default) = (org("acme"), org(crate::orgs::DEFAULT_ORG_ID));
        let stored = |access: serde_json::Value| -> OAuthClient {
            serde_json::from_value(serde_json::json!({
                "client_id": "c",
                ACCESS_LIFESPAN: access,
                "authorization_code_grant_id_token_lifespan": null,
                "refresh_token_grant_refresh_token_lifespan": null,
            }))
            .unwrap()
        };
        let unset = stored(serde_json::Value::Null);
        let set = stored("1h0m0s".into());
        let same = format!("{ACCESS_LIFESPAN}=1h0m0s");
        let longer = format!("{ACCESS_LIFESPAN}=8760h");
        for (scope, existing, text, allowed) in [
            (&named, None, "", true),
            (&named, None, longer.as_str(), false),
            (&named, Some(&unset), "", true),
            (&named, Some(&unset), &longer, false),
            (&named, Some(&set), &same, true),
            (&named, Some(&set), &longer, false),
            (&named, Some(&set), "", false),
            (&default, None, &longer, true),
            (&default, Some(&set), &longer, true),
            (&AdminScope::Forseti, Some(&set), &longer, true),
        ] {
            let mut payload = lifespans_form(text)
                .to_oauth2_client(existing.cloned())
                .unwrap();
            let existing = existing.map(|c| ("c", c));
            let got = constrain_org_scoped_client(&h.state, scope, &mut payload, existing).await;
            let what = format!("{scope:?} {existing:?} {text:?}: {got:?}");
            assert_eq!(got.is_ok(), allowed, "{what}");
            if let Err(msg) = got {
                assert!(msg.contains("token lifetimes"), "{what}");
            }
        }
    }

    #[tokio::test]
    async fn the_claim_org_select_offers_every_org_with_default_first() {
        let h = crate::orgs::test_harness::OrgHarness::new().await;
        // Every name sorts before "Default", and there are more than `list_orgs` returns.
        h.sql(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 501) \
             INSERT INTO organizations (id, slug, name, created_at) \
             SELECT printf('id-%03d', i), printf('a-%03d', i), printf('A %03d', i), \
             '2026-01-01T00:00:00Z' FROM n",
        )
        .await;
        let locale = "en".parse().unwrap();
        for (selected, label) in [
            ("default", "Default (default)"),
            ("id-501", "A 501 (a-501)"),
        ] {
            let options = claim_org_options(&h.state, &locale, selected).await;
            assert_eq!(options.len(), 503, "{selected}");
            assert_eq!(options[0].value, crate::orgs::DEFAULT_ORG_ID, "{selected}");
            let chosen: Vec<_> = options.iter().filter(|o| o.selected).collect();
            assert_eq!(chosen.len(), 1, "{selected}");
            assert_eq!(chosen[0].value, selected);
            assert_eq!(chosen[0].label, label);
        }
    }

    fn client(grants: &[&str], responses: &[&str], scope: &str) -> OAuthClient {
        OAuthClient {
            grant_types: Some(grants.iter().map(|s| s.to_string()).collect()),
            response_types: Some(responses.iter().map(|s| s.to_string()).collect()),
            scope: Some(scope.to_string()),
            ..Default::default()
        }
    }

    fn check(c: &OAuthClient, existing: Option<&[String]>) -> Result<(), String> {
        check_org_client_protocol(c, existing, &Default::default())
    }

    #[test]
    fn the_code_flow_with_described_scopes_passes() {
        let c = client(
            &["authorization_code", "refresh_token"],
            &["code"],
            "openid email profile offline org",
        );
        assert!(check(&c, None).is_ok());
    }

    #[test]
    fn org_owners_cannot_request_operator_only_or_undescribed_scopes() {
        for scope in ["openid orgs", "openid groups", "openid custom:thing"] {
            let c = client(&["authorization_code"], &["code"], scope);
            assert!(check(&c, None).is_err(), "{scope} must be refused");
        }
        let mut described = std::collections::HashMap::new();
        described.insert("custom:thing".to_string(), "A thing".to_string());
        described.insert("orgs".to_string(), "Orgs".to_string());
        let c = client(&["authorization_code"], &["code"], "openid custom:thing");
        assert!(check_org_client_protocol(&c, None, &described).is_ok());
        let c = client(&["authorization_code"], &["code"], "openid orgs");
        assert!(check_org_client_protocol(&c, None, &described).is_err());
    }

    #[test]
    fn non_code_grants_and_response_types_are_refused() {
        let c = client(&["client_credentials"], &["code"], "openid");
        assert!(check(&c, None).is_err());
        let c = client(&["implicit"], &["token"], "openid");
        assert!(check(&c, None).is_err());
        let c = client(&["authorization_code"], &["code", "id_token"], "openid");
        assert!(check(&c, None).is_err());
    }

    #[test]
    fn the_device_grant_is_kept_but_never_introduced() {
        let c = client(
            &["authorization_code", DEVICE_CODE_GRANT],
            &["code"],
            "openid",
        );
        assert!(check(&c, None).is_err());
        let plain = vec!["authorization_code".to_string()];
        assert!(check(&c, Some(&plain)).is_err());
        let device = vec![DEVICE_CODE_GRANT.to_string()];
        assert!(check(&c, Some(&device)).is_ok());
    }
}
