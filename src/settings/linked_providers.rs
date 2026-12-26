//! `/settings/linked-providers` — link / unlink upstream OIDC providers.
//!
//! The Kratos settings flow only surfaces actionable link/unlink submit nodes,
//! and it *suppresses* the unlink node when OIDC is the identity's sole
//! credential. So the flow alone can't tell us what's actually linked. We also
//! fetch the full identity (admin API) to read the linked provider set and
//! detect the sole-credential case, degrading to flow-nodes-only if that fails.

use std::collections::{BTreeSet, HashMap};

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;

use crate::FlowQuery;
use crate::backend::IdentityBackend;
use crate::backend::identity::{Identity, Session};
use crate::flow_view::{Flow, InputView, MessageView, translate_inputs, translate_messages};
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

use super::{SettingsSection, fetch_settings_subpage, oidc_links_db};

/// What the right-hand side of a provider row offers.
pub(crate) enum RowAction {
    /// An unlink submit node exists; render a destructive form.
    Unlink,
    /// A link submit node exists; render a secondary "Link" form.
    Link,
    /// Linked but Kratos withholds the unlink node (sole credential).
    UnlinkBlockedSoleCredential,
    /// Nothing actionable (e.g. linked with no unlink node and not sole).
    None,
}

/// One provider's row in the linked-providers list.
pub(crate) struct LinkedProviderRow {
    pub(crate) provider_id: String,
    pub(crate) display_name: String,
    pub(crate) icon_svg: &'static str,
    pub(crate) linked: bool,
    /// Friendly "first connected" date, when known.
    pub(crate) connected_at: Option<String>,
    pub(crate) action: RowAction,
    /// Submit node name/value for the Link/Unlink forms (empty otherwise).
    pub(crate) action_name: String,
    pub(crate) action_value: String,
}

#[derive(Template)]
#[template(path = "settings_linked_providers.html")]
pub(crate) struct SettingsLinkedProvidersTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) form_action: String,
    pub(crate) form_method: String,
    pub(crate) flow_messages: Vec<MessageView>,
    pub(crate) hidden_defaults: Vec<InputView>,
    pub(crate) rows: Vec<LinkedProviderRow>,
    pub(crate) referrer_banner: Option<crate::handoff::ReferrerBannerView>,
}

pub(crate) async fn settings_linked_providers(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    sess: crate::extractors::RequireSession,
    csrf: crate::extractors::Csrf,
    banner: crate::handoff::ReferrerBanner,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    match fetch_settings_subpage(
        &state,
        &headers,
        &query,
        SettingsSection::LinkedProviders,
        &sess,
        &locale,
    )
    .await
    {
        Ok((session, flow)) => {
            // Linking POSTs to the identity backend, which 303s on to the provider.
            let auth_origins = crate::oidc_providers::flow_auth_origins(&flow, &state.cfg.identity);
            let memberships = crate::orgs::memberships_or_empty(
                crate::orgs::list_memberships(&state.db, &sess.identity_id).await,
            );
            render_linked_providers(
                &state,
                &memberships,
                &headers,
                &csrf.0,
                &sess.identity_id,
                &session,
                &flow,
                &auth_origins,
                banner.0,
                locale,
            )
            .await
        }
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_arguments)]
async fn render_linked_providers(
    state: &AppState,
    memberships: &[crate::orgs::Membership],
    headers: &HeaderMap,
    csrf_token: &str,
    identity_id: &str,
    session: &Session,
    flow: &Flow,
    auth_origins: &[String],
    referrer_banner: Option<crate::handoff::ReferrerBannerView>,
    locale: crate::locale::LanguageIdentifier,
) -> Response {
    let mut hidden_defaults = flow.default_hidden();
    let mut oidc_nodes: Vec<InputView> = flow.inputs("oidc").cloned().collect();
    translate_inputs(&mut hidden_defaults, &locale);
    translate_inputs(&mut oidc_nodes, &locale);
    let mut msgs = flow.messages.clone();
    translate_messages(&mut msgs, &locale);

    // Kratos names oidc submit nodes `link` / `unlink`, with the provider id as
    // the value. Map each by provider id so rows can find their action node.
    let mut link_nodes: HashMap<String, String> = HashMap::new();
    let mut unlink_nodes: HashMap<String, String> = HashMap::new();
    for n in &oidc_nodes {
        if n.input_type != "submit" && n.input_type != "button" {
            continue;
        }
        match n.name.as_str() {
            "link" => {
                link_nodes.insert(n.value.clone(), n.name.clone());
            }
            "unlink" => {
                unlink_nodes.insert(n.value.clone(), n.name.clone());
            }
            _ => {}
        }
    }

    // Full identity (admin API) reveals the actual linked set + whether OIDC is
    // the sole credential. Degrade to flow-nodes-only if it can't be fetched.
    let identity = state
        .identity
        .admin_get_identity_full(identity_id)
        .await
        .ok();
    let (linked_set, sole_credential_flag) = match &identity {
        Some(id) => (linked_provider_ids(id), sole_credential(id)),
        None => (BTreeSet::new(), false),
    };
    let identity_available = identity.is_some();

    let dates = link_dates(&state.db, identity_id, &linked_set).await;

    // Providers to render = linked set ∪ flow link/unlink node values.
    let mut providers: BTreeSet<String> = linked_set.clone();
    providers.extend(link_nodes.keys().cloned());
    providers.extend(unlink_nodes.keys().cloned());

    let mut rows: Vec<LinkedProviderRow> = providers
        .into_iter()
        .map(|provider| {
            // With the identity, the linked set is authoritative; without it, an
            // unlink node from Kratos is the only "is linked" signal we have.
            let linked = if identity_available {
                linked_set.contains(&provider)
            } else {
                unlink_nodes.contains_key(&provider)
            };
            let (action, action_name, action_value) = if linked {
                if let Some(name) = unlink_nodes.get(&provider) {
                    (RowAction::Unlink, name.clone(), provider.clone())
                } else if sole_credential_flag {
                    (
                        RowAction::UnlinkBlockedSoleCredential,
                        String::new(),
                        String::new(),
                    )
                } else {
                    (RowAction::None, String::new(), String::new())
                }
            } else if let Some(name) = link_nodes.get(&provider) {
                (RowAction::Link, name.clone(), provider.clone())
            } else {
                (RowAction::None, String::new(), String::new())
            };
            let connected_at = if linked {
                dates.get(&provider).map(|ts| crate::format::short_date(ts))
            } else {
                None
            };
            LinkedProviderRow {
                display_name: crate::oidc_providers::display_name(&provider),
                icon_svg: crate::oidc_providers::icon_svg(&provider),
                linked,
                connected_at,
                action,
                action_name,
                action_value,
                provider_id: provider,
            }
        })
        .collect();
    // Linked providers first, then alphabetical for a stable order.
    rows.sort_by(|a, b| (!a.linked, &a.provider_id).cmp(&(!b.linked, &b.provider_id)));

    let mut resp = render(&SettingsLinkedProvidersTemplate {
        chrome: PageChrome::from_parts_themed(
            state,
            memberships,
            headers,
            session.email(),
            session.addresses(),
            csrf_token.to_string(),
            locale,
        ),
        form_action: flow.form_action.clone(),
        form_method: flow.form_method.clone(),
        flow_messages: msgs,
        hidden_defaults,
        rows,
        referrer_banner,
    });
    crate::app::allow_form_action_to(&mut resp, auth_origins);
    resp
}

/// First-seen date per provider; a linked provider without one is recorded
/// as seen now.
async fn link_dates(
    db: &crate::db::DbPool,
    identity_id: &str,
    linked: &BTreeSet<String>,
) -> HashMap<String, String> {
    let mut dates: HashMap<String, String> =
        match oidc_links_db::list_for_identity(db, identity_id).await {
            Ok(rows) => rows.into_iter().collect(),
            Err(e) => {
                tracing::warn!(error = ?e, "oidc_links read failed");
                return HashMap::new();
            }
        };
    let unseen = unseen_providers(linked, &dates);
    if unseen.is_empty() {
        return dates;
    }
    let now = crate::db::now_rfc3339();
    match oidc_links_db::record_missing(db, identity_id, &unseen, &now).await {
        Ok(()) => dates.extend(unseen.into_iter().map(|p| (p, now.clone()))),
        Err(e) => tracing::warn!(error = ?e, "oidc_links record failed"),
    }
    dates
}

fn unseen_providers(linked: &BTreeSet<String>, dates: &HashMap<String, String>) -> Vec<String> {
    linked
        .iter()
        .filter(|p| !dates.contains_key(*p))
        .cloned()
        .collect()
}

/// Linked provider ids from the identity's `oidc` credential. Reads both the
/// typed `config.providers[].provider` and the `identifiers` ("provider:subject")
/// shapes, since Kratos versions vary in which they populate.
pub(crate) fn linked_provider_ids(identity: &Identity) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Some(oidc) = identity.credentials.as_ref().and_then(|c| c.get("oidc")) else {
        return set;
    };
    if let Some(arr) = oidc
        .config
        .as_ref()
        .and_then(|c| c.get("providers"))
        .and_then(|p| p.as_array())
    {
        for p in arr {
            if let Some(id) = p.get("provider").and_then(|v| v.as_str())
                && !id.is_empty()
            {
                set.insert(id.to_string());
            }
        }
    }
    if let Some(ids) = oidc.identifiers.as_ref() {
        for id in ids {
            if let Some((prov, _)) = id.split_once(':')
                && !prov.is_empty()
            {
                set.insert(prov.to_string());
            }
        }
    }
    set
}

/// True when a credential method carries real enrolment data, not just the
/// identifier reservation Kratos seeds for an OIDC-created identity (whose
/// password/webauthn/code entries exist with empty `config`).
pub(crate) fn credential_enrolled(
    method: &str,
    cred: &crate::backend::identity::Credential,
) -> bool {
    let config = cred.config.as_ref();
    let non_empty_str = |key: &str| {
        config
            .and_then(|c| c.get(key))
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false)
    };
    let non_empty_arr = |key: &str| {
        config
            .and_then(|c| c.get(key))
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    };
    match method {
        // An imported password has no hash until Kratos's migration hook accepts it at a sign-in.
        "password" => {
            non_empty_str("hashed_password")
                || config.is_some_and(|c| c["use_password_migration_hook"] == true)
        }
        "webauthn" | "passkey" => non_empty_arr("credentials"),
        "lookup_secret" => non_empty_arr("recovery_codes"),
        "totp" => non_empty_str("totp_url"),
        _ => false,
    }
}

/// True when OIDC is the identity's only real sign-in method: the backend's
/// answer when it gives one, else at least one OIDC provider is linked and no
/// other credential is actually enrolled.
pub(crate) fn sole_credential(identity: &Identity) -> bool {
    if let Some(sole) = identity.sole_sign_in_is_oidc {
        return sole;
    }
    if linked_provider_ids(identity).is_empty() {
        return false;
    }
    let Some(creds) = identity.credentials.as_ref() else {
        return false;
    };
    !creds
        .iter()
        .any(|(method, cred)| method != "oidc" && credential_enrolled(method, cred))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::identity::Credential;
    use serde_json::json;

    fn cred(identifiers: &[&str], config: serde_json::Value) -> Credential {
        Credential {
            identifiers: Some(identifiers.iter().map(ToString::to_string).collect()),
            config: Some(config),
            ..Default::default()
        }
    }

    fn identity(creds: Vec<(&str, Credential)>) -> Identity {
        Identity {
            credentials: Some(creds.into_iter().map(|(k, c)| (k.to_string(), c)).collect()),
            ..Default::default()
        }
    }

    /// OIDC-created identity: oidc linked, and password/webauthn present only as
    /// identifier reservations (empty config).
    fn oidc_only() -> Identity {
        identity(vec![
            (
                "oidc",
                cred(
                    &["github:12345"],
                    json!({ "providers": [{ "provider": "github", "subject": "12345" }] }),
                ),
            ),
            ("password", cred(&["user@example.com"], json!({}))),
            (
                "webauthn",
                cred(&["user@example.com"], json!({ "user_handle": "abc=" })),
            ),
        ])
    }

    /// Same identity but with a real password enrolled.
    fn oidc_plus_password() -> Identity {
        identity(vec![
            (
                "oidc",
                cred(
                    &["github:12345"],
                    json!({ "providers": [{ "provider": "github", "subject": "12345" }] }),
                ),
            ),
            (
                "password",
                Credential {
                    config: Some(json!({ "hashed_password": "$argon2id$..." })),
                    ..Default::default()
                },
            ),
        ])
    }

    #[tokio::test]
    async fn link_dates_records_only_providers_without_a_date() {
        let db = crate::db::test_pool().await;
        let linked: BTreeSet<String> = ["github", "google"].map(String::from).into();
        let first = link_dates(&db, "ident-1", &linked).await;
        assert_eq!(first.len(), 2);
        assert_eq!(
            oidc_links_db::list_for_identity(&db, "ident-1")
                .await
                .unwrap()
                .into_iter()
                .collect::<HashMap<_, _>>(),
            first
        );
        assert!(unseen_providers(&linked, &first).is_empty());
        assert_eq!(link_dates(&db, "ident-1", &linked).await, first);
    }

    #[test]
    fn linked_provider_ids_reads_config_and_identifiers() {
        let ids = linked_provider_ids(&oidc_only());
        assert!(ids.contains("github"));
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn sole_credential_true_for_oidc_only() {
        assert!(sole_credential(&oidc_only()));
    }

    #[test]
    fn sole_credential_false_with_real_password() {
        assert!(!sole_credential(&oidc_plus_password()));
    }

    /// An imported account whose password still waits for Kratos's migration hook.
    #[test]
    fn sole_credential_false_with_a_password_to_migrate() {
        let mut imported = oidc_only();
        let config = json!({ "hashed_password": "", "use_password_migration_hook": true });
        let creds = imported.credentials.as_mut().unwrap();
        creds.insert("password".to_string(), cred(&["user@example.com"], config));
        assert!(!sole_credential(&imported));
    }

    #[test]
    fn sole_credential_takes_the_backend_fact_over_credential_configs() {
        let stated = |identity: Identity, sole| Identity {
            sole_sign_in_is_oidc: Some(sole),
            ..identity
        };
        assert!(!sole_credential(&stated(oidc_only(), false)));
        assert!(sole_credential(&stated(oidc_plus_password(), true)));
    }
}
