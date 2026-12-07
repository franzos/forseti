//! Display names and inline brand marks for upstream OIDC providers. Kratos
//! passes the raw provider id (e.g. `github`) with no display label or icon, so
//! login buttons and the linked-providers page resolve both here. Resolve to
//! concrete strings in Rust; templates never call these directly.

/// Human-facing provider name. Known ids get their canonical casing; unknown
/// ids fall back to a first-letter capitalisation of the id.
pub(crate) fn display_name(provider_id: &str) -> String {
    match provider_id {
        "github" => "GitHub".to_string(),
        "google" => "Google".to_string(),
        "microsoft" => "Microsoft".to_string(),
        "gitlab" => "GitLab".to_string(),
        "apple" => "Apple".to_string(),
        "facebook" => "Facebook".to_string(),
        other => capitalize_first(other),
    }
}

/// The discovery document's `idp_hints_supported` value: one `{id, name}` per
/// provider an `idp_hint` can name. `None` when there are none.
pub(crate) fn idp_hints_supported(provider_ids: &[String]) -> Option<serde_json::Value> {
    if provider_ids.is_empty() {
        return None;
    }
    Some(
        provider_ids
            .iter()
            .map(|id| serde_json::json!({ "id": id, "name": display_name(id) }))
            .collect(),
    )
}

/// Origin the browser lands on when a provider button is submitted. Kratos
/// owns the upstream endpoints and never surfaces them in the flow, so the
/// four providers `forseti-config oidc enable` supports are pinned here.
///
/// Needed because the button is a submit inside the Kratos form: the POST 303s
/// on to the provider, and `form-action` is enforced across that redirect. An
/// origin missing here means the browser drops the hop and the user sits on an
/// unchanged sign-in page. Providers added to `kratos.yml` by hand — and hosts
/// a provider bounces to (Entra sending a personal account to `login.live.com`,
/// say) — belong in `[security].extra_form_action`.
pub(crate) fn auth_origin(provider_id: &str) -> Option<&'static str> {
    Some(match provider_id {
        "google" => "https://accounts.google.com",
        "github" => "https://github.com",
        "microsoft" => "https://login.microsoftonline.com",
        "apple" => "https://appleid.apple.com",
        _ => return None,
    })
}

/// Every known provider origin reachable from this flow's OIDC buttons.
/// Covers sign-in/sign-up (`provider` nodes) and linking an account (`link`),
/// whose values are raw provider ids. `unlink` is excluded: it resolves at
/// the identity backend and never bounces to the provider. A provider in
/// `[[identity.oidc_providers]]` maps to its issuer origin (GitHub: its own).
pub(crate) fn flow_auth_origins(
    flow: &crate::flow_view::Flow,
    identity: &crate::config::IdentityConfig,
) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for node in flow.inputs("oidc") {
        if !matches!(node.name.as_str(), "provider" | "link") {
            continue;
        }
        if let Some(origin) = configured_origin(identity, &node.value)
            .or_else(|| auth_origin(&node.value).map(str::to_string))
            && !origins.contains(&origin)
        {
            origins.push(origin);
        }
    }
    origins
}

#[cfg(feature = "identity-native")]
fn configured_origin(identity: &crate::config::IdentityConfig, id: &str) -> Option<String> {
    use crate::config::OidcProviderKind;
    let provider = identity.oidc_providers.iter().find(|p| p.id == id)?;
    match provider.kind {
        OidcProviderKind::Github => auth_origin("github").map(str::to_string),
        OidcProviderKind::Oidc => url::Url::parse(provider.issuer.as_deref()?)
            .ok()
            .map(|u| u.origin().ascii_serialization()),
    }
}

#[cfg(not(feature = "identity-native"))]
fn configured_origin(_: &crate::config::IdentityConfig, _: &str) -> Option<String> {
    None
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Inline 18x18 brand mark for a provider, monochrome via `fill="currentColor"`
/// so it tracks the surrounding text colour. Unknown ids get a generic globe.
pub(crate) fn icon_svg(provider_id: &str) -> &'static str {
    match provider_id {
        "github" => GITHUB,
        "google" => GOOGLE,
        "microsoft" => MICROSOFT,
        "apple" => APPLE,
        _ => FALLBACK,
    }
}

const GITHUB: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.65 7.65 0 0 1 2-.27c.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>"#;

const GOOGLE: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12.24 10.4v3.32h4.62c-.2 1.2-.83 2.22-1.77 2.9v2.4h2.86c1.68-1.55 2.65-3.83 2.65-6.54 0-.63-.06-1.24-.16-1.82H12.24z"/><path d="M12.24 21c2.4 0 4.41-.8 5.88-2.16l-2.86-2.22c-.8.54-1.82.86-3.02.86-2.32 0-4.29-1.57-4.99-3.68H4.29v2.31C5.75 18.98 8.77 21 12.24 21z"/><path d="M7.25 13.8a5.4 5.4 0 0 1 0-3.44V8.05H4.29A8.96 8.96 0 0 0 3.34 12c0 1.45.35 2.82.95 4.03l2.96-2.23z"/><path d="M12.24 6.58c1.31 0 2.48.45 3.4 1.33l2.54-2.54C16.65 3.9 14.64 3 12.24 3 8.77 3 5.75 5.02 4.29 7.97l2.96 2.31c.7-2.11 2.67-3.7 4.99-3.7z"/></svg>"#;

const MICROSOFT: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M3 3h8.5v8.5H3V3zm9.5 0H21v8.5h-8.5V3zM3 12.5h8.5V21H3v-8.5zm9.5 0H21V21h-8.5v-8.5z"/></svg>"#;

const APPLE: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M16.37 12.77c.02 2.4 2.1 3.2 2.13 3.21-.02.06-.33 1.14-1.1 2.26-.66.97-1.35 1.93-2.44 1.95-1.07.02-1.41-.63-2.63-.63-1.22 0-1.6.61-2.61.65-1.05.04-1.85-1.05-2.51-2.01-1.36-1.97-2.4-5.57-1-8 .69-1.2 1.93-1.97 3.28-1.99 1.03-.02 2 .69 2.63.69.63 0 1.81-.86 3.05-.73.52.02 1.98.21 2.92 1.58-.08.05-1.74 1.02-1.72 3.02M14.4 5.2c.56-.67.94-1.61.84-2.55-.81.03-1.79.54-2.36 1.22-.51.6-.96 1.55-.84 2.47.9.07 1.81-.46 2.36-1.14"/></svg>"#;

const FALLBACK: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><line x1="2" y1="12" x2="22" y2="12"></line><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"></path></svg>"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_name_known_ids() {
        assert_eq!(display_name("github"), "GitHub");
        assert_eq!(display_name("google"), "Google");
        assert_eq!(display_name("microsoft"), "Microsoft");
    }

    #[test]
    fn flow_auth_origins_maps_provider_buttons() {
        let flow = crate::flow_json::project(&serde_json::json!({"ui": {"nodes": [
            {"group": "default", "type": "input", "attributes": {"name": "csrf_token", "type": "hidden", "value": "x"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "provider", "type": "submit", "value": "google"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "provider", "type": "submit", "value": "github"}},
        ]}}));
        let origins = flow_auth_origins(&flow, &crate::config::IdentityConfig::default());
        assert!(origins.iter().any(|o| o == "https://accounts.google.com"));
        assert!(origins.iter().any(|o| o == "https://github.com"));
        assert_eq!(origins.len(), 2);
    }

    /// The linked-providers page names its nodes `link` / `unlink`, and an
    /// upstream Forseti can't map contributes nothing rather than a bad source.
    #[test]
    fn flow_auth_origins_covers_link_nodes_and_skips_unknown() {
        let flow = crate::flow_json::project(&serde_json::json!({"ui": {"nodes": [
            {"group": "oidc", "type": "input", "attributes": {"name": "link", "type": "submit", "value": "apple"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "unlink", "type": "submit", "value": "okta"}},
        ]}}));
        assert_eq!(
            flow_auth_origins(&flow, &crate::config::IdentityConfig::default()),
            vec!["https://appleid.apple.com"]
        );
    }

    /// Configured providers resolve to their issuer origin, which wins over the
    /// pinned table, and to github.com for `kind = "github"`.
    #[cfg(feature = "identity-native")]
    #[test]
    fn flow_auth_origins_maps_configured_providers() {
        use crate::config::{IdentityConfig, OidcProviderConfig, OidcProviderKind};
        let provider = |id: &str, kind, issuer: Option<&str>| OidcProviderConfig {
            id: id.into(),
            kind,
            issuer: issuer.map(str::to_string),
            client_id: "c".into(),
            client_secret: Some("s".into()),
            client_secret_env: None,
            scopes: None,
            id_token_signed_response_alg: None,
        };
        let identity = IdentityConfig {
            oidc_providers: vec![
                provider(
                    "playground",
                    OidcProviderKind::Oidc,
                    Some("https://idp.example.com:8443/realms/x"),
                ),
                provider(
                    "google",
                    OidcProviderKind::Oidc,
                    Some("https://google.example"),
                ),
                provider("gh", OidcProviderKind::Github, None),
            ],
            ..IdentityConfig::default()
        };
        let flow = crate::flow_json::project(&serde_json::json!({"ui": {"nodes": [
            {"group": "oidc", "type": "input", "attributes": {"name": "provider", "type": "submit", "value": "playground"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "link", "type": "submit", "value": "google"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "provider", "type": "submit", "value": "gh"}},
            {"group": "oidc", "type": "input", "attributes": {"name": "unlink", "type": "submit", "value": "other"}},
        ]}}));
        assert_eq!(
            flow_auth_origins(&flow, &identity),
            [
                "https://idp.example.com:8443",
                "https://google.example",
                "https://github.com"
            ]
        );
    }

    #[test]
    fn display_name_unknown_capitalises_first() {
        assert_eq!(display_name("okta"), "Okta");
        assert_eq!(display_name(""), "");
    }

    #[test]
    fn icon_svg_known_and_fallback() {
        assert_eq!(icon_svg("github"), GITHUB);
        assert_eq!(icon_svg("apple"), APPLE);
        // Unknown provider gets the generic globe mark.
        assert_eq!(icon_svg("okta"), FALLBACK);
    }
}
