//! Hydra wire → Forseti view-model projection for OAuth2 clients.

use crate::backend::oauth::OAuthClient;
use crate::format::humanise_timestamp;
use crate::oauth_client_metadata;

use super::presets::Preset;

/// Compact list-row projection of a Hydra client. Templates iterate over
/// these rather than the full `OAuthClient` to keep the column set predictable.
pub(super) struct ClientRow {
    pub id: String,
    pub name: String,
    pub grant_types: String,
    pub redirect_uris: String,
    /// Raw ISO timestamp preserved for `title=` hover.
    pub created_at: String,
    pub created_at_pretty: String,
    /// Preset slug from `metadata.forseti.client_type`; empty for clients
    /// created before the picker shipped.
    pub client_type: String,
    /// Human label for the preset ("MCP server" etc.), or empty.
    pub client_type_label: String,
    /// True when the Forseti row's `source == "dcr"`. Surfaced as a
    /// separate badge from the preset one — a self-registered client
    /// may also carry a preset slug, but the provenance is the more
    /// important signal for operators.
    pub self_registered: bool,
    /// True when an operator verified the client's admin or CIMD row.
    pub verified: bool,
    /// Admin email / sub recorded at the time of verification. Empty when
    /// the client is unverified (or was never explicitly verified).
    pub verified_by: String,
    /// RFC 3339 timestamp of the verification. Empty when unset.
    pub verified_at: String,
    /// True when an operator client requests `groups` or `org` and no operator has confirmed the
    /// org they come from.
    pub claim_org_unconfirmed: bool,
    /// App-template logo filename (cosmetic), resolved from the stamped
    /// `template_slug`. None → no logo tile on the row.
    pub logo: Option<&'static str>,
    /// Light-theme logo variant; None falls back to `logo`.
    pub logo_dark: Option<&'static str>,
}

/// Read `metadata.forseti.client_type` off a Hydra client. Returns the raw
/// slug ("mcp" etc.) or empty if not stamped. Clients created before this
/// feature shipped won't have it.
pub(super) fn read_client_type(c: &OAuthClient) -> String {
    c.metadata
        .as_ref()
        .and_then(|m| m.get("forseti"))
        .and_then(|p| p.get("client_type"))
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Read `metadata.forseti.require_pkce` as a bool. Defaults to false.
pub(super) fn read_require_pkce(c: &OAuthClient) -> bool {
    c.metadata
        .as_ref()
        .and_then(|m| m.get("forseti"))
        .and_then(|p| p.get("require_pkce"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// Project a Hydra client into a `ClientRow`, merging in the matching
/// Forseti-side metadata row when present. "Verified" means an operator's word:
/// an admin-vouched or reviewed CIMD row. Org-vouched clients and clients with
/// no Forseti row are not verified.
pub(super) fn project_row(
    locale: &crate::locale::LanguageIdentifier,
    c: &OAuthClient,
    meta: Option<&oauth_client_metadata::Row>,
) -> ClientRow {
    let created_at = c.created_at.clone().unwrap_or_default();
    let client_type = read_client_type(c);
    let client_type_label = Preset::from_slug(&client_type)
        .map(|p| p.label().to_string())
        .unwrap_or_default();
    let (self_registered, verified, verified_by, verified_at) = match meta {
        Some(m) => (
            m.is_self_registered(),
            m.is_admin_vouched() || m.is_reviewed_cimd(),
            m.verified_by.clone().unwrap_or_default(),
            m.verified_at.clone().unwrap_or_default(),
        ),
        None => (false, false, String::new(), String::new()),
    };
    let claim_org_unconfirmed = meta
        .is_some_and(|m| m.source == oauth_client_metadata::source::ADMIN && m.claim_org.is_none())
        && c.scope
            .as_deref()
            .unwrap_or_default()
            .split_whitespace()
            .any(|s| s == "groups" || s == "org");
    let (logo, logo_dark) = meta
        .and_then(|m| m.template_slug.as_deref())
        .and_then(crate::admin::clients::app_templates::AppTemplate::from_slug)
        .map(|t| (t.logo, t.logo_dark))
        .unwrap_or((None, None));
    ClientRow {
        id: c.client_id.clone().unwrap_or_default(),
        name: c.client_name.clone().unwrap_or_default(),
        grant_types: c.grant_types.clone().unwrap_or_default().join(", "),
        redirect_uris: c.redirect_uris.clone().unwrap_or_default().join(", "),
        created_at_pretty: humanise_timestamp(locale, &created_at),
        created_at,
        client_type,
        client_type_label,
        self_registered,
        verified,
        verified_by,
        verified_at,
        claim_org_unconfirmed,
        logo,
        logo_dark,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rowless_client_projects_unverified() {
        let locale: crate::locale::LanguageIdentifier = "en".parse().unwrap();
        let client = super::OAuthClient::default();
        assert!(!super::project_row(&locale, &client, None).verified);
    }

    fn row(src: &str) -> crate::oauth_client_metadata::Row {
        use crate::oauth_client_metadata::{Row, verification};
        Row {
            client_id: "c".to_string(),
            verification: verification::VERIFIED.to_string(),
            verified_by: None,
            verified_at: None,
            verification_revoked_by: None,
            verification_revoked_at: None,
            source: src.to_string(),
            dcr_iat_id: None,
            dcr_registered_at: None,
            created_at: String::new(),
            audience: None,
            resource_url: None,
            org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
            template_slug: None,
            cimd_doc_hash: None,
            claim_org: None,
            grants_outdated: None,
        }
    }

    #[test]
    fn the_template_slug_picks_the_logo_and_an_unknown_one_shows_none() {
        let locale: crate::locale::LanguageIdentifier = "en".parse().unwrap();
        let client = super::OAuthClient::default();
        for (slug, want) in [("sortello", Some("sortello.svg")), ("kenning", None)] {
            let mut meta = row(crate::oauth_client_metadata::source::ADMIN);
            meta.template_slug = Some(slug.to_string());
            let got = super::project_row(&locale, &client, Some(&meta)).logo;
            assert_eq!(got, want, "{slug}");
        }
    }

    #[test]
    fn an_unconfirmed_claim_org_shows_where_groups_or_org_is_in_scope() {
        use crate::oauth_client_metadata::source;
        let locale: crate::locale::LanguageIdentifier = "en".parse().unwrap();
        for (src, scope, claim_org, want) in [
            (source::ADMIN, "openid groups", None, true),
            (source::ADMIN, "org openid", None, true),
            (source::ADMIN, "openid orgs", None, false),
            (source::ADMIN, "openid groups", Some("default"), false),
            (source::ADMIN, "openid groups", Some("*"), false),
            (source::ORG, "openid org", None, false),
        ] {
            let client = super::OAuthClient {
                scope: Some(scope.to_string()),
                ..Default::default()
            };
            let mut meta = row(src);
            meta.claim_org = claim_org.map(str::to_string);
            let got = super::project_row(&locale, &client, Some(&meta)).claim_org_unconfirmed;
            assert_eq!(got, want, "{src} {scope} {claim_org:?}");
        }
    }

    #[test]
    fn verified_reflects_operator_review_of_admin_and_cimd_rows_only() {
        use crate::oauth_client_metadata::source;
        let locale: crate::locale::LanguageIdentifier = "en".parse().unwrap();
        let client = super::OAuthClient::default();
        for (src, want) in [
            (source::ADMIN, true),
            (source::CIMD, true),
            (source::ORG, false),
        ] {
            let verified = super::project_row(&locale, &client, Some(&row(src))).verified;
            assert_eq!(verified, want, "verified {src} row");
        }
    }
}
