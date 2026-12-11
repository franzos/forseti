//! Form deserialisation + JSON-merge surgery for the OAuth2 client form.
//!
//! Both `create` and `update` POST into the same `ClientForm`. The
//! `to_oauth2_client` worker round-trips through the existing Hydra
//! payload so an update touches only the fields the operator actually
//! filled in.

use serde::Deserialize;

use crate::backend::oauth::{LIFESPAN_FIELDS, OAuthClient};

/// The client field that picks the signing algorithm of the client's tokens on native OAuth.
pub(super) const ID_TOKEN_ALG: &str = "id_token_signed_response_alg";
/// The client's public JWK Set and its URL, on native OAuth.
pub(super) const JWKS: &str = "jwks";
pub(super) const JWKS_URI: &str = "jwks_uri";
/// The client's registered request object URIs, on native OAuth.
pub(super) const REQUEST_URIS: &str = "request_uris";

const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The grants `client_form.html` and `client_show.html` have a checkbox for; the JWT bearer one is
/// rendered on native OAuth builds only.
const FORM_GRANTS: &[&str] = &[
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:device_code",
    JWT_BEARER,
];

/// Whether this build renders a checkbox for `grant`.
fn renders_grant(grant: &str) -> bool {
    FORM_GRANTS.contains(&grant) && (cfg!(feature = "oauth-native") || grant != JWT_BEARER)
}

const PRIVATE_KEY_JWT: &str = "private_key_jwt";

/// The token endpoint auth methods the client forms list; `private_key_jwt` is listed on native
/// OAuth builds only. Any other stored method renders as an extra option of its own.
const FORM_AUTH_METHODS: &[&str] = &[
    "client_secret_post",
    "client_secret_basic",
    "none",
    PRIVATE_KEY_JWT,
];

/// Whether this build lists `method` in the token endpoint auth method select.
pub(super) fn lists_auth_method(method: &str) -> bool {
    FORM_AUTH_METHODS.contains(&method)
        && (cfg!(feature = "oauth-native") || method != PRIVATE_KEY_JWT)
}

/// A token lifespans line that is not `field=value` with a known field, or repeats a field.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BadLifespanLine(pub(crate) String);

/// The `field=value` lines of the token lifespans textarea.
fn parse_lifespans(raw: &str) -> Result<Vec<(&'static str, &str)>, BadLifespanLine> {
    let mut parsed: Vec<(&'static str, &str)> = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let bad = || BadLifespanLine(line.to_string());
        let (name, value) = line.split_once('=').ok_or_else(bad)?;
        let (name, value) = (name.trim(), value.trim());
        let field = LIFESPAN_FIELDS
            .into_iter()
            .find(|f| *f == name)
            .ok_or_else(bad)?;
        if value.is_empty() || parsed.iter().any(|(f, _)| *f == field) {
            return Err(bad());
        }
        parsed.push((field, value));
    }
    Ok(parsed)
}

/// The lifespans `c` sets, one `field=value` line each, for the token lifespans textarea.
pub(super) fn lifespans_text(c: &OAuthClient) -> String {
    LIFESPAN_FIELDS
        .into_iter()
        .filter_map(|f| {
            let value = c.extra.get(f)?.as_str()?;
            Some(format!("{f}={value}"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Deserialize)]
pub(crate) struct ClientForm {
    pub(super) name: String,
    /// Each checked grant in the form posts a separate `grant_types=<value>`
    /// entry; `serde_html_form` (via `axum_extra::Form`) collects them
    /// into a Vec. Unchecked → omitted entirely → empty Vec.
    #[serde(default)]
    pub(super) grant_types: Vec<String>,
    pub(super) response_types: String,
    pub(super) scope: String,
    pub(super) redirect_uris: String,
    pub(super) post_logout_redirect_uris: String,
    /// OIDC back-channel logout URI — Hydra POSTs a signed logout token here
    /// when the user ends their session. Optional; blank disables fan-out
    /// to this client.
    #[serde(default)]
    pub(super) backchannel_logout_uri: String,
    /// OIDC front-channel logout URI, loaded in an iframe when the user signs
    /// out. Optional; blank disables.
    #[serde(default)]
    pub(super) frontchannel_logout_uri: String,
    /// Whether `sid` must be included in the back-channel logout token.
    /// Checkbox — absent = false.
    #[serde(default)]
    pub(super) backchannel_logout_session_required: Option<String>,
    /// Whether `iss` + `sid` must be included on the front-channel logout
    /// URL. Checkbox — absent = false.
    #[serde(default)]
    pub(super) frontchannel_logout_session_required: Option<String>,
    pub(super) token_endpoint_auth_method: String,
    /// RS256 or ES256; rendered on native OAuth builds only.
    #[serde(default)]
    pub(super) id_token_signed_response_alg: String,
    /// The client's public JWK Set as JSON; rendered on native OAuth builds only.
    #[serde(default)]
    pub(super) jwks: String,
    /// URL of the client's JWK Set; rendered on native OAuth builds only.
    #[serde(default)]
    pub(super) jwks_uri: String,
    /// One `request_uri` per line; rendered on native OAuth builds only.
    #[serde(default)]
    pub(super) request_uris: String,
    /// Multi-line audience list. Parsed with the same comma/whitespace
    /// rule as redirect_uris.
    #[serde(default)]
    pub(super) audience: String,
    /// One `field=value` per line, each field one of [`LIFESPAN_FIELDS`].
    #[serde(default)]
    pub(super) token_lifespans: String,
    #[serde(default)]
    pub(super) require_pkce: Option<String>,
    #[serde(default)]
    pub(super) skip_consent: Option<String>,
    /// `client.metadata.forseti.account_deletion_url`. Empty string clears it.
    #[serde(default)]
    pub(super) account_deletion_url: String,
    /// Hidden picker input: preset slug ("mcp" etc.), stamped into
    /// `metadata.forseti.client_type`. Empty on legacy edits.
    #[serde(default)]
    pub(super) client_type: String,
    /// Hidden picker input: app-template slug. Only used to re-render the
    /// template note banner on validation re-render; not persisted.
    #[serde(default)]
    pub(super) template: String,
}

impl ClientForm {
    pub(super) fn require_pkce_flag(&self) -> bool {
        matches!(self.require_pkce.as_deref(), Some("on") | Some("true"))
    }

    pub(super) fn skip_consent_flag(&self) -> bool {
        matches!(self.skip_consent.as_deref(), Some("on") | Some("true"))
    }

    pub(super) fn backchannel_logout_session_required_flag(&self) -> bool {
        matches!(
            self.backchannel_logout_session_required.as_deref(),
            Some("on") | Some("true")
        )
    }

    pub(super) fn frontchannel_logout_session_required_flag(&self) -> bool {
        matches!(
            self.frontchannel_logout_session_required.as_deref(),
            Some("on") | Some("true")
        )
    }

    pub(super) fn to_oauth2_client(
        &self,
        existing: Option<OAuthClient>,
    ) -> Result<OAuthClient, BadLifespanLine> {
        let lifespans = parse_lifespans(&self.token_lifespans)?;
        let editing = existing.is_some();
        let mut c = existing.unwrap_or_default();
        self.merge_form_into_client(&mut c, editing);
        self.merge_forseti_metadata(&mut c);
        // The textarea is rendered with the stored values, so a field left out clears it.
        for field in LIFESPAN_FIELDS {
            c.extra.remove(field);
        }
        for (field, value) in lifespans {
            c.extra.insert(field.to_string(), value.into());
        }
        Ok(c)
    }

    /// Apply top-level OAuth2 client fields from the form onto `c`.
    ///
    /// On update (`editing = true`), an empty form field means "leave
    /// alone" rather than "clear". Without this, an admin who saves the
    /// show page after editing only the name would wipe out grant_types,
    /// scope, redirect_uris, etc. Create-time still accepts empty fields
    /// (they round-trip to Hydra as-is).
    fn merge_form_into_client(&self, c: &mut OAuthClient, editing: bool) {
        let trim_list = |s: &str| -> Vec<String> {
            s.split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        };
        let parse_list = |raw: &str, current: Option<&Vec<String>>| -> Vec<String> {
            if editing && raw.trim().is_empty() {
                current.cloned().unwrap_or_default()
            } else {
                trim_list(raw)
            }
        };
        let parse_string = |raw: &str, current: Option<&String>| -> String {
            if editing && raw.trim().is_empty() {
                current.cloned().unwrap_or_default()
            } else {
                raw.trim().to_string()
            }
        };
        // Variant of parse_string for `Option<String>` client fields where the
        // canonical "unset" representation is `None` (not `Some("")`).
        // Matches the URI fields that Hydra omits from its payload when
        // unset (`backchannel_logout_uri`, `frontchannel_logout_uri`).
        let parse_optional = |raw: &str, current: Option<&String>| -> Option<String> {
            if editing && raw.trim().is_empty() {
                current.cloned()
            } else {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
        };

        c.client_name = Some(parse_string(&self.name, c.client_name.as_ref()));
        // Grants are checkboxes: an unchecked box drops its grant, a grant
        // without a box is kept.
        let unrendered = c
            .grant_types
            .iter()
            .flatten()
            .filter(|g| !renders_grant(g) && !self.grant_types.contains(g))
            .cloned();
        c.grant_types = Some(self.grant_types.iter().cloned().chain(unrendered).collect());
        c.response_types = Some(parse_list(&self.response_types, c.response_types.as_ref()));
        c.scope = Some(parse_string(&self.scope, c.scope.as_ref()));
        c.redirect_uris = Some(parse_list(&self.redirect_uris, c.redirect_uris.as_ref()));
        c.post_logout_redirect_uris = Some(parse_list(
            &self.post_logout_redirect_uris,
            c.post_logout_redirect_uris.as_ref(),
        ));
        c.backchannel_logout_uri = parse_optional(
            &self.backchannel_logout_uri,
            c.backchannel_logout_uri.as_ref(),
        );
        c.frontchannel_logout_uri = parse_optional(
            &self.frontchannel_logout_uri,
            c.frontchannel_logout_uri.as_ref(),
        );
        // Checkboxes — absence means false; always honour the form.
        c.backchannel_logout_session_required =
            Some(self.backchannel_logout_session_required_flag());
        c.frontchannel_logout_session_required =
            Some(self.frontchannel_logout_session_required_flag());
        c.token_endpoint_auth_method = Some(parse_string(
            &self.token_endpoint_auth_method,
            c.token_endpoint_auth_method.as_ref(),
        ));
        let alg = self.id_token_signed_response_alg.trim();
        if cfg!(feature = "oauth-native") && !alg.is_empty() {
            c.extra.insert(
                ID_TOKEN_ALG.to_string(),
                serde_json::Value::String(alg.to_string()),
            );
        }
        // The key and request URI fields are rendered with the stored values, so an empty one
        // clears it.
        if cfg!(feature = "oauth-native") {
            c.extra.remove(JWKS);
            c.extra.remove(JWKS_URI);
            let jwks = self.jwks.trim();
            if !jwks.is_empty() {
                // Text that isn't JSON goes to the store as a string, which refuses it.
                let set = serde_json::from_str(jwks)
                    .unwrap_or_else(|_| serde_json::Value::String(jwks.to_string()));
                c.extra.insert(JWKS.to_string(), set);
            }
            let uri = self.jwks_uri.trim();
            if !uri.is_empty() {
                c.extra.insert(
                    JWKS_URI.to_string(),
                    serde_json::Value::String(uri.to_string()),
                );
            }
            c.extra.remove(REQUEST_URIS);
            // Split on whitespace only: a comma is valid inside a URI's query.
            let request_uris: Vec<String> = self
                .request_uris
                .split_whitespace()
                .map(str::to_string)
                .collect();
            if !request_uris.is_empty() {
                c.extra
                    .insert(REQUEST_URIS.to_string(), request_uris.into());
            }
        }
        // Audience: same parse rules as redirect_uris. Empty list on
        // update means "leave alone"; non-empty replaces wholesale.
        c.audience = Some(parse_list(&self.audience, c.audience.as_ref()));
        // `skip_consent` is a checkbox — its absence from the POST body
        // genuinely means "off" (unchecked), so we always honour the form.
        c.skip_consent = Some(self.skip_consent_flag());
    }

    /// Merge Forseti-owned fields into `metadata.forseti.*`, preserving
    /// anything else the operator (or future Forseti feature) has stashed
    /// in metadata.
    fn merge_forseti_metadata(&self, c: &mut OAuthClient) {
        let url_input = self.account_deletion_url.trim();
        let require_pkce_input = self.require_pkce_flag();
        let client_type_input = self.client_type.trim();
        let mut metadata = c
            .metadata
            .take()
            .unwrap_or_else(|| serde_json::Value::Object(Default::default()));
        if !metadata.is_object() {
            metadata = serde_json::Value::Object(Default::default());
        }
        {
            let obj = metadata.as_object_mut().expect("ensured above");
            let forseti = obj
                .entry("forseti".to_string())
                .or_insert_with(|| serde_json::Value::Object(Default::default()));
            if !forseti.is_object() {
                *forseti = serde_json::Value::Object(Default::default());
            }
            let forseti_obj = forseti.as_object_mut().expect("ensured above");
            if url_input.is_empty() {
                forseti_obj.remove("account_deletion_url");
            } else {
                forseti_obj.insert(
                    "account_deletion_url".to_string(),
                    serde_json::Value::String(url_input.to_string()),
                );
            }
            // `require_pkce` is a checkbox — absence = false, so we always
            // honour the form value.
            forseti_obj.insert(
                "require_pkce".to_string(),
                serde_json::Value::Bool(require_pkce_input),
            );
            // Empty input means a legacy client without a preset: don't
            // fabricate one, and don't wipe a previously stamped value.
            if !client_type_input.is_empty() {
                forseti_obj.insert(
                    "client_type".to_string(),
                    serde_json::Value::String(client_type_input.to_string()),
                );
            }
        }
        c.metadata = Some(metadata);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(frontchannel: &str) -> ClientForm {
        ClientForm {
            name: "App".to_string(),
            grant_types: vec!["authorization_code".to_string()],
            response_types: "code".to_string(),
            scope: "openid".to_string(),
            redirect_uris: "https://app.example/cb".to_string(),
            post_logout_redirect_uris: String::new(),
            backchannel_logout_uri: String::new(),
            frontchannel_logout_uri: frontchannel.to_string(),
            backchannel_logout_session_required: None,
            frontchannel_logout_session_required: None,
            token_endpoint_auth_method: "client_secret_basic".to_string(),
            id_token_signed_response_alg: String::new(),
            jwks: String::new(),
            jwks_uri: String::new(),
            request_uris: String::new(),
            audience: String::new(),
            token_lifespans: String::new(),
            require_pkce: None,
            skip_consent: None,
            account_deletion_url: String::new(),
            client_type: String::new(),
            template: String::new(),
        }
    }

    fn with_lifespans(fields: &[(&str, &str)]) -> OAuthClient {
        let mut c = OAuthClient::default();
        for (field, value) in fields {
            c.extra.insert((*field).to_string(), (*value).into());
        }
        c
    }

    fn lifespans(c: &OAuthClient) -> Vec<(String, serde_json::Value)> {
        LIFESPAN_FIELDS
            .into_iter()
            .filter_map(|f| Some((f.to_string(), c.extra.get(f)?.clone())))
            .collect()
    }

    fn posting_lifespans(text: &str) -> ClientForm {
        ClientForm {
            token_lifespans: text.to_string(),
            ..form("")
        }
    }

    #[test]
    fn lifespans_set_replace_and_clear() {
        let stored = with_lifespans(&[
            ("authorization_code_grant_access_token_lifespan", "10m"),
            ("refresh_token_grant_refresh_token_lifespan", "720h"),
        ]);
        let set = posting_lifespans(
            "\r\n  client_credentials_grant_access_token_lifespan = 5m \r\n\n\
             authorization_code_grant_access_token_lifespan=1h\n",
        )
        .to_oauth2_client(Some(stored.clone()))
        .unwrap();
        assert_eq!(
            lifespans(&set),
            [
                (
                    "authorization_code_grant_access_token_lifespan".to_string(),
                    "1h".into()
                ),
                (
                    "client_credentials_grant_access_token_lifespan".to_string(),
                    "5m".into()
                ),
            ]
        );
        let cleared = posting_lifespans("  \n ")
            .to_oauth2_client(Some(stored))
            .unwrap();
        assert!(lifespans(&cleared).is_empty());
        let created = posting_lifespans("jwt_bearer_grant_access_token_lifespan=30m")
            .to_oauth2_client(None)
            .unwrap();
        assert_eq!(
            lifespans(&created),
            [(
                "jwt_bearer_grant_access_token_lifespan".to_string(),
                "30m".into()
            )]
        );
    }

    #[test]
    fn a_bad_lifespan_line_is_refused() {
        for (text, line) in [
            (
                "implicit_grant_access_token_lifespan=1h",
                "implicit_grant_access_token_lifespan=1h",
            ),
            (
                "jwt_bearer_grant_access_token_lifespan 1h",
                "jwt_bearer_grant_access_token_lifespan 1h",
            ),
            (
                "jwt_bearer_grant_access_token_lifespan= ",
                "jwt_bearer_grant_access_token_lifespan=",
            ),
            (
                "jwt_bearer_grant_access_token_lifespan=1h\n jwt_bearer_grant_access_token_lifespan=2h",
                "jwt_bearer_grant_access_token_lifespan=2h",
            ),
        ] {
            let stored = with_lifespans(&[("authorization_code_grant_id_token_lifespan", "1h")]);
            assert_eq!(
                posting_lifespans(text).to_oauth2_client(Some(stored)),
                Err(BadLifespanLine(line.to_string())),
                "{text:?}"
            );
        }
    }

    #[test]
    fn lifespans_render_in_field_order() {
        let mut stored = with_lifespans(&[
            ("jwt_bearer_grant_access_token_lifespan", "30m"),
            ("refresh_token_grant_id_token_lifespan", "2h"),
            ("authorization_code_grant_access_token_lifespan", "10m"),
            ("implicit_grant_access_token_lifespan", "1h"),
        ]);
        stored.extra.insert(
            "device_authorization_grant_id_token_lifespan".to_string(),
            serde_json::Value::Null,
        );
        assert_eq!(
            lifespans_text(&stored),
            "authorization_code_grant_access_token_lifespan=10m\n\
             refresh_token_grant_id_token_lifespan=2h\n\
             jwt_bearer_grant_access_token_lifespan=30m"
        );
    }

    #[test]
    fn editing_another_field_keeps_the_lifespans() {
        let stored = with_lifespans(&[
            ("client_credentials_grant_access_token_lifespan", "10m0s"),
            ("refresh_token_grant_refresh_token_lifespan", "720h"),
        ]);
        let mut posted = posting_lifespans(&lifespans_text(&stored));
        posted.name = "Renamed".to_string();
        let saved = posted.to_oauth2_client(Some(stored.clone())).unwrap();
        assert_eq!(saved.client_name.as_deref(), Some("Renamed"));
        assert_eq!(lifespans(&saved), lifespans(&stored));
    }

    #[test]
    fn saving_keeps_the_signing_alg_unless_native_posts_another() {
        let mut extra = serde_json::Map::new();
        extra.insert(ID_TOKEN_ALG.to_string(), "ES256".into());
        let stored = OAuthClient {
            extra,
            ..OAuthClient::default()
        };
        let alg = |c: &OAuthClient| c.extra.get(ID_TOKEN_ALG).cloned();
        let mut posted = form("");
        for (value, native_wants) in [("", "ES256"), ("ES256", "ES256"), ("RS256", "RS256")] {
            posted.id_token_signed_response_alg = value.to_string();
            let saved = posted.to_oauth2_client(Some(stored.clone())).unwrap();
            let want = if cfg!(feature = "oauth-native") {
                native_wants
            } else {
                "ES256"
            };
            assert_eq!(alg(&saved), Some(want.into()), "{value:?}");
        }
        posted.id_token_signed_response_alg = "ES256".to_string();
        let created = posted.to_oauth2_client(None).unwrap();
        let want = cfg!(feature = "oauth-native").then(|| "ES256".into());
        assert_eq!(alg(&created), want);
    }

    /// The `grant_types` checkbox values `template` renders.
    fn rendered_grants(template: &str) -> Vec<String> {
        template
            .split("name=\"grant_types\"")
            .skip(1)
            .filter_map(|rest| {
                let value = rest.split_once("value=\"")?.1;
                Some(value.split_once('"')?.0.to_string())
            })
            .collect()
    }

    /// What the browser posts for `stored` from the edit form: the rendered boxes it holds.
    fn posted_by_the_edit_form(stored: &OAuthClient) -> ClientForm {
        let held = stored.grant_types.clone().unwrap_or_default();
        let mut posted = form("");
        posted.grant_types =
            rendered_grants(include_str!("../../../templates/admin/client_show.html"))
                .into_iter()
                .filter(|g| held.contains(g) && renders_grant(g))
                .collect();
        posted
    }

    #[test]
    fn saving_the_pam_client_keeps_the_device_grant() {
        let pam = crate::oauth::device::pam_client_model("forseti-linux-pam", Some("s3cret"));
        let device = "urn:ietf:params:oauth:grant-type:device_code";
        for template in [
            include_str!("../../../templates/admin/client_show.html"),
            include_str!("../../../templates/admin/client_form.html"),
        ] {
            assert_eq!(rendered_grants(template), FORM_GRANTS);
        }
        let saved = posted_by_the_edit_form(&pam)
            .to_oauth2_client(Some(pam))
            .unwrap();
        assert_eq!(saved.grant_types, Some(vec![device.to_string()]));
    }

    /// The token endpoint auth method `<option>` values `template` lists, and whether it adds a
    /// selected option holding the stored value when that is not one of them.
    fn rendered_auth_methods(template: &str) -> (Vec<String>, bool) {
        let select = template
            .split("name=\"token_endpoint_auth_method\"")
            .nth(1)
            .and_then(|rest| rest.split("</select>").next())
            .expect("the template has the select");
        let mut listed = Vec::new();
        let mut keeps_stored = false;
        for option in select.split("<option ").skip(1) {
            let value = option
                .split_once("value=\"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .map(|(value, _)| value)
                .expect("an option value");
            if value == "{{ token_endpoint_auth_method }}" {
                keeps_stored = option.contains(" selected>");
            } else {
                listed.push(value.to_string());
            }
        }
        (listed, keeps_stored)
    }

    #[test]
    fn an_unlisted_auth_method_survives_a_save() {
        for template in [
            include_str!("../../../templates/admin/client_show.html"),
            include_str!("../../../templates/admin/client_form.html"),
        ] {
            let (listed, keeps_stored) = rendered_auth_methods(template);
            assert_eq!(listed, FORM_AUTH_METHODS);
            assert!(
                keeps_stored,
                "the stored value renders as a selected option"
            );
        }
        for method in [
            "client_secret_basic",
            "none",
            "private_key_jwt",
            "client_secret_jwt",
            "tls_client_auth",
        ] {
            let stored = OAuthClient {
                token_endpoint_auth_method: Some(method.to_string()),
                ..OAuthClient::default()
            };
            assert_eq!(
                lists_auth_method(method),
                method != "client_secret_jwt"
                    && method != "tls_client_auth"
                    && (cfg!(feature = "oauth-native") || method != "private_key_jwt"),
                "{method}"
            );
            // The browser posts the selected option, listed or the stored value's own.
            let mut posted = form("");
            posted.token_endpoint_auth_method = method.to_string();
            let saved = posted.to_oauth2_client(Some(stored)).unwrap();
            assert_eq!(saved.token_endpoint_auth_method.as_deref(), Some(method));
        }
    }

    #[test]
    fn saving_keeps_grants_the_form_does_not_render() {
        let jwt_bearer = "urn:ietf:params:oauth:grant-type:jwt-bearer";
        let stored = OAuthClient {
            grant_types: Some(vec![
                "authorization_code".to_string(),
                jwt_bearer.to_string(),
                "refresh_token".to_string(),
            ]),
            ..OAuthClient::default()
        };
        let mut posted = posted_by_the_edit_form(&stored);
        posted.grant_types.retain(|g| g != "refresh_token");
        let saved = posted.to_oauth2_client(Some(stored)).unwrap();
        assert_eq!(
            saved.grant_types,
            Some(vec![
                "authorization_code".to_string(),
                jwt_bearer.to_string()
            ])
        );
    }

    #[test]
    fn the_jwt_bearer_box_drops_the_grant_on_native_only() {
        let stored = OAuthClient {
            grant_types: Some(vec![
                "client_credentials".to_string(),
                JWT_BEARER.to_string(),
            ]),
            ..OAuthClient::default()
        };
        let mut posted = form("");
        posted.grant_types = vec!["client_credentials".to_string()];
        let saved = posted.to_oauth2_client(Some(stored)).unwrap();
        let mut want = vec!["client_credentials".to_string()];
        if cfg!(feature = "oauth-ory") {
            want.push(JWT_BEARER.to_string());
        }
        assert_eq!(saved.grant_types, Some(want));
    }

    #[test]
    fn saving_round_trips_the_client_keys_on_native() {
        let set =
            serde_json::json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": "x", "y": "y" }] });
        let mut extra = serde_json::Map::new();
        extra.insert(JWKS.to_string(), set.clone());
        extra.insert(JWKS_URI.to_string(), "https://rp.example/jwks".into());
        let stored = OAuthClient {
            extra,
            ..OAuthClient::default()
        };
        // The edit form renders the stored values, so an unchanged save posts them back.
        let mut posted = form("");
        posted.jwks = serde_json::to_string_pretty(&set).unwrap();
        posted.jwks_uri = "https://rp.example/jwks".to_string();
        let saved = posted.to_oauth2_client(Some(stored.clone())).unwrap();
        assert_eq!(saved.extra.get(JWKS), Some(&set));
        assert_eq!(
            saved.extra.get(JWKS_URI),
            Some(&"https://rp.example/jwks".into())
        );

        let cleared = form("").to_oauth2_client(Some(stored.clone())).unwrap();
        let not_json = ClientForm {
            jwks: "-----BEGIN PUBLIC KEY-----".to_string(),
            ..form("")
        }
        .to_oauth2_client(None)
        .unwrap();
        if cfg!(feature = "oauth-native") {
            assert!(!cleared.extra.contains_key(JWKS));
            assert!(!cleared.extra.contains_key(JWKS_URI));
            assert_eq!(
                not_json.extra.get(JWKS),
                Some(&"-----BEGIN PUBLIC KEY-----".into())
            );
        } else {
            assert_eq!(cleared.extra, stored.extra);
            assert!(!not_json.extra.contains_key(JWKS));
        }
    }

    #[test]
    fn saving_round_trips_the_request_uris_on_native() {
        let uris = serde_json::json!(["https://rp.example/a", "https://rp.example/b"]);
        let mut extra = serde_json::Map::new();
        extra.insert(REQUEST_URIS.to_string(), uris.clone());
        let stored = OAuthClient {
            extra,
            ..OAuthClient::default()
        };
        let mut posted = form("");
        posted.request_uris = "https://rp.example/a\nhttps://rp.example/b".to_string();
        let saved = posted.to_oauth2_client(Some(stored.clone())).unwrap();
        assert_eq!(saved.extra.get(REQUEST_URIS), Some(&uris));

        let cleared = form("").to_oauth2_client(Some(stored.clone())).unwrap();
        if cfg!(feature = "oauth-native") {
            assert!(!cleared.extra.contains_key(REQUEST_URIS));
        } else {
            assert_eq!(cleared.extra, stored.extra);
            let created = posted.to_oauth2_client(None).unwrap();
            assert!(!created.extra.contains_key(REQUEST_URIS));
        }
    }

    #[test]
    fn request_uris_split_on_whitespace_only() {
        let mut posted = form("");
        posted.request_uris =
            "https://rp.example/r?a=1,2\r\n  https://rp.example/b \nhttps://rp.example/c"
                .to_string();
        let saved = posted.to_oauth2_client(None).unwrap();
        if cfg!(feature = "oauth-native") {
            assert_eq!(
                saved.extra.get(REQUEST_URIS),
                Some(&serde_json::json!([
                    "https://rp.example/r?a=1,2",
                    "https://rp.example/b",
                    "https://rp.example/c"
                ]))
            );
        }
    }

    #[test]
    fn frontchannel_uri_is_saved_on_both_builds() {
        let stored = OAuthClient {
            frontchannel_logout_uri: Some("https://app.example/fcl".to_string()),
            ..OAuthClient::default()
        };
        let edited = form("").to_oauth2_client(Some(stored)).unwrap();
        let created = form("https://app.example/new")
            .to_oauth2_client(None)
            .unwrap();
        assert_eq!(
            edited.frontchannel_logout_uri.as_deref(),
            Some("https://app.example/fcl")
        );
        assert_eq!(
            created.frontchannel_logout_uri.as_deref(),
            Some("https://app.example/new")
        );
        let mut required = form("https://app.example/new");
        required.frontchannel_logout_session_required = Some("on".to_string());
        assert_eq!(
            required
                .to_oauth2_client(None)
                .unwrap()
                .frontchannel_logout_session_required,
            Some(true)
        );
    }
}
