//! The keys of `config.toml` Forseti doesn't boot without.

use forseti_common::{is_placeholder, looks_like_production};
use toml_edit::{DocumentMut, Item, TableLike, Value};

use super::check::{Finding, forseti_self_url};

const NO_BOOT: &str = "Forseti refuses to boot without it.";

const ORY_KEYS: &[(&str, &str)] = &[
    ("kratos.public_url", "Kratos's public API base URL"),
    ("kratos.admin_url", "Kratos's admin API base URL"),
    ("hydra.public_url", "Hydra's public API base URL"),
    ("hydra.admin_url", "Hydra's admin API base URL"),
];

const SAML_KEYS: &[(&str, &str)] = &[
    ("saml.jackson_url", "the SAML bridge's base URL"),
    ("saml.jackson_api_key", "one of the bridge's API keys"),
    (
        "saml.client_secret_verifier",
        "the bridge's CLIENT_SECRET_VERIFIER",
    ),
];

/// Keys every entry of a list needs.
const ENTRY_KEYS: &[(&str, &[&str])] = &[
    ("apps", &["name", "url"]),
    ("identity.oidc_providers", &["id", "kind", "client_id"]),
    ("identity.hooks", &["flow", "url", "method"]),
];

fn get<'a>(doc: &'a DocumentMut, key: &str) -> Option<&'a Item> {
    key.split('.')
        .try_fold(doc.as_item(), |item, part| item.get(part))
}

pub(crate) fn has_ory_section(doc: &DocumentMut) -> bool {
    ["kratos", "hydra"]
        .iter()
        .any(|section| get(doc, section).is_some())
}

struct Keys<'a> {
    doc: &'a DocumentMut,
    /// No other source can supply a missing key.
    complete: bool,
    findings: Vec<Finding>,
}

impl<'a> Keys<'a> {
    fn missing(&mut self, key: &str, current: &str, recommended: &str, impact: &str) {
        self.findings.push(if self.complete {
            Finding::fail(key, current, recommended, impact)
        } else {
            let impact = format!("{impact} If the environment sets it, pass --env-file.");
            Finding::warn(key, current, recommended, &impact)
        });
    }

    fn not_text(&mut self, key: &str) {
        self.findings.push(Finding::fail(
            key,
            "<not a string>",
            "a string",
            "Forseti refuses to boot on another type. In an environment variable, an all-digit value, `true` or `false` needs double quotes that are part of the value.",
        ));
    }

    /// The string at `key`, else a finding.
    fn text(&mut self, key: &str, recommended: &str) -> Option<&'a str> {
        let Some(item) = get(self.doc, key) else {
            self.missing(key, "<unset>", recommended, NO_BOOT);
            return None;
        };
        match item.as_str() {
            Some(s) if s.trim().is_empty() => {
                self.missing(
                    key,
                    "<empty>",
                    recommended,
                    "Forseti can't work with an empty value.",
                );
                None
            }
            Some(s) => Some(s),
            None => {
                self.not_text(key);
                None
            }
        }
    }

    /// The entries at `key`, a string or a list of strings; none when it is unset.
    fn secrets(&mut self, key: &str) -> Vec<&'a str> {
        let entries = match get(self.doc, key) {
            None => return Vec::new(),
            Some(item) => match item.as_array() {
                Some(list) => list.iter().map(Value::as_str).collect(),
                None => item
                    .as_str()
                    .map(|s| if s.trim().is_empty() { vec![] } else { vec![s] }),
            },
        };
        entries.unwrap_or_else(|| {
            self.not_text(key);
            Vec::new()
        })
    }

    fn webhook_token(&mut self) {
        let key = "audit.webhook_token";
        let before = self.findings.len();
        let entries = self.secrets(key);
        if entries.is_empty() && self.findings.len() == before {
            self.missing(
                key,
                "<unset>",
                "the bearer token of kratos.yml's audit web_hooks",
                NO_BOOT,
            );
        }
        if (1..entries.len()).any(|i| entries[..i].contains(&entries[i])) {
            self.duplicate(key);
        }
    }

    fn duplicate(&mut self, key: &str) {
        self.findings.push(Finding::fail(
            key,
            "<duplicate entry>",
            "each entry once",
            "Forseti refuses to boot with a duplicate entry.",
        ));
    }

    /// `needed` is false where Forseti falls back to a key of its own.
    fn cookie_secret(&mut self, needed: bool) {
        let key = "security.cookie_secret";
        let recommended = "the output of `openssl rand -hex 32`";
        let before = self.findings.len();
        let entries = self.secrets(key);
        if entries.is_empty() && needed && self.findings.len() == before {
            self.missing(key, "<unset>", recommended, NO_BOOT);
        }
        let mut seen: Vec<Vec<u8>> = Vec::new();
        // The placeholder check reports those, blank ones included.
        for entry in entries.iter().filter(|entry| !is_placeholder(entry)) {
            match decode_cookie_secret(entry.trim()) {
                Err(problem) => self.findings.push(Finding::fail(
                    key,
                    problem,
                    recommended,
                    "Forseti refuses to boot with it.",
                )),
                Ok(bytes) if seen.contains(&bytes) => self.duplicate(key),
                Ok(bytes) => seen.push(bytes),
            }
        }
    }

    fn email(&mut self, standalone: bool) {
        let section = get(self.doc, "email");
        if section.is_none() && !standalone {
            return;
        }
        let enabled = get(self.doc, "email.enabled");
        if enabled.is_some_and(|item| !item.is_bool()) {
            self.findings.push(Finding::fail(
                "email.enabled",
                "<not a boolean>",
                "true or false",
                "Forseti refuses to boot on another type; in an environment variable, 1 is a number and False a string.",
            ));
        }
        let enabled = enabled.and_then(Item::as_bool) != Some(false);
        if standalone && !enabled {
            self.findings.push(Finding::fail(
                "email.enabled",
                "false",
                "true",
                "the standalone build mails its verification and recovery codes, and refuses to boot without mail.",
            ));
        }
        let provider = self.text(
            "email.provider",
            "smtp (with host), lettermint or postmark (with token), or sendgrid (with api_key)",
        );
        let needs = match provider {
            Some("smtp") => Some(("email.host", "the SMTP relay's host name")),
            Some("lettermint" | "postmark") => Some(("email.token", "the provider's API token")),
            Some("sendgrid") => Some(("email.api_key", "the provider's API key")),
            Some(_) => {
                self.findings.push(Finding::fail(
                    "email.provider",
                    "<unknown provider>",
                    "smtp, lettermint, postmark or sendgrid",
                    "Forseti refuses to boot on any other value.",
                ));
                None
            }
            None => None,
        };
        // With mail off the key still has to be there, but may be empty.
        if let Some((key, recommended)) = needs
            && (enabled || get(self.doc, key).is_none())
        {
            self.text(key, recommended);
        }
        if enabled {
            self.text("email.from_address", "the sender of Forseti's mail");
        }

        if provider == Some("smtp")
            && let Some(tls) = get(self.doc, "email.tls")
            && !matches!(tls.as_str(), Some("start_tls" | "implicit" | "none"))
        {
            self.findings.push(Finding::fail(
                "email.tls",
                "<unknown mode>",
                "start_tls, implicit or none",
                "Forseti refuses to boot on any other value.",
            ));
        }

        let credentials = ["email.user", "email.pass"].map(|key| (key, get(self.doc, key)));
        for (key, item) in credentials {
            if item.is_some_and(|item| !item.is_str()) {
                self.not_text(key);
            }
        }
        if enabled
            && provider == Some("smtp")
            && get(self.doc, "email.tls").and_then(Item::as_str) == Some("none")
            && credentials.iter().all(|(_, item)| item.is_some())
        {
            self.findings.push(Finding::fail(
                "email.tls",
                "none",
                "start_tls or implicit, or no user and pass",
                "Forseti refuses to boot rather than send credentials unencrypted.",
            ));
        }
    }

    /// Settings only the native identity backend reads, and validates at boot.
    fn native_entries(&mut self) {
        let either = |table: &dyn TableLike, a: &str, b: &str| {
            table.get(a).is_some() || table.get(b).is_some()
        };
        let list = "identity.oidc_providers";
        let providers = get(self.doc, list).map(tables).unwrap_or_default();
        for (i, table) in providers.into_iter().enumerate() {
            if !either(table, "client_secret", "client_secret_env") {
                let key = format!("{list}[{i}].client_secret");
                self.missing(&key, "<unset>", "it, or client_secret_env", NO_BOOT);
            }
            if table.get("kind").and_then(Item::as_str) == Some("oidc")
                && table.get("issuer").is_none()
            {
                let key = format!("{list}[{i}].issuer");
                self.missing(&key, "<unset>", "the provider's issuer URL", NO_BOOT);
            }
        }
        let list = "identity.hooks";
        let hooks = get(self.doc, list).map(tables).unwrap_or_default();
        for (i, table) in hooks.into_iter().enumerate() {
            let auth = table.get("auth");
            let kind = auth.and_then(|auth| auth.get("type")?.as_str());
            let secret = match kind {
                Some("api_key") => "value",
                Some("basic_auth") => "password",
                _ => continue,
            };
            let env = format!("{secret}_env");
            let config = auth.and_then(|auth| auth.get("config")?.as_table_like());
            if !config.is_some_and(|config| either(config, secret, &env)) {
                let key = format!("{list}[{i}].auth.config.{secret}");
                self.missing(&key, "<unset>", &format!("it, or {env}"), NO_BOOT);
            }
        }
    }

    fn entries(&mut self) {
        for (list, keys) in ENTRY_KEYS {
            let tables = get(self.doc, list).map(tables).unwrap_or_default();
            for (i, table) in tables.into_iter().enumerate() {
                for key in keys.iter().filter(|key| table.get(key).is_none()) {
                    self.missing(&format!("{list}[{i}].{key}"), "<unset>", "a value", NO_BOOT);
                }
            }
        }
    }
}

/// The key bytes as the server reads them, else what is wrong.
fn decode_cookie_secret(secret: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = match hex::decode(secret) {
        Ok(bytes) => bytes,
        Err(_) if secret.len() == 64 => return Err("<64 characters, but not hex>"),
        Err(_) => secret.as_bytes().to_vec(),
    };
    if bytes.len() < 32 {
        return Err("<shorter than 32 bytes>");
    }
    if hex::encode(&bytes) == "0123456789abcdef".repeat(4) {
        return Err("<the example from config.example.toml>");
    }
    Ok(bytes)
}

fn tables(item: &Item) -> Vec<&dyn TableLike> {
    if let Some(list) = item.as_array_of_tables() {
        return list.iter().map(|table| table as &dyn TableLike).collect();
    }
    item.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_inline_table)
        .map(|table| table as &dyn TableLike)
        .collect()
}

/// The built-in OAuth server's issuer is `[self].url`.
pub(crate) fn is_bare_origin(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// Every required key that is missing or unusable. `complete` says that `doc`
/// is all Forseti gets, so a missing key is a FAIL.
pub(crate) fn check_required(doc: &DocumentMut, standalone: bool, complete: bool) -> Vec<Finding> {
    let mut keys = Keys {
        doc,
        complete,
        findings: Vec::new(),
    };
    if !standalone {
        for (key, recommended) in ORY_KEYS {
            keys.text(key, recommended);
        }
    }
    let url = keys.text("self.url", "Forseti's public base URL");
    if let Some(url) = url.filter(|url| standalone && !is_placeholder(url) && !is_bare_origin(url))
    {
        keys.findings.push(Finding::fail(
            "self.url",
            super::redact::redact_uri(url),
            "an http(s) origin without path, query, fragment or userinfo",
            "it is the OAuth issuer, and Forseti refuses to boot on anything but an origin.",
        ));
    }
    if get(doc, "brand").is_none_or(|brand| !brand.is_table_like()) {
        keys.missing(
            "brand.name",
            "<unset>",
            "the name Forseti shows on its pages",
            "Forseti refuses to boot without a [brand] section.",
        );
    }
    if !standalone {
        keys.webhook_token();
    }
    keys.cookie_secret(standalone || looks_like_production(forseti_self_url(doc)));
    keys.email(standalone);
    if get(doc, "saml").is_some() {
        for (key, recommended) in SAML_KEYS {
            keys.text(key, recommended);
        }
    }
    keys.entries();
    if standalone {
        keys.native_entries();
    }
    if keys.findings.is_empty() {
        keys.findings
            .push(Finding::ok("required keys", "<all set>"));
    }
    keys.findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Severity;

    /// `[FAIL] key current` for every finding that isn't OK.
    fn problems(toml: &str, standalone: bool, complete: bool) -> Vec<String> {
        check_required(&toml.parse().unwrap(), standalone, complete)
            .iter()
            .filter(|f| f.severity != Severity::Ok)
            .map(|f| format!("{:?} {} {}", f.severity, f.key, f.current))
            .collect()
    }

    const SECRET: &str = "f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e4f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e4";

    fn standalone(self_url: &str, cookie_secret: &str, email: &str) -> String {
        format!(
            "[self]\nurl = \"{self_url}\"\n[brand]\n[security]\ncookie_secret = {cookie_secret}\n[email]\nfrom_address = \"a@b\"\n{email}\n"
        )
    }

    #[test]
    fn every_missing_key_is_listed_in_one_run() {
        let own = ["self.url", "brand.name", "security.cookie_secret"];
        let mail = ["email.provider", "email.from_address"];
        let fail = |key: &&str| format!("Fail {key} <unset>");
        assert_eq!(
            problems("", true, true),
            own.iter().chain(&mail).map(fail).collect::<Vec<_>>()
        );

        let ory = [
            "kratos.public_url",
            "kratos.admin_url",
            "hydra.public_url",
            "hydra.admin_url",
            "self.url",
            "brand.name",
            "audit.webhook_token",
        ];
        assert_eq!(
            problems("", false, true),
            ory.iter().map(fail).collect::<Vec<_>>()
        );
        let warn = |key: &&str| format!("Warn {key} <unset>");
        assert_eq!(
            problems("", false, false),
            ory.iter().map(warn).collect::<Vec<_>>()
        );
        for finding in check_required(&DocumentMut::new(), false, false) {
            assert!(finding.impact.contains("--env-file"), "{finding:?}");
        }
    }

    #[test]
    fn the_ory_build_needs_a_cookie_secret_only_in_production() {
        for (url, expected) in [
            ("http://localhost:3000", false),
            ("https://id.example.com", true),
        ] {
            let found = problems(&format!("[self]\nurl = \"{url}\"\n"), false, true);
            let line = "Fail security.cookie_secret <unset>".to_string();
            assert_eq!(found.contains(&line), expected, "{url}");
        }
    }

    #[test]
    fn native_providers_and_hooks_need_their_secrets() {
        let toml = standalone(
            "https://id.example.com",
            &format!("\"{SECRET}\""),
            "provider = \"smtp\"\nhost = \"h\"\n\
             [[identity.oidc_providers]]\nid = \"a\"\nkind = \"oidc\"\nclient_id = \"c\"\n\
             [[identity.oidc_providers]]\nid = \"g\"\nkind = \"github\"\nclient_id = \"c\"\nclient_secret_env = \"GH\"\n\
             [[identity.hooks]]\nflow = \"login\"\nurl = \"https://h\"\nmethod = \"POST\"\nauth = {type = \"api_key\", config = {name = \"X\", in = \"header\"}}\n\
             [[identity.hooks]]\nflow = \"login\"\nurl = \"https://h\"\nmethod = \"POST\"\nauth = {type = \"basic_auth\", config = {user = \"u\", password_env = \"P\"}}\n",
        );
        assert_eq!(
            problems(&toml, true, true),
            [
                "Fail identity.oidc_providers[0].client_secret <unset>",
                "Fail identity.oidc_providers[0].issuer <unset>",
                "Fail identity.hooks[0].auth.config.value <unset>",
            ]
        );
        assert!(
            !problems(&toml, false, true)
                .iter()
                .any(|p| p.contains("identity."))
        );
    }

    #[test]
    fn mail_values_the_server_refuses_are_reported() {
        let mail = |email: &str| {
            let cookie = format!("\"{SECRET}\"");
            problems(
                &standalone("https://id.example.com", &cookie, email),
                true,
                true,
            )
        };
        let smtp = "provider = \"smtp\"\nhost = \"h\"";
        assert_eq!(
            mail(&format!("{smtp}\nenabled = 1")),
            ["Fail email.enabled <not a boolean>"]
        );
        assert_eq!(
            mail(&format!("{smtp}\ntls = \"starttls\"")),
            ["Fail email.tls <unknown mode>"]
        );
    }

    #[test]
    fn standalone_conditions_follow_the_server() {
        let ok = "https://id.example.com";
        let smtp = "provider = \"smtp\"\nhost = \"h\"";
        let secret = format!("\"{SECRET}\"");
        let case = |url: &str, cookie: &str, email: &str| {
            problems(&standalone(url, cookie, email), true, true)
        };
        assert_eq!(case(ok, &secret, smtp), [""; 0]);
        for url in [
            "https://id.example.com/auth",
            "https://id.example.com/?q=1",
            "ftp://id.example.com",
            "id.example.com",
        ] {
            assert_eq!(
                case(url, &secret, smtp),
                [format!("Fail self.url {url}")],
                "{url}"
            );
        }
        for (cookie, expected) in [
            ("\"\"", "<unset>"),
            ("[]", "<unset>"),
            ("12", "<not a string>"),
            ("[12]", "<not a string>"),
            ("\"short\"", "<shorter than 32 bytes>"),
            (
                "\"zz345678901234567890123456789012345678901234567890123456789012zz\"",
                "<64 characters, but not hex>",
            ),
            (
                "\"0123456789abcdef0123456789abcdef0123456789ABCDEF0123456789abcdef\"",
                "<the example from config.example.toml>",
            ),
            (
                &format!("[\"{SECRET}\", \"{}\"]", SECRET.to_uppercase()),
                "<duplicate entry>",
            ),
        ] {
            assert_eq!(
                case(ok, cookie, smtp),
                [format!("Fail security.cookie_secret {expected}")],
                "{cookie}"
            );
        }
        for (email, expected) in [
            (
                "enabled = false\nprovider = \"smtp\"\nhost = \"\"",
                &["email.enabled false"][..],
            ),
            (
                "enabled = false\nprovider = \"smtp\"",
                &["email.enabled false", "email.host <unset>"],
            ),
            ("provider = \"smtp\"", &["email.host <unset>"]),
            (
                "provider = \"lettermint\"\ntoken = \"\"",
                &["email.token <empty>"],
            ),
            ("provider = \"postmark\"", &["email.token <unset>"]),
            ("provider = \"sendgrid\"", &["email.api_key <unset>"]),
            (
                "provider = \"sendmail\"",
                &["email.provider <unknown provider>"],
            ),
            (
                "provider = \"smtp\"\nhost = \"h\"\npass = 12345678",
                &["email.pass <not a string>"],
            ),
            (
                "provider = \"smtp\"\nhost = \"h\"\ntls = \"none\"\nuser = \"u\"\npass = \"\"",
                &["email.tls none"],
            ),
            (
                "provider = \"smtp\"\nhost = \"h\"\ntls = \"none\"\nuser = \"u\"",
                &[],
            ),
        ] {
            let expected: Vec<_> = expected.iter().map(|e| format!("Fail {e}")).collect();
            assert_eq!(case(ok, &secret, email), expected, "{email}");
        }
    }

    #[test]
    fn the_webhook_token_takes_a_string_or_a_list() {
        for (token, expected) in [
            ("\"t\"", None),
            ("[\"t\", \"u\"]", None),
            ("\"\"", Some("Warn audit.webhook_token <unset>")),
            ("[]", Some("Warn audit.webhook_token <unset>")),
            ("1234", Some("Fail audit.webhook_token <not a string>")),
            (
                "[\"t\", 1]",
                Some("Fail audit.webhook_token <not a string>"),
            ),
            (
                "[\"t\", \"u\", \"t\"]",
                Some("Fail audit.webhook_token <duplicate entry>"),
            ),
        ] {
            let found = problems(&format!("audit.webhook_token = {token}"), false, false);
            let found = found.iter().find(|p| p.contains("audit.webhook_token"));
            assert_eq!(found.map(String::as_str), expected, "{token}");
        }
    }

    #[test]
    fn optional_sections_need_their_own_keys_once_present() {
        let found = problems(
            "apps = [{name = \"a\"}]\n[saml]\njackson_url = \"http://j\"\n[[identity.oidc_providers]]\nid = \"g\"\nkind = \"github\"\n",
            false,
            false,
        );
        for key in [
            "saml.jackson_api_key",
            "saml.client_secret_verifier",
            "apps[0].url",
            "identity.oidc_providers[0].client_id",
        ] {
            assert!(
                found.contains(&format!("Warn {key} <unset>")),
                "{key}: {found:?}"
            );
        }
    }

    #[test]
    fn no_finding_shows_a_secret() {
        let toml = "[self]\nurl = \"https://u:pl4nted@h/x\"\n[security]\ncookie_secret = [\"pl4nted\", \"pl4nted-pl4nted-pl4nted-pl4nted-1\", \"pl4nted-pl4nted-pl4nted-pl4nted-1\"]\n[audit]\nwebhook_token = [\"pl4nted\", \"pl4nted\"]\n[email]\nprovider = \"pl4nted\"\n";
        for standalone in [true, false] {
            let findings = check_required(&toml.parse().unwrap(), standalone, true);
            assert!(findings.len() > 5, "{findings:?}");
            assert!(!format!("{findings:?}").contains("pl4nted"), "{findings:?}");
        }
    }
}
