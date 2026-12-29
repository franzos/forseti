//! `config status` reads: a static catalog of the settings the `config`
//! subcommands can write, paired with a live probe of each one's current
//! state. Values themselves never leave this module — only fingerprints
//! (`io::fingerprint`) and presence/length facts reach the operator.

use std::path::Path;

use serde_json::Value;
use toml_edit::DocumentMut;

use super::check::{
    Finding, PLACEHOLDER_TOKENS, Severity, check_oidc_providers, collect_audit_hooks,
    extract_hook_token, webhook_token_entries,
};
use super::init::is_dev_smtp;
use super::io::fingerprint;
use super::kratos_files::{
    check_audit_templates, check_password_change_template, check_schemas, schema_urls,
};
use super::redact::redact_uri;
use super::yamlutil::{dig, dig_str, is_placeholder, secret_entries};

pub(crate) struct Setting {
    pub key: &'static str,
    pub group: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub targets: &'static [&'static str],
}

pub(crate) const SETTINGS: &[Setting] = &[
    Setting {
        key: "oidc.google",
        group: "Sign-in providers",
        title: "Google sign-in",
        description: "Registers Forseti as an upstream OIDC client of Google. Create an OAuth 2.0 Client ID at the Google Cloud console, set the authorized redirect URI to `<serve.public.base_url>/self-service/methods/oidc/callback/google`, then paste the client ID and secret into `selfservice.methods.oidc.config.providers` in kratos.yml. `mapper_url` must point at a `file://` jsonnet mapper next to kratos.yml. Forseti's pinned mapper gates the `email` trait on `claims.email_verified` — a mapper that copies `email` without that gate lets anyone who controls an unverified alias claim the matching Forseti account — and carries Google's verification into Kratos for Gmail and Workspace (`hd`) addresses, so those users skip Forseti's own verification mail. Other addresses on a Google account were verified once at signup and are verified again through Forseti.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "oidc.github",
        group: "Sign-in providers",
        title: "GitHub sign-in",
        description: "Registers Forseti as an upstream OIDC client of GitHub. Create an OAuth App at github.com/settings/developers, set the callback URL to `<serve.public.base_url>/self-service/methods/oidc/callback/github`, request the `user:email` scope so an email is returned at all, then paste the client ID and secret into kratos.yml. GitHub isn't an OIDC provider here: Kratos reads the account's primary address and its verified flag from the REST API. Forseti's pinned mapper gates the `email` trait on that flag but does not carry the verification into Kratos — GitHub users verify through Forseti's own flow before verified-only features open up.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "oidc.microsoft",
        group: "Sign-in providers",
        title: "Microsoft sign-in",
        description: "Registers Forseti as an upstream OIDC client of Microsoft Entra ID (Azure AD). Register an app at the Entra admin center, set the redirect URI to `<serve.public.base_url>/self-service/methods/oidc/callback/microsoft`, then paste the client ID and secret into kratos.yml. `microsoft_tenant` must name a specific tenant ID: `common`, `organizations`, and `consumers` are all refused, since each accepts sign-in from tenants you don't control and Entra's `email` is a mutable directory attribute any tenant admin can point at any address (the nOAuth account-takeover class). Entra issues no `email_verified` claim at all, so Forseti never carries Microsoft verification into Kratos — those users register an email through Forseti and verify it there.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "oidc.apple",
        group: "Sign-in providers",
        title: "Apple sign-in",
        description: "Registers Forseti as an upstream OIDC client of Sign in with Apple. In the Apple Developer portal, enable Sign in with Apple on an App ID, create a Services ID (that string is the `client_id`, not the Team ID or Bundle ID), register `<serve.public.base_url>/self-service/methods/oidc/callback/apple` as its return URL, then create a Sign in with Apple key and keep the `.p8`. Apple issues no client secret: Kratos signs one per handshake from `apple_team_id`, `apple_private_key_id`, and `apple_private_key`. The provider id must be exactly `apple` — Apple replies with `response_mode=form_post`, and Kratos only exempts that callback from CSRF for the `apple` id. Apple rejects localhost and plain-HTTP return URLs, so local testing needs a tunnel on a domain registered against the Services ID.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "audit.webhook-token",
        group: "Secrets & delivery",
        title: "Audit webhook token",
        description: "Shared bearer token that authenticates Kratos's flow webhooks to Forseti's `/internal/audit/kratos` receiver. Forseti reads it from `[audit].webhook_token`; Kratos sends it from the `auth.config.value` field on every audit `web_hook` in kratos.yml. Forseti refuses to boot when it's unset. `webhook_token` accepts either a single string or an array (an accept list): to rotate without a 401 window, add the new token as an additional array entry, restart Forseti, update every audit `web_hook` in kratos.yml to the new value and restart/HUP Kratos, then prune the old entry once it's no longer presented. There's no online rotation on the Kratos side — Kratos's config loader doesn't support env-var overrides for fields inside arrays (ory/kratos#2663), so kratos.yml has to be edited and Kratos restarted directly.",
        targets: &["kratos.yml", "config.toml"],
    },
    Setting {
        key: "kratos.secrets",
        group: "Secrets & delivery",
        title: "Kratos secrets (cookie / cipher / pagination)",
        description: "`secrets.cookie` signs Kratos's session and CSRF cookies (at least 16 random characters); `secrets.cipher` encrypts values at rest with xchacha20-poly1305 and must be exactly 32 characters — the algorithm's key size, not a style preference. `secrets.pagination` encrypts Kratos's pagination tokens (at least 16 random characters); unset, Kratos falls back to a built-in default, so the status warns. Kratos's rotation convention applies to cookie and cipher: prepend the new secret as the first list entry and keep the old one(s) in place, since the first entry signs/encrypts new values while every entry remains valid to verify/decrypt older ones. Once nothing references an old secret anymore, prune it from the list.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "hydra.system",
        group: "Secrets & delivery",
        title: "Hydra secrets (system) + pairwise salt",
        description: "`secrets.system` encrypts Hydra's signing keys, stored token sessions and trusted-issuer keys. Rotating prepends the new value and keeps the old ones. Hydra never re-encrypts what it stored, so an old value has to stay in the list for as long as anything was written with it; without it Hydra can't read its signing keys. While `secrets.cookie` is unset, the first system secret also keys Hydra's cookies, and rotating it ends remembered logins. `oidc.subject_identifiers.pairwise.salt` is a different kind of secret: it derives every pairwise subject identifier Hydra has ever issued, per client. Changing it changes ALL pairwise `sub` values permanently — any downstream app that matched a user by their old pairwise subject will see what looks like a brand-new account after rotation. Only rotate the pairwise salt deliberately, with the affected client applications aware.",
        targets: &["hydra.yml"],
    },
    Setting {
        key: "kratos.courier-smtp",
        group: "Secrets & delivery",
        title: "Courier SMTP (mail delivery)",
        description: "`courier.smtp.connection_uri` is where Kratos sends recovery, verification, and (optionally) passwordless-code mail. The playground default points at a throwaway dev catcher (mailcrab/mailslurper) that never reaches a real inbox — self-service recovery and verification silently do nothing until this is pointed at a production SMTP provider. `from_address`/`from_name` are optional and, when set, are written alongside `connection_uri`.",
        targets: &["kratos.yml"],
    },
    Setting {
        key: "kratos.identity-schema",
        group: "Kratos files",
        title: "Identity schema",
        description: "The JSON schemas `identity.schemas` lists; `file://` ones are looked up in and below the directory kratos.yml is in. They are compared with the schema this release ships. A schema of your own is fine, unless it forbids additional traits and has no `preferred_language`: Kratos then rejects the language a user picks. For the shipped schema, run `forseti-config init` with --kratos-out and --hydra-out in an empty directory and copy only identity.schema.json over.",
        targets: &["kratos.yml", "identity.schema.json"],
    },
    Setting {
        key: "kratos.audit-hooks",
        group: "Kratos files",
        title: "Audit hooks and template",
        description: "The `web_hook` entries that post to Forseti's `/internal/audit/kratos`, and the Jsonnet template in their `body`, compared with the one this release ships. A template of your own behind a `password.changed` hook has to send `kratos_session_id`: after a password change Forseti uses it to end the Kratos sessions, app sessions and grants of the user's other browsers. A `revoke_active_sessions` hook under `settings.after.password` ends only the Kratos sessions. For the shipped template, run `forseti-config init` with --kratos-out and --hydra-out in an empty directory and copy only audit_event.jsonnet over.",
        targets: &["kratos.yml", "audit_event.jsonnet"],
    },
];

#[derive(serde::Serialize)]
pub(crate) struct SettingStatus {
    pub key: &'static str,
    pub state: String,
    pub detail: String,
}

/// Probes = check findings mapped per setting + presence probes for optional
/// settings. Reads only presence/length/fingerprint facts, never raw secret
/// values. `config_dir` is threaded through to `check_oidc_providers` (it
/// reads the mapper file off disk next to kratos.yml) so provider state can
/// never look better here than it does under `config check` — status derives
/// from the same lint findings rather than re-implementing them.
pub(crate) fn status_of(
    kratos: &Value,
    hydra: &Value,
    forseti_toml: Option<&DocumentMut>,
    config_dir: &Path,
) -> Vec<SettingStatus> {
    SETTINGS
        .iter()
        .map(|s| {
            let (state, detail) = match s.key {
                "oidc.google" => provider_status(kratos, "google", config_dir),
                "oidc.github" => provider_status(kratos, "github", config_dir),
                "oidc.microsoft" => provider_status(kratos, "microsoft", config_dir),
                "oidc.apple" => provider_status(kratos, "apple", config_dir),
                "audit.webhook-token" => webhook_token_status(kratos, forseti_toml),
                "kratos.secrets" => kratos_secrets_status(kratos),
                "hydra.system" => hydra_system_status(hydra),
                "kratos.courier-smtp" => courier_smtp_status(kratos),
                "kratos.identity-schema" => identity_schema_status(kratos, config_dir),
                "kratos.audit-hooks" => audit_hooks_status(kratos, config_dir),
                other => (
                    "missing".to_string(),
                    format!("no status probe wired up for `{other}`"),
                ),
            };
            SettingStatus {
                key: s.key,
                state,
                detail,
            }
        })
        .collect()
}

/// Derives from `check_oidc_providers`'s findings for this provider's
/// subtree rather than re-checking client_id/client_secret by hand — a
/// provider that FAILs or WARNs under `config check` (bad `microsoft_tenant`,
/// a non-`file://` or missing mapper, an unverified-email mapper, ...) must
/// never report "ok" from status.
fn provider_status(kratos: &Value, id: &str, config_dir: &Path) -> (String, String) {
    let providers = dig(
        kratos,
        &["selfservice", "methods", "oidc", "config", "providers"],
    )
    .and_then(Value::as_array);
    let Some((idx, provider)) = providers
        .into_iter()
        .flatten()
        .enumerate()
        .find(|(_, p)| dig_str(p, &["id"]) == Some(id))
    else {
        return (
            "missing".to_string(),
            "no provider entry in kratos.yml".to_string(),
        );
    };

    let base = format!("selfservice.methods.oidc.config.providers[{idx}]");
    let findings = check_oidc_providers(kratos, config_dir);
    let provider_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.key == base || f.key.starts_with(&format!("{base}.")))
        .collect();

    // Apple's credential is the .p8 key trio, not a client_secret.
    let credential_keys: &[&str] = if id == "apple" {
        &["client_id", "apple_team_id", "apple_private_key_id"]
    } else {
        &["client_id", "client_secret"]
    };
    let credential_bad = provider_findings.iter().any(|f| {
        f.severity == Severity::Fail
            && credential_keys
                .iter()
                .any(|k| f.key == format!("{base}.{k}"))
    });
    if credential_bad {
        let names = credential_keys.join("/");
        return (
            "placeholder".to_string(),
            format!("{names} unset or still a placeholder"),
        );
    }

    if let Some(f) = provider_findings
        .iter()
        .find(|f| f.severity == Severity::Fail)
    {
        return (
            "fail".to_string(),
            format!("{}: {} (recommended: {})", f.key, f.current, f.recommended),
        );
    }
    if let Some(f) = provider_findings
        .iter()
        .find(|f| f.severity == Severity::Warn)
    {
        return ("warn".to_string(), format!("{}: {}", f.key, f.current));
    }

    let (label, value) = if id == "apple" {
        (
            "apple_private_key",
            dig_str(provider, &["apple_private_key"]),
        )
    } else {
        ("client_secret", dig_str(provider, &["client_secret"]))
    };
    let fp = value.map(fingerprint).unwrap_or_default();
    (
        "ok".to_string(),
        format!("configured; {label} sha256[:8]={fp}"),
    )
}

fn webhook_token_status(kratos: &Value, doc: Option<&DocumentMut>) -> (String, String) {
    let Some(doc) = doc else {
        return (
            "missing".to_string(),
            "config.toml not found; cannot verify [audit].webhook_token".to_string(),
        );
    };
    let entries = webhook_token_entries(doc);
    if entries.is_empty() {
        return (
            "missing".to_string(),
            "[audit].webhook_token is unset".to_string(),
        );
    }
    if entries
        .iter()
        .any(|t| PLACEHOLDER_TOKENS.contains(&t.as_str()))
    {
        return (
            "dev".to_string(),
            "accept list still contains the public dev-playground token".to_string(),
        );
    }
    if entries.iter().any(|t| is_placeholder(t)) {
        return (
            "placeholder".to_string(),
            "accept list entry looks like an unfilled placeholder".to_string(),
        );
    }

    let hook_token = extract_hook_token(kratos);
    if let Some(hook_token) = &hook_token
        && !entries.iter().any(|e| e == hook_token)
    {
        return (
            "fail".to_string(),
            "kratos.yml's hook token isn't in [audit].webhook_token — audit webhook calls will 401"
                .to_string(),
        );
    }
    if entries.len() > 1 {
        return (
            "rotation-pending".to_string(),
            format!(
                "{} accept-list entries; restart + prune pending",
                entries.len()
            ),
        );
    }
    (
        "ok".to_string(),
        format!("sha256[:8]={}", fingerprint(&entries[0])),
    )
}

fn kratos_secrets_status(kratos: &Value) -> (String, String) {
    let cookie = secret_entries(kratos, &["secrets", "cookie"]);
    let cipher = secret_entries(kratos, &["secrets", "cipher"]);
    if cookie.is_empty() || cipher.is_empty() {
        return (
            "missing".to_string(),
            "secrets.cookie/secrets.cipher unset".to_string(),
        );
    }
    if cookie.iter().any(|s| is_placeholder(s)) || cipher.iter().any(|s| is_placeholder(s)) {
        return (
            "placeholder".to_string(),
            "cookie/cipher still carries a placeholder value".to_string(),
        );
    }
    if cookie.iter().any(|s| s.len() < 16) || cipher.iter().any(|s| s.len() != 32) {
        return (
            "fail".to_string(),
            "length requirement not met (cookie >=16 chars, cipher ==32 chars)".to_string(),
        );
    }
    let pagination = secret_entries(kratos, &["secrets", "pagination"]);
    if pagination.is_empty() {
        return (
            "warn".to_string(),
            "secrets.pagination unset; Kratos uses its built-in default".to_string(),
        );
    }
    if pagination.iter().any(|s| is_placeholder(s)) {
        return (
            "warn".to_string(),
            "secrets.pagination still carries a placeholder value".to_string(),
        );
    }
    if pagination.iter().any(|s| s.len() < 16) {
        return (
            "warn".to_string(),
            "secrets.pagination entry shorter than 16 chars".to_string(),
        );
    }
    if cookie.len() > 3 || cipher.len() > 3 {
        return (
            "warn".to_string(),
            "more than 3 entries; prune stale rotation entries".to_string(),
        );
    }
    (
        "ok".to_string(),
        format!(
            "cookie sha256[:8]={}, cipher sha256[:8]={}",
            fingerprint(cookie[0]),
            fingerprint(cipher[0])
        ),
    )
}

fn hydra_system_status(hydra: &Value) -> (String, String) {
    let system = secret_entries(hydra, &["secrets", "system"]);
    let pairwise = dig_str(hydra, &["oidc", "subject_identifiers", "pairwise", "salt"]);
    let Some(pairwise) = pairwise else {
        return (
            "missing".to_string(),
            "secrets.system or oidc.subject_identifiers.pairwise.salt unset".to_string(),
        );
    };
    if system.is_empty() {
        return (
            "missing".to_string(),
            "secrets.system or oidc.subject_identifiers.pairwise.salt unset".to_string(),
        );
    }
    if system.iter().any(|s| is_placeholder(s)) || is_placeholder(pairwise) {
        return (
            "placeholder".to_string(),
            "system secret or pairwise salt still carries a placeholder value".to_string(),
        );
    }
    if system.iter().any(|s| s.len() < 16) {
        return (
            "fail".to_string(),
            "secrets.system entry shorter than 16 chars".to_string(),
        );
    }
    (
        "ok".to_string(),
        format!(
            "system sha256[:8]={}, pairwise-salt sha256[:8]={}",
            fingerprint(system[0]),
            fingerprint(pairwise)
        ),
    )
}

fn courier_smtp_status(kratos: &Value) -> (String, String) {
    match dig_str(kratos, &["courier", "smtp", "connection_uri"]) {
        None => (
            "missing".to_string(),
            "courier.smtp.connection_uri unset".to_string(),
        ),
        Some(uri) if is_placeholder(uri) => (
            "placeholder".to_string(),
            "connection_uri still a CHANGEME placeholder".to_string(),
        ),
        Some(uri) if is_dev_smtp(uri) => (
            "dev".to_string(),
            format!("{} (dev mailbox)", redact_uri(uri)),
        ),
        Some(uri) => ("ok".to_string(), redact_uri(uri)),
    }
}

fn identity_schema_status(kratos: &Value, config_dir: &Path) -> (String, String) {
    if schema_urls(kratos).is_empty() {
        return ("missing".to_string(), "identity.schemas unset".to_string());
    }
    files_status(&check_schemas(kratos, config_dir))
}

fn audit_hooks_status(kratos: &Value, config_dir: &Path) -> (String, String) {
    if collect_audit_hooks(kratos).is_empty() {
        return (
            "missing".to_string(),
            "no web_hook posts to /internal/audit/kratos".to_string(),
        );
    }
    let mut findings = check_audit_templates(kratos, config_dir);
    findings.extend(check_password_change_template(kratos, config_dir));
    files_status(&findings)
}

fn files_status(findings: &[Finding]) -> (String, String) {
    if let Some(f) = findings.iter().find(|f| f.severity != Severity::Ok) {
        return ("warn".to_string(), format!("{}: {}", f.key, f.current));
    }
    let detail = match findings {
        [] => "configured; not a file:// or base64:// URL, so not compared".to_string(),
        all => all
            .iter()
            .map(|f| f.current.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    };
    ("ok".to_string(), detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(statuses: &'a [SettingStatus], key: &str) -> &'a SettingStatus {
        statuses
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("no status for {key}"))
    }

    // A pair shaped like `forseti-config init`'s output: real URLs/DSN/SMTP, fresh
    // 32-char secrets, no OIDC providers (init never writes any).
    const INIT_LIKE_KRATOS: &str = r#"
selfservice:
  methods:
    password:
      enabled: true
secrets:
  cookie:
    - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  cipher:
    - bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
  pagination:
    - eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
courier:
  smtp:
    connection_uri: smtps://user:pass@smtp.example.com:465
"#;
    const INIT_LIKE_HYDRA: &str = r#"
secrets:
  system:
    - cccccccccccccccccccccccccccccccc
oidc:
  subject_identifiers:
    pairwise:
      salt: dddddddddddddddddddddddddddddddd
"#;

    #[test]
    fn status_of_reports_ten_settings() {
        assert_eq!(SETTINGS.len(), 10);
    }

    #[test]
    fn init_like_pair_has_no_oidc_providers_configured() {
        let kratos_v: Value = crate::yamlutil::parse_yaml(INIT_LIKE_KRATOS).unwrap();
        let hydra_v: Value = crate::yamlutil::parse_yaml(INIT_LIKE_HYDRA).unwrap();

        let doc: DocumentMut = "[audit]\nwebhook_token = \"a-real-token\"\n"
            .parse()
            .expect("toml parses");

        let statuses = status_of(&kratos_v, &hydra_v, Some(&doc), Path::new("/nonexistent"));

        assert_eq!(find(&statuses, "oidc.google").state, "missing");
        assert_eq!(find(&statuses, "oidc.github").state, "missing");
        assert_eq!(find(&statuses, "oidc.microsoft").state, "missing");
        assert_eq!(find(&statuses, "oidc.apple").state, "missing");

        let webhook = find(&statuses, "audit.webhook-token");
        assert!(
            webhook.state == "ok" || webhook.state == "placeholder",
            "expected ok or placeholder, got {}",
            webhook.state
        );
    }

    #[test]
    fn init_like_kratos_secrets_are_ok() {
        let kratos: Value = crate::yamlutil::parse_yaml(INIT_LIKE_KRATOS).unwrap();
        assert_eq!(kratos_secrets_status(&kratos).0, "ok");
    }

    #[test]
    fn kratos_secrets_warn_on_unset_short_or_placeholder_pagination() {
        let base = "secrets:\n  cookie:\n    - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n  cipher:\n    - bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
        for pagination in [
            "",
            "  pagination:\n    - too-short\n",
            "  pagination:\n    - please-change-me-32-chars-long-xx\n",
        ] {
            let kratos: Value =
                crate::yamlutil::parse_yaml(&format!("{base}{pagination}")).unwrap();
            let (state, detail) = kratos_secrets_status(&kratos);
            assert_eq!(state, "warn", "{pagination}");
            assert!(detail.contains("secrets.pagination"), "{detail}");
        }
    }

    #[test]
    fn status_of_without_forseti_toml_is_missing() {
        let kratos: Value = crate::yamlutil::parse_yaml("selfservice: {}").unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();
        let statuses = status_of(&kratos, &hydra, None, Path::new("/nonexistent"));
        assert_eq!(find(&statuses, "audit.webhook-token").state, "missing");
    }

    #[test]
    fn kratos_files_are_ok_only_when_the_check_is() {
        let dir =
            std::env::temp_dir().join(format!("forseti-catalog-files-{}", std::process::id()));
        crate::init::fixtures::generate(&dir, &[]);
        let kratos = crate::yamlutil::load_yaml(&dir.join("kratos.yml")).unwrap();
        let states = |kratos: &Value| {
            let statuses = status_of(kratos, &Value::Null, None, &dir);
            ["kratos.identity-schema", "kratos.audit-hooks"]
                .map(|key| find(&statuses, key).state.clone())
        };
        assert_eq!(states(&kratos), ["ok", "ok"]);
        assert_eq!(states(&Value::Null), ["missing", "missing"]);
        for name in ["identity.schema.json", "audit_event.jsonnet"] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        assert_eq!(states(&kratos), ["warn", "warn"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn json_output_round_trips_through_serde() {
        let kratos: Value = crate::yamlutil::parse_yaml("selfservice: {}").unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();
        let statuses = status_of(&kratos, &hydra, None, Path::new("/nonexistent"));

        let json = serde_json::to_string(&statuses).expect("serializes");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        let arr = parsed.as_array().expect("top-level array");
        assert_eq!(arr.len(), SETTINGS.len());
        assert!(arr[0].get("key").is_some());
        assert!(arr[0].get("state").is_some());
        assert!(arr[0].get("detail").is_some());
    }

    // -----------------------------------------------------------------
    // provider_status must derive from check_oidc_providers's findings —
    // status must never look better than `config check` for the same
    // provider.
    // -----------------------------------------------------------------

    #[test]
    fn provider_status_is_not_ok_when_microsoft_tenant_is_common() {
        let kratos: Value = crate::yamlutil::parse_yaml(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: microsoft
            provider: microsoft
            client_id: real-client-id
            client_secret: real-client-secret
            microsoft_tenant: common
            mapper_url: file:///etc/config/kratos/oidc.microsoft.jsonnet
"#,
        )
        .unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();

        // Credentials look fine and the mapper path parses; only
        // `microsoft_tenant: common` is bad. A narrow, hand-rolled probe
        // that only looks at client_id/client_secret would miss this and
        // wrongly report "ok".
        let statuses = status_of(&kratos, &hydra, None, Path::new("/nonexistent-config-dir"));
        let microsoft = find(&statuses, "oidc.microsoft");
        assert_ne!(
            microsoft.state, "ok",
            "microsoft_tenant: common must not report ok, got detail: {}",
            microsoft.detail
        );
    }

    // A fully-configured Apple provider has no client_secret at all. The
    // status probe must read the key trio instead of reporting a missing
    // credential.
    #[test]
    fn provider_status_for_apple_does_not_demand_a_client_secret() {
        let dir =
            std::env::temp_dir().join(format!("forseti-catalog-apple-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("oidc.apple.jsonnet"),
            super::super::modify::MAPPER_APPLE,
        )
        .unwrap();

        let kratos: Value = crate::yamlutil::parse_yaml(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: apple
            provider: apple
            client_id: com.example.accounts.service
            apple_team_id: ABCDE12345
            apple_private_key_id: XYZ9876543
            apple_private_key: "-----BEGIN PRIVATE KEY-----\nMIGTAgEAdeadbeef\n-----END PRIVATE KEY-----\n"
            issuer_url: https://appleid.apple.com
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        )
        .unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();

        let statuses = status_of(&kratos, &hydra, None, &dir);
        let apple = find(&statuses, "oidc.apple");
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            apple.state, "ok",
            "apple without client_secret must report ok, got detail: {}",
            apple.detail
        );
        assert!(
            apple.detail.contains("apple_private_key"),
            "detail should fingerprint the key, got: {}",
            apple.detail
        );
    }

    #[test]
    fn provider_status_is_not_ok_when_apple_key_trio_is_incomplete() {
        let kratos: Value = crate::yamlutil::parse_yaml(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: apple
            provider: apple
            client_id: com.example.accounts.service
            apple_team_id: ABCDE12345
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        )
        .unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();

        let statuses = status_of(&kratos, &hydra, None, Path::new("/nonexistent-config-dir"));
        let apple = find(&statuses, "oidc.apple");
        assert_ne!(
            apple.state, "ok",
            "a missing apple_private_key must not report ok, got detail: {}",
            apple.detail
        );
    }

    #[test]
    fn provider_status_is_not_ok_when_mapper_file_is_missing_from_disk() {
        let kratos: Value = crate::yamlutil::parse_yaml(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: real-client-id
            client_secret: real-client-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        )
        .unwrap();
        let hydra: Value = crate::yamlutil::parse_yaml("secrets: {}").unwrap();

        let statuses = status_of(&kratos, &hydra, None, Path::new("/nonexistent-config-dir"));
        let google = find(&statuses, "oidc.google");
        assert_ne!(
            google.state, "ok",
            "a mapper file missing from disk must not report ok, got detail: {}",
            google.detail
        );
    }
}
