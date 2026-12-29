use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;
use toml_edit::DocumentMut;

use crate::cli::{CheckArgs, PathArgs};
use forseti_common::{WEBHOOK_TOKEN_MIN_LEN, looks_like_production};

use super::catalog;
use super::envfile::{self, Vars};
use super::init::is_dev_smtp;
use super::io::fingerprint;
use super::kratos_files::check_kratos_files;
use super::redact::{is_secret, redact_uri};
use super::required::{check_required, has_ory_section};
use super::yamlutil::{
    dig, dig_bool, dig_str, is_placeholder, load_yaml, parse_toml, secret_entries,
};

pub(crate) const DEFAULT_KRATOS: &str = "infra/kratos/kratos.yml";
pub(crate) const DEFAULT_HYDRA: &str = "infra/hydra/hydra.yml";

pub(crate) const ENV_KRATOS: &str = "FORSETI_KRATOS_CONFIG";
pub(crate) const ENV_HYDRA: &str = "FORSETI_HYDRA_CONFIG";

/// Known-bad literal shipped in the playground `kratos.yml`'s `web_hook`
/// auth values. Shared with the `rotate` subcommand (a later task).
pub(crate) const PLACEHOLDER_TOKENS: &[&str] = &["dev-playground-token-change-me"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Severity {
    Ok,
    Warn,
    Fail,
}

impl Severity {
    fn marker(self) -> &'static str {
        match self {
            Severity::Ok => "[ OK ]",
            Severity::Warn => "[WARN]",
            Severity::Fail => "[FAIL]",
        }
    }
}

#[derive(Debug)]
pub(crate) struct Finding {
    pub(crate) severity: Severity,
    pub(crate) key: String,
    pub(crate) current: String,
    pub(crate) recommended: String,
    pub(crate) impact: String,
}

fn shown(current: String) -> String {
    if current.contains("://") {
        redact_uri(&current)
    } else {
        current
    }
}

impl Finding {
    pub(crate) fn ok(key: &str, current: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Ok,
            key: key.to_string(),
            current: shown(current.into()),
            recommended: String::new(),
            impact: String::new(),
        }
    }

    pub(crate) fn warn(
        key: &str,
        current: impl Into<String>,
        recommended: &str,
        impact: &str,
    ) -> Self {
        Finding {
            severity: Severity::Warn,
            key: key.to_string(),
            current: shown(current.into()),
            recommended: recommended.to_string(),
            impact: impact.to_string(),
        }
    }

    pub(crate) fn fail(
        key: &str,
        current: impl Into<String>,
        recommended: &str,
        impact: &str,
    ) -> Self {
        Finding {
            severity: Severity::Fail,
            key: key.to_string(),
            current: shown(current.into()),
            recommended: recommended.to_string(),
            impact: impact.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Check logic operates on parsed Values so it's testable without the FS.
// ---------------------------------------------------------------------------

/// Login methods that actually authenticate (as opposed to elevating an
/// existing session). `require_verified_address` belongs on these; putting it
/// on the AAL2 step-up methods would strand a user mid-step-up.
const LOGIN_PRIMARY_METHODS: &[&str] = &["password", "passkey"];

/// True for a `web_hook` config that posts to Forseti's audit receiver.
pub(crate) fn is_audit_hook(config: &Value) -> bool {
    audit_hook_url(config).is_some()
}

fn audit_hook_url(config: &Value) -> Option<url::Url> {
    let url = url::Url::parse(dig_str(config, &["url"])?).ok()?;
    url.path()
        .ends_with("/internal/audit/kratos")
        .then_some(url)
}

/// Kratos runs the flow-wide list only when the method has no hooks of its own.
pub(crate) fn effective_after_hooks<'a>(root: &'a Value, flow: &str, method: &str) -> &'a [Value] {
    let list = |path: &[&str]| {
        dig(root, path)
            .and_then(Value::as_array)
            .filter(|hooks| !hooks.is_empty())
    };
    list(&["selfservice", "flows", flow, "after", method, "hooks"])
        .or_else(|| list(&["selfservice", "flows", flow, "after", "hooks"]))
        .map_or(&[], Vec::as_slice)
}

fn has_hook(hooks: &[Value], name: &str) -> bool {
    hooks.iter().any(|h| dig_str(h, &["hook"]) == Some(name))
}

/// The `config` of an audit `web_hook` entry.
fn audit_hook_config(hook: &Value) -> Option<&Value> {
    (dig_str(hook, &["hook"]) == Some("web_hook"))
        .then(|| hook.get("config"))
        .flatten()
        .filter(|config| is_audit_hook(config))
}

/// Every audit `web_hook`'s `config` with its path, in document order.
pub(crate) fn collect_audit_hooks(root: &Value) -> Vec<(String, &Value)> {
    let mut out = Vec::new();
    walk_nodes(root, &mut String::new(), &mut |path, node| {
        if let Some(config) = audit_hook_config(node) {
            out.push((format!("{path}.config"), config));
        }
    });
    out
}

fn audit_hooks_for<'a>(hooks: &'a [Value], action: &str) -> impl Iterator<Item = &'a Value> {
    hooks
        .iter()
        .filter_map(audit_hook_config)
        .filter(move |config| reports_action(config, action))
}

/// Whether an audit hook's URL names `action`.
pub(crate) fn reports_action(config: &Value, action: &str) -> bool {
    audit_hook_url(config)
        .is_some_and(|url| url.query_pairs().any(|(k, v)| k == "action" && v == action))
}

/// Whether the audit receiver finds a bearer token on this hook's requests.
pub(crate) fn sends_bearer_token(config: &Value) -> bool {
    let is_authorization = |name: &str| name.eq_ignore_ascii_case("authorization");
    let auth = |key| dig_str(config, &["auth", "config", key]);
    let api_key = auth("value").filter(|_| {
        dig_str(config, &["auth", "type"]) == Some("api_key")
            && auth("name").is_some_and(is_authorization)
            && auth("in") != Some("cookie")
    });
    let headers = config.get("headers").and_then(Value::as_object);
    headers
        .into_iter()
        .flatten()
        .filter(|(name, _)| is_authorization(name))
        .filter_map(|(_, value)| value.as_str())
        .chain(api_key)
        .filter_map(|value| value.split_once(' '))
        .any(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty())
}

fn login_after_has_hook(root: &Value, method: &str, hook: &str) -> bool {
    has_hook(effective_after_hooks(root, "login", method), hook)
}

pub(crate) fn check_kratos(root: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();

    // session.whoami.required_aal
    match dig_str(root, &["session", "whoami", "required_aal"]) {
        Some("highest_available") => {
            findings.push(Finding::ok(
                "session.whoami.required_aal",
                "highest_available",
            ));
        }
        other => findings.push(Finding::warn(
            "session.whoami.required_aal",
            other.unwrap_or("<unset>"),
            "highest_available",
            "2FA not enforced at login — users with a second factor won't be prompted to use it.",
        )),
    }

    // selfservice.flows.settings.required_aal: the critical one.
    match dig_str(root, &["selfservice", "flows", "settings", "required_aal"]) {
        Some("highest_available") => {
            findings.push(Finding::ok(
                "selfservice.flows.settings.required_aal",
                "highest_available",
            ));
        }
        other => findings.push(Finding::fail(
            "selfservice.flows.settings.required_aal",
            other.unwrap_or("<unset>"),
            "highest_available",
            "an AAL1 session (password-only login, or an email-recovery session) can open settings and REMOVE a second factor — full 2FA bypass.",
        )),
    }

    // selfservice.flows.login.after.*: require_verified_address on the primary
    // credentials. Without it Kratos will re-authenticate an identity whose
    // address was never proven, which is how an allowlisted-but-unregistered
    // admin address becomes an operator session.
    for method in LOGIN_PRIMARY_METHODS {
        let key = format!("selfservice.flows.login.after.{method}.hooks[require_verified_address]");
        if login_after_has_hook(root, method, "require_verified_address") {
            findings.push(Finding::ok(&key, "present"));
        } else {
            findings.push(Finding::fail(
                &key,
                "<absent>",
                "require_verified_address",
                "Kratos will re-authenticate an identity whose email was never verified — anyone who registers as an allowlisted admin address can sign back in as it.",
            ));
        }
    }

    // selfservice.methods.lookup_secret.enabled
    match dig_bool(root, &["selfservice", "methods", "lookup_secret", "enabled"]) {
        Some(true) => findings.push(Finding::ok(
            "selfservice.methods.lookup_secret.enabled",
            "true",
        )),
        other => findings.push(Finding::warn(
            "selfservice.methods.lookup_secret.enabled",
            other.map_or("<unset>".to_string(), |b| b.to_string()),
            "true",
            "no recovery-code break-glass; a user who loses their device and forgets their password is locked out (admin-only recovery).",
        )),
    }

    // webauthn passwordless: only relevant when webauthn is enabled.
    if dig_bool(root, &["selfservice", "methods", "webauthn", "enabled"]) == Some(true) {
        let passwordless = dig_bool(
            root,
            &[
                "selfservice",
                "methods",
                "webauthn",
                "config",
                "passwordless",
            ],
        );
        match passwordless {
            Some(false) | None => findings.push(Finding::ok(
                "selfservice.methods.webauthn.config.passwordless",
                passwordless.map_or("<unset>".to_string(), |b| b.to_string()),
            )),
            Some(true) => findings.push(Finding::warn(
                "selfservice.methods.webauthn.config.passwordless",
                "true",
                "false",
                "webauthn is configured passwordless (first-factor); it won't act as a second factor for AAL2.",
            )),
        }
    }

    // selfservice.flows.recovery.enabled
    match dig_bool(root, &["selfservice", "flows", "recovery", "enabled"]) {
        Some(true) => findings.push(Finding::ok("selfservice.flows.recovery.enabled", "true")),
        other => findings.push(Finding::warn(
            "selfservice.flows.recovery.enabled",
            other.map_or("<unset>".to_string(), |b| b.to_string()),
            "true",
            "self-service account recovery disabled.",
        )),
    }

    // courier.smtp.connection_uri
    match dig_str(root, &["courier", "smtp", "connection_uri"]) {
        Some(uri) if !is_dev_smtp(uri) => {
            findings.push(Finding::ok("courier.smtp.connection_uri", redact_uri(uri)));
        }
        other => findings.push(Finding::warn(
            "courier.smtp.connection_uri",
            other.map_or("<unset>".to_string(), redact_uri),
            "a production SMTP URI",
            "courier SMTP unset or pointing at a dev mailbox; recovery/verification mail won't reach users.",
        )),
    }

    findings.extend(check_recovery_hooks(root));
    findings.extend(check_password_change_hooks(root));
    findings.extend(check_audit_hooks_present(root));
    findings.extend(check_secret_lists(root, false));
    findings.extend(check_flow_hooks(root));
    findings.extend(check_hook_tokens(root));

    findings.extend(placeholder_findings(root, &findings));
    findings
}

pub(crate) fn check_hydra(root: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();

    findings.extend(check_secret_lists(root, true));

    // urls.issuer or urls.self.issuer
    let issuer =
        dig_str(root, &["urls", "self", "issuer"]).or_else(|| dig_str(root, &["urls", "issuer"]));
    match issuer {
        Some(u) if !is_placeholder(u) => {
            findings.push(Finding::ok("urls.self.issuer", u));
        }
        other => findings.push(Finding::warn(
            "urls.self.issuer",
            other.unwrap_or("<unset>"),
            "Hydra's public issuer URL",
            "issuer unset or placeholder; id_token `iss` claims won't validate.",
        )),
    }

    // urls.login / urls.consent / urls.logout: should point at Forseti.
    for endpoint in ["login", "consent", "logout"] {
        match dig_str(root, &["urls", endpoint]) {
            Some(u) if !is_placeholder(u) => {
                findings.push(Finding::ok(&format!("urls.{endpoint}"), u));
            }
            other => findings.push(Finding::warn(
                &format!("urls.{endpoint}"),
                other.unwrap_or("<unset>"),
                "a Forseti /oauth/* URL",
                "endpoint unset; Hydra won't hand the flow to Forseti.",
            )),
        }
    }

    // Error, signed-out, `prompt=create` and device landings: unset means Hydra's
    // unbranded fallback pages. They belong on the same origin as urls.login.
    let forseti_origin = dig_str(root, &["urls", "login"])
        .and_then(|u| url::Url::parse(u).ok())
        .map(|u| u.origin());
    for (endpoint, target) in [
        ("error", "/error"),
        ("post_logout_redirect", "/signed-out"),
        ("registration", "/oauth/register"),
        ("device.verification", "/oauth/device"),
        ("device.success", "/oauth/device/done"),
    ] {
        let key = format!("urls.{endpoint}");
        let recommended = format!("Forseti's {target}");
        let same_origin = |u: &str| {
            forseti_origin.is_none()
                || url::Url::parse(u).ok().map(|p| p.origin()) == forseti_origin
        };
        let path: Vec<&str> = key.split('.').collect();
        findings.push(match dig_str(root, &path) {
            Some(u) if !is_placeholder(u) && same_origin(u) => Finding::ok(&key, u),
            Some(u) if !is_placeholder(u) => Finding::warn(
                &key,
                u,
                &recommended,
                "not on the same origin as urls.login; users land outside Forseti.",
            ),
            other => Finding::warn(
                &key,
                other.unwrap_or("<unset>"),
                &recommended,
                "unset; users see Hydra's unbranded fallback page instead.",
            ),
        });
    }

    match dig(root, &["webfinger", "oidc_discovery", "supported_scope"]) {
        Some(Value::Array(s)) if !s.is_empty() => findings.push(Finding::ok(
            "webfinger.oidc_discovery.supported_scope",
            "<set>",
        )),
        _ => findings.push(Finding::warn(
            "webfinger.oidc_discovery.supported_scope",
            "<unset>",
            "the scopes Forseti issues (email, profile, org, orgs, groups, ...)",
            "discovery's scopes_supported lists only openid/offline; RPs can't see what else they may request.",
        )),
    }

    match dig_str(root, &["strategies", "scope"]) {
        Some("exact") => findings.push(Finding::ok("strategies.scope", "exact")),
        other => findings.push(Finding::warn(
            "strategies.scope",
            other.unwrap_or("<unset (wildcard)>"),
            "exact",
            "wildcard matching lets a `*` scope on a client match other scopes; RFC 6749 scopes are opaque strings.",
        )),
    }

    // oidc.dynamic_client_registration.enabled: anyone who can reach
    // `/oauth2/register` mints a client. Forseti's trust model treats a client
    // with no `oauth_client_metadata` row as unverified precisely because of
    // this endpoint, and leaving it on means a self-registered client can sit
    // in front of users on the consent screen.
    match dig_bool(
        root,
        &["oidc", "dynamic_client_registration", "enabled"],
    ) {
        Some(false) | None => findings.push(Finding::ok(
            "oidc.dynamic_client_registration.enabled",
            "false",
        )),
        Some(true) => findings.push(Finding::fail(
            "oidc.dynamic_client_registration.enabled",
            "true",
            "false",
            "anyone who can reach /oauth2/register can mint an OAuth client; Forseti can't tell a self-registered one from an operator's.",
        )),
    }

    // A published salt lets anyone reverse pairwise subjects back to the
    // identity ids they were derived from.
    const PAIRWISE_SALT: &str = "oidc.subject_identifiers.pairwise.salt";
    match dig_str(root, &["oidc", "subject_identifiers", "pairwise", "salt"]) {
        None => {}
        Some(salt) if is_placeholder(salt) => findings.push(Finding::fail(
            PAIRWISE_SALT,
            "<placeholder>",
            "a random secret (`forseti-config rotate pairwise-salt`)",
            "placeholder pairwise salt; pairwise subjects are reversible by anyone who knows it.",
        )),
        Some(_) => findings.push(Finding::ok(PAIRWISE_SALT, "<set>")),
    }

    findings.extend(placeholder_findings(root, &findings));
    findings
}

/// Prefix path to OIDC providers; `check_oidc_providers` validates specific
/// fields within this subtree (client_id, client_secret, microsoft_tenant,
/// mapper_url), so the generic scan must skip only those to avoid double-reporting.
const OIDC_PROVIDERS_PATH: &str = "selfservice.methods.oidc.config.providers";

/// Fields within each OIDC provider that `check_oidc_providers` validates.
/// The generic placeholder scan must skip only these, allowing it to catch
/// other placeholder-bearing fields (e.g. hand-filled issuer_url).
const OIDC_PROVIDER_FIELDS: &[&str] = &[
    "client_id",
    "client_secret",
    "microsoft_tenant",
    "mapper_url",
];

/// Scan every scalar for a leftover `CHANGEME` placeholder (case-insensitive
/// — `forseti-config init` always emits it upper-case, but a hand-edited file might
/// not) or the literal dev-playground hook token, and FAIL on each. `already`
/// covers keys the specific checks handled; a specific finding whose key is a
/// prefix of the scalar's path (e.g. `secrets.cipher` vs the scalar at
/// `secrets.cipher[0]`) suppresses the generic one so we don't double-report.
/// Within the OIDC providers subtree, only the four fields that
/// `check_oidc_providers` explicitly validates are skipped; other fields are
/// checked generically (e.g. issuer_url).
pub(crate) fn placeholder_findings(root: &Value, already: &[Finding]) -> Vec<Finding> {
    let mut out = Vec::new();
    walk_yaml(root, &mut String::new(), &mut |path, value| {
        // Skip only OIDC provider fields that check_oidc_providers handles.
        if path.starts_with(&format!("{OIDC_PROVIDERS_PATH}["))
            && let Some(last_field) = path.rsplit('.').next()
            && OIDC_PROVIDER_FIELDS.contains(&last_field)
        {
            return;
        }
        let covered = already
            .iter()
            .any(|f| path == f.key || path.starts_with(&format!("{}[", f.key)));
        let is_changeme = value.to_ascii_uppercase().contains("CHANGEME");
        let is_dev_token = PLACEHOLDER_TOKENS.iter().any(|t| value.contains(t));
        if (is_changeme || is_dev_token) && !covered {
            out.push(Finding::fail(
                path,
                if is_secret(path, value) {
                    "<placeholder>"
                } else {
                    value
                },
                "a real value",
                "unfilled placeholder left by `forseti-config init` — supply a real value.",
            ));
        }
    });
    out
}

/// Walk every string and number in a YAML document, building dotted paths.
pub(crate) fn walk_yaml(value: &Value, path: &mut String, emit: &mut impl FnMut(&str, &str)) {
    walk_nodes(value, path, &mut |path, node| match node {
        Value::String(s) => emit(path, s),
        Value::Number(n) => emit(path, &n.to_string()),
        _ => {}
    });
}

/// Visit every node of a YAML document, parents first, with its dotted path.
fn walk_nodes<'a>(value: &'a Value, path: &mut String, visit: &mut impl FnMut(&str, &'a Value)) {
    visit(path, value);
    let base = path.len();
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(k);
                walk_nodes(v, path, visit);
                path.truncate(base);
            }
        }
        Value::Array(seq) => {
            for (i, v) in seq.iter().enumerate() {
                use std::fmt::Write as _;
                let _ = write!(path, "[{i}]");
                walk_nodes(v, path, visit);
                path.truncate(base);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Secrets: full-list checks (every entry, not just the first).
// ---------------------------------------------------------------------------

enum SecretRule {
    MinLen(usize),
    ExactLen(usize),
}

impl SecretRule {
    fn recommended(&self) -> String {
        match self {
            SecretRule::MinLen(n) => format!(">={n} random chars"),
            SecretRule::ExactLen(n) => format!("exactly {n} chars"),
        }
    }

    fn satisfied(&self, s: &str) -> bool {
        match self {
            SecretRule::MinLen(n) => s.len() >= *n,
            SecretRule::ExactLen(n) => s.len() == *n,
        }
    }
}

/// Kratos ships `secrets.cookie` (>=16 chars), `secrets.cipher` (exactly
/// 32 — the xchacha20-poly1305 key size) and `secrets.pagination` (>=16,
/// WARN rather than FAIL); Hydra ships `secrets.system`
/// (>=16). Every entry is checked, not just the first, since a stale or
/// short entry anywhere in the rotation list is still a live weakness. A
/// Kratos list longer than 3 gets a WARN nudging the operator to prune it.
pub(crate) fn check_secret_lists(root: &Value, hydra: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    if hydra {
        findings.extend(check_secret_list(
            root,
            &["secrets", "system"],
            "secrets.system",
            SecretRule::MinLen(16),
            "Hydra system secret",
        ));
    } else {
        findings.extend(check_secret_list(
            root,
            &["secrets", "cookie"],
            "secrets.cookie",
            SecretRule::MinLen(16),
            "Kratos secrets",
        ));
        findings.extend(check_secret_list(
            root,
            &["secrets", "cipher"],
            "secrets.cipher",
            SecretRule::ExactLen(32),
            "Kratos secrets",
        ));
        findings.extend(
            check_secret_list(
                root,
                &["secrets", "pagination"],
                "secrets.pagination",
                SecretRule::MinLen(16),
                "Kratos pagination secret",
            )
            .into_iter()
            .map(|mut f| {
                if f.severity == Severity::Fail {
                    f.severity = Severity::Warn;
                    f.impact = "Kratos falls back to its built-in default pagination secret; pagination tokens are not protected by a secret of your own.".to_string();
                }
                f
            }),
        );
    }
    findings
}

fn check_secret_list(
    root: &Value,
    path: &[&str],
    base_key: &str,
    rule: SecretRule,
    label: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entries = secret_entries(root, path);
    let impact =
        format!("{label} missing/placeholder/invalid length — sessions/encryption are insecure.");

    if entries.is_empty() {
        findings.push(Finding::fail(
            base_key,
            "<unset/placeholder>",
            &rule.recommended(),
            &impact,
        ));
        return findings;
    }

    for (idx, s) in entries.iter().enumerate() {
        let key = if idx == 0 {
            base_key.to_string()
        } else {
            format!("{base_key}[{idx}]")
        };
        if is_placeholder(s) {
            findings.push(Finding::fail(
                &key,
                "<unset/placeholder>",
                &rule.recommended(),
                &impact,
            ));
        } else if !rule.satisfied(s) {
            findings.push(Finding::fail(
                &key,
                format!("<set, {} chars>", s.len()),
                &rule.recommended(),
                &impact,
            ));
        } else {
            let current = match rule {
                SecretRule::ExactLen(n) => format!("<set, {n} chars>"),
                SecretRule::MinLen(_) => "<set>".to_string(),
            };
            findings.push(Finding::ok(&key, current));
        }
    }

    // Hydra never re-encrypts what it stored, so its old system secrets have to stay.
    if entries.len() > 3 && base_key != "secrets.system" {
        findings.push(Finding::warn(
            &format!("{base_key}.count"),
            format!("<{} entries>", entries.len()),
            "<=3 entries",
            "a long rotation list makes bookkeeping harder and raises the odds a stale or compromised entry lingers; prune old entries once rotation completes.",
        ));
    }

    findings
}

// ---------------------------------------------------------------------------
// OIDC upstream providers.
// ---------------------------------------------------------------------------

/// `client_id`/`client_secret` placeholders, `microsoft_tenant: common`
/// (accepts any tenant, not just yours), and `mapper_url` shape/existence,
/// per configured provider. `config_dir` is the directory `kratos.yml`
/// lives in on disk — `mapper_url` is a `file://` path as Kratos's
/// container sees it; the mapper file itself lives alongside kratos.yml.
pub(crate) fn check_oidc_providers(root: &Value, config_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(providers) = dig(
        root,
        &["selfservice", "methods", "oidc", "config", "providers"],
    )
    .and_then(Value::as_array) else {
        return findings;
    };

    for (idx, provider) in providers.iter().enumerate() {
        let id = dig_str(provider, &["id"]).unwrap_or("<unnamed>");
        let base = format!("selfservice.methods.oidc.config.providers[{idx}]");

        // Apple has no client secret: Kratos mints one per handshake as a JWT
        // signed with the .p8 key, so the three `apple_*` fields carry the
        // credential instead. Requiring `client_secret` here would FAIL every
        // correctly-configured Apple provider.
        let is_apple = dig_str(provider, &["provider"]).unwrap_or(id) == "apple";

        // Kratos names a generic provider by its `label`, falling back to the
        // type, so users would read "generic" in the account-link prompt.
        if dig_str(provider, &["provider"]) == Some("generic") {
            let key = format!("{base}.label");
            findings.push(
                match dig_str(provider, &["label"]).filter(|l| !l.is_empty()) {
                    Some(l) => Finding::ok(&key, l),
                    None => Finding::warn(
                        &key,
                        "<unset>",
                        "the name users know the provider by",
                        "unset; sign-in and account-link prompts call this provider \"generic\".",
                    ),
                },
            );
        }
        // `apple_private_key` is linted on its own below: it needs a PEM shape
        // check too, and one key must yield exactly one finding.
        let required: &[&str] = if is_apple {
            &["client_id", "apple_team_id", "apple_private_key_id"]
        } else {
            &["client_id", "client_secret"]
        };
        for field in required {
            let key = format!("{base}.{field}");
            match dig_str(provider, &[field]) {
                Some(v) if !is_placeholder(v) => findings.push(Finding::ok(&key, "<set>")),
                other => findings.push(Finding::fail(
                    &key,
                    match other {
                        Some(v) if is_secret(&key, v) => "<placeholder>",
                        other => other.unwrap_or("<unset>"),
                    },
                    "a real value from the provider's OAuth app",
                    &format!(
                        "provider `{id}` has no usable `{field}` — sign-in with {id} will fail at the OAuth handshake."
                    ),
                )),
            }
        }

        if is_apple {
            let key = format!("{base}.apple_private_key");
            match dig_str(provider, &["apple_private_key"]) {
                Some(pem) if pem.contains("BEGIN PRIVATE KEY") => {
                    findings.push(Finding::ok(&key, "<set>"))
                }
                Some(pem) if !is_placeholder(pem) => findings.push(Finding::fail(
                    &key,
                    "<malformed>",
                    "the unmodified contents of Apple's .p8 (a PKCS#8 PEM)",
                    "this isn't a PKCS#8 PEM, so Kratos can't sign Apple's client-secret JWT — every Apple sign-in fails at the token exchange.",
                )),
                other => findings.push(Finding::fail(
                    &key,
                    other.map_or("<unset>", |_| "<placeholder>"),
                    "the unmodified contents of Apple's .p8 (a PKCS#8 PEM)",
                    &format!(
                        "provider `{id}` has no usable `apple_private_key` — Kratos can't mint Apple's client secret, so sign-in fails at the token exchange."
                    ),
                )),
            }
            if dig_str(provider, &["client_secret"]).is_some() {
                findings.push(Finding::warn(
                    &format!("{base}.client_secret"),
                    "<set>",
                    "no client_secret (Kratos signs Apple's from the .p8 key)",
                    "Apple providers don't use a static client secret; Kratos ignores this value, so it's a stale credential sitting in the config for no reason.",
                ));
            }
        }

        if let Some(tenant) = dig_str(provider, &["microsoft_tenant"]) {
            let key = format!("{base}.microsoft_tenant");
            if matches!(tenant, "common" | "organizations" | "consumers") {
                findings.push(Finding::fail(
                    &key,
                    tenant,
                    "a specific tenant ID",
                    "this pseudo-tenant accepts sign-in from tenants you don't control, and Entra's `email` claim is a mutable directory attribute any tenant admin can point at any address — the nOAuth account-takeover class.",
                ));
            } else {
                findings.push(Finding::ok(&key, tenant));
            }
        }

        findings.extend(check_mapper_url(provider, id, &base, config_dir));
    }

    findings
}

fn check_mapper_url(provider: &Value, id: &str, base: &str, config_dir: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mapper_key = format!("{base}.mapper_url");

    let Some(url) = dig_str(provider, &["mapper_url"]) else {
        findings.push(Finding::fail(
            &mapper_key,
            "<unset>",
            "a file:// URL to a jsonnet identity mapper",
            "without a mapper, Kratos can't translate this provider's claims into identity traits.",
        ));
        return findings;
    };

    let Some(rest) = url.strip_prefix("file://") else {
        findings.push(Finding::fail(
            &mapper_key,
            url,
            "a file:// URL",
            "mapper_url must be a `file://` path readable inside the Kratos container; other schemes aren't supported by the reference deployment.",
        ));
        return findings;
    };
    findings.push(Finding::ok(&mapper_key, url));

    let basename = rest.rsplit('/').next().unwrap_or(rest);
    let mapper_path = config_dir.join(basename);
    match std::fs::read_to_string(&mapper_path) {
        Ok(content) => {
            let is_pinned = super::modify::known_pinned_provider(id)
                && fingerprint(&content) == fingerprint(super::modify::pinned_mapper(id));

            if content.contains("email") && !content.contains("email_verified") {
                findings.push(Finding::warn(
                    &format!("{mapper_key}.email_verified"),
                    "emits `email` without `email_verified`",
                    "guard the trait with `claims.email_verified`",
                    "an upstream provider that allows unverified emails lets an attacker claim any address and take over the matching Forseti account — this is a real account-takeover vector, not a cosmetic one.",
                ));
            }
            // Kratos merges mapper traits with the user-submitted registration
            // form and the form wins, so an ungated `verified_addresses` lets a
            // user who reaches that form have any address they type marked
            // verified. Only flag unreviewed bodies — the pinned ones gate it.
            if !is_pinned && content.contains("verified_addresses") {
                findings.push(Finding::warn(
                    &format!("{mapper_key}.verified_addresses"),
                    "emits `verified_addresses` from an unreviewed mapper",
                    "emit it only inside the same `claims.email_verified` gate as the trait",
                    "Kratos lets the registration form override mapper traits, so a `verified_addresses` entry emitted outside the `email_verified` gate can be matched by an address the user typed themselves — marking an address verified that nobody proved they control.",
                ));
            }
            if super::modify::known_pinned_provider(id) && !is_pinned {
                if super::modify::is_superseded_mapper(id, &content) {
                    findings.push(Finding::warn(
                        &format!("{mapper_key}.pinned"),
                        "matches an older Forseti pinned mapper",
                        &format!("regenerate with `forseti-config oidc enable {id}`"),
                        "this is Forseti's own pinned body from an earlier release, not a hand-rolled mapper: it still gates the `email` trait on `email_verified`, but misses later fixes (an unverified upstream may hard-fail the sign-in, and Google's may carry over verification for addresses Google isn't authoritative for).",
                    ));
                } else {
                    findings.push(Finding::warn(
                        &format!("{mapper_key}.pinned"),
                        "differs from Forseti's pinned mapper",
                        "regenerate with `forseti-config oidc enable`, or restore the pinned body",
                        "this provider's mapper doesn't match Forseti's reviewed pinned body; if it emits `email` without gating on `email_verified` it's an account-takeover vector — review it against the pinned mapper.",
                    ));
                }
            }
        }
        Err(_) => {
            findings.push(Finding::fail(
                &format!("{mapper_key}.file"),
                mapper_path.display().to_string(),
                "an existing mapper file next to kratos.yml",
                "the referenced OIDC identity mapper file is missing on disk — Kratos will fail to start (or reject the flow) when this provider is used.",
            ));
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// Recovery, password change and OIDC hooks.
// ---------------------------------------------------------------------------

/// Kratos runs `recovery.after` hooks for the admin recovery link the SAML
/// bridge redeems, so `revoke_active_sessions` there fires on every SAML sign-in.
pub(crate) fn check_recovery_hooks(root: &Value) -> Vec<Finding> {
    if dig_bool(root, &["selfservice", "flows", "recovery", "enabled"]) != Some(true) {
        return Vec::new();
    }
    let key = "selfservice.flows.recovery.after.hooks[revoke_active_sessions]";
    let present = dig(
        root,
        &["selfservice", "flows", "recovery", "after", "hooks"],
    )
    .and_then(Value::as_array)
    .is_some_and(|hooks| {
        hooks
            .iter()
            .any(|h| h.get("hook").and_then(Value::as_str) == Some("revoke_active_sessions"))
    });
    if present {
        vec![Finding::warn(
            key,
            "present",
            "<absent>",
            "Kratos also runs this hook for the SAML bridge's recovery link, so every SAML sign-in ends the user's other sessions; the same hook under `settings.after.password` or the password.changed audit webhook revokes them once the new password is set.",
        )]
    } else {
        Vec::new()
    }
}

pub(crate) const PASSWORD_CHANGE_HOOKS: &str = "selfservice.flows.settings.after.password.hooks";

fn password_enabled(root: &Value) -> bool {
    // Kratos enables the password method when the key is absent.
    dig_bool(root, &["selfservice", "methods", "password", "enabled"]) != Some(false)
}

/// The `password.changed` audit hooks, when only their template can end the
/// user's other sessions.
pub(crate) fn password_change_audit_hooks(root: &Value) -> Vec<&Value> {
    let hooks = effective_after_hooks(root, "settings", "password");
    if !password_enabled(root) || has_hook(hooks, "revoke_active_sessions") {
        return Vec::new();
    }
    audit_hooks_for(hooks, "password.changed").collect()
}

/// No finding when it depends on the audit template, which `kratos_files` reads.
pub(crate) fn check_password_change_hooks(root: &Value) -> Vec<Finding> {
    if !password_enabled(root) || !password_change_audit_hooks(root).is_empty() {
        return Vec::new();
    }
    let hooks = effective_after_hooks(root, "settings", "password");
    if has_hook(hooks, "revoke_active_sessions") {
        vec![Finding::ok(PASSWORD_CHANGE_HOOKS, "<ends other sessions>")]
    } else {
        vec![Finding::warn(
            PASSWORD_CHANGE_HOOKS,
            "<no hook ends other sessions>",
            "`revoke_active_sessions` or a `password.changed` audit web_hook",
            "a password change leaves the user's other sessions signed in, including those of whoever knew the old password. A method's own list replaces the flow-wide one, so repeat the flow-wide hooks there.",
        )]
    }
}

fn check_audit_hooks_present(root: &Value) -> Option<Finding> {
    collect_audit_hooks(root).is_empty().then(|| {
        Finding::warn(
            "selfservice.flows",
            "<no audit web_hook>",
            "web_hooks to Forseti's /internal/audit/kratos (Audit logging in docs/operator-guide-kratos.md)",
            "sign-ins, registrations and account changes in Kratos don't reach Forseti's audit log.",
        )
    })
}

pub(crate) fn check_flow_hooks(root: &Value) -> Vec<Finding> {
    if dig_bool(root, &["selfservice", "methods", "oidc", "enabled"]) != Some(true) {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let key = "selfservice.flows.registration.after.oidc.hooks";
    if has_hook(
        effective_after_hooks(root, "registration", "oidc"),
        "session",
    ) {
        findings.push(Finding::ok(key, "<configured>"));
    } else if dig_bool(root, &["selfservice", "flows", "registration", "enabled"]) != Some(false) {
        findings.push(Finding::warn(
            key,
            "<no `session` hook>",
            "a `session` hook",
            "a user who signs up through an upstream provider gets no session and has to sign in again. A method's own list replaces the flow-wide one, so repeat the flow-wide hooks there.",
        ));
    }

    let key = "selfservice.flows.login.after.oidc.hooks";
    if audit_hooks_for(effective_after_hooks(root, "login", "oidc"), "auth.login")
        .next()
        .is_some()
    {
        findings.push(Finding::ok(key, "<configured>"));
    } else {
        findings.push(Finding::warn(
            key,
            "<no `auth.login` audit web_hook>",
            "a web_hook to Forseti's /internal/audit/kratos?action=auth.login",
            "sign-ins through an upstream provider don't reach Forseti's audit log. A method's own list replaces the flow-wide one, so repeat the flow-wide hooks there.",
        ));
    }

    findings
}

// ---------------------------------------------------------------------------
// web_hook auth tokens.
// ---------------------------------------------------------------------------

pub(crate) struct HookToken<'a> {
    pub path: String,
    pub token: &'a str,
    config: &'a Value,
}

/// Every hook config that sends an `Authorization` value, through `api_key`
/// auth or `headers`, in document order. Path strings match `walk_yaml`'s
/// convention exactly so a FAIL emitted here suppresses the generic
/// placeholder scan's duplicate at the same scalar.
pub(crate) fn collect_hook_tokens<'a>(root: &'a Value) -> Vec<HookToken<'a>> {
    let mut out = Vec::new();
    walk_nodes(root, &mut String::new(), &mut |path, node| {
        let dot = if path.is_empty() { "" } else { "." };
        let mut push = |key: &str, v: &'a str| {
            out.push(HookToken {
                path: format!("{path}{dot}{key}"),
                token: v.strip_prefix("Bearer ").unwrap_or(v),
                config: node,
            });
        };
        if dig_str(node, &["auth", "type"]) == Some("api_key")
            && dig_str(node, &["auth", "config", "name"]) == Some("Authorization")
            && let Some(v) = dig_str(node, &["auth", "config", "value"])
        {
            push("auth.config.value", v);
        }
        let headers = node.get("headers").and_then(Value::as_object);
        for (name, v) in headers.into_iter().flatten() {
            if name.eq_ignore_ascii_case("authorization")
                && let Some(v) = v.as_str()
            {
                push(&format!("headers.{name}"), v);
            }
        }
    });
    out
}

/// The first audit hook's bearer token in document order, with the `Bearer `
/// scheme prefix stripped.
pub(crate) fn extract_hook_token(root: &Value) -> Option<String> {
    collect_hook_tokens(root)
        .into_iter()
        .find(|hook| is_audit_hook(hook.config))
        .map(|hook| hook.token.to_string())
}

/// FAILs every `web_hook` whose bearer token is still the public
/// dev-playground literal.
pub(crate) fn check_hook_tokens(root: &Value) -> Vec<Finding> {
    collect_hook_tokens(root)
        .into_iter()
        .filter_map(|hook| {
            PLACEHOLDER_TOKENS.contains(&hook.token).then(|| {
                Finding::fail(
                    &hook.path,
                    "<dev-playground-token-change-me>",
                    "a real per-deployment secret",
                    "this hook still carries the public dev-playground bearer token from the repo; anyone can forge audit webhook calls to Forseti's /internal/audit/kratos receiver.",
                )
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// config.toml cross-link: the audit webhook accept list vs. kratos.yml.
// ---------------------------------------------------------------------------

/// `[audit].webhook_token` as written in `config.toml` — either a bare
/// string or an array (the rotation accept-list form). An empty string is unset.
pub(crate) fn webhook_token_entries(doc: &DocumentMut) -> Vec<String> {
    let Some(item) = doc
        .get("audit")
        .and_then(|audit| audit.get("webhook_token"))
    else {
        return Vec::new();
    };
    if let Some(s) = item.as_str() {
        return if s.is_empty() {
            Vec::new()
        } else {
            vec![s.to_string()]
        };
    }
    if let Some(arr) = item.as_array() {
        return arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
    }
    Vec::new()
}

pub(crate) fn load_forseti_toml(path: &Path) -> anyhow::Result<DocumentMut> {
    let display = path.display();
    let text = std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{display}: {e}"))?;
    parse_toml(&text).map_err(|e| anyhow::anyhow!("{display}: {e}"))
}

/// Cross-checks kratos.yml's audit `web_hook` bearer token against `config.toml`'s
/// `[audit].webhook_token` accept list. FAILs on a mismatch (the receiver
/// will 401 every Kratos event), WARNs when the accept list has more than
/// one entry (a rotation left mid-flight). No findings when kratos.yml has
/// no audit `web_hook` to compare against — nothing to cross-check — or when
/// the list is empty, which `check_required` reports.
pub(crate) fn check_forseti_crosslink(kratos: &Value, doc: &DocumentMut) -> Vec<Finding> {
    let mut findings = Vec::new();
    let entries = webhook_token_entries(doc);
    let Some(hook_token) = extract_hook_token(kratos) else {
        return findings;
    };

    if entries.is_empty() {
        return findings;
    }
    if !entries.iter().any(|t| t == &hook_token) {
        findings.push(Finding::fail(
            "audit.webhook_token",
            "<kratos hook token not in accept list>",
            "add kratos.yml's hook token to [audit].webhook_token",
            "kratos.yml's web_hook Authorization value isn't accepted by Forseti's /internal/audit/kratos receiver — audit events will 401.",
        ));
    } else {
        findings.push(Finding::ok(
            "audit.webhook_token",
            format!(
                "<{} accept-list entries, kratos hook token present>",
                entries.len()
            ),
        ));
    }

    if entries.len() > 1 {
        findings.push(Finding::warn(
            "audit.webhook_token.rotation",
            format!("<{} entries>", entries.len()),
            "prune to a single entry once rotation completes",
            "rotation in progress, restart + prune pending",
        ));
    }

    findings
}

/// Secret-shaped keys in Forseti's own `config.toml`. Values here are
/// credentials, so a shipped placeholder is a live hole, not a cosmetic one.
const FORSETI_SECRET_KEYS: &[&str] = &[
    "webhook_token",
    "cookie_secret",
    "pam_client_secret",
    "client_secret",
    "scrape_token",
    "smtp_password",
];

/// FAIL on any secret-shaped value in `config.toml` that is still a
/// placeholder, and on any other that contains `CHANGEME`. The YAML scan covers Kratos and Hydra; this covers Forseti's
/// own file, which is where `config.ci.toml`'s `...-change-me` literals live
/// — committed, and easy to carry into a real deployment by accident.
pub(crate) fn check_forseti_placeholders(doc: &DocumentMut) -> Vec<Finding> {
    let mut findings = Vec::new();
    walk_toml(doc.as_item(), &mut String::new(), &mut |path, value| {
        // An array entry's path ends `key[0]`; the key is what matters.
        let last = path
            .rsplit('.')
            .next()
            .map(|seg| seg.split('[').next().unwrap_or(seg))
            .unwrap_or_default();
        // Empty means unset for these two, and `check_required` reports that.
        if value.trim().is_empty()
            && ["audit.webhook_token", "security.cookie_secret"].contains(&path)
        {
            return;
        }
        // FAIL only: several of these keys already get an `[ OK ]` line from a
        // more specific check (the webhook-token crosslink, for one), and two
        // OK lines for one key reads like a bug.
        if FORSETI_SECRET_KEYS.contains(&last) && is_placeholder(value) {
            findings.push(Finding::fail(
                path,
                "<placeholder>",
                "a real secret",
                "a placeholder secret shipped in config.toml — anyone reading the repo knows it.",
            ));
        } else if value.to_ascii_uppercase().contains("CHANGEME") {
            findings.push(Finding::fail(
                path,
                if is_secret(path, value) {
                    "<placeholder>"
                } else {
                    value
                },
                "a real value",
                "unfilled placeholder left by `forseti-config init` — supply a real value.",
            ));
        }
    });
    findings
}

/// Same rule as `WebhookTokens::validate`: FAIL on a production-shaped
/// `[self].url`, WARN otherwise. Reports a count, never the entries.
pub(crate) fn check_forseti_webhook_length(doc: &DocumentMut) -> Vec<Finding> {
    let entries = webhook_token_entries(doc);
    if entries.is_empty() {
        return Vec::new();
    }
    let short = entries
        .iter()
        .filter(|t| t.len() < WEBHOOK_TOKEN_MIN_LEN)
        .count();
    let key = "audit.webhook_token.length";
    if short == 0 {
        return vec![Finding::ok(
            key,
            format!(
                "<{} entries, all >= {WEBHOOK_TOKEN_MIN_LEN} bytes>",
                entries.len()
            ),
        )];
    }
    let current = format!(
        "<{short} of {} entries under {WEBHOOK_TOKEN_MIN_LEN} bytes>",
        entries.len()
    );
    let recommended =
        "`forseti-config rotate webhook-token`, then `forseti-config prune webhook-token`";
    if looks_like_production(forseti_self_url(doc)) {
        vec![Finding::fail(
            key,
            current,
            recommended,
            "Forseti refuses to boot on a production-shaped [self].url with a short webhook token.",
        )]
    } else {
        vec![Finding::warn(
            key,
            current,
            recommended,
            "a short bearer guards audit writes and session revocation; boot refuses it on a production-shaped [self].url.",
        )]
    }
}

/// `[self].url`, or a non-production default when it is missing.
pub(crate) fn forseti_self_url(doc: &DocumentMut) -> &str {
    doc.get("self")
        .and_then(|s| s.get("url"))
        .and_then(|u| u.as_str())
        .unwrap_or("http://localhost")
}

/// Same rule as `CimdConfig::validate`: FAIL when the flag is on and
/// `[self].url` is production-shaped. No finding otherwise.
pub(crate) fn check_forseti_cimd_private_targets(doc: &DocumentMut) -> Vec<Finding> {
    let enabled = doc
        .get("oauth")
        .and_then(|o| o.get("cimd"))
        .and_then(|c| c.get("allow_private_targets"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !enabled || !looks_like_production(forseti_self_url(doc)) {
        return Vec::new();
    }
    vec![Finding::fail(
        "oauth.cimd.allow_private_targets",
        "true",
        "false",
        "disables the SSRF guard on CIMD document fetches; Forseti refuses to boot with it on a production-shaped [self].url.",
    )]
}

/// WARN when `[hydra].public_url` has the origin of `[self].url`. No finding without both.
pub(crate) fn check_forseti_hydra_public_url(doc: &DocumentMut) -> Vec<Finding> {
    let read = |table: &str, key: &str| doc.get(table)?.get(key)?.as_str();
    let (Some(public), Some(own)) = (read("hydra", "public_url"), read("self", "url")) else {
        return Vec::new();
    };
    let key = "hydra.public_url";
    let origin = |u: &str| url::Url::parse(u).ok().map(|u| u.origin());
    if origin(public).is_none() || origin(public) != origin(own) {
        return vec![Finding::ok(key, public)];
    }
    vec![Finding::warn(
        key,
        public,
        "Hydra's own address, e.g. http://hydra:4444, with [hydra].issuer set to the public issuer URL",
        "same origin as [self].url: Forseti's own requests to Hydra go back through the proxy, and the one for Hydra's discovery document can land on Forseti itself and recurse until it runs out of file descriptors.",
    )]
}

/// Walk every string and integer in a TOML document, building dotted paths.
pub(crate) fn walk_toml(
    item: &toml_edit::Item,
    path: &mut String,
    emit: &mut impl FnMut(&str, &str),
) {
    match item {
        toml_edit::Item::Value(v) => walk_toml_value(v, path, emit),
        toml_edit::Item::Table(t) => {
            for (k, v) in t.iter() {
                let len = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(k);
                walk_toml(v, path, emit);
                path.truncate(len);
            }
        }
        toml_edit::Item::ArrayOfTables(arr) => {
            for (i, t) in arr.iter().enumerate() {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                for (k, v) in t.iter() {
                    let klen = path.len();
                    path.push('.');
                    path.push_str(k);
                    walk_toml(v, path, emit);
                    path.truncate(klen);
                }
                path.truncate(len);
            }
        }
        toml_edit::Item::None => {}
    }
}

fn walk_toml_value(value: &toml_edit::Value, path: &mut String, emit: &mut impl FnMut(&str, &str)) {
    match value {
        toml_edit::Value::String(s) => emit(path, s.value()),
        toml_edit::Value::Integer(i) => emit(path, &i.value().to_string()),
        toml_edit::Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                let len = path.len();
                path.push_str(&format!("[{i}]"));
                walk_toml_value(v, path, emit);
                path.truncate(len);
            }
        }
        toml_edit::Value::InlineTable(t) => {
            for (k, v) in t.iter() {
                let len = path.len();
                if !path.is_empty() {
                    path.push('.');
                }
                path.push_str(k);
                walk_toml_value(v, path, emit);
                path.truncate(len);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Rendering + dispatch.
// ---------------------------------------------------------------------------

const NOT_IN_USE: &str = "[ -- ]";

fn write_findings(
    out: &mut impl Write,
    findings: &[Finding],
    total_warn: &mut usize,
    total_fail: &mut usize,
) -> std::io::Result<()> {
    for f in findings {
        match f.severity {
            Severity::Warn => *total_warn += 1,
            Severity::Fail => *total_fail += 1,
            Severity::Ok => {}
        }
        write_finding(out, f)?;
    }
    Ok(())
}

fn write_finding(out: &mut impl Write, f: &Finding) -> std::io::Result<()> {
    if f.severity == Severity::Ok {
        writeln!(out, "  {} {} = {}", f.severity.marker(), f.key, f.current)
    } else {
        writeln!(
            out,
            "  {} {} = {} (recommended: {})\n         {}",
            f.severity.marker(),
            f.key,
            f.current,
            f.recommended,
            f.impact
        )
    }
}

/// Resolve a config file path by precedence: explicit `--flag` (clap already
/// merged the env var into this), then the dev default (only if it exists on
/// disk). A flag-supplied path is honoured even if missing (the caller
/// surfaces a "file not found" error on read), but a non-existent default is
/// treated as "no source", returning `Err` so we never silently lint a
/// phantom file.
pub(crate) fn resolve_config_path(
    flag: Option<&Path>,
    default: &str,
    label: &str,
    flag_name: &str,
    env_name: &str,
) -> Result<(PathBuf, String), String> {
    if let Some(p) = flag.filter(|p| !p.as_os_str().is_empty()) {
        return Ok((
            p.to_path_buf(),
            format!("from {flag_name} (or ${env_name})"),
        ));
    }
    if Path::new(default).exists() {
        return Ok((PathBuf::from(default), "dev default".to_string()));
    }
    Err(format!(
        "No {label} config found. Pass {flag_name} <path> or set ${env_name}."
    ))
}

pub(crate) const DEFAULT_FORSETI_TOML: &str = "config.toml";

/// `config.toml` is optional for `check`/`status`: a flag/env value is
/// honoured even if missing (the caller reports the read error), but with
/// neither set we only use the dev default when it actually exists on disk
/// — no finding at all when there's no config.toml to check against.
pub(crate) fn resolve_forseti_toml_path(flag: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = flag.filter(|p| !p.as_os_str().is_empty()) {
        return Some(p.to_path_buf());
    }
    Path::new(DEFAULT_FORSETI_TOML)
        .exists()
        .then(|| PathBuf::from(DEFAULT_FORSETI_TOML))
}

type Resolved = Result<(PathBuf, String), String>;

fn resolve_axes(paths: &PathArgs) -> (Resolved, Resolved) {
    (
        resolve_config_path(
            paths.kratos.as_deref(),
            DEFAULT_KRATOS,
            "Kratos",
            "--kratos",
            ENV_KRATOS,
        ),
        resolve_config_path(
            paths.hydra.as_deref(),
            DEFAULT_HYDRA,
            "Hydra",
            "--hydra",
            ENV_HYDRA,
        ),
    )
}

/// What `check` was told about the deployment, beyond the files' paths.
#[derive(Default)]
struct Deployment {
    /// `--env-file`'s variables; `None` without the flag.
    env: Option<Vars>,
    standalone: bool,
    strict: bool,
}

pub(crate) fn check(args: &CheckArgs) -> i32 {
    let env = match envfile::load(&args.env_file) {
        Ok(vars) => (!args.env_file.is_empty()).then_some(vars),
        Err(e) => {
            eprintln!("error: {e:#}");
            return 1;
        }
    };
    let (kratos, hydra) = resolve_axes(&args.paths);
    let forseti_toml = resolve_forseti_toml_path(args.paths.forseti_config.as_deref());
    run_check(
        &mut std::io::stdout(),
        kratos,
        hydra,
        forseti_toml.as_deref(),
        &Deployment {
            env,
            standalone: args.standalone,
            strict: args.strict,
        },
    )
    .unwrap_or(1)
}

fn check_forseti(doc: &DocumentMut, ory_files: bool, on: &Deployment) -> Vec<Finding> {
    let mut findings = check_forseti_placeholders(doc);
    if on.standalone {
        // Accepted and ignored there, so one file can serve every build.
        findings.retain(|f| {
            f.key != "audit.webhook_token"
                && !f.key.starts_with("audit.webhook_token[")
                && !f.key.starts_with("kratos.")
                && !f.key.starts_with("hydra.")
        });
    }
    findings.extend(check_forseti_cimd_private_targets(doc));
    if !on.standalone {
        findings.extend(check_forseti_webhook_length(doc));
        findings.extend(check_forseti_hydra_public_url(doc));
    }
    let complete = on.standalone || on.env.is_some();
    if complete || ory_files || has_ory_section(doc) {
        findings.extend(check_required(doc, on.standalone, complete));
    }
    findings
}

fn run_check(
    out: &mut impl Write,
    kratos: Resolved,
    hydra: Resolved,
    forseti_toml: Option<&Path>,
    on: &Deployment,
) -> std::io::Result<i32> {
    let mut total_warn = 0usize;
    let mut total_fail = 0usize;
    let ory_files = kratos.is_ok() || hydra.is_ok();
    // Forseti also boots on environment variables alone.
    let check_forseti_config = forseti_toml.is_some() || on.standalone || on.env.is_some();
    let no_files = !check_forseti_config && !ory_files;

    let mut forseti_doc = None;
    if check_forseti_config {
        let env = if on.env.is_some() {
            ", with --env-file"
        } else {
            ""
        };
        let loaded = match forseti_toml {
            Some(p) => {
                writeln!(out, "== Forseti config ({}{env}) ==", p.display())?;
                load_forseti_toml(p)
            }
            None => {
                writeln!(out, "== Forseti config (no config.toml{env}) ==")?;
                writeln!(
                    out,
                    "  {NOT_IN_USE} No config.toml found. Pass --forseti-config <path> or set \
                     $FORSETI_CONFIG_PATH."
                )?;
                Ok(DocumentMut::new())
            }
        };
        match loaded {
            Ok(mut doc) => {
                if let Some(vars) = &on.env {
                    envfile::overlay(&mut doc, vars);
                }
                let findings = check_forseti(&doc, ory_files, on);
                write_findings(out, &findings, &mut total_warn, &mut total_fail)?;
                if !on.standalone && !ory_files && !has_ory_section(&doc) {
                    let skipped = if on.env.is_some() {
                        ""
                    } else {
                        "required keys not checked: "
                    };
                    writeln!(
                        out,
                        "  {NOT_IN_USE} {skipped}there is no [kratos] or [hydra] section. If this \
                         is the standalone build's config, pass --standalone."
                    )?;
                }
                forseti_doc = Some(doc);
            }
            Err(e) => {
                total_fail += 1;
                writeln!(
                    out,
                    "  {} could not read/parse: {e}",
                    Severity::Fail.marker()
                )?;
            }
        }
        writeln!(out)?;
    }

    if on.standalone {
        return summarize(out, total_warn, total_fail, on.strict);
    }

    for (label, resolved, checker) in [
        ("Kratos", kratos, check_kratos as fn(&Value) -> Vec<Finding>),
        ("Hydra", hydra, check_hydra as fn(&Value) -> Vec<Finding>),
    ] {
        let (path, source) = match resolved {
            Ok(r) => r,
            Err(msg) => {
                writeln!(out, "== {label} ==")?;
                writeln!(out, "  {NOT_IN_USE} not in use. {msg}")?;
                writeln!(out)?;
                continue;
            }
        };

        writeln!(out, "== {label} ({} — {source}) ==", path.display())?;
        match load_yaml(&path) {
            Ok(root) => {
                let mut findings = checker(&root);
                if label == "Kratos" {
                    let config_dir = path
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    findings.extend(check_kratos_files(&root, config_dir));
                    findings.extend(check_oidc_providers(&root, config_dir));
                    if let Some(doc) = &forseti_doc {
                        findings.extend(check_forseti_crosslink(&root, doc));
                    }
                }
                write_findings(out, &findings, &mut total_warn, &mut total_fail)?;
            }
            Err(e) => {
                total_fail += 1;
                writeln!(
                    out,
                    "  {} could not read/parse: {e}",
                    Severity::Fail.marker()
                )?;
            }
        }
        writeln!(out)?;
    }

    if no_files {
        writeln!(
            out,
            "No config file found, nothing was checked. For Forseti's own config.toml pass \
             --forseti-config <path> or set $FORSETI_CONFIG_PATH."
        )?;
        return Ok(2);
    }

    summarize(out, total_warn, total_fail, on.strict)
}

fn summarize(out: &mut impl Write, warn: usize, fail: usize, strict: bool) -> std::io::Result<i32> {
    writeln!(out, "Summary: {fail} FAIL, {warn} WARN")?;
    Ok(i32::from(fail > 0 || (strict && warn > 0)))
}

pub(crate) fn state_marker(state: &str) -> &'static str {
    match state {
        "ok" => "[ OK ]",
        "missing" => "[MISS]",
        "placeholder" => "[PLHD]",
        "dev" => "[ DEV]",
        "warn" => "[WARN]",
        "fail" => "[FAIL]",
        "rotation-pending" => "[ROTP]",
        _ => "[ ?? ]",
    }
}

/// `config status [--json]`: same file resolution as `check`, rendered either
/// as a text table grouped by `Setting.group` or as JSON. An Ory file that is
/// neither passed nor present is reported as not in use; exits non-zero only
/// when a resolved kratos.yml/hydra.yml can't be read.
pub(crate) fn status(paths: &PathArgs, json: bool) -> i32 {
    let (kratos, hydra) = resolve_axes(paths);
    let forseti_toml = resolve_forseti_toml_path(paths.forseti_config.as_deref());
    run_status(
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        kratos,
        hydra,
        forseti_toml.as_deref(),
        json,
    )
    .unwrap_or(1)
}

fn run_status(
    out: &mut impl Write,
    err: &mut impl Write,
    kratos: Resolved,
    hydra: Resolved,
    forseti_toml: Option<&Path>,
    json: bool,
) -> std::io::Result<i32> {
    let mut not_in_use = Vec::new();
    let Some((kratos_root, kratos_path)) = load_axis(err, &mut not_in_use, "Kratos", kratos)?
    else {
        return Ok(1);
    };
    let Some((hydra_root, _)) = load_axis(err, &mut not_in_use, "Hydra", hydra)? else {
        return Ok(1);
    };

    let forseti_doc = forseti_toml.and_then(|p| load_forseti_toml(p).ok());

    let config_dir = kratos_path
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let statuses = catalog::status_of(&kratos_root, &hydra_root, forseti_doc.as_ref(), config_dir);

    if json {
        for line in &not_in_use {
            writeln!(err, "{line}")?;
        }
        match serde_json::to_string_pretty(&statuses) {
            Ok(s) => writeln!(out, "{s}")?,
            Err(e) => {
                writeln!(err, "error: {e}")?;
                return Ok(1);
            }
        }
        return Ok(0);
    }

    for line in &not_in_use {
        writeln!(out, "{line}")?;
    }
    if !not_in_use.is_empty() {
        writeln!(out)?;
    }
    let mut current_group: Option<&str> = None;
    for setting in catalog::SETTINGS {
        let Some(s) = statuses.iter().find(|s| s.key == setting.key) else {
            continue;
        };
        if current_group != Some(setting.group) {
            if current_group.is_some() {
                writeln!(out)?;
            }
            writeln!(out, "== {} ==", setting.group)?;
            current_group = Some(setting.group);
        }
        writeln!(
            out,
            "  {} {:<24} {:<32} [{}] {}",
            state_marker(&s.state),
            setting.key,
            setting.title,
            setting.targets.join(", "),
            s.detail
        )?;
    }
    Ok(0)
}

/// An unresolved axis is `Value::Null` and a not-in-use line; `None` when a
/// resolved file can't be read.
fn load_axis(
    err: &mut impl Write,
    not_in_use: &mut Vec<String>,
    label: &str,
    resolved: Resolved,
) -> std::io::Result<Option<(Value, Option<PathBuf>)>> {
    match resolved {
        Ok((path, _)) => match load_yaml(&path) {
            Ok(v) => Ok(Some((v, Some(path)))),
            Err(e) => {
                writeln!(err, "{}: {e}", path.display())?;
                Ok(None)
            }
        },
        Err(msg) => {
            not_in_use.push(format!("{NOT_IN_USE} {label} not in use. {msg}"));
            Ok(Some((Value::Null, None)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Value {
        crate::yamlutil::parse_yaml(yaml).expect("test yaml parses")
    }

    fn severity_of(findings: &[Finding], key: &str) -> Option<Severity> {
        findings.iter().find(|f| f.key == key).map(|f| f.severity)
    }

    #[test]
    fn resolve_flag_wins_over_default() {
        // clap already merges flag > env before this function runs; it only
        // adds the exists-check on the default.
        let (path, source) = resolve_config_path(
            Some(Path::new("/flag/kratos.yml")),
            DEFAULT_KRATOS,
            "Kratos",
            "--kratos",
            ENV_KRATOS,
        )
        .expect("flag resolves");
        assert_eq!(path, PathBuf::from("/flag/kratos.yml"));
        assert_eq!(source, format!("from --kratos (or ${ENV_KRATOS})"));
    }

    #[test]
    fn resolve_default_used_when_it_exists() {
        let default = crate::repo_file(DEFAULT_KRATOS);
        let default = default.to_str().expect("utf-8 path");
        let (path, source) = resolve_config_path(None, default, "Kratos", "--kratos", ENV_KRATOS)
            .expect("dev default exists at the repo root");
        assert_eq!(path, PathBuf::from(default));
        assert_eq!(source, "dev default");
    }

    #[test]
    fn resolve_nothing_found_is_err() {
        let err = resolve_config_path(None, "does/not/exist.yml", "Kratos", "--kratos", ENV_KRATOS)
            .expect_err("missing everything should error");
        assert!(err.contains("--kratos"));
        assert!(err.contains(ENV_KRATOS));
    }

    const PW_HOOK_KEY: &str =
        "selfservice.flows.login.after.password.hooks[require_verified_address]";
    const PK_HOOK_KEY: &str =
        "selfservice.flows.login.after.passkey.hooks[require_verified_address]";

    #[test]
    fn login_without_require_verified_address_is_fail() {
        let v = parse(
            r#"
selfservice:
  flows:
    login:
      ui_url: http://localhost:3000/login
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Fail));
        assert_eq!(severity_of(&findings, PK_HOOK_KEY), Some(Severity::Fail));
    }

    #[test]
    fn login_with_per_method_require_verified_address_is_ok() {
        let v = parse(
            r#"
selfservice:
  flows:
    login:
      after:
        password:
          hooks:
            - hook: require_verified_address
        passkey:
          hooks:
            - hook: require_verified_address
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Ok));
        assert_eq!(severity_of(&findings, PK_HOOK_KEY), Some(Severity::Ok));
    }

    #[test]
    fn flow_wide_require_verified_address_satisfies_every_method() {
        let v = parse(
            r#"
selfservice:
  flows:
    login:
      after:
        hooks:
          - hook: require_verified_address
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Ok));
        assert_eq!(severity_of(&findings, PK_HOOK_KEY), Some(Severity::Ok));
    }

    #[test]
    fn flow_wide_require_verified_address_next_to_a_method_hook_is_fail() {
        let v = parse(
            r#"
selfservice:
  flows:
    login:
      after:
        hooks:
          - hook: require_verified_address
        password:
          hooks:
            - hook: web_hook
              config:
                url: http://forseti:8081/internal/audit/kratos?action=auth.login
        passkey:
          hooks: []
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Fail));
        assert_eq!(severity_of(&findings, PK_HOOK_KEY), Some(Severity::Ok));
    }

    const PW_CHANGE_HOOK_KEY: &str = PASSWORD_CHANGE_HOOKS;

    #[test]
    fn a_password_change_that_ends_no_sessions_is_warn() {
        for (after, expected) in [
            ("{}", Some(Severity::Warn)),
            (
                "{password: {hooks: [{hook: revoke_active_sessions}]}}",
                Some(Severity::Ok),
            ),
            (
                "{password: {hooks: [{hook: web_hook, config: {url: 'http://forseti:8081/internal/audit/kratos?action=password.changed'}}]}}",
                None,
            ),
            (
                "{hooks: [{hook: web_hook, config: {url: 'http://forseti:8081/internal/audit/kratos?action=password.changed'}}]}",
                None,
            ),
            (
                "{password: {hooks: [{hook: web_hook, config: {url: 'http://forseti:8081/internal/audit/kratos?action=profile.updated'}}]}}",
                Some(Severity::Warn),
            ),
            (
                "{password: {hooks: [{hook: web_hook, config: {url: 'https://crm.example.com/hook?action=password.changed'}}]}}",
                Some(Severity::Warn),
            ),
        ] {
            let v = parse(&format!(
                "selfservice:\n  flows:\n    settings:\n      after: {after}\n"
            ));
            let findings = check_kratos(&v);
            assert_eq!(
                severity_of(&findings, PW_CHANGE_HOOK_KEY),
                expected,
                "{after}"
            );
        }
    }

    #[test]
    fn password_change_hooks_are_not_checked_when_passwords_are_off() {
        let v = parse("selfservice:\n  methods:\n    password:\n      enabled: false\n");
        assert_eq!(severity_of(&check_kratos(&v), PW_CHANGE_HOOK_KEY), None);
    }

    #[test]
    fn step_up_only_require_verified_address_is_fail() {
        // On totp alone it does nothing for re-authentication.
        let v = parse(
            r#"
selfservice:
  flows:
    login:
      after:
        totp:
          hooks:
            - hook: require_verified_address
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Fail));
    }

    #[test]
    fn playground_kratos_passes_the_verified_address_lint() {
        let v = load_yaml(&crate::repo_file(DEFAULT_KRATOS)).expect("playground kratos.yml parses");
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, PW_HOOK_KEY), Some(Severity::Ok));
        assert_eq!(severity_of(&findings, PK_HOOK_KEY), Some(Severity::Ok));
        assert_eq!(severity_of(&findings, RECOVERY_HOOK_KEY), None);
    }

    const RECOVERY_HOOK_KEY: &str =
        "selfservice.flows.recovery.after.hooks[revoke_active_sessions]";

    #[test]
    fn recovery_with_revoke_active_sessions_is_warn() {
        let v = parse(
            r#"
selfservice:
  flows:
    recovery:
      enabled: true
      after:
        hooks:
          - hook: revoke_active_sessions
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, RECOVERY_HOOK_KEY),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn recovery_without_revoke_active_sessions_has_no_finding() {
        let v = parse(
            r#"
selfservice:
  flows:
    recovery:
      enabled: true
      after:
        hooks:
          - hook: web_hook
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, RECOVERY_HOOK_KEY), None);
    }

    #[test]
    fn disabled_recovery_skips_the_hook_check() {
        let v = parse(
            r#"
selfservice:
  flows:
    recovery:
      enabled: false
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(severity_of(&findings, RECOVERY_HOOK_KEY), None);
    }

    #[test]
    fn a_placeholder_secret_in_forseti_toml_is_fail() {
        let doc: DocumentMut = r#"
[audit]
webhook_token = "dev-playground-token-change-me"

[posix]
pam_client_secret = "dev-posix-pam-secret-change-me"
"#
        .parse()
        .expect("test toml parses");
        let findings = check_forseti_placeholders(&doc);
        assert_eq!(
            severity_of(&findings, "audit.webhook_token"),
            Some(Severity::Fail)
        );
        assert_eq!(
            severity_of(&findings, "posix.pam_client_secret"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn a_real_secret_in_forseti_toml_is_ok() {
        let doc: DocumentMut = r#"
[audit]
webhook_token = "0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e"
"#
        .parse()
        .expect("test toml parses");
        assert_eq!(
            severity_of(&check_forseti_placeholders(&doc), "audit.webhook_token"),
            None,
            "a real secret produces no finding; the OK line belongs to the crosslink check"
        );
    }

    fn webhook_length_doc(token: &str, self_url: Option<&str>) -> DocumentMut {
        let self_section = self_url
            .map(|u| format!("[self]\nurl = \"{u}\"\n\n"))
            .unwrap_or_default();
        format!("{self_section}[audit]\nwebhook_token = \"{token}\"\n")
            .parse()
            .expect("test toml parses")
    }

    #[test]
    fn a_short_webhook_token_on_a_production_url_is_fail() {
        let doc = webhook_length_doc("hook_s3cret", Some("https://forseti.example.com"));
        let findings = check_forseti_webhook_length(&doc);
        assert_eq!(
            severity_of(&findings, "audit.webhook_token.length"),
            Some(Severity::Fail)
        );
        assert!(
            findings.iter().all(|f| !f.current.contains("hook_s3cret")),
            "token leaked"
        );
    }

    #[test]
    fn a_short_webhook_token_on_localhost_is_warn() {
        let doc = webhook_length_doc("hook_s3cret", Some("http://localhost"));
        assert_eq!(
            severity_of(
                &check_forseti_webhook_length(&doc),
                "audit.webhook_token.length"
            ),
            Some(Severity::Warn)
        );
        let doc = webhook_length_doc("hook_s3cret", None);
        assert_eq!(
            severity_of(
                &check_forseti_webhook_length(&doc),
                "audit.webhook_token.length"
            ),
            Some(Severity::Warn),
            "a missing [self].url is not production-shaped"
        );
    }

    #[test]
    fn a_32_byte_webhook_token_passes_the_length_check() {
        let doc = webhook_length_doc(
            "0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e",
            Some("https://forseti.example.com"),
        );
        assert_eq!(
            severity_of(
                &check_forseti_webhook_length(&doc),
                "audit.webhook_token.length"
            ),
            Some(Severity::Ok)
        );
    }

    fn cimd_private_targets_doc(flag: Option<bool>, self_url: &str) -> DocumentMut {
        let cimd = flag
            .map(|f| format!("[oauth.cimd]\nallow_private_targets = {f}\n"))
            .unwrap_or_default();
        format!("[self]\nurl = \"{self_url}\"\n\n{cimd}")
            .parse()
            .expect("test toml parses")
    }

    #[test]
    fn cimd_private_targets_on_a_production_url_is_fail() {
        let doc = cimd_private_targets_doc(Some(true), "https://forseti.example.com");
        assert_eq!(
            severity_of(
                &check_forseti_cimd_private_targets(&doc),
                "oauth.cimd.allow_private_targets"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn cimd_private_targets_on_localhost_is_not_fail() {
        let doc = cimd_private_targets_doc(Some(true), "http://localhost:3000");
        assert!(
            check_forseti_cimd_private_targets(&doc)
                .iter()
                .all(|f| f.severity != Severity::Fail)
        );
    }

    #[test]
    fn cimd_private_targets_absent_or_false_has_no_finding() {
        for flag in [None, Some(false)] {
            let doc = cimd_private_targets_doc(flag, "https://forseti.example.com");
            assert!(check_forseti_cimd_private_targets(&doc).is_empty());
        }
    }

    #[test]
    fn a_hydra_public_url_on_forsetis_origin_is_warn() {
        for (own, public, want) in [
            (
                "https://id.example.com",
                "https://id.example.com/hydra",
                Some(Severity::Warn),
            ),
            (
                "https://id.example.com/",
                "https://ID.example.com:443/hydra",
                Some(Severity::Warn),
            ),
            (
                "https://id.example.com",
                "http://hydra:4444",
                Some(Severity::Ok),
            ),
            (
                "https://id.example.com",
                "https://hydra.id.example.com",
                Some(Severity::Ok),
            ),
            (
                "http://localhost:3000",
                "http://localhost:4444",
                Some(Severity::Ok),
            ),
        ] {
            let doc: DocumentMut =
                format!("[self]\nurl = \"{own}\"\n\n[hydra]\npublic_url = \"{public}\"\n")
                    .parse()
                    .expect("test toml parses");
            let findings = check_forseti_hydra_public_url(&doc);
            assert_eq!(severity_of(&findings, "hydra.public_url"), want, "{public}");
        }
        let native: DocumentMut = "[self]\nurl = \"https://id.example.com\"\n"
            .parse()
            .expect("test toml parses");
        assert!(check_forseti_hydra_public_url(&native).is_empty());
    }

    #[test]
    fn check_warns_on_a_looping_hydra_public_url_only() {
        for (label, public, summary) in [
            (
                "hydra-loop",
                "https://id.example.com/hydra",
                "0 FAIL, 1 WARN",
            ),
            ("hydra-direct", "http://hydra:4444", "0 FAIL, 0 WARN"),
        ] {
            let path = write_forseti_toml(
                label,
                &format!(
                    "{COMPLETE}\n[hydra]\npublic_url = \"{public}\"\n\
                     admin_url = \"http://hydra:4445\"\nissuer = \"https://id.example.com/hydra\"\n"
                ),
            );
            let (code, out) = run_check_captured(
                absent("Kratos", "--kratos", ENV_KRATOS),
                absent("Hydra", "--hydra", ENV_HYDRA),
                Some(&path),
            );
            assert_eq!(code, 0, "{out}");
            assert!(out.contains(summary), "{out}");
        }
    }

    #[test]
    fn the_committed_configs_pass_the_cimd_private_targets_check() {
        for path in ["config.ci.toml", "config.example.toml"] {
            let text =
                std::fs::read_to_string(crate::repo_file(path)).expect("committed config exists");
            let doc: DocumentMut = text.parse().expect("committed config parses");
            let findings = check_forseti_cimd_private_targets(&doc);
            assert!(
                findings.iter().all(|f| f.severity != Severity::Fail),
                "{path}: {findings:?}"
            );
        }
    }

    #[test]
    fn a_placeholder_inside_an_accept_list_is_still_caught() {
        // `[audit].webhook_token` may be an array mid-rotation.
        let doc: DocumentMut = r#"
[audit]
webhook_token = ["0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e", "change-me"]
"#
        .parse()
        .expect("test toml parses");
        let findings = check_forseti_placeholders(&doc);
        assert!(
            findings.iter().any(|f| f.severity == Severity::Fail),
            "a placeholder anywhere in the list must FAIL: {findings:?}"
        );
    }

    #[test]
    fn the_committed_ci_config_is_caught() {
        // `config.ci.toml` ships `...-change-me` literals on purpose; the
        // point of this lint is that carrying that file into a real
        // deployment fails loudly rather than silently.
        let text = std::fs::read_to_string(crate::repo_file("config.ci.toml"))
            .expect("config.ci.toml exists");
        let doc: DocumentMut = text.parse().expect("config.ci.toml parses");
        let findings = check_forseti_placeholders(&doc);
        assert!(
            findings.iter().any(|f| f.severity == Severity::Fail),
            "config.ci.toml's placeholder secrets must FAIL: {findings:?}"
        );
    }

    #[test]
    fn hydra_dcr_enabled_is_fail() {
        let v = parse(
            r#"
oidc:
  dynamic_client_registration:
    enabled: true
"#,
        );
        let findings = check_hydra(&v);
        assert_eq!(
            severity_of(&findings, "oidc.dynamic_client_registration.enabled"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn hydra_dcr_disabled_or_absent_is_ok() {
        for yaml in [
            "oidc:\n  dynamic_client_registration:\n    enabled: false\n",
            "urls:\n  login: https://forseti.example.com/oauth/login\n",
        ] {
            let findings = check_hydra(&parse(yaml));
            assert_eq!(
                severity_of(&findings, "oidc.dynamic_client_registration.enabled"),
                Some(Severity::Ok),
                "yaml: {yaml}"
            );
        }
    }

    /// C44 (round-3 review): a placeholder pairwise salt passed `config check`.
    #[test]
    fn hydra_placeholder_pairwise_salt_is_fail() {
        let yaml = |salt: &str| {
            format!("oidc:\n  subject_identifiers:\n    pairwise:\n      salt: {salt}\n")
        };
        let key = "oidc.subject_identifiers.pairwise.salt";
        let findings = check_hydra(&parse(&yaml("please-change-me-32-chars-long-xx")));
        assert_eq!(severity_of(&findings, key), Some(Severity::Fail));
        let findings = check_hydra(&parse(&yaml("q8Zr1vYk3nP0wLx7Tb2mHs9dCe4uFa6G")));
        assert_eq!(severity_of(&findings, key), Some(Severity::Ok));
    }

    #[test]
    fn generic_oidc_provider_without_label_warns() {
        let yaml = |label: &str| {
            format!(
                "selfservice:\n  methods:\n    oidc:\n      config:\n        providers:\n          - id: corp\n            provider: generic\n            client_id: x\n            client_secret: y\n{label}"
            )
        };
        let key = "selfservice.methods.oidc.config.providers[0].label";
        let f = check_oidc_providers(&parse(&yaml("")), Path::new("."));
        assert_eq!(severity_of(&f, key), Some(Severity::Warn));
        let f = check_oidc_providers(
            &parse(&yaml("            label: Corp SSO\n")),
            Path::new("."),
        );
        assert_eq!(severity_of(&f, key), Some(Severity::Ok));
    }

    #[test]
    fn hydra_scope_strategy_must_be_exact() {
        let key = "strategies.scope";
        let f = check_hydra(&parse("strategies:\n  access_token: jwt\n"));
        assert_eq!(severity_of(&f, key), Some(Severity::Warn));
        let f = check_hydra(&parse("strategies:\n  scope: wildcard\n"));
        assert_eq!(severity_of(&f, key), Some(Severity::Warn));
        let f = check_hydra(&parse("strategies:\n  scope: exact\n"));
        assert_eq!(severity_of(&f, key), Some(Severity::Ok));
    }

    #[test]
    fn committed_playground_hydra_config_uses_exact_scopes() {
        let yaml = include_str!("../../infra/hydra/hydra.yml");
        let f = check_hydra(&parse(yaml));
        assert_eq!(severity_of(&f, "strategies.scope"), Some(Severity::Ok));
    }

    #[test]
    fn hydra_landing_urls_and_supported_scope_are_checked() {
        let findings = check_hydra(&parse(
            "urls:\n  login: https://id.example.com/oauth/login\n",
        ));
        for key in [
            "urls.error",
            "urls.post_logout_redirect",
            "urls.registration",
            "urls.device.verification",
            "urls.device.success",
            "webfinger.oidc_discovery.supported_scope",
        ] {
            assert_eq!(severity_of(&findings, key), Some(Severity::Warn), "{key}");
        }

        let findings = check_hydra(&parse(
            r#"
urls:
  login: https://id.example.com/oauth/login
  error: https://id.example.com/error
  post_logout_redirect: https://elsewhere.example.com/
  registration: https://id.example.com/oauth/register
  device:
    verification: https://id.example.com/oauth/device
    success: https://elsewhere.example.com/oauth/device/done
webfinger:
  oidc_discovery:
    supported_scope: [email, profile]
"#,
        ));
        assert_eq!(severity_of(&findings, "urls.error"), Some(Severity::Ok));
        assert_eq!(
            severity_of(&findings, "urls.registration"),
            Some(Severity::Ok)
        );
        assert_eq!(
            severity_of(&findings, "urls.device.verification"),
            Some(Severity::Ok)
        );
        for key in ["urls.post_logout_redirect", "urls.device.success"] {
            assert_eq!(severity_of(&findings, key), Some(Severity::Warn), "{key}");
        }
        assert_eq!(
            severity_of(&findings, "webfinger.oidc_discovery.supported_scope"),
            Some(Severity::Ok)
        );
    }

    /// The playground's discovery lists must match what the consent handler issues.
    #[test]
    fn playground_hydra_advertises_the_issued_scopes_and_claims() {
        let v = load_yaml(&crate::repo_file(DEFAULT_HYDRA)).expect("playground hydra.yml parses");
        let list = |key: &str| -> Vec<String> {
            dig(&v, &["webfinger", "oidc_discovery", key])
                .and_then(Value::as_array)
                .expect(key)
                .iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        };
        assert_eq!(list("supported_scope"), forseti_common::SUPPORTED_SCOPES);
        assert_eq!(list("supported_claims"), crate::SUPPORTED_CLAIMS);
    }

    #[test]
    fn playground_hydra_passes_the_dcr_lint() {
        let v = load_yaml(&crate::repo_file(DEFAULT_HYDRA)).expect("playground hydra.yml parses");
        let findings = check_hydra(&v);
        assert_eq!(
            severity_of(&findings, "oidc.dynamic_client_registration.enabled"),
            Some(Severity::Ok)
        );
    }

    #[test]
    fn settings_aal_wrong_is_fail() {
        let v = parse(
            r#"
selfservice:
  flows:
    settings:
      required_aal: aal1
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "selfservice.flows.settings.required_aal"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn whoami_aal_wrong_is_warn() {
        let v = parse(
            r#"
session:
  whoami:
    required_aal: aal1
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "session.whoami.required_aal"),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn lookup_secret_disabled_is_warn() {
        let v = parse(
            r#"
selfservice:
  methods:
    lookup_secret:
      enabled: false
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "selfservice.methods.lookup_secret.enabled"),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn cipher_wrong_length_is_fail() {
        let v = parse(
            r#"
secrets:
  cipher:
    - too-short
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "secrets.cipher"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn webauthn_passwordless_true_is_warn() {
        let v = parse(
            r#"
selfservice:
  methods:
    webauthn:
      enabled: true
      config:
        passwordless: true
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.webauthn.config.passwordless"
            ),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn good_kratos_has_no_warn_or_fail() {
        let v = parse(
            r#"
session:
  whoami:
    required_aal: highest_available
selfservice:
  flows:
    settings:
      required_aal: highest_available
      after:
        password:
          hooks:
            - hook: revoke_active_sessions
    recovery:
      enabled: true
    login:
      after:
        password:
          hooks:
            - hook: require_verified_address
            - hook: web_hook
              config:
                url: http://forseti:8081/internal/audit/kratos?action=auth.login
        passkey:
          hooks:
            - hook: require_verified_address
  methods:
    lookup_secret:
      enabled: true
    webauthn:
      enabled: true
      config:
        passwordless: false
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
"#,
        );
        let findings = check_kratos(&v);
        let bad: Vec<_> = findings
            .iter()
            .filter(|f| f.severity != Severity::Ok)
            .collect();
        assert!(bad.is_empty(), "expected all OK, got: {bad:?}");
    }

    #[test]
    fn generic_scan_fails_on_leftover_changeme() {
        let v = parse(
            r#"
session:
  whoami:
    required_aal: highest_available
selfservice:
  flows:
    settings:
      required_aal: highest_available
    recovery:
      enabled: true
  methods:
    lookup_secret:
      enabled: true
    webauthn:
      enabled: true
      config:
        passwordless: false
        rp:
          id: CHANGEME_RP_ID
secrets:
  cookie:
    - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  cipher:
    - bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
courier:
  smtp:
    connection_uri: smtps://user:pass@smtp.example.com:465
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "selfservice.methods.webauthn.config.rp.id"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn smtp_placeholder_not_double_reported() {
        // A CHANGEME SMTP URI is covered by the specific SMTP check (WARN); the
        // generic scan must not also emit a FAIL for the same key path.
        let v = parse(
            r#"
courier:
  smtp:
    connection_uri: CHANGEME_SMTP_URI
"#,
        );
        let findings = check_kratos(&v);
        let smtp: Vec<_> = findings
            .iter()
            .filter(|f| f.key == "courier.smtp.connection_uri")
            .collect();
        assert_eq!(smtp.len(), 1, "exactly one finding for the SMTP key");
        assert_eq!(smtp[0].severity, Severity::Warn);
    }

    #[test]
    fn cipher_changeme_produces_exactly_one_finding() {
        let v = parse(
            r#"
secrets:
  cipher:
    - CHANGEME_KRATOS_CIPHER
"#,
        );
        let findings = check_kratos(&v);
        let cipher: Vec<_> = findings
            .iter()
            .filter(|f| f.key.starts_with("secrets.cipher"))
            .collect();
        assert_eq!(
            cipher.len(),
            1,
            "expected one cipher finding, got: {cipher:?}"
        );
        assert_eq!(cipher[0].severity, Severity::Fail);
    }

    #[test]
    fn oidc_provider_changeme_client_id_produces_exactly_one_finding() {
        // client_id/client_secret placeholders are check_oidc_providers's job;
        // the generic placeholder walk (run inside check_kratos) must skip the
        // providers subtree entirely so the two don't both FAIL the same key.
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: CHANGEME_GOOGLE_CLIENT_ID
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        );
        let mut findings = check_kratos(&v);
        findings.extend(check_oidc_providers(&v, Path::new("/nonexistent")));
        let matches: Vec<_> = findings
            .iter()
            .filter(|f| f.key == "selfservice.methods.oidc.config.providers[0].client_id")
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one finding for client_id, got: {matches:?}"
        );
        assert_eq!(matches[0].severity, Severity::Fail);
    }

    #[test]
    fn oidc_provider_issuer_url_and_client_id_placeholders_produce_one_each() {
        // issuer_url is NOT handled by check_oidc_providers, so the generic
        // placeholder walk must catch it. The fix narrows the skip to only the
        // four fields check_oidc_providers validates (client_id, client_secret,
        // microsoft_tenant, mapper_url), allowing issuer_url to be checked.
        // A provider with both should yield exactly one finding per field.
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: custom
            provider: generic
            client_id: CHANGEME_CUSTOM_CLIENT_ID
            client_secret: real-secret
            issuer_url: CHANGEME_ISSUER
            mapper_url: file:///etc/config/kratos/oidc.custom.jsonnet
"#,
        );
        let mut findings = check_kratos(&v);
        findings.extend(check_oidc_providers(&v, Path::new("/nonexistent")));

        let issuer_matches: Vec<_> = findings
            .iter()
            .filter(|f| f.key == "selfservice.methods.oidc.config.providers[0].issuer_url")
            .collect();
        assert_eq!(
            issuer_matches.len(),
            1,
            "expected exactly one finding for issuer_url, got: {issuer_matches:?}"
        );
        assert_eq!(issuer_matches[0].severity, Severity::Fail);

        let client_id_matches: Vec<_> = findings
            .iter()
            .filter(|f| f.key == "selfservice.methods.oidc.config.providers[0].client_id")
            .collect();
        assert_eq!(
            client_id_matches.len(),
            1,
            "expected exactly one finding for client_id, got: {client_id_matches:?}"
        );
        assert_eq!(client_id_matches[0].severity, Severity::Fail);
    }

    #[test]
    fn cookie_changeme_produces_exactly_one_finding() {
        let v = parse(
            r#"
secrets:
  cookie:
    - CHANGEME_KRATOS_COOKIE
"#,
        );
        let findings = check_kratos(&v);
        let cookie: Vec<_> = findings
            .iter()
            .filter(|f| f.key.starts_with("secrets.cookie"))
            .collect();
        assert_eq!(
            cookie.len(),
            1,
            "expected one cookie finding, got: {cookie:?}"
        );
        assert_eq!(cookie[0].severity, Severity::Fail);
    }

    #[test]
    fn smtp_placeholder_host_warns() {
        let v = parse(
            r#"
courier:
  smtp:
    connection_uri: smtp://placeholder-smtp:1025
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "courier.smtp.connection_uri"),
            Some(Severity::Warn),
        );
    }

    #[test]
    fn short_secret_fails() {
        let v = parse(
            r#"
secrets:
  cookie:
    - short
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "secrets.cookie"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn empty_flag_value_falls_through() {
        let err = resolve_config_path(
            Some(Path::new("")),
            "does/not/exist.yml",
            "Kratos",
            "--kratos",
            ENV_KRATOS,
        )
        .expect_err("empty flag must fall through to error");
        assert!(err.contains("--kratos"));
    }

    fn unique_tmp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("forseti-check-{}-{label}", std::process::id()))
    }

    fn absent(label: &str, flag: &str, env: &str) -> Resolved {
        resolve_config_path(None, "does/not/exist.yml", label, flag, env)
    }

    fn write_forseti_toml(label: &str, body: &str) -> PathBuf {
        let dir = unique_tmp_dir(label);
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("config.toml");
        std::fs::write(&path, body).expect("write config.toml");
        path
    }

    fn run_check_captured(
        kratos: Resolved,
        hydra: Resolved,
        forseti_toml: Option<&Path>,
    ) -> (i32, String) {
        run_check_on(kratos, hydra, forseti_toml, &Deployment::default())
    }

    fn run_check_on(
        kratos: Resolved,
        hydra: Resolved,
        forseti_toml: Option<&Path>,
        on: &Deployment,
    ) -> (i32, String) {
        let mut out = Vec::new();
        let code = run_check(&mut out, kratos, hydra, forseti_toml, on).expect("write to vec");
        (code, String::from_utf8(out).expect("utf-8 output"))
    }

    const TOKEN: &str = "0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e";

    /// What the Ory build needs on a production URL, without `[hydra]`.
    const COMPLETE: &str = "[self]\nurl = \"https://id.example.com\"\n[brand]\n\
         [kratos]\npublic_url = \"https://id.example.com/kratos\"\nadmin_url = \"http://kratos:4434\"\n\
         [audit]\nwebhook_token = \"0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e\"\n\
         [security]\ncookie_secret = \"0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e\"\n";

    /// A generated set whose `config.toml` has no webhook token, and that token.
    fn set_without_token(label: &str) -> (PathBuf, String) {
        let dir = unique_tmp_dir(label);
        std::fs::remove_dir_all(&dir).ok();
        crate::init::fixtures::generate(&dir, &[]);
        let path = dir.join("config.toml");
        let mut doc = load_forseti_toml(&path).unwrap();
        let token = webhook_token_entries(&doc).remove(0);
        doc["audit"]
            .as_table_like_mut()
            .unwrap()
            .remove("webhook_token");
        std::fs::write(&path, doc.to_string()).unwrap();
        (dir, token)
    }

    #[test]
    fn a_token_from_the_env_file_satisfies_the_crosslink() {
        let (dir, token) = set_without_token("env-token");
        let run = |value: Option<&str>| {
            let file = |name: &str| Ok((dir.join(name), String::new()));
            let var = |v: &str| {
                vec![(
                    "FORSETI_AUDIT__WEBHOOK_TOKEN".to_string(),
                    v.replace("TOKEN", &token),
                )]
            };
            let on = Deployment {
                env: value.map(var),
                ..Deployment::default()
            };
            let (code, out) = run_check_on(
                file("kratos.yml"),
                file("hydra.yml"),
                Some(&dir.join("config.toml")),
                &on,
            );
            assert!(!out.contains(&token), "{out}");
            (code, out)
        };
        for (value, code, expected) in [
            (None, 0, "[WARN] audit.webhook_token = <unset>"),
            (Some("TOKEN"), 0, "Summary: 0 FAIL, 0 WARN"),
            (Some("[\"TOKEN\"]"), 0, "Summary: 0 FAIL, 0 WARN"),
            (
                Some("[\"TOKEN\", \"0f3b8c1d9a2e4f7b6c5d8e9a0b1c2d3e\"]"),
                0,
                "[WARN] audit.webhook_token.rotation = <2 entries>",
            ),
            (Some(""), 1, "[FAIL] audit.webhook_token = <unset>"),
            (
                Some(TOKEN),
                1,
                "[FAIL] audit.webhook_token = <kratos hook token not in accept list>",
            ),
        ] {
            let (got, out) = run(value);
            assert_eq!(got, code, "{value:?}: {out}");
            assert!(out.contains(expected), "{value:?}: {out}");
        }
        assert!(run(None).1.contains("--env-file"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn standalone_reads_neither_ory_file_and_fails_on_missing_keys() {
        let path = write_forseti_toml("standalone-empty", "");
        let on = Deployment {
            standalone: true,
            ..Deployment::default()
        };
        for config in [Some(path.as_path()), None] {
            let missing = || Ok((PathBuf::from("/does/not/exist.yml"), String::new()));
            let (code, out) = run_check_on(missing(), missing(), config, &on);
            assert_eq!(code, 1, "{out}");
            assert!(out.contains("Summary: 5 FAIL, 0 WARN"), "{out}");
            assert!(!out.contains("== Kratos"), "{out}");
            assert_eq!(out.contains("No config.toml found"), config.is_none());
        }
    }

    #[test]
    fn a_config_without_ory_sections_or_files_gets_the_standalone_hint() {
        let path = write_forseti_toml("hint", "[self]\nurl = \"http://localhost:8080\"\n");
        let kratos = || absent("Kratos", "--kratos", ENV_KRATOS);
        let hydra = || absent("Hydra", "--hydra", ENV_HYDRA);
        let (code, out) = run_check_captured(kratos(), hydra(), Some(&path));
        assert_eq!(code, 0, "{out}");
        assert!(
            out.contains("pass --standalone") && !out.contains("brand.name"),
            "{out}"
        );

        let env = Deployment {
            env: Some(Vars::new()),
            ..Default::default()
        };
        for toml in [Some(path.as_path()), None] {
            let (code, out) = run_check_on(kratos(), hydra(), toml, &env);
            assert_eq!(code, 1, "{out}");
            assert!(
                out.contains("pass --standalone") && out.contains("[FAIL] kratos.public_url"),
                "{out}"
            );
        }

        std::fs::write(&path, "[kratos]\n").unwrap();
        let (code, out) = run_check_captured(kratos(), hydra(), Some(&path));
        assert_eq!(code, 0, "{out}");
        assert!(
            !out.contains("pass --standalone") && out.contains("[WARN] brand.name"),
            "{out}"
        );
    }

    #[test]
    fn standalone_ignores_placeholders_only_the_ory_build_reads() {
        let on = Deployment {
            standalone: true,
            ..Default::default()
        };
        let keys = |toml: &str| -> Vec<String> {
            check_forseti(&toml.parse().unwrap(), false, &on)
                .into_iter()
                .filter(|f| f.current.contains("CHANGEME") || f.current == "<placeholder>")
                .map(|f| f.key)
                .collect()
        };
        let ignored = "[audit]\nwebhook_token = [\"CHANGEME_A\"]\n[kratos]\npublic_url = \"CHANGEME_K\"\n[hydra]\nadmin_url = \"CHANGEME_H\"\n";
        assert_eq!(keys(ignored), [""; 0]);
        assert_eq!(
            keys(&format!(
                "{ignored}[email]\nhost = \"CHANGEME_SMTP_HOST\"\n"
            )),
            ["email.host"]
        );
    }

    #[test]
    fn a_changeme_value_in_forseti_toml_is_fail_without_showing_a_secret() {
        let doc: DocumentMut =
            "[email]\nhost = \"CHANGEME_SMTP_HOST\"\npass = \"pl4nted-changeme\"\n\
             [admin]\nallowed_emails = [\"CHANGEME_ADMIN_EMAIL\"]\n\
             [database]\nurl = \"postgres://f:pl4nted-CHANGEME@db/f\"\n"
                .parse()
                .unwrap();
        let findings = check_forseti_placeholders(&doc);
        for key in [
            "email.host",
            "email.pass",
            "admin.allowed_emails[0]",
            "database.url",
        ] {
            assert_eq!(severity_of(&findings, key), Some(Severity::Fail), "{key}");
        }
        assert!(!format!("{findings:?}").contains("pl4nted"));
    }

    #[test]
    fn check_without_ory_files_and_a_clean_config_toml_exits_0() {
        let path = write_forseti_toml("no-ory-clean", "[self]\nurl = \"http://localhost:8080\"\n");
        let (code, out) = run_check_captured(
            absent("Kratos", "--kratos", ENV_KRATOS),
            absent("Hydra", "--hydra", ENV_HYDRA),
            Some(&path),
        );
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("Summary: 0 FAIL, 0 WARN"), "{out}");
    }

    #[test]
    fn check_without_ory_files_still_lints_config_toml() {
        let path = write_forseti_toml(
            "no-ory-placeholder",
            "[audit]\nwebhook_token = \"dev-playground-token-change-me\"\n",
        );
        let (code, out) = run_check_captured(
            absent("Kratos", "--kratos", ENV_KRATOS),
            absent("Hydra", "--hydra", ENV_HYDRA),
            Some(&path),
        );
        assert_eq!(code, 1, "{out}");
        assert!(
            out.lines()
                .any(|l| l.contains("[FAIL]") && l.contains("audit.webhook_token =")),
            "{out}"
        );
    }

    #[test]
    fn check_with_an_explicit_missing_kratos_fails() {
        let kratos = resolve_config_path(
            Some(Path::new("/does/not/exist/kratos.yml")),
            DEFAULT_KRATOS,
            "Kratos",
            "--kratos",
            ENV_KRATOS,
        );
        let (code, out) = run_check_captured(kratos, absent("Hydra", "--hydra", ENV_HYDRA), None);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("Summary: 1 FAIL"), "{out}");
    }

    #[test]
    fn check_without_any_config_file_exits_2() {
        let (code, out) = run_check_captured(
            absent("Kratos", "--kratos", ENV_KRATOS),
            absent("Hydra", "--hydra", ENV_HYDRA),
            None,
        );
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("nothing was checked"), "{out}");
    }

    #[test]
    fn status_without_ory_files_names_both_axes_as_not_in_use() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_status(
            &mut out,
            &mut err,
            absent("Kratos", "--kratos", ENV_KRATOS),
            absent("Hydra", "--hydra", ENV_HYDRA),
            None,
            false,
        )
        .expect("write to vec");
        let out = String::from_utf8(out).expect("utf-8 output");
        assert_eq!(code, 0, "{out}");
        for label in ["Kratos", "Hydra"] {
            assert!(
                out.lines()
                    .any(|l| l.contains(label) && l.contains("not in use")),
                "{label}: {out}"
            );
        }
    }

    // -----------------------------------------------------------------
    // Placeholder scan: now case-insensitive + dev token literal.
    // -----------------------------------------------------------------

    #[test]
    fn lowercase_changeme_is_now_caught() {
        let v = parse(
            r#"
selfservice:
  methods:
    webauthn:
      enabled: true
      config:
        rp:
          id: changeme_rp_id
"#,
        );
        let findings = check_kratos(&v);
        assert_eq!(
            severity_of(&findings, "selfservice.methods.webauthn.config.rp.id"),
            Some(Severity::Fail)
        );
    }

    // -----------------------------------------------------------------
    // check_secret_lists: full-list checks.
    // -----------------------------------------------------------------

    #[test]
    fn second_cipher_entry_of_wrong_length_fails() {
        let v = parse(
            r#"
secrets:
  cipher:
    - bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    - too-short
"#,
        );
        let findings = check_secret_lists(&v, false);
        assert_eq!(severity_of(&findings, "secrets.cipher"), Some(Severity::Ok));
        assert_eq!(
            severity_of(&findings, "secrets.cipher[1]"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn pagination_secret_unset_short_or_placeholder_warns() {
        for yaml in [
            "secrets:\n  cookie:\n    - aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
            "secrets:\n  pagination:\n    - too-short\n",
            "secrets:\n  pagination:\n    - please-change-me-32-chars-long-xx\n",
        ] {
            let findings = check_secret_lists(&parse(yaml), false);
            assert_eq!(
                severity_of(&findings, "secrets.pagination"),
                Some(Severity::Warn),
                "{yaml}"
            );
        }
    }

    #[test]
    fn pagination_secret_of_sixteen_chars_is_ok() {
        let v = parse("secrets:\n  pagination:\n    - pppppppppppppppp\n");
        let findings = check_secret_lists(&v, false);
        assert_eq!(
            severity_of(&findings, "secrets.pagination"),
            Some(Severity::Ok)
        );
    }

    #[test]
    fn a_long_list_warns_for_kratos_but_not_for_hydra() {
        let list = "[aaaaaaaaaaaaaaaaaaaa, bbbbbbbbbbbbbbbbbbbb, cccccccccccccccccccc, dddddddddddddddddddd]";
        let findings = check_secret_lists(&parse(&format!("secrets:\n  cookie: {list}\n")), false);
        assert_eq!(
            severity_of(&findings, "secrets.cookie.count"),
            Some(Severity::Warn)
        );

        let findings = check_secret_lists(&parse(&format!("secrets:\n  system: {list}\n")), true);
        assert!(
            findings.iter().all(|f| f.severity == Severity::Ok),
            "{findings:?}"
        );
    }

    #[test]
    fn findings_carry_no_secret_values() {
        let kratos = parse(
            r#"
dsn: postgres://kratos:pl4nted-dsn@CHANGEME_HOST/kratos
selfservice:
  methods:
    oidc:
      enabled: true
      config:
        providers:
          - id: github
            provider: github
            client_id: cid
            client_secret: pl4nted-changeme
          - id: apple
            provider: apple
            client_id: cid
            apple_team_id: ABCDE12345
            apple_private_key_id: XYZ9876543
            apple_private_key: MIGTpl4ntedMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgVery
courier:
  smtp:
    connection_uri: smtps://mailer:p@pl4nted-smtp@smtp.example.com:465
"#,
        );
        let mut findings = check_kratos(&kratos);
        findings.extend(check_oidc_providers(&kratos, Path::new("/nonexistent")));
        findings.extend(check_hydra(&parse(
            "oidc:\n  subject_identifiers:\n    pairwise:\n      salt: pl4nted-todo-salt\n",
        )));
        assert_eq!(severity_of(&findings, "dsn"), Some(Severity::Fail));
        for f in &findings {
            assert!(!f.current.contains("pl4nted"), "{f:?}");
        }
    }

    // -----------------------------------------------------------------
    // check_oidc_providers.
    // -----------------------------------------------------------------

    #[test]
    fn microsoft_tenant_common_fails() {
        let v = parse(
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
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].microsoft_tenant"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn provider_placeholder_client_id_fails() {
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: CHANGEME_GOOGLE_CLIENT_ID
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].client_id"
            ),
            Some(Severity::Fail)
        );
    }

    // Kratos signs Apple's client secret per handshake from the .p8 key, so
    // requiring a static client_secret would FAIL every correct Apple setup.
    #[test]
    fn apple_provider_without_client_secret_is_not_a_failure() {
        let v = parse(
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
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].client_secret"
            ),
            None,
            "apple must not be linted for a client_secret it never uses"
        );
        for field in ["apple_team_id", "apple_private_key_id", "apple_private_key"] {
            assert_eq!(
                severity_of(
                    &findings,
                    &format!("selfservice.methods.oidc.config.providers[0].{field}")
                ),
                Some(Severity::Ok),
                "{field} should be OK"
            );
        }
    }

    #[test]
    fn apple_provider_missing_key_id_fails() {
        let v = parse(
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
            apple_private_key: "-----BEGIN PRIVATE KEY-----\nMIGTAgEAdeadbeef\n-----END PRIVATE KEY-----\n"
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].apple_private_key_id"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn apple_private_key_that_is_not_a_pem_fails() {
        let v = parse(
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
            apple_private_key: /etc/config/kratos/AuthKey_XYZ9876543.p8
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        // A path instead of the key contents is the likely operator mistake.
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].apple_private_key"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn apple_provider_with_a_stale_client_secret_warns() {
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: apple
            provider: apple
            client_id: com.example.accounts.service
            client_secret: left-over-from-another-provider
            apple_team_id: ABCDE12345
            apple_private_key_id: XYZ9876543
            apple_private_key: "-----BEGIN PRIVATE KEY-----\nMIGTAgEAdeadbeef\n-----END PRIVATE KEY-----\n"
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].client_secret"
            ),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn mapper_url_without_file_scheme_fails() {
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: real-id
            client_secret: real-secret
            mapper_url: https://example.com/mapper.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, Path::new("/nonexistent"));
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].mapper_url"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn mapper_url_missing_file_fails() {
        let dir = unique_tmp_dir("mapper-missing");
        std::fs::create_dir_all(&dir).unwrap();
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: real-id
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, &dir);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].mapper_url.file"
            ),
            Some(Severity::Fail)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mapper_without_email_verified_guard_warns() {
        let dir = unique_tmp_dir("mapper-unsafe");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("oidc.google.jsonnet"),
            "local claims = std.extVar('claims');\n{ identity: { traits: { email: claims.email } } }\n",
        )
        .unwrap();
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: real-id
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, &dir);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].mapper_url.email_verified"
            ),
            Some(Severity::Warn)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn mapper_with_email_verified_guard_is_clean() {
        let dir = unique_tmp_dir("mapper-safe");
        std::fs::create_dir_all(&dir).unwrap();
        // The pinned body gates the email trait on email_verified, so it draws
        // neither the email_verified WARN nor the mapper-vs-pinned WARN.
        std::fs::write(
            dir.join("oidc.google.jsonnet"),
            super::super::modify::MAPPER_GOOGLE,
        )
        .unwrap();
        let v = parse(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: google
            provider: google
            client_id: real-id
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.google.jsonnet
"#,
        );
        let findings = check_oidc_providers(&v, &dir);
        assert!(
            findings.iter().all(|f| f.severity != Severity::Warn),
            "expected no WARN, got: {findings:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A single-provider kratos.yml pointing at `oidc.<id>.jsonnet`.
    fn one_provider(id: &str) -> Value {
        parse(&format!(
            r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: {id}
            provider: {id}
            client_id: real-id
            client_secret: real-secret
            mapper_url: file:///etc/config/kratos/oidc.{id}.jsonnet
"#
        ))
    }

    #[test]
    fn superseded_mapper_warns_without_the_takeover_accusation() {
        // Every deployment on <= v0.1.16 has this on disk. It must not be
        // reported as a hand-rolled account-takeover vector.
        let dir = unique_tmp_dir("mapper-superseded");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("oidc.google.jsonnet"),
            "local claims = std.extVar('claims');\n{\n  identity: {\n    traits: {\n      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,\n    },\n  },\n}\n",
        )
        .unwrap();

        let findings = check_oidc_providers(&one_provider("google"), &dir);
        let pinned = findings
            .iter()
            .find(|f| f.key == "selfservice.methods.oidc.config.providers[0].mapper_url.pinned")
            .expect("expected a pinned finding");
        assert_eq!(pinned.severity, Severity::Warn);
        assert!(
            pinned.current.contains("older Forseti pinned mapper"),
            "got: {pinned:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ungated_verified_addresses_in_an_unreviewed_mapper_warns() {
        // The dangerous shape: Kratos lets the registration form override the
        // trait, so an unconditional address entry can match one the user typed.
        let dir = unique_tmp_dir("mapper-ungated-va");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("oidc.google.jsonnet"),
            "local claims = std.extVar('claims');\n{ identity: { traits: { [if claims.email_verified then 'email' else null]: claims.email }, verified_addresses: [{ value: claims.email, via: 'email' }] } }\n",
        )
        .unwrap();

        let findings = check_oidc_providers(&one_provider("google"), &dir);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].mapper_url.verified_addresses"
            ),
            Some(Severity::Warn)
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pinned_carryover_mapper_draws_no_verified_addresses_warning() {
        let dir = unique_tmp_dir("mapper-pinned-va");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("oidc.apple.jsonnet"),
            super::super::modify::MAPPER_APPLE,
        )
        .unwrap();

        let findings = check_oidc_providers(&one_provider("apple"), &dir);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.methods.oidc.config.providers[0].mapper_url.verified_addresses"
            ),
            None
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn microsoft_pseudo_tenants_all_fail() {
        for tenant in ["common", "organizations", "consumers"] {
            let v = parse(&format!(
                r#"
selfservice:
  methods:
    oidc:
      config:
        providers:
          - id: microsoft
            provider: microsoft
            client_id: real-id
            client_secret: real-secret
            microsoft_tenant: {tenant}
            mapper_url: file:///etc/config/kratos/oidc.microsoft.jsonnet
"#
            ));
            assert_eq!(
                severity_of(
                    &check_oidc_providers(&v, Path::new("/nonexistent")),
                    "selfservice.methods.oidc.config.providers[0].microsoft_tenant"
                ),
                Some(Severity::Fail),
                "{tenant} must FAIL"
            );
        }
    }

    // -----------------------------------------------------------------
    // check_flow_hooks.
    // -----------------------------------------------------------------

    const OIDC_LOGIN_KEY: &str = "selfservice.flows.login.after.oidc.hooks";
    const OIDC_REGISTRATION_KEY: &str = "selfservice.flows.registration.after.oidc.hooks";

    fn oidc_flow_findings(login_after: &str, registration_after: &str) -> Vec<Finding> {
        check_flow_hooks(&parse(&format!(
            "selfservice:\n  methods:\n    oidc:\n      enabled: true\n  flows:\n    login:\n      after: {login_after}\n    registration:\n      after: {registration_after}\n"
        )))
    }

    #[test]
    fn enabled_oidc_without_after_hooks_warns() {
        let findings = oidc_flow_findings("{}", "{}");
        assert_eq!(severity_of(&findings, OIDC_LOGIN_KEY), Some(Severity::Warn));
        assert_eq!(
            severity_of(&findings, OIDC_REGISTRATION_KEY),
            Some(Severity::Warn)
        );
        let login = findings.iter().find(|f| f.key == OIDC_LOGIN_KEY).unwrap();
        assert!(
            !login.recommended.contains("`session`"),
            "Kratos refuses `session` on login: {}",
            login.recommended
        );
    }

    #[test]
    fn enabled_oidc_needs_session_on_registration_and_the_audit_hook_on_login() {
        let findings = oidc_flow_findings(
            "{oidc: {hooks: [{hook: web_hook, config: {url: 'http://forseti:8081/internal/audit/kratos?action=auth.login'}}]}}",
            "{oidc: {hooks: [{hook: session}]}}",
        );
        assert!(
            findings.iter().all(|f| f.severity == Severity::Ok),
            "{findings:?}"
        );

        let findings = oidc_flow_findings(
            "{oidc: {hooks: [{hook: web_hook, config: {url: 'http://forseti:8081/internal/audit/kratos?action=login.oidc'}}]}}",
            "{oidc: {hooks: [{hook: show_verification_ui}]}}",
        );
        assert!(
            findings.iter().all(|f| f.severity == Severity::Warn),
            "{findings:?}"
        );
    }

    #[test]
    fn oidc_disabled_produces_no_flow_hook_findings() {
        let v = parse("selfservice:\n  methods:\n    oidc:\n      enabled: false\n");
        assert!(check_flow_hooks(&v).is_empty());
    }

    // -----------------------------------------------------------------
    // check_hook_tokens / extract_hook_token.
    // -----------------------------------------------------------------

    const HOOK_FIXTURE: &str = r#"
selfservice:
  flows:
    settings:
      after:
        password:
          hooks:
            - hook: web_hook
              config:
                url: http://host.docker.internal:8081/internal/audit/kratos?action=password.changed
                auth:
                  type: api_key
                  config:
                    name: Authorization
                    value: "Bearer dev-playground-token-change-me"
                    in: header
"#;

    #[test]
    fn dev_token_fails() {
        let v = parse(HOOK_FIXTURE);
        let findings = check_hook_tokens(&v);
        assert_eq!(
            severity_of(
                &findings,
                "selfservice.flows.settings.after.password.hooks[0].config.auth.config.value"
            ),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn dev_token_is_suppressed_from_generic_scan() {
        let v = parse(HOOK_FIXTURE);
        let findings = check_kratos(&v);
        let matches: Vec<_> = findings
            .iter()
            .filter(|f| f.key.contains("auth.config.value"))
            .collect();
        assert_eq!(
            matches.len(),
            1,
            "expected exactly one finding for the hook token, got: {matches:?}"
        );
    }

    #[test]
    fn extract_hook_token_strips_bearer_prefix() {
        let v = parse(HOOK_FIXTURE);
        assert_eq!(
            extract_hook_token(&v).as_deref(),
            Some("dev-playground-token-change-me")
        );
    }

    #[test]
    fn extract_hook_token_skips_hooks_that_post_elsewhere() {
        let v = parse(&format!(
            r#"
a_crm:
  hook: web_hook
  config:
    url: https://crm.example.com/hook?next=/internal/audit/kratos
    auth:
      type: api_key
      config:
        name: Authorization
        value: Bearer crm-token
{HOOK_FIXTURE}"#
        ));
        assert_eq!(
            extract_hook_token(&v).as_deref(),
            Some("dev-playground-token-change-me")
        );
    }

    #[test]
    fn extract_hook_token_none_when_absent() {
        let v = parse("selfservice: {}\n");
        assert_eq!(extract_hook_token(&v), None);
    }

    #[test]
    fn real_hook_token_does_not_fail() {
        let v = parse(
            r#"
selfservice:
  flows:
    settings:
      after:
        password:
          hooks:
            - hook: web_hook
              config:
                auth:
                  type: api_key
                  config:
                    name: Authorization
                    value: "Bearer a-real-per-deployment-secret"
"#,
        );
        assert!(check_hook_tokens(&v).is_empty());
    }

    // -----------------------------------------------------------------
    // config.toml cross-link.
    // -----------------------------------------------------------------

    fn toml_doc(s: &str) -> DocumentMut {
        s.parse().expect("test toml parses")
    }

    #[test]
    fn kratos_token_missing_from_accept_list_fails() {
        let kratos = parse(HOOK_FIXTURE);
        let doc = toml_doc("[audit]\nwebhook_token = \"some-other-token\"\n");
        let findings = check_forseti_crosslink(&kratos, &doc);
        assert_eq!(
            severity_of(&findings, "audit.webhook_token"),
            Some(Severity::Fail)
        );
    }

    #[test]
    fn two_entry_accept_list_warns_rotation_pending() {
        let kratos = parse(HOOK_FIXTURE);
        let doc = toml_doc(
            "[audit]\nwebhook_token = [\"dev-playground-token-change-me\", \"new-token\"]\n",
        );
        let findings = check_forseti_crosslink(&kratos, &doc);
        assert_eq!(
            severity_of(&findings, "audit.webhook_token"),
            Some(Severity::Ok)
        );
        assert_eq!(
            severity_of(&findings, "audit.webhook_token.rotation"),
            Some(Severity::Warn)
        );
    }

    #[test]
    fn matching_single_entry_accept_list_is_ok() {
        let kratos = parse(HOOK_FIXTURE);
        let doc = toml_doc("[audit]\nwebhook_token = \"dev-playground-token-change-me\"\n");
        let findings = check_forseti_crosslink(&kratos, &doc);
        assert_eq!(
            severity_of(&findings, "audit.webhook_token"),
            Some(Severity::Ok)
        );
        assert!(!findings.iter().any(|f| f.key.ends_with(".rotation")));
    }

    #[test]
    fn crosslink_is_empty_when_kratos_has_no_hooks() {
        let kratos = parse("selfservice: {}\n");
        let doc = toml_doc("[audit]\nwebhook_token = \"whatever\"\n");
        assert!(check_forseti_crosslink(&kratos, &doc).is_empty());
    }

    #[test]
    fn webhook_token_entries_reads_string_and_array_forms() {
        let single = toml_doc("[audit]\nwebhook_token = \"a\"\n");
        assert_eq!(webhook_token_entries(&single), vec!["a".to_string()]);

        let many = toml_doc("[audit]\nwebhook_token = [\"a\", \"b\"]\n");
        assert_eq!(
            webhook_token_entries(&many),
            vec!["a".to_string(), "b".to_string()]
        );

        let absent = toml_doc("[other]\nkey = \"x\"\n");
        assert!(webhook_token_entries(&absent).is_empty());
    }

    #[test]
    fn load_forseti_toml_reads_a_real_file() {
        let dir = unique_tmp_dir("forseti-toml");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        std::fs::write(&path, "[audit]\nwebhook_token = \"a\"\n").unwrap();

        let doc = load_forseti_toml(&path).expect("reads and parses");
        assert_eq!(webhook_token_entries(&doc), vec!["a".to_string()]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_forseti_toml_errors_on_missing_file() {
        let err = load_forseti_toml(Path::new("/does/not/exist/config.toml")).unwrap_err();
        assert!(err.to_string().contains("does/not/exist"));
    }

    #[test]
    fn a_missing_session_hook_is_ignored_when_registration_is_off() {
        let yaml = |enabled: bool| {
            parse(&format!(
                "selfservice:\n  methods:\n    oidc:\n      enabled: true\n  flows:\n    registration:\n      enabled: {enabled}\n"
            ))
        };
        assert_eq!(
            severity_of(&check_flow_hooks(&yaml(true)), OIDC_REGISTRATION_KEY),
            Some(Severity::Warn)
        );
        assert_eq!(
            severity_of(&check_flow_hooks(&yaml(false)), OIDC_REGISTRATION_KEY),
            None
        );
    }
}
