//! The guarded write pipeline (`write_yaml`) plus `config oidc enable/disable`.
//! The mapper bodies here are pinned and reviewed: they only ever emit an
//! `email` trait when the upstream marks it verified, which is what stops the
//! unverified-email account-takeover class, and only Apple, and Google for the
//! addresses it is authoritative for, carry that verification into Kratos.
//! `write_yaml` re-serializes the whole
//! document, so it confirms before dropping comments and always prints a
//! secret-redacted diff.

use std::io::{ErrorKind, IsTerminal as _, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use toml_edit::DocumentMut;

use crate::cli::{
    AppleKeySourceArgs, DEFAULT_KRATOS_CONFIG_DIR, OidcCmd, PathArgs, SecretSourceArgs, SmtpCmd,
};

use super::check::{
    DEFAULT_FORSETI_TOML, DEFAULT_HYDRA, DEFAULT_KRATOS, ENV_HYDRA, ENV_KRATOS, Finding,
    PLACEHOLDER_TOKENS, Severity, check_hydra, check_kratos, check_oidc_providers,
    collect_audit_hooks, collect_hook_tokens, effective_after_hooks, extract_hook_token,
    is_audit_hook, resolve_config_path, resolve_forseti_toml_path, webhook_token_entries,
};
use super::io::{
    Attrs, SecretSource, Target, atomic_write, backup, check_replaceable, fingerprint,
    is_git_tracked, list_backups, lock_config_dir, read_secret, resolve_target, write_with,
};
use super::kratos_files::locate;
use super::redact::{Format, redact_uri, redacted_diff};
use super::yamlutil::{
    dig, dig_mut, dig_mut_or_insert, dig_str, is_placeholder, load_yaml, parse_toml, random_secret,
    reject_control_chars, secret_entries,
};

// ---------------------------------------------------------------------------
// Pinned identity mappers.
// ---------------------------------------------------------------------------

/// The reviewed jsonnet mapper for providers whose `email_verified` Forseti
/// trusts enough to carry into Kratos.
///
/// Both pinned bodies default `email_verified` before reading it. Kratos tags
/// the claim `json:"email_verified,omitempty"`, so an upstream `false` arrives
/// as a *missing* field, and jsonnet errors on a missing-field lookup rather
/// than treating it as false — without the default an unverified upstream
/// hard-fails the sign-in instead of falling through to Forseti's own
/// verification flow.
///
/// The `[if ... else null]` key means the `email` trait is only ever written
/// when the upstream marks it verified, so an unverified address can't be used
/// to claim the matching Forseti account.
///
/// `verified_addresses` is read by Kratos at identity-creation time only: a
/// matching address is stored already-verified, skipping Forseti's own
/// verification mail. The `else []` branch is load-bearing. Kratos merges the
/// mapper's traits with the user-submitted registration form and the *form*
/// wins, so a user bounced to that form can set `traits.email` to anything;
/// emitting the address unconditionally would let it match and be marked
/// verified. Gated, the value only ever matches what the upstream verified.
pub(crate) const MAPPER_CARRYOVER: &str = r#"local claims = { email_verified: false } + std.extVar('claims');
local verified = 'email' in claims && claims.email_verified;
local name = {
  [if 'given_name' in claims then 'first' else null]: claims.given_name,
  [if 'family_name' in claims then 'last' else null]: claims.family_name,
};
{
  identity: {
    traits: {
      [if verified then 'email' else null]: claims.email,
      [if std.length(name) > 0 then 'name' else null]: name,
    },
    verified_addresses: if verified then [{ value: claims.email, via: 'email' }] else [],
  },
}
"#;

/// The same gate without the carry-over, for providers whose verified flag
/// Forseti won't promote to a Kratos-verified address: GitHub (not an OIDC
/// provider — Kratos synthesizes the flag from a REST field with no spec
/// contract behind it) and Microsoft (Entra emits no `email_verified` at all;
/// its equivalent is the `xms_edov` optional claim, which Kratos doesn't read).
/// Users of these providers verify through Forseti's own flow.
pub(crate) const MAPPER_GATE_ONLY: &str = r#"local claims = { email_verified: false } + std.extVar('claims');
local name = {
  [if 'given_name' in claims then 'first' else null]: claims.given_name,
  [if 'family_name' in claims then 'last' else null]: claims.family_name,
};
{
  identity: {
    traits: {
      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,
      [if std.length(name) > 0 then 'name' else null]: name,
    },
  },
}
"#;

/// Google's carry-over, narrowed to the addresses Google is authoritative for:
/// Gmail and Workspace accounts (`hd` set). Any other address on a Google
/// account was verified once at signup and never re-checked, so it gets the
/// trait but still goes through Forseti's verification mail. Google's own
/// guidance for `email_verified` draws the same line.
pub(crate) const MAPPER_GOOGLE: &str = r#"local claims = { email_verified: false } + std.extVar('claims');
local verified = 'email' in claims && claims.email_verified;
local authoritative = verified && (std.endsWith(std.asciiLower(claims.email), '@gmail.com') || 'hd' in claims);
local name = {
  [if 'given_name' in claims then 'first' else null]: claims.given_name,
  [if 'family_name' in claims then 'last' else null]: claims.family_name,
};
{
  identity: {
    traits: {
      [if verified then 'email' else null]: claims.email,
      [if std.length(name) > 0 then 'name' else null]: name,
    },
    verified_addresses: if authoritative then [{ value: claims.email, via: 'email' }] else [],
  },
}
"#;

pub(crate) const MAPPER_APPLE: &str = MAPPER_CARRYOVER;
pub(crate) const MAPPER_GITHUB: &str = MAPPER_GATE_ONLY;
pub(crate) const MAPPER_MICROSOFT: &str = MAPPER_GATE_ONLY;

/// Pinned mapper bodies shipped by earlier Forseti releases. A mapper matching
/// one of these is Forseti's own prior output rather than something the
/// operator hand-rolled, so the upgrade path regenerates it with a plain
/// explanation instead of refusing and accusing them of an account-takeover
/// vector. Checked only after the current pinned body doesn't match.
const SUPERSEDED_MAPPERS: &[&str] = &[
    // Email only, before provider names were mapped (github/microsoft, and
    // apple <= v0.1.16, used the second).
    r#"local claims = { email_verified: false } + std.extVar('claims');
local verified = 'email' in claims && claims.email_verified;
{
  identity: {
    traits: {
      [if verified then 'email' else null]: claims.email,
    },
    verified_addresses: if verified then [{ value: claims.email, via: 'email' }] else [],
  },
}
"#,
    r#"local claims = { email_verified: false } + std.extVar('claims');
{
  identity: {
    traits: {
      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,
    },
  },
}
"#,
    // <= v0.1.16, google/github/microsoft: no `email_verified` default, so an
    // unverified upstream hard-failed the sign-in (jsonnet missing field).
    r#"local claims = std.extVar('claims');
{
  identity: {
    traits: {
      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,
    },
  },
}
"#,
];

/// The pinned mapper body for a provider.
pub(crate) fn pinned_mapper(provider: &str) -> &'static str {
    match provider {
        "github" => MAPPER_GITHUB,
        "microsoft" => MAPPER_MICROSOFT,
        "apple" => MAPPER_APPLE,
        _ => MAPPER_GOOGLE,
    }
}

/// Whether `body` is a pinned mapper Forseti shipped for `provider` in an
/// earlier release. Google's previous body is still Apple's current one, so
/// that match is per provider rather than in the shared list.
pub(crate) fn is_superseded_mapper(provider: &str, body: &str) -> bool {
    let fp = fingerprint(body);
    SUPERSEDED_MAPPERS.iter().any(|m| fingerprint(m) == fp)
        || (provider == "google" && fingerprint(MAPPER_CARRYOVER) == fp)
}

/// Whether `provider` is one Forseti ships a pinned mapper for. Used by the
/// linter to decide whether a mapper-vs-pinned hash mismatch is meaningful.
pub(crate) fn known_pinned_provider(provider: &str) -> bool {
    matches!(provider, "google" | "github" | "microsoft" | "apple")
}

const SUPPORTED_PROVIDERS: &[&str] = &["google", "github", "microsoft", "apple"];

// ---------------------------------------------------------------------------
// Context + outcomes.
// ---------------------------------------------------------------------------

/// An injectable line-oriented input, carrying both a `read_line` and the
/// TTY-ness the confirm prompts gate on. Every blocking prompt in this module
/// reads through this rather than `std::io::stdin()` directly, so the menu can
/// route them through its own scriptable input and tests can feed answers.
pub(crate) trait LineSource {
    fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize>;
    fn is_terminal(&self) -> bool;
}

/// The plain-CLI line source: the process's real stdin. Locks fresh per call
/// (never held open) so it composes with anything else reading stdin.
pub(crate) struct StdinLines;

impl LineSource for StdinLines {
    fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
        std::io::stdin().read_line(buf)
    }
    fn is_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }
}

/// `std::io::empty()` as a non-interactive line source (immediate EOF, never a
/// TTY): the default in tests that never reach a prompt, and the shape a
/// non-TTY CLI run behaves like.
impl LineSource for std::io::Empty {
    fn read_line(&mut self, _buf: &mut String) -> std::io::Result<usize> {
        Ok(0)
    }
    fn is_terminal(&self) -> bool {
        false
    }
}

pub(crate) struct ModifyCtx {
    pub kratos: Target,
    pub hydra: Target,
    // Resolved for menu reuse; the oidc actions only touch kratos.
    pub forseti: Option<Target>,
    pub dry_run: bool,
    pub yes: bool,
    pub out: Box<dyn Write>,
    /// Where blocking confirm/enter/typed-phrase prompts read their answer.
    pub input: Box<dyn LineSource>,
}

pub(crate) enum WriteOutcome {
    DryRun,
    Written { check_failed: bool },
}

pub(crate) struct OidcEnableInput {
    pub provider: String,
    pub client_id: String,
    /// Empty for `apple`, which authenticates with a signed assertion instead.
    pub client_secret: String,
    pub microsoft_tenant: Option<String>,
    pub apple: Option<AppleCreds>,
    pub keep_mapper: bool,
}

/// The three values Kratos needs to mint Apple's client secret JWT.
pub(crate) struct AppleCreds {
    pub team_id: String,
    pub key_id: String,
    pub private_key: String,
}

// ---------------------------------------------------------------------------
// Small Value builders.
// ---------------------------------------------------------------------------

fn mapping(pairs: Vec<(&str, Value)>) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert(k.to_string(), v);
    }
    Value::Object(m)
}

fn string_seq(items: &[&str]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|s| Value::String((*s).to_string()))
            .collect(),
    )
}

/// `config_dir`, where `kratos.yml` lives on disk, as Kratos sees it: a `file://`
/// URL without a trailing slash, read off a schema that sits in or below it.
fn kratos_side_dir(root: &Value, config_dir: &Path) -> String {
    dig(root, &["identity", "schemas"])
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|schema| dig_str(schema, &["url"]))
        .find_map(|url| {
            let file = locate(url.strip_prefix("file://")?, config_dir);
            let tail = file.strip_prefix(config_dir).ok()?.to_str()?;
            let dir = url.strip_suffix(tail)?.strip_suffix('/')?;
            file.is_file().then(|| dir.to_string())
        })
        .unwrap_or_else(|| format!("file://{DEFAULT_KRATOS_CONFIG_DIR}"))
}

/// Where the provider sends the browser back to; the base stays a key name when
/// `kratos.yml` doesn't set it.
fn oidc_callback_url(root: &Value, provider: &str) -> String {
    let base = [
        &[
            "selfservice",
            "methods",
            "oidc",
            "config",
            "base_redirect_uri",
        ][..],
        &["serve", "public", "base_url"],
    ]
    .iter()
    .find_map(|path| dig_str(root, path))
    .filter(|base| !is_placeholder(base))
    .unwrap_or("<serve.public.base_url>");
    format!(
        "{}/self-service/methods/oidc/callback/{provider}",
        base.trim_end_matches('/')
    )
}

/// A copy of an audit `web_hook` whose URL names another `action`.
fn web_hook_entry(config: &Value, action: &str) -> Value {
    let mut cfg = config.clone();
    if let Some(slot) = dig_mut(&mut cfg, &["url"])
        && let Some(mut url) = slot.as_str().and_then(|u| url::Url::parse(u).ok())
    {
        let others: Vec<(String, String)> = url
            .query_pairs()
            .into_owned()
            .filter(|(k, _)| k != "action")
            .collect();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(others)
            .append_pair("action", action);
        *slot = Value::String(url.into());
    }
    mapping(vec![
        ("hook", Value::String("web_hook".into())),
        ("config", cfg),
    ])
}

// ---------------------------------------------------------------------------
// Pure mutations (tested without I/O).
// ---------------------------------------------------------------------------

/// All input validation for `oidc enable`, run with no side effects so callers
/// can gate mapper-file writes and other side effects on it up front.
fn validate_oidc_enable_input(input: &OidcEnableInput) -> Result<(), String> {
    let provider = input.provider.as_str();
    if !SUPPORTED_PROVIDERS.contains(&provider) {
        return Err(format!(
            "unknown provider `{provider}`; expected one of google, github, microsoft, apple"
        ));
    }
    if provider == "apple" {
        let Some(apple) = &input.apple else {
            return Err(
                "apple requires --apple-team-id, --apple-key-id, and one of \
                 --apple-private-key-file/--apple-private-key-env/--apple-private-key-stdin"
                    .to_string(),
            );
        };
        if apple.team_id.trim().is_empty() {
            return Err("apple requires --apple-team-id (the Apple Developer Team ID)".to_string());
        }
        if apple.key_id.trim().is_empty() {
            return Err(
                "apple requires --apple-key-id (the Key ID of the Sign in with Apple key)"
                    .to_string(),
            );
        }
        // Kratos signs the client-secret JWT with this key at every handshake;
        // a non-PEM value fails at sign-in time, far from the config change.
        if !apple.private_key.contains("BEGIN PRIVATE KEY") {
            return Err(
                "apple private key doesn't look like a PKCS#8 PEM (no `BEGIN PRIVATE KEY` line); \
                 pass the .p8 file Apple issued, contents unmodified"
                    .to_string(),
            );
        }
        if !input.client_secret.is_empty() {
            return Err(
                "apple has no client secret — Kratos mints one from the .p8 key; drop \
                 --client-secret-* and pass --apple-private-key-* instead"
                    .to_string(),
            );
        }
    } else if input.apple.is_some() {
        return Err(format!(
            "--apple-* flags only apply to the apple provider, not `{provider}`"
        ));
    }
    if provider == "microsoft" {
        match input.microsoft_tenant.as_deref() {
            None | Some("") => {
                return Err(
                    "microsoft requires --microsoft-tenant (a specific tenant ID; `common` is refused)"
                        .to_string(),
                );
            }
            // `organizations` (every Entra tenant) and `consumers` (every
            // personal Microsoft account) are the same nOAuth exposure as
            // `common` — Entra's `email` is a mutable directory attribute, so
            // any tenant admin can assert any address.
            Some(t @ ("common" | "organizations" | "consumers")) => {
                return Err(format!(
                    "microsoft_tenant `{t}` accepts sign-in from tenants you don't control, and \
                     Entra's `email` claim is a mutable directory attribute any tenant admin can \
                     set to any address (the nOAuth account-takeover class); pass a specific \
                     tenant ID."
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Applies the enable mutation to `root`. Returns whether the no-audit-hook
/// fallback was used (the caller-visible signal to warn about the audit gap).
fn apply_oidc_enable(
    root: &mut Value,
    input: &OidcEnableInput,
    mapper_url: &str,
) -> Result<bool, String> {
    validate_oidc_enable_input(input)?;
    let provider = input.provider.as_str();
    let tenant = if provider == "microsoft" {
        // validated above: Some, non-empty, not "common".
        input.microsoft_tenant.clone()
    } else {
        None
    };

    *dig_mut_or_insert(root, &["selfservice", "methods", "oidc", "enabled"]) = Value::Bool(true);

    let mut fields = vec![
        ("provider", Value::String(provider.to_string())),
        ("client_id", Value::String(input.client_id.clone())),
    ];
    if provider != "apple" {
        fields.push(("client_secret", Value::String(input.client_secret.clone())));
    }
    fields.push(("mapper_url", Value::String(mapper_url.to_string())));
    if let Some(t) = tenant {
        fields.push(("microsoft_tenant", Value::String(t)));
    }
    if let Some(apple) = &input.apple {
        fields.push(("apple_team_id", Value::String(apple.team_id.clone())));
        fields.push(("apple_private_key_id", Value::String(apple.key_id.clone())));
        fields.push((
            "apple_private_key",
            Value::String(apple.private_key.clone()),
        ));
    }

    let providers = dig_mut_or_insert(
        root,
        &["selfservice", "methods", "oidc", "config", "providers"],
    );
    if !providers.is_array() {
        *providers = Value::Array(Vec::new());
    }
    let providers_seq = providers.as_array_mut().expect("just ensured a sequence");
    let existing = providers_seq
        .iter_mut()
        .find(|p| dig_str(p, &["id"]) == Some(provider))
        .and_then(Value::as_object_mut);
    if let Some(entry) = existing {
        if provider == "apple" {
            entry.shift_remove("client_secret");
        }
        for (key, value) in fields {
            entry.insert(key.to_string(), value);
        }
    } else {
        let scope = match provider {
            "github" => string_seq(&["user:email"]),
            // Apple only issues `email` and `name`, and only `email` reaches the
            // id_token on repeat sign-ins; asking for openid/profile errors out.
            "apple" => string_seq(&["email"]),
            _ => string_seq(&["openid", "email", "profile"]),
        };
        fields.insert(0, ("id", Value::String(provider.to_string())));
        fields.push(("scope", scope));
        if provider == "apple" {
            fields.push((
                "issuer_url",
                Value::String("https://appleid.apple.com".to_string()),
            ));
        }
        providers_seq.push(mapping(fields));
    }

    let template = collect_audit_hooks(root)
        .first()
        .map(|(_, config)| (*config).clone());
    let used_fallback = template.is_none();
    if effective_after_hooks(root, "registration", "oidc").is_empty() {
        let mut hooks = vec![mapping(vec![("hook", Value::String("session".into()))])];
        hooks.extend(
            template
                .as_ref()
                .map(|cfg| web_hook_entry(cfg, "identity.created")),
        );
        *dig_mut_or_insert(
            root,
            &[
                "selfservice",
                "flows",
                "registration",
                "after",
                "oidc",
                "hooks",
            ],
        ) = Value::Array(hooks);
    }
    // Kratos refuses `session` on login, so without a template it gets no hooks.
    if let Some(cfg) = &template
        && effective_after_hooks(root, "login", "oidc").is_empty()
    {
        *dig_mut_or_insert(
            root,
            &["selfservice", "flows", "login", "after", "oidc", "hooks"],
        ) = Value::Array(vec![web_hook_entry(cfg, "auth.login")]);
    }

    Ok(used_fallback)
}

/// Remove the provider named `id`. Returns whether the method is now empty (the
/// caller-visible signal that `enabled` was flipped off and both `after.oidc`
/// hook nodes were removed).
fn apply_oidc_disable(root: &mut Value, id: &str) -> Result<bool, String> {
    let Some(seq) = dig_mut(
        root,
        &["selfservice", "methods", "oidc", "config", "providers"],
    )
    .and_then(Value::as_array_mut) else {
        return Err(format!(
            "no OIDC providers configured; nothing to disable for `{id}`"
        ));
    };
    let before = seq.len();
    seq.retain(|p| dig_str(p, &["id"]) != Some(id));
    if seq.len() == before {
        return Err(format!("no OIDC provider with id `{id}` is configured"));
    }
    let now_empty = seq.is_empty();

    if now_empty {
        *dig_mut_or_insert(root, &["selfservice", "methods", "oidc", "enabled"]) =
            Value::Bool(false);
        for flow in ["login", "registration"] {
            if let Some(after) = dig_mut(root, &["selfservice", "flows", flow, "after"])
                .and_then(Value::as_object_mut)
            {
                after.remove("oidc");
            }
        }
    }
    Ok(now_empty)
}

// ---------------------------------------------------------------------------
// Audit webhook token rotation: kratos.yml hook rewriting + config.toml
// accept-list editing.
// ---------------------------------------------------------------------------

/// Rewrite every audit `web_hook` node's bearer token to `new_token`. Matches
/// structurally — a mapping with `hook: web_hook`, the audit receiver's URL and
/// a `config.auth` shaped `{type: api_key, config: {name: Authorization, value:
/// ...}}` — so another system's hook, or a plain string that happens to contain
/// the old token elsewhere in the document (a comment-like note, an unrelated
/// field), is never touched. Returns the number of nodes rewritten.
pub(crate) fn rewrite_hook_tokens(root: &mut Value, new_token: &str) -> usize {
    let mut count = 0;
    walk_rewrite_hook_tokens(root, new_token, &mut count);
    count
}

fn walk_rewrite_hook_tokens(value: &mut Value, new_token: &str, count: &mut usize) {
    if value.is_object() {
        let is_hook_token_node = dig_str(value, &["hook"]) == Some("web_hook")
            && value.get("config").is_some_and(is_audit_hook)
            && dig_str(value, &["config", "auth", "type"]) == Some("api_key")
            && dig_str(value, &["config", "auth", "config", "name"]) == Some("Authorization");
        if is_hook_token_node
            && let Some(slot) = dig_mut(value, &["config", "auth", "config", "value"])
        {
            *slot = Value::String(format!("Bearer {new_token}"));
            *count += 1;
        }
    }
    match value {
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                walk_rewrite_hook_tokens(v, new_token, count);
            }
        }
        Value::Array(seq) => {
            for v in seq.iter_mut() {
                walk_rewrite_hook_tokens(v, new_token, count);
            }
        }
        _ => {}
    }
}

/// `[audit].webhook_token` as currently written in `config.toml`. Delegates to
/// `check::webhook_token_entries` (same string-or-array parsing the linter and
/// `config status` use) so there's exactly one reader of that shape.
pub(crate) fn toml_get_webhook_tokens(doc: &DocumentMut) -> Vec<String> {
    webhook_token_entries(doc)
}

/// Write `[audit].webhook_token` back: a single entry becomes a bare string,
/// more than one becomes an array (the rotation accept-list form). Mutates the
/// existing `[audit]` table in place — `toml_edit` is lossless, so any
/// comments elsewhere in the document (including on this key) survive.
pub(crate) fn toml_set_webhook_tokens(doc: &mut DocumentMut, tokens: &[String]) {
    use toml_edit::{Array, value};
    let item = if tokens.len() == 1 {
        value(tokens[0].as_str())
    } else {
        let mut arr = Array::new();
        for t in tokens {
            arr.push(t.as_str());
        }
        value(arr)
    };
    doc["audit"]["webhook_token"] = item;
}

/// Minimal `config.toml` skeleton offered when `rotate webhook-token` finds no
/// config.toml at all: just enough of `[self]`/`[internal]`/`[audit]` for the
/// audit receiver to be configurable. NOT a complete bootable config — it's
/// missing `[kratos]`/`[hydra]`/`[brand]`, which Forseti also requires at
/// boot; the operator still needs to fill those in (see config.example.toml).
pub(crate) fn minimal_config_toml() -> &'static str {
    r#"[self]
url = "CHANGEME_FORSETI_URL"
bind = "0.0.0.0:3000"

[internal]
bind = "127.0.0.1:8081"

[audit]
webhook_token = ""
ip_salt = ""
audit_retention_days = 90
"#
}

// ---------------------------------------------------------------------------
// Prompts + runbook.
// ---------------------------------------------------------------------------

/// Renders `question` to `ctx.out` (flushed) *before* blocking on
/// `ctx.input`, so the operator always sees what they're answering. The
/// not-a-TTY guard reads the same injectable input's terminal state, so the
/// menu (a real TTY, or a scripted one under test) is never falsely refused.
fn prompt_yes_no(ctx: &mut ModifyCtx, question: &str) -> anyhow::Result<bool> {
    if !ctx.input.is_terminal() {
        anyhow::bail!("{question}: stdin is not a TTY; pass --yes to proceed non-interactively");
    }
    write!(ctx.out, "{question} [y/N]: ")?;
    ctx.out.flush()?;
    let mut line = String::new();
    ctx.input.read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

pub(crate) fn print_runbook(out: &mut dyn Write, services: &[&str], extra: &[&str]) {
    let _ = writeln!(out, "\nNext steps:");
    for s in services {
        let _ = writeln!(out, "  - restart {s}");
    }
    for e in extra {
        let _ = writeln!(out, "  - {e}");
    }
}

fn marker(sev: Severity) -> &'static str {
    match sev {
        Severity::Ok => "[ OK ]",
        Severity::Warn => "[WARN]",
        Severity::Fail => "[FAIL]",
    }
}

// ---------------------------------------------------------------------------
// The guarded write pipeline.
// ---------------------------------------------------------------------------

/// Re-serializing drops every comment; ask before that happens.
fn confirm_comment_drop(
    ctx: &mut ModifyCtx,
    target: &Target,
    old_text: &str,
) -> anyhow::Result<()> {
    let has_comments = old_text.lines().any(|l| l.trim_start().starts_with('#'));
    if !has_comments || ctx.yes || ctx.dry_run {
        return Ok(());
    }
    let label = target.path.display();
    writeln!(
        ctx.out,
        "note: {label} contains comments; rewriting it drops ALL comments."
    )?;
    if !prompt_yes_no(ctx, "Proceed and drop comments?")? {
        anyhow::bail!("aborted: {label} left unchanged");
    }
    Ok(())
}

pub(crate) fn write_yaml(
    ctx: &mut ModifyCtx,
    target: &Target,
    old_text: &str,
    new_root: &Value,
) -> anyhow::Result<WriteOutcome> {
    let new_text = crate::yamlutil::to_yaml(new_root)?;
    let label = target.path.display().to_string();

    confirm_comment_drop(ctx, target, old_text)?;

    if is_git_tracked(&target.path) {
        writeln!(
            ctx.out,
            "warning: {label} is tracked by git; writing it will show up as a local change. \
             Backups land as {label}.bak.<ts>; add `*.bak.*` to .gitignore to avoid committing them."
        )?;
    }

    write!(
        ctx.out,
        "{}",
        redacted_diff(&label, old_text, &new_text, Format::Yaml)
    )?;

    if ctx.dry_run {
        writeln!(ctx.out, "(dry-run: no changes written to {label})")?;
        return Ok(WriteOutcome::DryRun);
    }

    let _lock = lock_config_dir(target)?;
    if let Some(bak) = backup(target)? {
        writeln!(ctx.out, "backed up {label} to {}", bak.display())?;
    }
    atomic_write(target, new_text.as_bytes())?;
    writeln!(ctx.out, "wrote {label}")?;

    let check_failed = post_write_check(ctx, target);
    Ok(WriteOutcome::Written { check_failed })
}

/// Re-read the just-written file from disk and run the check that fits this
/// target, printing any non-OK finding. Returns whether any FAIL landed.
fn post_write_check(ctx: &mut ModifyCtx, target: &Target) -> bool {
    let root = match load_yaml(&target.path) {
        Ok(v) => v,
        Err(e) => {
            let _ = writeln!(
                ctx.out,
                "  [FAIL] re-reading {}: {e}",
                target.path.display()
            );
            return true;
        }
    };
    let config_dir = target
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let findings: Vec<Finding> = if target.path == ctx.kratos.path {
        let mut f = check_kratos(&root);
        f.extend(check_oidc_providers(&root, config_dir));
        f
    } else if target.path == ctx.hydra.path {
        check_hydra(&root)
    } else {
        Vec::new()
    };

    let _ = writeln!(
        ctx.out,
        "post-write check ({label}):",
        label = target.path.display()
    );
    let mut check_failed = false;
    for f in &findings {
        if f.severity == Severity::Ok {
            continue;
        }
        if f.severity == Severity::Fail {
            check_failed = true;
        }
        let _ = writeln!(
            ctx.out,
            "  {} {} = {}",
            marker(f.severity),
            f.key,
            f.current
        );
    }
    if !check_failed {
        let _ = writeln!(ctx.out, "  no new FAILs");
    }
    check_failed
}

/// `config.toml`'s own guarded write: backup + atomic write via `io.rs`, a
/// secret-redacted diff — but unlike `write_yaml`, no comment-drop confirm.
/// `toml_edit::DocumentMut` only rewrites the keys actually mutated, so every
/// other comment in the file survives regardless.
fn write_toml(
    ctx: &mut ModifyCtx,
    target: &Target,
    old_text: &str,
    doc: &DocumentMut,
) -> anyhow::Result<WriteOutcome> {
    let new_text = doc.to_string();
    let label = target.path.display().to_string();

    if is_git_tracked(&target.path) {
        writeln!(
            ctx.out,
            "warning: {label} is tracked by git; writing it will show up as a local change. \
             Backups land as {label}.bak.<ts>; add `*.bak.*` to .gitignore to avoid committing them."
        )?;
    }

    write!(
        ctx.out,
        "{}",
        redacted_diff(&label, old_text, &new_text, Format::Toml)
    )?;

    if ctx.dry_run {
        writeln!(ctx.out, "(dry-run: no changes written to {label})")?;
        return Ok(WriteOutcome::DryRun);
    }

    let _lock = lock_config_dir(target)?;
    if let Some(bak) = backup(target)? {
        writeln!(ctx.out, "backed up {label} to {}", bak.display())?;
    }
    atomic_write(target, new_text.as_bytes())?;
    writeln!(ctx.out, "wrote {label}")?;
    Ok(WriteOutcome::Written {
        check_failed: false,
    })
}

// ---------------------------------------------------------------------------
// Mapper file handling.
// ---------------------------------------------------------------------------

/// Whether this provider's pinned mapper carries the upstream verification
/// into Kratos, rather than only gating the `email` trait on it.
fn carries_verification(provider: &str) -> bool {
    pinned_mapper(provider).contains("verified_addresses")
}

/// Write a pinned mapper, honouring `--dry-run`. `verb` distinguishes a first
/// write from replacing an earlier release's body.
fn write_mapper(
    ctx: &mut ModifyCtx,
    mapper_file: &Path,
    body: &str,
    verb: &str,
) -> anyhow::Result<()> {
    if ctx.dry_run {
        writeln!(
            ctx.out,
            "(dry-run: would have {verb} the pinned mapper at {})",
            mapper_file.display()
        )?;
        return Ok(());
    }
    // Kratos has to be able to read a new mapper as it reads its config.
    let attrs = match Attrs::of(mapper_file)? {
        Some(own) => Some(own),
        None => Attrs::of(&ctx.kratos.path)?,
    };
    write_with(
        &Target {
            path: mapper_file.to_path_buf(),
        },
        body.as_bytes(),
        attrs,
    )?;
    writeln!(
        ctx.out,
        "{verb} pinned mapper at {} ({:04o})",
        mapper_file.display(),
        attrs.map_or(0o600, |a| a.mode)
    )?;
    Ok(())
}

fn handle_mapper(
    ctx: &mut ModifyCtx,
    mapper_file: &Path,
    provider: &str,
    keep_mapper: bool,
) -> anyhow::Result<()> {
    let pinned = pinned_mapper(provider);
    match std::fs::read_to_string(mapper_file) {
        Ok(existing) => {
            if fingerprint(&existing) == fingerprint(pinned) {
                writeln!(
                    ctx.out,
                    "mapper {} already matches Forseti's pinned body; leaving it.",
                    mapper_file.display()
                )?;
            } else if is_superseded_mapper(provider, &existing) {
                // Forseti's own output from an earlier release: safe to
                // replace, and refusing here would strand every upgrade.
                if keep_mapper {
                    writeln!(
                        ctx.out,
                        "note: mapper {} is Forseti's pinned body from an earlier release; keeping \
                         it (--keep-mapper). It gates the `email` trait on `email_verified` but \
                         misses later fixes: an unverified upstream may hard-fail the sign-in, and \
                         Google's may carry over verification for addresses Google isn't \
                         authoritative for. Drop --keep-mapper to regenerate.",
                        mapper_file.display()
                    )?;
                } else {
                    write_mapper(ctx, mapper_file, pinned, "regenerated")?;
                    writeln!(
                        ctx.out,
                        "note: replaced Forseti's pinned mapper from an earlier release. An \
                         unverified upstream falls back to Forseti's verification flow{}.",
                        if carries_verification(provider) {
                            ", and an address the provider is authoritative for is stored \
                             already-verified rather than triggering Forseti's verification mail"
                        } else {
                            ""
                        }
                    )?;
                }
            } else if keep_mapper {
                writeln!(
                    ctx.out,
                    "warning: mapper {} differs from the pinned body; keeping it (--keep-mapper). \
                     Review it — a mapper that emits `email` without gating on `email_verified`, or \
                     that emits `verified_addresses` outside that gate, is an account-takeover \
                     vector.",
                    mapper_file.display()
                )?;
            } else {
                anyhow::bail!(
                    "mapper {} exists and differs from Forseti's pinned body. A mapper that emits \
                     `email` without gating on `email_verified` lets an attacker take over accounts. \
                     Pass --keep-mapper to keep your reviewed version, or remove the file to \
                     regenerate the pinned one.",
                    mapper_file.display()
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            write_mapper(ctx, mapper_file, pinned, "wrote")?;
        }
        Err(e) => anyhow::bail!("{}: {e}", mapper_file.display()),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Composed actions.
// ---------------------------------------------------------------------------

pub(crate) fn oidc_enable(ctx: &mut ModifyCtx, input: OidcEnableInput) -> anyhow::Result<i32> {
    // Validate everything before any side effect (mapper file write, YAML
    // write): a rejected tenant or provider must never leave a stray mapper
    // or prompt the operator for a change that's about to be refused anyway.
    validate_oidc_enable_input(&input).map_err(|e| anyhow::anyhow!(e))?;

    let old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    let config_dir = ctx
        .kratos
        .path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let mapper_file = config_dir.join(format!("oidc.{}.jsonnet", input.provider));
    let mapper_url = format!(
        "{}/oidc.{}.jsonnet",
        kratos_side_dir(&root, &config_dir),
        input.provider
    );

    // Kept so a failed kratos.yml write doesn't leave a regenerated mapper
    // behind: Kratos would pick the new body up on its next read even though
    // the config change the operator asked for never landed.
    let mapper_before = std::fs::read_to_string(&mapper_file).ok();

    let result = (|| -> anyhow::Result<i32> {
        handle_mapper(ctx, &mapper_file, &input.provider, input.keep_mapper)?;

        let used_fallback =
            apply_oidc_enable(&mut root, &input, &mapper_url).map_err(|e| anyhow::anyhow!(e))?;
        if used_fallback {
            writeln!(
                ctx.out,
                "warning: no audit web_hook template found in this kratos.yml, so OIDC \
                 login/registration events will NOT reach Forseti's audit log; see \
                 docs/operator-guide-kratos.md."
            )?;
        }

        writeln!(
            ctx.out,
            "note: register {} as the redirect URI at the provider.",
            oidc_callback_url(&root, &input.provider)
        )?;

        if carries_verification(&input.provider) {
            writeln!(
                ctx.out,
                "note: an address this provider marks verified is stored as a verified Kratos \
                 address, so the user skips Forseti's own verification mail and is immediately \
                 eligible for verified-only features (org invites, verified-domain auto-join). \
                 Addresses the provider does NOT mark verified still go through Forseti's flow."
            )?;
        } else {
            writeln!(
                ctx.out,
                "note: Forseti does not carry this provider's verification status into Kratos; \
                 its users verify through Forseti's own flow before verified-only features \
                 (org invites, verified-domain auto-join) open up."
            )?;
        }

        if input.provider == "github" {
            writeln!(
                ctx.out,
                "note: GitHub only returns an email when the `user:email` scope is granted, and \
                 Kratos reads the verified flag off the account's primary address rather than an \
                 id_token claim — accounts with an unverified primary arrive without an email at \
                 all and are asked for one during registration."
            )?;
        }

        if input.provider == "microsoft" {
            writeln!(
                ctx.out,
                "note: Entra ID issues no `email_verified` claim, so its equivalent (the \
                 `xms_edov` optional claim) is not something Kratos can read. Sign-in works, but \
                 every Microsoft user is asked for an email during registration and verifies it \
                 through Forseti's own flow."
            )?;
        }

        if input.provider == "apple" {
            writeln!(
                ctx.out,
                "note: the redirect URI goes on the Services ID as its return URL. Apple rejects \
                 localhost and non-HTTPS return URLs, so local testing needs a tunnel on a \
                 registered domain."
            )?;
            writeln!(
                ctx.out,
                "note: users who pick \"Hide My Email\" arrive at a relay address (@privaterelay\
                 .appleid.com or @icloud.com), and Apple only sends the name claim on the very \
                 first authorization. Relay addresses only receive mail if you registered your \
                 outbound domains and SPF with Apple — carrying Apple's verification over is what \
                 keeps those users out of a dead end where no Forseti mail can reach them."
            )?;
        }

        let target = Target {
            path: ctx.kratos.path.clone(),
        };
        let outcome = write_yaml(ctx, &target, &old_text, &root)?;
        match outcome {
            WriteOutcome::DryRun => Ok(0),
            WriteOutcome::Written { check_failed } => {
                if check_failed {
                    writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
                    Ok(1)
                } else {
                    let l1 = "Kratos reloads its config file automatically; verify with: forseti-config \
                              check";
                    let l2 = format!("changed: {}", target.path.display());
                    let l3 = format!("changed: {}", mapper_file.display());
                    print_runbook(&mut *ctx.out, &["Kratos"], &[l1, &l2, &l3]);
                    Ok(0)
                }
            }
        }
    })();

    // write_yaml failing or the operator declining its comment-drop prompt
    // must not leave behind a mapper this run created.
    if result.is_err() {
        match &mapper_before {
            Some(body) => {
                std::fs::write(&mapper_file, body).ok();
            }
            None => {
                if mapper_file.exists() {
                    std::fs::remove_file(&mapper_file).ok();
                }
            }
        }
    }
    result
}

pub(crate) async fn oidc_disable(
    ctx: &mut ModifyCtx,
    id: &str,
    kratos_admin_url: Option<&str>,
) -> anyhow::Result<i32> {
    let old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    match count_identities(kratos_admin_url, id).await {
        Some(n) => writeln!(
            ctx.out,
            "about {n} identit{} similar to `{id}` in Kratos may be affected.",
            if n == 1 { "y" } else { "ies" }
        )?,
        None => writeln!(
            ctx.out,
            "could not count affected identities (best-effort probe)."
        )?,
    }

    if !ctx.yes && !ctx.dry_run && !prompt_yes_no(ctx, &format!("Disable OIDC provider `{id}`?"))? {
        writeln!(ctx.out, "aborted; no changes made.")?;
        return Ok(1);
    }
    // The confirmation above already covers dropping comments on rewrite;
    // don't ask again in write_yaml's comment-drop prompt.
    ctx.yes = true;

    apply_oidc_disable(&mut root, id).map_err(|e| anyhow::anyhow!(e))?;

    let target = Target {
        path: ctx.kratos.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
                Ok(1)
            } else {
                let l1 = "Kratos reloads its config file automatically; verify with: forseti-config check";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Kratos"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

/// Best-effort count of identities whose credentials look like `id`. Any error
/// (unresolvable admin URL, network failure, unexpected body) yields `None`; it
/// never blocks the disable.
async fn count_identities(admin_url: Option<&str>, id: &str) -> Option<usize> {
    let base = admin_url?.trim_end_matches('/');
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("credentials_identifier_similar", id)
        .append_pair("per_page", "1")
        .finish();
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?
        .get(format!("{base}/admin/identities?{query}"))
        .send()
        .await
        .ok()?;
    if let Some(total) = resp
        .headers()
        .get("x-total-count")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    {
        return Some(total);
    }
    let body: serde_json::Value = resp.json().await.ok()?;
    body.as_array().map(Vec::len)
}

// ---------------------------------------------------------------------------
// config rotate/prune webhook-token.
// ---------------------------------------------------------------------------

/// Where `config.toml` lives for this run: the operator-resolved target from
/// `ctx.forseti` when one exists (flag/env/dev-default-that-exists), else the
/// dev default path even though it doesn't exist yet — unlike
/// `resolve_forseti_toml_path` (used by `check`/`status`, which treat a
/// missing default as "nothing to check"), rotate needs a concrete path to
/// offer creating.
fn forseti_toml_target(ctx: &ModifyCtx) -> anyhow::Result<Target> {
    if let Some(t) = &ctx.forseti {
        return Ok(Target {
            path: t.path.clone(),
        });
    }
    // A nonexistent path is never a symlink, so `follow_symlink` doesn't matter here.
    resolve_target(Path::new(DEFAULT_FORSETI_TOML), false)
}

/// figment layers env vars over `config.toml`, so a live
/// `FORSETI_AUDIT__WEBHOOK_TOKEN` (or a `$FORSETI_CONFIG_PATH` pointed
/// somewhere else) would silently override whatever this command writes.
fn warn_env_shadow(ctx: &mut ModifyCtx, toml_path: &Path) -> anyhow::Result<()> {
    if std::env::var_os("FORSETI_AUDIT__WEBHOOK_TOKEN").is_some() {
        writeln!(
            ctx.out,
            "warning: $FORSETI_AUDIT__WEBHOOK_TOKEN is set; it overrides [audit].webhook_token \
             at boot, so Forseti won't see the accept list this command writes until it's unset."
        )?;
    } else {
        writeln!(
            ctx.out,
            "note: FORSETI_AUDIT__WEBHOOK_TOKEN in Forseti's own environment overrides \
             [audit].webhook_token; if it is set there, change it there too."
        )?;
    }
    if let Some(env_path) = std::env::var_os("FORSETI_CONFIG_PATH")
        && Path::new(&env_path) != toml_path
    {
        writeln!(
            ctx.out,
            "warning: $FORSETI_CONFIG_PATH ({}) differs from the config.toml being edited \
                 ({}); Forseti will load the env path, not this one.",
            Path::new(&env_path).display(),
            toml_path.display()
        )?;
    }
    Ok(())
}

/// `config.toml` is missing: offer to create it from `minimal_config_toml()`
/// when interactive, otherwise refuse with instructions. Returns the "old"
/// text for the guarded write's diff — nothing is written to disk here; the
/// caller's `write_toml` call performs the actual (backed-up, atomic) first
/// write.
fn bootstrap_config_toml(
    ctx: &mut ModifyCtx,
    target: &Target,
    interactive: bool,
) -> anyhow::Result<String> {
    let label = target.path.display();
    if !interactive {
        anyhow::bail!(
            "{label} does not exist. Create it (see config.example.toml for a full template), \
             or re-run this command from an interactive terminal without --yes to be offered a \
             minimal skeleton."
        );
    }
    writeln!(ctx.out, "{label} does not exist.")?;
    if !prompt_yes_no(
        ctx,
        "Create it from a minimal [self]/[internal]/[audit] skeleton?",
    )? {
        anyhow::bail!("aborted: {label} not created");
    }
    Ok(minimal_config_toml().to_string())
}

/// Name the hooks with an old audit token that `rewrite_hook_tokens` doesn't cover.
fn warn_leftover_hooks(
    ctx: &mut ModifyCtx,
    kratos: &Value,
    old_tokens: &[String],
) -> anyhow::Result<()> {
    let paths: Vec<String> = collect_hook_tokens(kratos)
        .into_iter()
        .filter(|hook| !hook.token.is_empty() && old_tokens.iter().any(|old| old == hook.token))
        .map(|hook| hook.path)
        .collect();
    if paths.is_empty() {
        return Ok(());
    }
    writeln!(
        ctx.out,
        "warning: these hooks carry the old audit token and are left alone, because their URL \
         doesn't end in /internal/audit/kratos or the token is set under `headers`. If they reach \
         Forseti, set the new token from config.toml there by hand before you prune the old one:"
    )?;
    for path in paths {
        writeln!(ctx.out, "  - {path}")?;
    }
    Ok(())
}

/// `config rotate webhook-token`. New token = `random_secret(48)`; the
/// "current" token comes from kratos.yml's first `web_hook` when one exists,
/// else (a kratos.yml with no audit hooks at all) from config.toml's own
/// accept list, so the command still has something to rotate.
///
/// A placeholder/unset current token is replaced in one pass (both files, no
/// staged accept list — there's no live secret to protect a rotation window
/// for). Otherwise config.toml's accept list is staged `[new, old]` first;
/// interactive mode waits for the operator to restart Forseti before
/// rewriting kratos.yml, non-interactive writes both back-to-back and warns
/// about the resulting audit-loss window. When kratos.yml has no hooks, only
/// config.toml changes either way.
pub(crate) fn rotate_webhook_token(ctx: &mut ModifyCtx, interactive: bool) -> anyhow::Result<i32> {
    let kratos_old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut kratos_root: Value = crate::yamlutil::parse_yaml(&kratos_old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    let toml_target = forseti_toml_target(ctx)?;
    warn_env_shadow(ctx, &toml_target.path)?;

    let toml_old_text = match std::fs::read_to_string(&toml_target.path) {
        Ok(t) => t,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            bootstrap_config_toml(ctx, &toml_target, interactive)?
        }
        Err(e) => return Err(anyhow::anyhow!("{}: {e}", toml_target.path.display())),
    };
    let mut toml_doc = parse_toml(&toml_old_text)
        .map_err(|e| anyhow::anyhow!("{}: {e}", toml_target.path.display()))?;

    let kratos_hook_token = extract_hook_token(&kratos_root);
    let toml_entries = toml_get_webhook_tokens(&toml_doc);
    let new_token = random_secret(48);

    // The "current" token, and whether it's a placeholder/unset (=> replace
    // in one pass, no staging). When kratos.yml has no hooks, both come from
    // config.toml's own accept list instead.
    let (current, placeholder_or_unset) = match &kratos_hook_token {
        Some(t) => (Some(t.clone()), PLACEHOLDER_TOKENS.contains(&t.as_str())),
        None => {
            let first = toml_entries.first().cloned();
            let unset_like = match &first {
                None => true,
                Some(s) if s.is_empty() => true,
                Some(s) => PLACEHOLDER_TOKENS.contains(&s.as_str()),
            };
            (first, unset_like)
        }
    };

    let mut old_tokens = toml_entries;
    old_tokens.extend(current.clone());

    let kratos_target = Target {
        path: ctx.kratos.path.clone(),
    };
    let rewritten = rewrite_hook_tokens(&mut kratos_root, &new_token);
    if rewritten == 0 {
        writeln!(
            ctx.out,
            "note: {} carries no audit web_hook nodes with a token under `auth`; nothing to \
             rewrite there.",
            ctx.kratos.path.display()
        )?;
        warn_leftover_hooks(ctx, &kratos_root, &old_tokens)?;
    }

    let new_accept_list: Vec<String> = if placeholder_or_unset {
        vec![new_token.clone()]
    } else {
        vec![
            new_token.clone(),
            current
                .clone()
                .expect("non-placeholder branch always has a current token"),
        ]
    };
    toml_set_webhook_tokens(&mut toml_doc, &new_accept_list);
    // A refusal after config.toml is written would leave the two files with different tokens.
    if rewritten > 0 && !ctx.dry_run {
        check_replaceable(&kratos_target)?;
        confirm_comment_drop(ctx, &kratos_target, &kratos_old_text)?;
        ctx.yes = true;
    }
    let toml_outcome = write_toml(ctx, &toml_target, &toml_old_text, &toml_doc)?;

    let mut kratos_written = false;
    let mut check_failed = false;

    if rewritten > 0 {
        // A dry-run never writes and never prompts: staging text about a
        // restart that won't happen (and blocking on Enter for it) would
        // both contradict --dry-run's contract.
        if !placeholder_or_unset && !ctx.dry_run {
            if interactive {
                writeln!(
                    ctx.out,
                    "\nrestart Forseti now so it accepts both the new and old webhook tokens, \
                     then press Enter to continue..."
                )?;
                ctx.out.flush()?;
                let mut line = String::new();
                ctx.input.read_line(&mut line)?;
            } else {
                writeln!(
                    ctx.out,
                    "warning: non-interactive rotation writes config.toml and kratos.yml \
                     back-to-back; until Forseti is restarted to reload config.toml, audit \
                     webhook calls carrying the new token will 401. Restart Forseti as soon as \
                     possible after this command returns."
                )?;
            }
        }

        let outcome =
            write_yaml(ctx, &kratos_target, &kratos_old_text, &kratos_root).map_err(|e| {
                anyhow::anyhow!(
                    "{e}\n{} has the new token, {} is unchanged. Fix the cause and run this \
                     command again.",
                    toml_target.path.display(),
                    kratos_target.path.display()
                )
            })?;
        writeln!(
            ctx.out,
            "{} {rewritten} audit hook token(s) in {}",
            if ctx.dry_run {
                "would rewrite"
            } else {
                "rewrote"
            },
            kratos_target.path.display()
        )?;
        warn_leftover_hooks(ctx, &kratos_root, &old_tokens)?;
        if let WriteOutcome::Written { check_failed: f } = outcome {
            kratos_written = true;
            check_failed = f;
        }
    }

    if matches!(toml_outcome, WriteOutcome::DryRun) {
        writeln!(ctx.out, "\n(dry run: nothing written, no restart required)")?;
        return Ok(0);
    }

    let mut extra = vec![format!("changed: {}", toml_target.path.display())];
    if kratos_written {
        extra.push(format!("changed: {}", ctx.kratos.path.display()));
        extra.push(
            "Kratos reloads its config file automatically; verify with: forseti-config check"
                .to_string(),
        );
    }
    if !placeholder_or_unset {
        extra.push(
            "once every service has reloaded, run `forseti-config prune webhook-token` to drop \
             the old token from config.toml's accept list."
                .to_string(),
        );
    }
    extra.push(
        "`forseti-config check`/`status` report rotation-pending while the accept list \
         has more than one entry."
            .to_string(),
    );
    let extra_refs: Vec<&str> = extra.iter().map(String::as_str).collect();

    if check_failed {
        writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
        print_runbook(&mut *ctx.out, &["Forseti"], &extra_refs);
        return Ok(1);
    }

    print_runbook(&mut *ctx.out, &["Forseti"], &extra_refs);
    Ok(0)
}

/// `config prune webhook-token`. Drops every accept-list entry except the one
/// kratos.yml currently presents, refusing when that token isn't in the
/// accept list at all (pruning would then leave Kratos unable to
/// authenticate). When kratos.yml has no audit hooks, there's no way to
/// verify which token it would present, so prune refuses unless the accept
/// list already has at most one entry (nothing to prune either way).
pub(crate) fn prune_webhook_token(ctx: &mut ModifyCtx) -> anyhow::Result<i32> {
    let kratos_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let kratos_root: Value = crate::yamlutil::parse_yaml(&kratos_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    let toml_target = forseti_toml_target(ctx)?;
    warn_env_shadow(ctx, &toml_target.path)?;
    let toml_old_text = std::fs::read_to_string(&toml_target.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", toml_target.path.display()))?;
    let mut toml_doc = parse_toml(&toml_old_text)
        .map_err(|e| anyhow::anyhow!("{}: {e}", toml_target.path.display()))?;

    let entries = toml_get_webhook_tokens(&toml_doc);
    let kratos_token = extract_hook_token(&kratos_root);

    let Some(kratos_token) = kratos_token else {
        if entries.len() <= 1 {
            writeln!(
                ctx.out,
                "{} has no audit web_hook nodes and the accept list already has {} entr{}; \
                 nothing to prune.",
                ctx.kratos.path.display(),
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" }
            )?;
            return Ok(0);
        }
        anyhow::bail!(
            "{} has no audit web_hook nodes, so there's no way to verify which token Kratos \
             presents; refusing to prune config.toml's {}-entry accept list. Add a web_hook (or \
             edit [audit].webhook_token by hand) first.",
            ctx.kratos.path.display(),
            entries.len()
        );
    };

    if entries == [kratos_token.clone()] {
        writeln!(
            ctx.out,
            "config.toml's accept list already contains only the token kratos.yml presents; \
             nothing to prune."
        )?;
        return Ok(0);
    }

    if !entries.iter().any(|t| t == &kratos_token) {
        anyhow::bail!(
            "kratos.yml's current hook token isn't in config.toml's accept list; pruning would \
             leave Kratos unable to authenticate to the audit receiver at all. Rotate first, \
             restart Kratos, then prune."
        );
    }

    toml_set_webhook_tokens(&mut toml_doc, std::slice::from_ref(&kratos_token));
    let outcome = write_toml(ctx, &toml_target, &toml_old_text, &toml_doc)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { .. } => {
            print_runbook(
                &mut *ctx.out,
                &[],
                &[
                    "config.toml's accept list is now a single entry.",
                    "`forseti-config check` should no longer report rotation-pending.",
                ],
            );
            Ok(0)
        }
    }
}

// ---------------------------------------------------------------------------
// config rotate/prune kratos-secrets, rotate hydra-system, pairwise-salt.
// ---------------------------------------------------------------------------

/// Prepends `new_secret` to the list at `path`, turning a bare scalar into a
/// 1-element list first. Kratos/Hydra's rotation convention: the first entry
/// signs/encrypts new values, every entry remains valid to verify/decrypt.
pub(crate) fn rotate_secret_list(
    root: &mut Value,
    path: &[&str],
    new_secret: String,
) -> Result<(), String> {
    let mut entries: Vec<String> = secret_entries(root, path)
        .into_iter()
        .map(str::to_string)
        .collect();
    entries.insert(0, new_secret);
    *dig_mut_or_insert(root, path) = Value::Array(entries.into_iter().map(Value::String).collect());
    Ok(())
}

/// Keeps only `entries[0]`. Errors when the list has a single entry (or is a
/// bare scalar): there's nothing to prune.
pub(crate) fn prune_secret_list(root: &mut Value, path: &[&str]) -> Result<(), String> {
    let entries: Vec<String> = secret_entries(root, path)
        .into_iter()
        .map(str::to_string)
        .collect();
    if entries.len() <= 1 {
        return Err(format!(
            "{} has only {} entr{}; nothing to prune",
            path.join("."),
            entries.len(),
            if entries.len() == 1 { "y" } else { "ies" }
        ));
    }
    let Some(slot) = dig_mut(root, path) else {
        return Err(format!("{}: not found", path.join(".")));
    };
    *slot = Value::Array(vec![Value::String(entries[0].clone())]);
    Ok(())
}

/// `config rotate kratos-secrets [--cookie] [--cipher]`. Neither flag rotates
/// both.
pub(crate) fn rotate_kratos_secrets(
    ctx: &mut ModifyCtx,
    cookie: bool,
    cipher: bool,
) -> anyhow::Result<i32> {
    let (do_cookie, do_cipher) = if !cookie && !cipher {
        (true, true)
    } else {
        (cookie, cipher)
    };

    let old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    let mut changed = Vec::new();
    if do_cookie {
        // Kratos signs cookies with `secrets.default` while `secrets.cookie` is empty.
        if secret_entries(&root, &["secrets", "cookie"]).is_empty()
            && let Some(default) = dig(&root, &["secrets", "default"]).cloned()
        {
            *dig_mut_or_insert(&mut root, &["secrets", "cookie"]) = default;
        }
        // Kratos's continuity cookie takes the list as (hash key, AES key) pairs.
        let old = secret_entries(&root, &["secrets", "cookie"]);
        let old_is_aes_key = old.first().is_none_or(|s| matches!(s.len(), 16 | 24 | 32));
        for _ in 0..if old_is_aes_key { 1 } else { 2 } {
            rotate_secret_list(&mut root, &["secrets", "cookie"], random_secret(32))
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        changed.push("secrets.cookie");
    }
    if do_cipher {
        rotate_secret_list(&mut root, &["secrets", "cipher"], random_secret(32))
            .map_err(|e| anyhow::anyhow!(e))?;
        changed.push("secrets.cipher");
    }

    if !ctx.yes && !ctx.dry_run {
        let question = format!(
            "Rotate {} in {}? The old value(s) stay valid for verify/decrypt until pruned.",
            changed.join(", "),
            ctx.kratos.path.display()
        );
        if !prompt_yes_no(ctx, &question)? {
            writeln!(ctx.out, "aborted; no changes made.")?;
            return Ok(1);
        }
        // Already confirmed above; don't ask a second time in write_yaml's comment-drop prompt.
        ctx.yes = true;
    }

    let target = Target {
        path: ctx.kratos.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
                Ok(1)
            } else {
                let l1 = "Kratos reloads its config file automatically; verify with: forseti-config check";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Kratos"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

/// `config prune kratos-secrets [--cookie] [--cipher]`. Neither flag sweeps
/// both lists, pruning only the ones that actually have >1 entry (silently
/// skipping the rest); an explicit `--cookie`/`--cipher` errors if that
/// specific list has nothing to prune.
pub(crate) fn prune_kratos_secrets(
    ctx: &mut ModifyCtx,
    cookie: bool,
    cipher: bool,
) -> anyhow::Result<i32> {
    let (want_cookie, want_cipher, explicit) = if !cookie && !cipher {
        (true, true, false)
    } else {
        (cookie, cipher, true)
    };

    let old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    let mut pruned: Vec<&str> = Vec::new();
    for (want, path, label) in [
        (want_cookie, &["secrets", "cookie"][..], "secrets.cookie"),
        (want_cipher, &["secrets", "cipher"][..], "secrets.cipher"),
    ] {
        if !want {
            continue;
        }
        match prune_secret_list(&mut root, path) {
            Ok(()) => pruned.push(label),
            Err(e) if explicit => return Err(anyhow::anyhow!(e)),
            Err(_) => {} // sweep mode: this particular list has nothing to prune
        }
    }

    if pruned.is_empty() {
        writeln!(
            ctx.out,
            "nothing to prune: the selected secrets list(s) already have a single entry."
        )?;
        return Ok(0);
    }

    if pruned.contains(&"secrets.cookie") {
        writeln!(
            ctx.out,
            "note: prune secrets.cookie only after the max session lifetime has elapsed since \
             rotation; a leaked old cookie secret can still forge sessions while it's listed."
        )?;
    }

    if !ctx.yes && !ctx.dry_run {
        let question = format!(
            "Prune {} in {}? Removed entries stop verifying/decrypting immediately.",
            pruned.join(", "),
            ctx.kratos.path.display()
        );
        if !prompt_yes_no(ctx, &question)? {
            writeln!(ctx.out, "aborted; no changes made.")?;
            return Ok(1);
        }
        ctx.yes = true;
    }

    let target = Target {
        path: ctx.kratos.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
                Ok(1)
            } else {
                let l1 = "Kratos reloads its config file automatically; verify with: forseti-config check";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Kratos"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

/// `config rotate hydra-system`. Hydra does NOT hot-reload, and the runbook
/// says so explicitly, unlike Kratos's rotations.
pub(crate) fn rotate_hydra_system(ctx: &mut ModifyCtx) -> anyhow::Result<i32> {
    let old_text = std::fs::read_to_string(&ctx.hydra.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.hydra.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.hydra.path.display()))?;

    rotate_secret_list(&mut root, &["secrets", "system"], random_secret(32))
        .map_err(|e| anyhow::anyhow!(e))?;

    // Hydra hashes the system secret into the cookie key, so `secrets.cookie` can't carry it over.
    if secret_entries(&root, &["secrets", "cookie"]).is_empty() {
        writeln!(
            ctx.out,
            "warning: secrets.cookie is unset, so Hydra derives its cookie key from the first \
             secrets.system entry: remembered logins end when Hydra restarts, and users sign in \
             again."
        )?;
    }

    if !ctx.yes && !ctx.dry_run {
        let question = format!(
            "Rotate secrets.system in {}? The old value stays in the list, because Hydra needs it \
             to read what it stored; Hydra must be restarted for the new value to take effect.",
            ctx.hydra.path.display()
        );
        if !prompt_yes_no(ctx, &question)? {
            writeln!(ctx.out, "aborted; no changes made.")?;
            return Ok(1);
        }
        ctx.yes = true;
    }

    let target = Target {
        path: ctx.hydra.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Hydra.")?;
                Ok(1)
            } else {
                let l1 = "Hydra does NOT hot-reload its config; the new secret takes effect only \
                          once Hydra is restarted.";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Hydra"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

pub(crate) const SALT_CONFIRM_PHRASE: &str = "change every pairwise subject";

/// Hydra's admin base URL, if hydra.yml carries one. The reference templates
/// (`forseti-config init`, the playground `infra/hydra/hydra.yml`) don't write one:
/// Hydra's admin port is normally supplied out-of-band (CLI flag/env), so
/// this is a best-effort probe that's expected to miss most of the time; the
/// pairwise-client count degrades silently when it does.
fn hydra_admin_url(root: &Value) -> Option<String> {
    dig_str(root, &["serve", "admin", "base_url"])
        .or_else(|| dig_str(root, &["urls", "admin"]))
        .map(str::to_string)
}

/// Best-effort count of clients with `subject_type == "pairwise"`. Any error
/// (unresolvable admin URL, network failure, unexpected body) yields `None`;
/// it never blocks the rotation.
async fn count_pairwise_clients(admin_url: Option<&str>) -> Option<usize> {
    let base = admin_url?.trim_end_matches('/');
    let resp = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?
        .get(format!("{base}/admin/clients?limit=500"))
        .send()
        .await
        .ok()?;
    let body: serde_json::Value = resp.json().await.ok()?;
    let clients = body.as_array()?;
    Some(
        clients
            .iter()
            .filter(|c| {
                c.get("subject_type").and_then(serde_json::Value::as_str) == Some("pairwise")
            })
            .count(),
    )
}

/// `config rotate pairwise-salt`. A scalar overwrite, not a rotation list:
/// there is no prune step, and the old salt is gone the moment this is
/// confirmed. Every pairwise `sub` Hydra has ever issued changes permanently.
/// `--yes` never satisfies the gate: interactive mode requires typing
/// [`SALT_CONFIRM_PHRASE`] verbatim, non-interactive requires
/// `confirmed_flag` (`--i-understand-subs-change`).
pub(crate) async fn rotate_pairwise_salt(
    ctx: &mut ModifyCtx,
    confirmed_flag: bool,
    interactive: bool,
) -> anyhow::Result<i32> {
    let old_text = std::fs::read_to_string(&ctx.hydra.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.hydra.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.hydra.path.display()))?;

    writeln!(
        ctx.out,
        "warning: the pairwise salt derives every pairwise subject identifier Hydra has ever \
         issued, per client. Rotating it changes ALL of them, permanently; there is no prune \
         step, the old salt is gone as soon as this is confirmed. Any downstream app matching \
         users by their old pairwise `sub` will see what looks like a brand-new account."
    )?;

    if !ctx.dry_run {
        match count_pairwise_clients(hydra_admin_url(&root).as_deref()).await {
            Some(n) => writeln!(
                ctx.out,
                "{n} pairwise client{} configured in Hydra will be affected.",
                if n == 1 { "" } else { "s" }
            )?,
            None => writeln!(
                ctx.out,
                "could not query Hydra for pairwise clients (best-effort probe)."
            )?,
        }

        if interactive {
            write!(ctx.out, "Type `{SALT_CONFIRM_PHRASE}` to confirm: ")?;
            ctx.out.flush()?;
            let mut line = String::new();
            ctx.input.read_line(&mut line)?;
            if line.trim() != SALT_CONFIRM_PHRASE {
                writeln!(ctx.out, "aborted; no changes made.")?;
                return Ok(1);
            }
        } else if !confirmed_flag {
            anyhow::bail!(
                "rotating the pairwise salt is irreversible and changes every pairwise subject; \
                 pass --i-understand-subs-change to proceed non-interactively (--yes does not \
                 satisfy this gate)."
            );
        }
        // Confirmed above; don't ask again in write_yaml's comment-drop prompt.
        ctx.yes = true;
    }

    *dig_mut_or_insert(
        &mut root,
        &["oidc", "subject_identifiers", "pairwise", "salt"],
    ) = Value::String(random_secret(32));

    let target = Target {
        path: ctx.hydra.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Hydra.")?;
                Ok(1)
            } else {
                let l1 = "Hydra does NOT hot-reload its config; the new pairwise salt takes \
                          effect only once Hydra is restarted.";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Hydra"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// config smtp set.
// ---------------------------------------------------------------------------

/// `config smtp set`. `uri`/`from_address`/`from_name` are each optional, but
/// at least one must be given. `uri` embeds `user:pass`, so it is echoed back
/// only through [`redact_uri`].
pub(crate) fn smtp_set(
    ctx: &mut ModifyCtx,
    uri: Option<String>,
    from_address: Option<String>,
    from_name: Option<String>,
) -> anyhow::Result<i32> {
    if uri.is_none() && from_address.is_none() && from_name.is_none() {
        anyhow::bail!(
            "nothing to set: pass a URI source (--uri-env/--uri-file/--uri-stdin) and/or \
             --from-address/--from-name"
        );
    }

    if let Some(u) = &uri {
        reject_control_chars("SMTP URI", u).map_err(|e| anyhow::anyhow!(e))?;
        let parsed = url::Url::parse(u).map_err(|e| anyhow::anyhow!("invalid SMTP URI: {e}"))?;
        if !matches!(parsed.scheme(), "smtp" | "smtps") {
            anyhow::bail!("invalid SMTP URI: scheme must be smtp:// or smtps://");
        }
    }
    if let Some(addr) = &from_address {
        reject_control_chars("--from-address", addr).map_err(|e| anyhow::anyhow!(e))?;
    }
    if let Some(name) = &from_name {
        reject_control_chars("--from-name", name).map_err(|e| anyhow::anyhow!(e))?;
    }

    let old_text = std::fs::read_to_string(&ctx.kratos.path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", ctx.kratos.path.display()))?;
    let mut root: Value = crate::yamlutil::parse_yaml(&old_text)
        .map_err(|e| anyhow::anyhow!("{}: invalid YAML: {e}", ctx.kratos.path.display()))?;

    writeln!(
        ctx.out,
        "note: this changes only the mail Kratos sends; Forseti's own is set in config.toml's \
         [email]."
    )?;
    if let Some(u) = &uri {
        writeln!(
            ctx.out,
            "setting courier.smtp.connection_uri to {}",
            redact_uri(u)
        )?;
        *dig_mut_or_insert(&mut root, &["courier", "smtp", "connection_uri"]) =
            Value::String(u.clone());
    }
    if let Some(addr) = &from_address {
        *dig_mut_or_insert(&mut root, &["courier", "smtp", "from_address"]) =
            Value::String(addr.clone());
    }
    if let Some(name) = &from_name {
        *dig_mut_or_insert(&mut root, &["courier", "smtp", "from_name"]) =
            Value::String(name.clone());
    }

    let target = Target {
        path: ctx.kratos.path.clone(),
    };
    let outcome = write_yaml(ctx, &target, &old_text, &root)?;
    match outcome {
        WriteOutcome::DryRun => Ok(0),
        WriteOutcome::Written { check_failed } => {
            if check_failed {
                writeln!(ctx.out, "fix the FAIL above before restarting Kratos.")?;
                Ok(1)
            } else {
                let l1 = "Kratos reloads its config file automatically; verify with: forseti-config check";
                let l2 = format!("changed: {}", target.path.display());
                print_runbook(&mut *ctx.out, &["Kratos"], &[l1, &l2]);
                Ok(0)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// config restore.
// ---------------------------------------------------------------------------

/// The `<file>.bak.<unix-secs>` suffix, parsed back out of a backup path.
fn backup_timestamp(path: &Path) -> Option<u64> {
    path.file_name()?
        .to_str()?
        .rsplit_once(".bak.")?
        .1
        .parse()
        .ok()
}

/// Restore a single target from `backup_path`, verbatim: the backup's raw
/// bytes are copied byte-for-byte, never re-serialized through
/// `serde-saphyr`/`toml_edit`, so any comments or formatting the backup
/// carries survive intact. This is the deliberate opposite of `write_yaml`'s
/// comment-drop behavior — restoring comments is the point, not a loss to
/// confirm — so this bypasses `write_yaml`/`write_toml` entirely rather than
/// routing through them.
fn restore_file(
    ctx: &mut ModifyCtx,
    target: &Target,
    backup_path: &Path,
) -> anyhow::Result<WriteOutcome> {
    let label = target.path.display().to_string();
    let old_bytes = std::fs::read(&target.path).unwrap_or_default();
    let new_bytes = std::fs::read(backup_path)
        .map_err(|e| anyhow::anyhow!("{}: {e}", backup_path.display()))?;
    let old_text = String::from_utf8_lossy(&old_bytes).into_owned();
    let new_text = String::from_utf8_lossy(&new_bytes).into_owned();

    let is_toml = ctx.forseti.as_ref().is_some_and(|t| t.path == target.path);
    let format = if is_toml { Format::Toml } else { Format::Yaml };

    write!(
        ctx.out,
        "{}",
        redacted_diff(&label, &old_text, &new_text, format)
    )?;

    if ctx.dry_run {
        writeln!(ctx.out, "(dry-run: no changes written to {label})")?;
        return Ok(WriteOutcome::DryRun);
    }

    let _lock = lock_config_dir(target)?;
    if let Some(bak) = backup(target)? {
        writeln!(ctx.out, "backed up current {label} to {}", bak.display())?;
    }
    atomic_write(target, &new_bytes)?;
    writeln!(ctx.out, "restored {label} from {}", backup_path.display())?;

    Ok(WriteOutcome::Written {
        check_failed: false,
    })
}

struct RestoreCandidate {
    label: &'static str,
    target: Target,
    backups: Vec<PathBuf>,
}

/// `config restore [--from <unix-secs>]`. Targets are kratos.yml, hydra.yml,
/// and config.toml (when resolvable, same as `check`/`status`); any target
/// with no backups at all is skipped with a note, not an error. `--from`
/// picks that generation for every remaining target — a target that has
/// backups but not that specific one is a hard error (listing what's
/// available) so a restore never silently mixes generations across files.
/// Without `--from`, an interactive terminal is offered each target's newest
/// backup one at a time; non-interactively (or under `--yes`) it's an error
/// telling the operator to pass `--from`. `--dry-run` always previews the
/// newest backup per target without prompting, since nothing is written.
pub(crate) fn restore(ctx: &mut ModifyCtx, from: Option<&str>) -> anyhow::Result<i32> {
    let from_ts: Option<u64> =
        match from {
            Some(s) => Some(s.parse::<u64>().map_err(|_| {
                anyhow::anyhow!("--from must be a unix-seconds timestamp, got `{s}`")
            })?),
            None => None,
        };

    let mut candidates = vec![
        (
            "Kratos",
            Target {
                path: ctx.kratos.path.clone(),
            },
        ),
        (
            "Hydra",
            Target {
                path: ctx.hydra.path.clone(),
            },
        ),
    ];
    if let Some(t) = &ctx.forseti {
        candidates.push((
            "Forseti config.toml",
            Target {
                path: t.path.clone(),
            },
        ));
    }

    let mut participants = Vec::new();
    for (label, target) in candidates {
        let backups = list_backups(&target)?;
        if backups.is_empty() {
            writeln!(
                ctx.out,
                "note: no backups for {label} ({}); skipping.",
                target.path.display()
            )?;
            continue;
        }
        participants.push(RestoreCandidate {
            label,
            target,
            backups,
        });
    }

    if participants.is_empty() {
        writeln!(
            ctx.out,
            "no backups found for any target; nothing to restore."
        )?;
        return Ok(0);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for p in &participants {
        writeln!(ctx.out, "== {} ({}) ==", p.label, p.target.path.display())?;
        for (i, bak) in p.backups.iter().enumerate() {
            let ts = backup_timestamp(bak).unwrap_or(0);
            let age = now.saturating_sub(ts);
            let size = std::fs::metadata(bak).map(|m| m.len()).unwrap_or(0);
            writeln!(
                ctx.out,
                "  [{i}] {} ({age}s ago, {size} bytes)",
                bak.display()
            )?;
        }
    }

    let interactive = std::io::stdin().is_terminal() && !ctx.yes;
    if from_ts.is_none() && !ctx.dry_run && !interactive {
        anyhow::bail!("pass --from <timestamp>");
    }

    let mut selections: Vec<(&RestoreCandidate, PathBuf)> = Vec::new();
    for p in &participants {
        if let Some(ts) = from_ts {
            match p
                .backups
                .iter()
                .find(|b| backup_timestamp(b.as_path()) == Some(ts))
            {
                Some(bak) => selections.push((p, bak.clone())),
                None => {
                    let available: Vec<String> = p
                        .backups
                        .iter()
                        .filter_map(|b| backup_timestamp(b.as_path()))
                        .map(|t| t.to_string())
                        .collect();
                    anyhow::bail!(
                        "{} has no backup at --from {ts}; available: {}",
                        p.target.path.display(),
                        available.join(", ")
                    );
                }
            }
            continue;
        }
        if ctx.dry_run {
            selections.push((p, p.backups[0].clone()));
            continue;
        }
        let bak = p.backups[0].clone();
        let ts = backup_timestamp(&bak).unwrap_or(0);
        let question = format!(
            "Restore {} ({}) to the backup from {ts}?",
            p.label,
            p.target.path.display()
        );
        if prompt_yes_no(ctx, &question)? {
            selections.push((p, bak));
        } else {
            writeln!(ctx.out, "skipped {} (no changes)", p.label)?;
        }
    }

    if selections.is_empty() {
        writeln!(ctx.out, "nothing selected; no changes made.")?;
        return Ok(0);
    }

    let mut any_dry_run = false;
    let mut any_check_failed = false;
    let mut changed = Vec::new();
    for (p, backup_path) in &selections {
        let outcome = restore_file(ctx, &p.target, backup_path)?;
        match outcome {
            WriteOutcome::DryRun => any_dry_run = true,
            WriteOutcome::Written { .. } => {
                changed.push(format!("changed: {}", p.target.path.display()));
                let is_yaml = p.target.path == ctx.kratos.path || p.target.path == ctx.hydra.path;
                if is_yaml && post_write_check(ctx, &p.target) {
                    any_check_failed = true;
                }
            }
        }
    }

    if any_dry_run {
        return Ok(0);
    }

    changed.push("run `forseti-config check` to verify the restored state.".to_string());
    let extra: Vec<&str> = changed.iter().map(String::as_str).collect();
    print_runbook(&mut *ctx.out, &[], &extra);

    if any_check_failed {
        writeln!(
            ctx.out,
            "fix the FAIL above before restarting affected services."
        )?;
        Ok(1)
    } else {
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// CLI entry.
// ---------------------------------------------------------------------------

fn secret_source(args: &SecretSourceArgs) -> SecretSource {
    if let Some(name) = &args.client_secret_env {
        SecretSource::Env(name.clone())
    } else if let Some(path) = &args.client_secret_file {
        SecretSource::File(path.clone())
    } else if args.client_secret_stdin {
        SecretSource::Stdin
    } else {
        SecretSource::Prompt("client_secret")
    }
}

/// No `Prompt` arm: a masked single-line read can't take a PEM, so an absent
/// source is an error the caller reports rather than something to fall back on.
fn apple_key_source(args: &AppleKeySourceArgs) -> Option<SecretSource> {
    if let Some(name) = &args.apple_private_key_env {
        Some(SecretSource::Env(name.clone()))
    } else if let Some(path) = &args.apple_private_key_file {
        Some(SecretSource::File(path.clone()))
    } else if args.apple_private_key_stdin {
        Some(SecretSource::Stdin)
    } else {
        None
    }
}

fn build_ctx(paths: &PathArgs) -> anyhow::Result<ModifyCtx> {
    let (kratos_path, _) = resolve_config_path(
        paths.kratos.as_deref(),
        DEFAULT_KRATOS,
        "Kratos",
        "--kratos",
        ENV_KRATOS,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let (hydra_path, _) = resolve_config_path(
        paths.hydra.as_deref(),
        DEFAULT_HYDRA,
        "Hydra",
        "--hydra",
        ENV_HYDRA,
    )
    .map_err(|e| anyhow::anyhow!(e))?;

    Ok(ModifyCtx {
        kratos: resolve_target(&kratos_path, paths.follow_symlink)?,
        hydra: resolve_target(&hydra_path, paths.follow_symlink)?,
        forseti: resolve_forseti_toml_path(paths.forseti_config.as_deref())
            .and_then(|p| resolve_target(&p, paths.follow_symlink).ok()),
        dry_run: paths.dry_run,
        yes: paths.yes,
        out: Box::new(std::io::stdout()),
        input: Box::new(StdinLines),
    })
}

pub(crate) async fn run_oidc(cmd: OidcCmd, paths: &PathArgs) -> i32 {
    match cmd {
        OidcCmd::Enable {
            provider,
            client_id,
            secret,
            microsoft_tenant,
            apple_team_id,
            apple_key_id,
            apple_key,
            keep_mapper,
        } => {
            if !SUPPORTED_PROVIDERS.contains(&provider.as_str()) {
                eprintln!(
                    "error: unknown provider `{provider}`; expected google, github, microsoft, \
                     or apple"
                );
                return 2;
            }
            let Some(client_id) = client_id else {
                eprintln!("error: missing --client-id");
                return 2;
            };
            let is_apple = provider == "apple";
            // Reject flag misuse before reading anything: a secret source that
            // prompts or shells out shouldn't run for a command that's about
            // to be refused, and the operator wants the flag error, not
            // whatever the wrong source happened to fail on.
            let apple_key_src = apple_key_source(&apple_key);
            if !is_apple
                && (apple_team_id.is_some() || apple_key_id.is_some() || apple_key_src.is_some())
            {
                eprintln!("error: --apple-* flags only apply to the apple provider");
                return 2;
            }
            if is_apple && apple_key_src.is_none() {
                eprintln!(
                    "error: apple requires one of --apple-private-key-file, \
                     --apple-private-key-env, or --apple-private-key-stdin"
                );
                return 2;
            }

            // Apple's flags and the client-secret flags are mutually exclusive
            // per provider, so only ever read the source that provider uses —
            // otherwise a non-apple run would block on Apple's prompt-less
            // source, and an apple run on the client_secret TTY prompt.
            let client_secret = if is_apple {
                String::new()
            } else {
                match read_secret(secret_source(&secret)) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
            };
            let apple = match apple_key_src {
                Some(src) => {
                    let private_key = match read_secret(src) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("error: {e}");
                            return 1;
                        }
                    };
                    Some(AppleCreds {
                        team_id: apple_team_id.unwrap_or_default(),
                        key_id: apple_key_id.unwrap_or_default(),
                        private_key,
                    })
                }
                None => None,
            };
            let mut ctx = match build_ctx(paths) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            let input = OidcEnableInput {
                provider,
                client_id,
                client_secret,
                microsoft_tenant,
                apple,
                keep_mapper,
            };
            match oidc_enable(&mut ctx, input) {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        OidcCmd::Disable { id } => {
            let mut ctx = match build_ctx(paths) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 1;
                }
            };
            let admin_url = std::fs::read_to_string(&ctx.kratos.path)
                .ok()
                .and_then(|t| crate::yamlutil::parse_yaml(&t).ok())
                .and_then(|r| dig_str(&r, &["serve", "admin", "base_url"]).map(str::to_string));
            match oidc_disable(&mut ctx, &id, admin_url.as_deref()).await {
                Ok(code) => code,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
    }
}

pub(crate) fn run_rotate_webhook_token(paths: &PathArgs) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let interactive = std::io::stdin().is_terminal() && !ctx.yes;
    match rotate_webhook_token(&mut ctx, interactive) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(crate) fn run_prune_webhook_token(paths: &PathArgs) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match prune_webhook_token(&mut ctx) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(crate) fn run_rotate_kratos_secrets(paths: &PathArgs, cookie: bool, cipher: bool) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match rotate_kratos_secrets(&mut ctx, cookie, cipher) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(crate) fn run_prune_kratos_secrets(paths: &PathArgs, cookie: bool, cipher: bool) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match prune_kratos_secrets(&mut ctx, cookie, cipher) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(crate) fn run_rotate_hydra_system(paths: &PathArgs) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match rotate_hydra_system(&mut ctx) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// `interactive` is derived from stdin's own TTY state, not `ctx.yes`: the
/// pairwise-salt gate is deliberately immune to `--yes` (see
/// `rotate_pairwise_salt`).
pub(crate) async fn run_rotate_pairwise_salt(paths: &PathArgs, confirmed: bool) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let interactive = std::io::stdin().is_terminal();
    match rotate_pairwise_salt(&mut ctx, confirmed, interactive).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Maps `SmtpCmd::Set`'s at-most-one URI source flags to a `SecretSource`.
/// `None` when none were given — unlike `secret_source` (oidc's mandatory
/// client secret), there's no interactive-prompt fallback here: with no URI
/// flag, `smtp set` simply leaves the URI untouched (see `smtp_set`).
fn smtp_uri_source(
    uri_env: Option<String>,
    uri_file: Option<std::path::PathBuf>,
    uri_stdin: bool,
) -> Option<SecretSource> {
    if let Some(name) = uri_env {
        Some(SecretSource::Env(name))
    } else if let Some(path) = uri_file {
        Some(SecretSource::File(path))
    } else if uri_stdin {
        Some(SecretSource::Stdin)
    } else {
        None
    }
}

pub(crate) fn run_smtp(cmd: SmtpCmd, paths: &PathArgs) -> i32 {
    let SmtpCmd::Set {
        uri_env,
        uri_file,
        uri_stdin,
        from_address,
        from_name,
    } = cmd;

    let uri = match smtp_uri_source(uri_env, uri_file, uri_stdin) {
        Some(src) => match read_secret(src) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        },
        None => None,
    };

    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match smtp_set(&mut ctx, uri, from_address, from_name) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

pub(crate) fn run_restore(paths: &PathArgs, from: Option<String>) -> i32 {
    let mut ctx = match build_ctx(paths) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match restore(&mut ctx, from.as_deref()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check_secret_lists;
    use crate::init::fixtures::{generate, rendered, strict_check};
    use crate::yamlutil::{dig, dig_bool};
    use std::path::PathBuf;

    fn render_default_kratos() -> Value {
        crate::yamlutil::parse_yaml(&rendered(&[]).0).expect("kratos yaml parses")
    }

    fn playground_kratos() -> Value {
        let text = std::fs::read_to_string(crate::repo_file("infra/kratos/kratos.yml"))
            .expect("playground kratos");
        crate::yamlutil::parse_yaml(&text).expect("kratos yaml parses")
    }

    fn enable_input(provider: &str, tenant: Option<&str>) -> OidcEnableInput {
        OidcEnableInput {
            provider: provider.into(),
            client_id: "cid".into(),
            client_secret: "sec".into(),
            microsoft_tenant: tenant.map(str::to_string),
            apple: None,
            keep_mapper: false,
        }
    }

    const TEST_P8: &str = "-----BEGIN PRIVATE KEY-----\n\
                           MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgVeryABCDEFghijkl\n\
                           mnopQRSTUVwxyz0123456789abcdefghij=\n\
                           -----END PRIVATE KEY-----\n";

    fn apple_input(key: &str) -> OidcEnableInput {
        OidcEnableInput {
            provider: "apple".into(),
            client_id: "com.example.accounts.service".into(),
            client_secret: String::new(),
            microsoft_tenant: None,
            apple: Some(AppleCreds {
                team_id: "ABCDE12345".into(),
                key_id: "XYZ9876543".into(),
                private_key: key.into(),
            }),
            keep_mapper: false,
        }
    }

    fn first_provider(root: &Value) -> &Value {
        dig(
            root,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(Value::as_array)
        .and_then(|s| s.first())
        .expect("a provider entry")
    }

    fn unique_tmp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("forseti-modify-{}-{label}", std::process::id()))
    }

    #[test]
    fn enable_github_shapes_the_yaml() {
        // The fixture has no web_hook, so this exercises the no-audit-hook
        // fallback: registration keeps `session`, login gets no `after.oidc`
        // node at all (Kratos's login flow doesn't accept the `session` hook).
        let mut root = crate::yamlutil::parse_yaml(&kratos_good_fixture()).unwrap();
        let used_fallback = apply_oidc_enable(
            &mut root,
            &enable_input("github", None),
            "file:///etc/config/kratos/oidc.github.jsonnet",
        )
        .unwrap();
        assert!(used_fallback, "the fixture has no web_hook template");

        assert_eq!(
            dig_bool(&root, &["selfservice", "methods", "oidc", "enabled"]),
            Some(true)
        );
        let reg_hooks = dig(
            &root,
            &[
                "selfservice",
                "flows",
                "registration",
                "after",
                "oidc",
                "hooks",
            ],
        )
        .and_then(Value::as_array)
        .unwrap();
        assert_eq!(reg_hooks.len(), 1);
        assert_eq!(dig_str(&reg_hooks[0], &["hook"]), Some("session"));
        assert!(
            dig(&root, &["selfservice", "flows", "login", "after", "oidc"]).is_none(),
            "login flow must not get an after.oidc node without a web_hook template"
        );

        // github scope is user:email only.
        let scope = dig(
            &root,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(Value::as_array)
        .and_then(|s| s.first())
        .and_then(|p| dig(p, &["scope"]))
        .and_then(Value::as_array)
        .unwrap();
        assert_eq!(scope.len(), 1);
        assert_eq!(scope[0].as_str(), Some("user:email"));

        // Only the not-yet-written mapper file may FAIL.
        let findings = check_oidc_providers(&root, Path::new("."));
        assert!(
            findings
                .iter()
                .all(|f| f.severity != Severity::Fail || f.key.contains("mapper")),
            "unexpected non-mapper FAIL: {findings:?}"
        );
    }

    #[test]
    fn enable_apple_writes_key_trio_and_no_client_secret() {
        let mut root = render_default_kratos();
        apply_oidc_enable(
            &mut root,
            &apple_input(TEST_P8),
            "file:///etc/config/kratos/oidc.apple.jsonnet",
        )
        .unwrap();

        let p = first_provider(&root);
        assert_eq!(dig_str(p, &["id"]), Some("apple"));
        assert_eq!(dig_str(p, &["apple_team_id"]), Some("ABCDE12345"));
        assert_eq!(dig_str(p, &["apple_private_key_id"]), Some("XYZ9876543"));
        assert_eq!(dig_str(p, &["apple_private_key"]), Some(TEST_P8));
        assert_eq!(
            dig_str(p, &["issuer_url"]),
            Some("https://appleid.apple.com")
        );
        // Kratos signs Apple's secret per handshake; a static one would be a
        // stale credential that Kratos ignores.
        assert!(
            dig(p, &["client_secret"]).is_none(),
            "apple entry must not carry a client_secret"
        );

        let scope = dig(p, &["scope"]).and_then(Value::as_array).unwrap();
        assert_eq!(scope.len(), 1);
        assert_eq!(scope[0].as_str(), Some("email"));

        // The Apple entry must not trip the credential lint that requires a
        // client_secret for every other provider.
        let findings = check_oidc_providers(&root, Path::new("."));
        assert!(
            findings
                .iter()
                .all(|f| f.severity != Severity::Fail || f.key.contains("mapper")),
            "unexpected non-mapper FAIL: {findings:?}"
        );
    }

    #[test]
    fn enable_apple_rejects_a_key_that_is_not_a_pem() {
        let mut root = render_default_kratos();
        let err = apply_oidc_enable(
            &mut root,
            &apple_input("AuthKey_XYZ9876543.p8"),
            "file:///etc/config/kratos/oidc.apple.jsonnet",
        )
        .unwrap_err();
        assert!(err.contains("PKCS#8 PEM"), "err: {err}");
    }

    #[test]
    fn enable_apple_requires_team_and_key_ids() {
        for (team, key) in [("", "XYZ9876543"), ("ABCDE12345", "")] {
            let mut input = apple_input(TEST_P8);
            input.apple = Some(AppleCreds {
                team_id: team.into(),
                key_id: key.into(),
                private_key: TEST_P8.into(),
            });
            let mut root = render_default_kratos();
            let err = apply_oidc_enable(&mut root, &input, "file:///x.jsonnet").unwrap_err();
            assert!(
                err.contains("--apple-team-id") || err.contains("--apple-key-id"),
                "err: {err}"
            );
        }
    }

    #[test]
    fn enable_apple_refuses_a_client_secret() {
        let mut input = apple_input(TEST_P8);
        input.client_secret = "sec".into();
        let mut root = render_default_kratos();
        let err = apply_oidc_enable(&mut root, &input, "file:///x.jsonnet").unwrap_err();
        assert!(err.contains("no client secret"), "err: {err}");
    }

    #[test]
    fn apple_credentials_are_refused_for_other_providers() {
        let mut input = apple_input(TEST_P8);
        input.provider = "google".into();
        input.client_secret = "sec".into();
        let mut root = render_default_kratos();
        let err = apply_oidc_enable(&mut root, &input, "file:///x.jsonnet").unwrap_err();
        assert!(
            err.contains("only apply to the apple provider"),
            "err: {err}"
        );
    }

    // The serializer renders the PEM as one double-quoted line with escaped
    // newlines, so redacting only the whole-key string would silently leak it
    // into the diff every enable prints.
    #[test]
    fn apple_private_key_is_redacted_out_of_the_serialized_diff() {
        let mut root = render_default_kratos();
        apply_oidc_enable(
            &mut root,
            &apple_input(TEST_P8),
            "file:///etc/config/kratos/oidc.apple.jsonnet",
        )
        .unwrap();
        let new_text = crate::yamlutil::to_yaml(&root).unwrap();

        let diff = redacted_diff("kratos.yml", "", &new_text, Format::Yaml);
        assert!(diff.contains("apple_private_key"), "{diff}");

        for line in TEST_P8
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----"))
        {
            assert!(
                !diff.contains(line),
                "diff leaked a private key line: {line}\n{diff}"
            );
        }
    }

    #[test]
    fn every_pinned_mapper_defaults_email_verified() {
        // Kratos tags the claim `omitempty`, so an upstream `false` arrives as
        // a missing field and jsonnet errors on the lookup. Without the default
        // an unverified upstream hard-fails the sign-in instead of falling back
        // to Forseti's own verification flow.
        for provider in SUPPORTED_PROVIDERS {
            assert!(
                pinned_mapper(provider).contains("{ email_verified: false }"),
                "{provider} mapper must default the claim"
            );
            assert!(known_pinned_provider(provider));
        }
    }

    #[test]
    fn only_google_and_apple_carry_verification_over() {
        assert!(carries_verification("google"));
        assert!(carries_verification("apple"));
        assert!(!carries_verification("github"));
        assert!(!carries_verification("microsoft"));

        for provider in SUPPORTED_PROVIDERS {
            let body = pinned_mapper(provider);
            assert_eq!(
                body.contains("verified_addresses"),
                carries_verification(provider),
                "{provider}: verified_addresses presence must match the carry-over decision"
            );
        }
    }

    #[test]
    fn carry_over_is_gated_on_the_same_claim_as_the_trait() {
        // Load-bearing: Kratos lets the registration form override mapper
        // traits, so an ungated `verified_addresses` would match an address the
        // user typed rather than one the upstream verified.
        let body = MAPPER_CARRYOVER;
        assert!(
            body.contains("local verified = 'email' in claims && claims.email_verified;"),
            "the gate must be computed from the claim"
        );
        assert!(
            body.contains("verified_addresses: if verified then"),
            "verified_addresses must sit behind the gate"
        );
        assert!(
            body.contains("else [],"),
            "the ungated branch must emit no addresses at all"
        );
        assert!(
            !body.contains("verified_addresses: [{"),
            "verified_addresses must never be emitted unconditionally"
        );

        // Google's narrower carry-over sits behind the same gate.
        let google = MAPPER_GOOGLE;
        assert!(google.contains("local verified = 'email' in claims && claims.email_verified;"));
        assert!(google.contains("local authoritative = verified && ("));
        assert!(google.contains("verified_addresses: if authoritative then"));
        assert!(google.contains("else [],"));
        assert!(!google.contains("verified_addresses: [{"));
    }

    #[test]
    fn google_carries_over_only_gmail_and_workspace_addresses() {
        let google = MAPPER_GOOGLE;
        assert!(google.contains("std.endsWith(std.asciiLower(claims.email), '@gmail.com')"));
        assert!(google.contains("'hd' in claims"));
        assert_ne!(google, MAPPER_CARRYOVER);
    }

    #[test]
    fn superseded_mappers_are_recognised_but_current_ones_are_not() {
        let old_google = "local claims = std.extVar('claims');\n{\n  identity: {\n    traits: {\n      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,\n    },\n  },\n}\n";
        assert!(is_superseded_mapper("google", old_google));
        let email_only = "local claims = { email_verified: false } + std.extVar('claims');\n{\n  identity: {\n    traits: {\n      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,\n    },\n  },\n}\n";
        assert!(is_superseded_mapper("github", email_only));
        assert!(!is_superseded_mapper("github", MAPPER_GATE_ONLY));
        assert!(!is_superseded_mapper("google", MAPPER_GOOGLE));
        // Google's previous body is Apple's current one: superseded for Google only.
        assert!(is_superseded_mapper("google", MAPPER_CARRYOVER));
        assert!(!is_superseded_mapper("apple", MAPPER_CARRYOVER));
        assert!(!is_superseded_mapper("github", MAPPER_CARRYOVER));
        assert!(!is_superseded_mapper(
            "google",
            "local claims = std.extVar('claims'); {}"
        ));
    }

    fn after_hooks<'a>(root: &'a Value, flow: &str) -> &'a [Value] {
        dig(
            root,
            &["selfservice", "flows", flow, "after", "oidc", "hooks"],
        )
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
    }

    fn with_crm_hook_first(kratos: &str) -> Value {
        let mut root = crate::yamlutil::parse_yaml(kratos).unwrap();
        let crm = crate::yamlutil::parse_yaml(
            r#"
hook: web_hook
config:
  url: https://crm.example.com/hook
  method: POST
  auth:
    type: api_key
    config:
      name: Authorization
      value: Bearer crm-token
      in: header
"#,
        )
        .unwrap();
        dig_mut(
            &mut root,
            &[
                "selfservice",
                "flows",
                "settings",
                "after",
                "password",
                "hooks",
            ],
        )
        .and_then(Value::as_array_mut)
        .unwrap()
        .insert(0, crm);
        root
    }

    #[test]
    fn enable_clones_web_hook_on_playground_config() {
        let mut root = playground_kratos();
        let used_fallback = apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        assert!(!used_fallback, "playground kratos.yml ships a web_hook");

        let reg = after_hooks(&root, "registration");
        assert_eq!(reg.len(), 2);
        assert_eq!(dig_str(&reg[0], &["hook"]), Some("session"));
        assert_eq!(
            dig_str(&reg[1], &["config", "url"]),
            Some("http://host.docker.internal:8081/internal/audit/kratos?action=identity.created")
        );
        let login = after_hooks(&root, "login");
        assert_eq!(login.len(), 1);
        assert_eq!(
            dig_str(&login[0], &["config", "url"]),
            Some("http://host.docker.internal:8081/internal/audit/kratos?action=auth.login")
        );
    }

    #[test]
    fn enable_clones_the_audit_hook_not_a_crm_hook_before_it() {
        let mut root = with_crm_hook_first(&kratos_with_token("audit-token"));
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        let login = after_hooks(&root, "login");
        assert_eq!(
            dig_str(&login[0], &["config", "url"]),
            Some("http://host.docker.internal:8081/internal/audit/kratos?action=auth.login")
        );
        assert_eq!(
            dig_str(&login[0], &["config", "auth", "config", "value"]),
            Some("Bearer audit-token")
        );
    }

    #[test]
    fn enable_adds_no_hooks_over_flow_wide_ones() {
        let mut root = playground_kratos();
        for flow in ["login", "registration"] {
            *dig_mut_or_insert(&mut root, &["selfservice", "flows", flow, "after", "hooks"]) =
                crate::yamlutil::parse_yaml(
                    "[{hook: web_hook, config: {url: 'https://crm.example.com/hook'}}]",
                )
                .unwrap();
        }
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        assert!(after_hooks(&root, "login").is_empty());
        assert!(after_hooks(&root, "registration").is_empty());
    }

    #[test]
    fn re_enabling_keeps_what_the_operator_added() {
        let mut root = playground_kratos();
        let mapper = "file:///etc/config/kratos/oidc.google.jsonnet";
        apply_oidc_enable(&mut root, &enable_input("google", None), mapper).unwrap();
        let additions: Value = crate::yamlutil::parse_yaml(
            r#"
requested_claims:
  id_token:
    hd:
      essential: true
organization_id: 5b1e6c1e-6a5f-4d7b-9d0c-0d3c1f6f9a11
scope: [openid, email]
"#,
        )
        .unwrap();
        let provider = dig_mut(
            &mut root,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(|p| p.get_mut(0))
        .and_then(Value::as_object_mut)
        .unwrap();
        provider.extend(additions.as_object().unwrap().clone());
        for flow in ["login", "registration"] {
            dig_mut(
                &mut root,
                &["selfservice", "flows", flow, "after", "oidc", "hooks"],
            )
            .and_then(Value::as_array_mut)
            .unwrap()
            .push(
                crate::yamlutil::parse_yaml(
                    "{hook: web_hook, config: {url: 'https://crm.example.com/hook'}}",
                )
                .unwrap(),
            );
        }

        let mut expected = root.clone();
        let mut second = enable_input("google", None);
        second.client_id = "cid2".into();
        second.client_secret = "sec2".into();
        apply_oidc_enable(&mut root, &second, mapper).unwrap();

        let provider = dig_mut(
            &mut expected,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(|p| p.get_mut(0))
        .unwrap();
        provider["client_id"] = "cid2".into();
        provider["client_secret"] = "sec2".into();
        assert_eq!(root, expected);
    }

    #[test]
    fn enable_apple_in_place_drops_a_stale_client_secret() {
        let mut root: Value = crate::yamlutil::parse_yaml(
            "selfservice:\n  methods:\n    oidc:\n      config:\n        providers:\n          - {id: apple, provider: apple, client_id: old, client_secret: stale, label: Apple}\n",
        )
        .unwrap();
        apply_oidc_enable(
            &mut root,
            &apple_input(TEST_P8),
            "file:///etc/config/kratos/oidc.apple.jsonnet",
        )
        .unwrap();
        let provider = first_provider(&root);
        assert_eq!(dig_str(provider, &["apple_private_key"]), Some(TEST_P8));
        assert_eq!(dig_str(provider, &["label"]), Some("Apple"));
        assert!(dig(provider, &["client_secret"]).is_none());
    }

    #[test]
    fn init_then_oidc_enable_passes_check() {
        let dir = unique_tmp_dir("init-then-enable");
        let kratos = dir.join("kratos.yml");
        let hydra = dir.join("hydra.yml");
        generate(&dir, &["--kratos-config-dir", "/srv/x"]);

        let (mut ctx, buf) = captured_ctx(kratos.clone(), hydra.clone(), false, true);
        let code = oidc_enable(&mut ctx, enable_input("google", None)).unwrap();
        assert_eq!(code, 0, "{}", captured_text(&buf));
        let root = load_yaml(&kratos).unwrap();
        assert_eq!(
            dig_str(first_provider(&root), &["mapper_url"]),
            Some("file:///srv/x/oidc.google.jsonnet")
        );
        for flow in ["login", "registration"] {
            assert!(
                after_hooks(&root, flow)
                    .iter()
                    .any(|h| h.get("config").is_some_and(is_audit_hook)),
                "{flow}"
            );
        }
        assert_eq!(strict_check(&dir), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_mapper_directory_follows_the_identity_schema() {
        let dir = unique_tmp_dir("mapper-dir");
        std::fs::create_dir_all(dir.join("schemas")).unwrap();
        std::fs::write(dir.join("s.json"), "{}").unwrap();
        std::fs::write(dir.join("schemas/user.json"), "{}").unwrap();
        std::fs::write(dir.join("schemas/both.json"), "{}").unwrap();
        std::fs::write(dir.join("both.json"), "{}").unwrap();
        for (schemas, expected) in [
            ("[{id: a, url: 'file:///srv/x/s.json'}]", "file:///srv/x"),
            (
                "[{id: a, url: 'base64://e30='}, {id: b, url: 'file:///srv/y/s.json'}]",
                "file:///srv/y",
            ),
            (
                "[{id: a, url: 'file:///etc/config/kratos/schemas/user.json'}]",
                "file:///etc/config/kratos",
            ),
            (
                "[{id: a, url: 'file:///srv/x/schemas/both.json'}]",
                "file:///srv/x",
            ),
            (
                "[{id: a, url: 'https://example.com/s.json'}]",
                "file:///etc/config/kratos",
            ),
            ("[]", "file:///etc/config/kratos"),
        ] {
            let root =
                crate::yamlutil::parse_yaml(&format!("identity: {{schemas: {schemas}}}")).unwrap();
            assert_eq!(kratos_side_dir(&root, &dir), expected, "{schemas}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_webhook_token_works_on_a_generated_set() {
        let dir = unique_tmp_dir("rotate-generated");
        generate(&dir, &[]);
        let (kratos, toml) = (dir.join("kratos.yml"), dir.join("config.toml"));
        let old = toml_webhook_array(&std::fs::read_to_string(&toml).unwrap());

        let (mut ctx, buf) = rotate_ctx(kratos.clone(), toml.clone(), true);
        assert_eq!(
            rotate_webhook_token(&mut ctx, false).unwrap(),
            0,
            "{}",
            captured_text(&buf)
        );

        let accepted = toml_webhook_array(&std::fs::read_to_string(&toml).unwrap());
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[1], old[0]);
        let hooks = std::fs::read_to_string(&kratos).unwrap();
        assert_eq!(hooks.matches(accepted[0].as_str()).count(), 13);
        assert!(!hooks.contains(&old[0]));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_and_smtp_set_name_the_setting_they_leave_alone() {
        let dir = unique_tmp_dir("other-half");
        generate(&dir, &[]);
        let (mut ctx, buf) = rotate_ctx(dir.join("kratos.yml"), dir.join("config.toml"), true);
        ctx.dry_run = true;
        rotate_webhook_token(&mut ctx, false).unwrap();
        smtp_set(&mut ctx, None, Some("a@example.com".into()), None).unwrap();
        let out = captured_text(&buf);
        for note in ["FORSETI_AUDIT__WEBHOOK_TOKEN", "config.toml's [email]"] {
            let lines = out.lines().filter(|l| l.contains(note)).count();
            assert_eq!(lines, 1, "{note}: {out}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_edit_of_a_lone_kratos_yml_ignores_the_files_it_points_at() {
        let dir = unique_tmp_dir("rotate-lone");
        generate(&dir, &[]);
        for name in ["identity.schema.json", "audit_event.jsonnet"] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        let (mut ctx, buf) = rotate_ctx(dir.join("kratos.yml"), dir.join("config.toml"), true);
        assert_eq!(rotate_webhook_token(&mut ctx, false).unwrap(), 0);
        let out = captured_text(&buf);
        assert!(out.contains("no new FAILs"), "{out}");
        assert!(!out.contains("[WARN]"), "{out}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn oidc_enable_prints_the_callback_url_of_every_provider() {
        let dir = unique_tmp_dir("callback-url");
        generate(&dir, &[]);
        for input in [
            enable_input("google", None),
            enable_input("github", None),
            enable_input("microsoft", Some("11111111-2222-3333-4444-555555555555")),
            apple_input(TEST_P8),
        ] {
            let url = format!(
                "https://accounts.example.com/kratos/self-service/methods/oidc/callback/{}",
                input.provider
            );
            let (mut ctx, buf) = rotate_ctx(dir.join("kratos.yml"), dir.join("config.toml"), true);
            ctx.dry_run = true;
            assert_eq!(oidc_enable(&mut ctx, input).unwrap(), 0);
            let out = captured_text(&buf);
            assert!(out.contains(&format!("register {url} as")), "{out}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_callback_base_is_what_kratos_uses() {
        for (yaml, base) in [
            (
                "serve: {public: {base_url: 'https://k.example.com'}}",
                "https://k.example.com",
            ),
            (
                "{serve: {public: {base_url: 'https://k.example.com/'}}, selfservice: {methods: {oidc: {config: {base_redirect_uri: 'https://id.example.com/'}}}}}",
                "https://id.example.com",
            ),
            (
                "serve: {public: {base_url: CHANGEME_KRATOS_PUBLIC_URL/}}",
                "<serve.public.base_url>",
            ),
            ("{}", "<serve.public.base_url>"),
        ] {
            let root = crate::yamlutil::parse_yaml(yaml).unwrap();
            assert_eq!(
                oidc_callback_url(&root, "google"),
                format!("{base}/self-service/methods/oidc/callback/google")
            );
        }
    }

    #[test]
    fn disable_last_provider_removes_method_and_hooks() {
        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        let empty = apply_oidc_disable(&mut root, "google").unwrap();
        assert!(empty, "removing the only provider empties the method");

        assert_eq!(
            dig_bool(&root, &["selfservice", "methods", "oidc", "enabled"]),
            Some(false)
        );
        assert!(dig(&root, &["selfservice", "flows", "login", "after", "oidc"]).is_none());
        assert!(
            dig(
                &root,
                &["selfservice", "flows", "registration", "after", "oidc"]
            )
            .is_none()
        );
    }

    #[test]
    fn disable_keeps_method_when_other_provider_remains() {
        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        apply_oidc_enable(
            &mut root,
            &enable_input("github", None),
            "file:///etc/config/kratos/oidc.github.jsonnet",
        )
        .unwrap();
        let empty = apply_oidc_disable(&mut root, "google").unwrap();
        assert!(!empty);
        assert_eq!(
            dig_bool(&root, &["selfservice", "methods", "oidc", "enabled"]),
            Some(true)
        );
    }

    #[test]
    fn disable_unknown_provider_errors() {
        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        assert!(apply_oidc_disable(&mut root, "github").is_err());
    }

    #[test]
    fn microsoft_common_tenant_refused() {
        let mut root = render_default_kratos();
        let err = apply_oidc_enable(
            &mut root,
            &enable_input("microsoft", Some("common")),
            "file:///etc/config/kratos/oidc.microsoft.jsonnet",
        )
        .unwrap_err();
        assert!(err.contains("common"), "err: {err}");
    }

    #[test]
    fn microsoft_organizations_and_consumers_refused_too() {
        // Same nOAuth exposure as `common`: sign-in from tenants the operator
        // doesn't control, with a tenant-admin-mutable `email` claim.
        for tenant in ["organizations", "consumers"] {
            let mut root = render_default_kratos();
            let err = apply_oidc_enable(
                &mut root,
                &enable_input("microsoft", Some(tenant)),
                "file:///etc/config/kratos/oidc.microsoft.jsonnet",
            )
            .unwrap_err();
            assert!(err.contains(tenant), "{tenant} must be refused; err: {err}");
        }
    }

    #[test]
    fn microsoft_without_tenant_refused() {
        let mut root = render_default_kratos();
        assert!(
            apply_oidc_enable(
                &mut root,
                &enable_input("microsoft", None),
                "file:///etc/config/kratos/oidc.microsoft.jsonnet",
            )
            .is_err()
        );
    }

    #[test]
    fn microsoft_specific_tenant_is_written() {
        let mut root = render_default_kratos();
        apply_oidc_enable(
            &mut root,
            &enable_input("microsoft", Some("tenant-123")),
            "file:///etc/config/kratos/oidc.microsoft.jsonnet",
        )
        .unwrap();
        let provider = dig(
            &root,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(Value::as_array)
        .and_then(|s| s.first())
        .unwrap();
        assert_eq!(dig_str(provider, &["microsoft_tenant"]), Some("tenant-123"));
    }

    #[test]
    fn re_enabling_replaces_the_same_provider() {
        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &enable_input("google", None),
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        let mut second = enable_input("google", None);
        second.client_id = "cid2".into();
        apply_oidc_enable(
            &mut root,
            &second,
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();

        let providers = dig(
            &root,
            &["selfservice", "methods", "oidc", "config", "providers"],
        )
        .and_then(Value::as_array)
        .unwrap();
        assert_eq!(providers.len(), 1, "same id must replace, not duplicate");
        assert_eq!(dig_str(&providers[0], &["client_id"]), Some("cid2"));
    }

    #[test]
    fn mapper_mismatch_requires_keep_mapper() {
        let dir = unique_tmp_dir("mapper-mismatch");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kratos.yml"), "selfservice: {}\n").unwrap();
        std::fs::write(
            dir.join("oidc.github.jsonnet"),
            "local claims = std.extVar('claims');\n{ identity: { traits: { email: claims.email } } }\n",
        )
        .unwrap();

        let mut c1 = ModifyCtx {
            kratos: Target {
                path: dir.join("kratos.yml"),
            },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: true,
            yes: true,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        let err = oidc_enable(
            &mut c1,
            OidcEnableInput {
                provider: "github".into(),
                client_id: "cid".into(),
                client_secret: "sec".into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("differs"), "err: {err}");

        // With --keep-mapper it proceeds (dry-run, so no write).
        let mut c2 = ModifyCtx {
            kratos: Target {
                path: dir.join("kratos.yml"),
            },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: true,
            yes: true,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        assert!(
            oidc_enable(
                &mut c2,
                OidcEnableInput {
                    provider: "github".into(),
                    client_id: "cid".into(),
                    client_secret: "sec".into(),
                    microsoft_tenant: None,
                    apple: None,
                    keep_mapper: true,
                },
            )
            .is_ok()
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dry_run_writes_nothing() {
        let dir = unique_tmp_dir("dry-run");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos = dir.join("kratos.yml");
        std::fs::copy(crate::repo_file("infra/kratos/kratos.yml"), &kratos).unwrap();
        let before = std::fs::read_to_string(&kratos).unwrap();

        let mut ctx = ModifyCtx {
            kratos: Target {
                path: kratos.clone(),
            },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: true,
            yes: false,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        oidc_enable(
            &mut ctx,
            OidcEnableInput {
                provider: "github".into(),
                client_id: "x".into(),
                client_secret: "dummysecret".into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap();

        assert_eq!(std::fs::read_to_string(&kratos).unwrap(), before);
        assert!(
            !dir.join("oidc.github.jsonnet").exists(),
            "mapper must not be written on dry-run"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_pinned_mapper_lands_0600_and_matches() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = unique_tmp_dir("mapper-write");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.google.jsonnet");

        let mut ctx = ModifyCtx {
            kratos: Target {
                path: dir.join("kratos.yml"),
            },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: false,
            yes: true,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        handle_mapper(&mut ctx, &mapper, "google", false).unwrap();

        let mode = std::fs::metadata(&mapper).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), MAPPER_GOOGLE);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A `ModifyCtx` writing into `dir`, with output discarded.
    fn mapper_ctx(dir: &Path) -> ModifyCtx {
        ModifyCtx {
            kratos: Target {
                path: dir.join("kratos.yml"),
            },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: false,
            yes: true,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        }
    }

    #[test]
    fn upgrade_regenerates_a_superseded_mapper_instead_of_refusing() {
        // Every deployment on <= v0.1.16 has this body on disk. Refusing here
        // would strand the upgrade behind an account-takeover warning aimed at
        // Forseti's own previous output.
        let dir = unique_tmp_dir("mapper-upgrade");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.google.jsonnet");
        let old = "local claims = std.extVar('claims');\n{\n  identity: {\n    traits: {\n      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,\n    },\n  },\n}\n";
        std::fs::write(&mapper, old).unwrap();

        let mut ctx = mapper_ctx(&dir);
        handle_mapper(&mut ctx, &mapper, "google", false).unwrap();

        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), MAPPER_GOOGLE);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn upgrade_narrows_googles_previous_carry_over_mapper() {
        let dir = unique_tmp_dir("mapper-upgrade-google");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.google.jsonnet");
        std::fs::write(&mapper, MAPPER_CARRYOVER).unwrap();

        let mut ctx = mapper_ctx(&dir);
        handle_mapper(&mut ctx, &mapper, "google", false).unwrap();

        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), MAPPER_GOOGLE);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn upgrade_keeps_a_superseded_mapper_under_keep_mapper() {
        let dir = unique_tmp_dir("mapper-upgrade-keep");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.google.jsonnet");
        let old = "local claims = std.extVar('claims');\n{\n  identity: {\n    traits: {\n      [if 'email' in claims && claims.email_verified then 'email' else null]: claims.email,\n    },\n  },\n}\n";
        std::fs::write(&mapper, old).unwrap();

        let mut ctx = mapper_ctx(&dir);
        handle_mapper(&mut ctx, &mapper, "google", true).unwrap();

        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), old);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hand_rolled_mapper_still_refuses_without_keep_mapper() {
        let dir = unique_tmp_dir("mapper-handrolled");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.google.jsonnet");
        let ungated = "local claims = std.extVar('claims');\n{ identity: { traits: { email: claims.email } } }\n";
        std::fs::write(&mapper, ungated).unwrap();

        let mut ctx = mapper_ctx(&dir);
        let err = handle_mapper(&mut ctx, &mapper, "google", false).unwrap_err();
        assert!(err.to_string().contains("differs"), "err: {err}");
        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), ungated);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gate_only_provider_upgrade_is_a_no_op_on_the_current_body() {
        // The <= v0.1.16 apple body and today's gate-only body are identical,
        // so github/microsoft must match as pinned rather than be treated as
        // superseded and rewritten.
        let dir = unique_tmp_dir("mapper-gate-only");
        std::fs::create_dir_all(&dir).unwrap();
        let mapper = dir.join("oidc.github.jsonnet");
        std::fs::write(&mapper, MAPPER_GATE_ONLY).unwrap();

        let mut ctx = mapper_ctx(&dir);
        handle_mapper(&mut ctx, &mapper, "github", false).unwrap();

        assert_eq!(std::fs::read_to_string(&mapper).unwrap(), MAPPER_GATE_ONLY);
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // Review-round fixes: secret redaction union, audited-hook fallback,
    // validate-before-side-effects.
    // -----------------------------------------------------------------------

    #[derive(Clone)]
    struct CapturingWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for CapturingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("test capture mutex poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn captured_ctx(
        kratos: PathBuf,
        hydra: PathBuf,
        dry_run: bool,
        yes: bool,
    ) -> (ModifyCtx, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ctx = ModifyCtx {
            kratos: Target { path: kratos },
            hydra: Target { path: hydra },
            forseti: None,
            dry_run,
            yes,
            out: Box::new(CapturingWriter(buf.clone())),
            input: Box::new(std::io::empty()),
        };
        (ctx, buf)
    }

    fn captured_text(buf: &std::sync::Arc<std::sync::Mutex<Vec<u8>>>) -> String {
        String::from_utf8(buf.lock().unwrap().clone()).expect("captured output is UTF-8")
    }

    #[tokio::test]
    async fn disable_redacts_removed_provider_secret_in_diff() {
        const FIXTURE_SECRET: &str = "fixture-old-secret-abcXYZ";
        let dir = unique_tmp_dir("disable-redact");
        std::fs::create_dir_all(&dir).unwrap();

        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &OidcEnableInput {
                provider: "google".into(),
                client_id: "cid".into(),
                client_secret: FIXTURE_SECRET.into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        std::fs::write(
            dir.join("kratos.yml"),
            crate::yamlutil::to_yaml(&root).unwrap(),
        )
        .unwrap();

        let (mut ctx, buf) =
            captured_ctx(dir.join("kratos.yml"), dir.join("hydra.yml"), true, true);
        oidc_disable(&mut ctx, "google", None).await.unwrap();

        let out = captured_text(&buf);
        assert!(out.contains("<redacted"), "out: {out}");
        assert!(!out.contains(FIXTURE_SECRET), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn re_enable_redacts_the_old_secret_too() {
        const OLD_SECRET: &str = "fixture-old-secret-111";
        const NEW_SECRET: &str = "fixture-new-secret-222";
        let dir = unique_tmp_dir("reenable-redact");
        std::fs::create_dir_all(&dir).unwrap();

        let mut root = playground_kratos();
        apply_oidc_enable(
            &mut root,
            &OidcEnableInput {
                provider: "google".into(),
                client_id: "cid".into(),
                client_secret: OLD_SECRET.into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
            "file:///etc/config/kratos/oidc.google.jsonnet",
        )
        .unwrap();
        std::fs::write(
            dir.join("kratos.yml"),
            crate::yamlutil::to_yaml(&root).unwrap(),
        )
        .unwrap();

        let (mut ctx, buf) =
            captured_ctx(dir.join("kratos.yml"), dir.join("hydra.yml"), true, true);
        oidc_enable(
            &mut ctx,
            OidcEnableInput {
                provider: "google".into(),
                client_id: "cid2".into(),
                client_secret: NEW_SECRET.into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap();

        let out = captured_text(&buf);
        assert!(out.contains("<redacted"), "out: {out}");
        assert!(!out.contains(OLD_SECRET), "old secret leaked; out: {out}");
        assert!(!out.contains(NEW_SECRET), "new secret leaked; out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn enable_fallback_warns_and_login_gets_no_after_oidc() {
        let dir = unique_tmp_dir("fallback-warn");
        std::fs::create_dir_all(&dir).unwrap();
        let k = kratos_good_fixture();
        let kratos_path = dir.join("kratos.yml");
        std::fs::write(&kratos_path, &k).unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), dir.join("hydra.yml"), false, true);
        oidc_enable(
            &mut ctx,
            OidcEnableInput {
                provider: "github".into(),
                client_id: "cid".into(),
                client_secret: "sec".into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap();

        let out = captured_text(&buf);
        assert!(
            out.contains("no audit web_hook template"),
            "warning missing from output: {out}"
        );
        assert!(out.contains("docs/operator-guide-kratos.md"), "out: {out}");

        let written = std::fs::read_to_string(&kratos_path).unwrap();
        let root: Value = crate::yamlutil::parse_yaml(&written).unwrap();
        let reg_hooks = dig(
            &root,
            &[
                "selfservice",
                "flows",
                "registration",
                "after",
                "oidc",
                "hooks",
            ],
        )
        .and_then(Value::as_array)
        .unwrap();
        assert_eq!(reg_hooks.len(), 1);
        assert_eq!(dig_str(&reg_hooks[0], &["hook"]), Some("session"));
        assert!(
            dig(&root, &["selfservice", "flows", "login", "after", "oidc"]).is_none(),
            "login flow must not get an after.oidc node without a web_hook template"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn microsoft_common_tenant_leaves_no_mapper_file() {
        let dir = unique_tmp_dir("common-tenant-no-mapper");
        std::fs::create_dir_all(&dir).unwrap();
        let (k, _) = rendered(&[]);
        let kratos_path = dir.join("kratos.yml");
        std::fs::write(&kratos_path, &k).unwrap();
        let mapper_path = dir.join("oidc.microsoft.jsonnet");

        let mut ctx = ModifyCtx {
            kratos: Target { path: kratos_path },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: false,
            yes: true,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        let err = oidc_enable(
            &mut ctx,
            OidcEnableInput {
                provider: "microsoft".into(),
                client_id: "cid".into(),
                client_secret: "sec".into(),
                microsoft_tenant: Some("common".into()),
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("common"), "err: {err}");
        assert!(
            !mapper_path.exists(),
            "tenant validation must run before the mapper is ever written"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enable_aborted_write_removes_freshly_created_mapper() {
        // No TTY in the test harness: write_yaml's comment-drop prompt bails
        // the same way a `no` answer would, so this doubles as the "user
        // declined" rollback path.
        let dir = unique_tmp_dir("abort-removes-mapper");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        std::fs::copy(crate::repo_file("infra/kratos/kratos.yml"), &kratos_path).unwrap();
        let mapper_path = dir.join("oidc.github.jsonnet");

        let mut ctx = ModifyCtx {
            kratos: Target { path: kratos_path },
            hydra: Target {
                path: dir.join("hydra.yml"),
            },
            forseti: None,
            dry_run: false,
            yes: false,
            out: Box::new(std::io::sink()),
            input: Box::new(std::io::empty()),
        };
        let err = oidc_enable(
            &mut ctx,
            OidcEnableInput {
                provider: "github".into(),
                client_id: "cid".into(),
                client_secret: "sec".into(),
                microsoft_tenant: None,
                apple: None,
                keep_mapper: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("TTY"), "err: {err}");
        assert!(
            !mapper_path.exists(),
            "a mapper created this run must be removed when the write is aborted"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // rotate/prune webhook-token.
    // -----------------------------------------------------------------------

    fn kratos_with_token(token: &str) -> String {
        format!(
            r#"session:
  whoami:
    required_aal: highest_available
selfservice:
  flows:
    settings:
      required_aal: highest_available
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
                    value: "Bearer {token}"
                    in: header
    recovery:
      enabled: true
    login:
      after:
        password:
          hooks:
            - hook: require_verified_address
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
courier:
  smtp:
    connection_uri: smtps://user:pass@smtp.example.com:465
"#
        )
    }

    fn config_toml_with(webhook_token_literal: &str) -> String {
        format!(
            "[audit]\nwebhook_token = {webhook_token_literal}\nip_salt = \"\"\naudit_retention_days = 90\n"
        )
    }

    fn rotate_ctx(
        kratos: PathBuf,
        forseti: PathBuf,
        yes: bool,
    ) -> (ModifyCtx, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ctx = ModifyCtx {
            kratos: Target { path: kratos },
            hydra: Target {
                path: PathBuf::from("/nonexistent/hydra.yml"),
            },
            forseti: Some(Target { path: forseti }),
            dry_run: false,
            yes,
            out: Box::new(CapturingWriter(buf.clone())),
            input: Box::new(std::io::empty()),
        };
        (ctx, buf)
    }

    fn toml_webhook_item_is_string(text: &str) -> bool {
        let doc: DocumentMut = text.parse().expect("resulting config.toml parses");
        doc["audit"]["webhook_token"].as_str().is_some()
    }

    fn toml_webhook_array(text: &str) -> Vec<String> {
        let doc: DocumentMut = text.parse().expect("resulting config.toml parses");
        toml_get_webhook_tokens(&doc)
    }

    // -- rewrite_hook_tokens: structural match only --------------------------

    #[test]
    fn rewrite_hook_tokens_matches_structurally_only() {
        let raw = std::fs::read_to_string(crate::repo_file("infra/kratos/kratos.yml"))
            .expect("playground kratos");
        let hook_count = raw.matches("hook: web_hook").count();

        let mut text = raw.clone();
        // A plain string mentioning the old token, and a mapping shaped like a
        // hook's auth block but under a non-`web_hook` hook: neither is a
        // `web_hook` node, so both must survive rewrite_hook_tokens untouched.
        text.push_str(
            r#"
extra:
  plain_string_mentioning_token: "see dev-playground-token-change-me in the runbook"
  not_a_hook:
    hook: not_web_hook
    config:
      auth:
        type: api_key
        config:
          name: Authorization
          value: "Bearer dev-playground-token-change-me"
"#,
        );
        let mut root: Value = crate::yamlutil::parse_yaml(&text).expect("fixture yaml parses");

        let n = rewrite_hook_tokens(&mut root, "brand-new-token-value");
        assert_eq!(
            n, hook_count,
            "must rewrite exactly the real web_hook nodes"
        );

        let rendered = crate::yamlutil::to_yaml(&root).unwrap();
        assert_eq!(
            rendered.matches("brand-new-token-value").count(),
            hook_count,
            "every real hook must carry the new token"
        );
        // The decoy plain string and the decoy non-web_hook mapping both keep
        // the old literal — 2 survivors, not rewritten.
        assert_eq!(
            rendered.matches("dev-playground-token-change-me").count(),
            2
        );
    }

    #[test]
    fn rewrite_hook_tokens_on_hookless_kratos_is_a_noop() {
        let mut root = crate::yamlutil::parse_yaml(&kratos_good_fixture()).unwrap();
        assert_eq!(rewrite_hook_tokens(&mut root, "whatever"), 0);
    }

    // -- toml_set_webhook_tokens: shape + losslessness -----------------------

    #[test]
    fn toml_set_webhook_tokens_single_becomes_string_multi_becomes_array() {
        let mut doc: DocumentMut = "[audit]\nwebhook_token = \"old\"\n".parse().unwrap();
        toml_set_webhook_tokens(&mut doc, &["only-one".to_string()]);
        assert_eq!(doc["audit"]["webhook_token"].as_str(), Some("only-one"));

        toml_set_webhook_tokens(&mut doc, &["new".to_string(), "old".to_string()]);
        assert_eq!(
            toml_get_webhook_tokens(&doc),
            vec!["new".to_string(), "old".to_string()]
        );
    }

    #[test]
    fn toml_set_webhook_tokens_preserves_an_unrelated_comment() {
        let mut doc: DocumentMut =
            "# a note the operator left behind\n[audit]\nwebhook_token = \"old\"\n"
                .parse()
                .unwrap();
        toml_set_webhook_tokens(&mut doc, &["new".to_string()]);
        let rendered = doc.to_string();
        assert!(
            rendered.contains("# a note the operator left behind"),
            "rendered: {rendered}"
        );
        assert_eq!(toml_get_webhook_tokens(&doc), vec!["new".to_string()]);
    }

    #[test]
    fn minimal_config_toml_parses_and_has_an_audit_table() {
        let doc: DocumentMut = minimal_config_toml().parse().expect("valid toml");
        assert!(doc.contains_table("audit"));
        assert!(doc.contains_table("internal"));
        assert!(doc.contains_table("self"));
    }

    // -- rotate_webhook_token: placeholder => replace in one pass ------------

    #[test]
    fn rotate_placeholder_current_token_replaces_in_one_pass() {
        let dir = unique_tmp_dir("rotate-placeholder");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(
            &kratos_path,
            kratos_with_token("dev-playground-token-change-me"),
        )
        .unwrap();
        std::fs::write(
            &toml_path,
            config_toml_with("\"dev-playground-token-change-me\""),
        )
        .unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        let code = rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        let new_toml = std::fs::read_to_string(&toml_path).unwrap();
        assert!(
            toml_webhook_item_is_string(&new_toml),
            "placeholder rotation must leave a single string, not an accept-list array"
        );
        let tokens = toml_webhook_array(&new_toml);
        assert_eq!(tokens.len(), 1);
        assert_ne!(tokens[0], "dev-playground-token-change-me");

        let new_kratos = std::fs::read_to_string(&kratos_path).unwrap();
        assert!(!new_kratos.contains("dev-playground-token-change-me"));
        assert!(new_kratos.contains(&tokens[0]));

        let out = captured_text(&buf);
        assert!(!out.contains(&tokens[0]), "new token leaked: {out}");
        assert!(
            !out.contains("dev-playground-token-change-me"),
            "old token leaked unredacted: {out}"
        );
        assert!(out.contains("<redacted"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- rotate_webhook_token: staged accept list -----------------------------

    #[test]
    fn rotate_staged_non_placeholder_yields_two_entry_list_new_first() {
        let dir = unique_tmp_dir("rotate-staged");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("real-prod-token-xyz")).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"real-prod-token-xyz\"")).unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        // Non-interactive: writes both back-to-back and warns about the window.
        let code = rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        let new_toml = std::fs::read_to_string(&toml_path).unwrap();
        let tokens = toml_webhook_array(&new_toml);
        assert_eq!(tokens.len(), 2, "staged rotation must yield a 2-entry list");
        assert_eq!(tokens[1], "real-prod-token-xyz", "old token stays second");
        assert_ne!(tokens[0], "real-prod-token-xyz", "new token comes first");

        let new_kratos = std::fs::read_to_string(&kratos_path).unwrap();
        assert!(
            new_kratos.contains(&tokens[0]),
            "kratos.yml gets the new token"
        );
        assert!(!new_kratos.contains("real-prod-token-xyz"));

        let out = captured_text(&buf);
        assert!(
            out.contains("audit-loss") || out.contains("401"),
            "non-interactive staged rotation must warn about the window: {out}"
        );
        assert!(
            !out.contains("real-prod-token-xyz"),
            "old token leaked: {out}"
        );
        assert!(!out.contains(&tokens[0]), "new token leaked: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_staged_interactive_waits_then_rewrites_kratos() {
        // No TTY in the test harness, so stdin reads EOF immediately — this
        // exercises the "press Enter" wait without actually blocking.
        let dir = unique_tmp_dir("rotate-staged-interactive");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("real-prod-token-xyz")).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"real-prod-token-xyz\"")).unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        let code = rotate_webhook_token(&mut ctx, true).expect("rotate succeeds");
        assert_eq!(code, 0);

        let new_toml = std::fs::read_to_string(&toml_path).unwrap();
        let tokens = toml_webhook_array(&new_toml);
        assert_eq!(tokens.len(), 2);

        let new_kratos = std::fs::read_to_string(&kratos_path).unwrap();
        assert!(new_kratos.contains(&tokens[0]));

        let out = captured_text(&buf);
        assert!(out.contains("press Enter"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_dry_run_with_non_placeholder_token_never_prompts_or_writes() {
        // A LineSource that panics if read: proves the dry-run path never
        // reaches the staged-restart Enter-wait, which would otherwise block
        // on it (or, under a scripted input, silently consume a line).
        struct PanicOnRead;
        impl LineSource for PanicOnRead {
            fn read_line(&mut self, _buf: &mut String) -> std::io::Result<usize> {
                panic!("dry-run must never read from input");
            }
            fn is_terminal(&self) -> bool {
                true
            }
        }

        let dir = unique_tmp_dir("rotate-dry-run-non-placeholder");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("real-prod-token-xyz")).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"real-prod-token-xyz\"")).unwrap();
        let kratos_before = std::fs::read_to_string(&kratos_path).unwrap();
        let toml_before = std::fs::read_to_string(&toml_path).unwrap();

        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ctx = ModifyCtx {
            kratos: Target {
                path: kratos_path.clone(),
            },
            hydra: Target {
                path: PathBuf::from("/nonexistent/hydra.yml"),
            },
            forseti: Some(Target {
                path: toml_path.clone(),
            }),
            dry_run: true,
            yes: false,
            out: Box::new(CapturingWriter(buf.clone())),
            input: Box::new(PanicOnRead),
        };
        let code = rotate_webhook_token(&mut ctx, true).expect("dry-run rotate succeeds");
        assert_eq!(code, 0);

        assert_eq!(
            std::fs::read_to_string(&kratos_path).unwrap(),
            kratos_before,
            "dry-run must not write kratos.yml"
        );
        assert_eq!(
            std::fs::read_to_string(&toml_path).unwrap(),
            toml_before,
            "dry-run must not write config.toml"
        );

        let out = captured_text(&buf);
        assert!(
            !out.contains("press Enter"),
            "dry-run must not stage the interactive restart wait: {out}"
        );
        assert!(
            !out.contains("Restart Forseti as soon as"),
            "dry-run must not print the non-interactive restart warning either: {out}"
        );
        assert!(
            !out.contains("Next steps:"),
            "dry-run must not print the runbook: {out}"
        );
        assert!(out.contains("dry run"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- rotate_webhook_token: hook-less kratos.yml ---------------------------

    #[test]
    fn rotate_hookless_kratos_rotates_config_toml_only() {
        let dir = unique_tmp_dir("rotate-hookless");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        let k = kratos_good_fixture();
        std::fs::write(&kratos_path, &k).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"existing-real-token\"")).unwrap();
        let kratos_before = std::fs::read_to_string(&kratos_path).unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        let code = rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        assert_eq!(
            std::fs::read_to_string(&kratos_path).unwrap(),
            kratos_before,
            "a hook-less kratos.yml must not be rewritten"
        );

        let new_toml = std::fs::read_to_string(&toml_path).unwrap();
        let tokens = toml_webhook_array(&new_toml);
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[1], "existing-real-token");

        let out = captured_text(&buf);
        assert!(
            out.contains("no audit web_hook nodes"),
            "must explain why kratos.yml wasn't touched: {out}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_hookless_kratos_with_placeholder_toml_replaces_in_one_pass() {
        let dir = unique_tmp_dir("rotate-hookless-placeholder");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        let k = kratos_good_fixture();
        std::fs::write(&kratos_path, &k).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"\"")).unwrap();

        let (mut ctx, _buf) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        let code = rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        let new_toml = std::fs::read_to_string(&toml_path).unwrap();
        assert!(toml_webhook_item_is_string(&new_toml));
        let tokens = toml_webhook_array(&new_toml);
        assert_eq!(tokens.len(), 1);
        assert!(!tokens[0].is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- prune_webhook_token ---------------------------------------------------

    #[test]
    fn prune_refuses_when_kratos_token_not_in_accept_list() {
        let dir = unique_tmp_dir("prune-refuse");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("T1")).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"T2\"")).unwrap();

        let (mut ctx, _buf) = rotate_ctx(kratos_path, toml_path.clone(), true);
        let err = prune_webhook_token(&mut ctx).unwrap_err();
        assert!(err.to_string().contains("accept list"), "err: {err}");

        // Refusal must not touch config.toml.
        let after = std::fs::read_to_string(&toml_path).unwrap();
        assert!(after.contains("\"T2\""));
    }

    #[test]
    fn prune_succeeds_and_trims_to_the_single_kratos_token() {
        let dir = unique_tmp_dir("prune-success");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("T1")).unwrap();
        std::fs::write(&toml_path, config_toml_with("[\"T2\", \"T1\"]")).unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path, toml_path.clone(), true);
        let code = prune_webhook_token(&mut ctx).expect("prune succeeds");
        assert_eq!(code, 0);

        let after = std::fs::read_to_string(&toml_path).unwrap();
        assert!(toml_webhook_item_is_string(&after));
        assert_eq!(toml_webhook_array(&after), vec!["T1".to_string()]);

        let out = captured_text(&buf);
        assert!(!out.contains("T1") || out.contains("<redacted"));
    }

    #[test]
    fn prune_hookless_kratos_with_multiple_entries_refuses() {
        let dir = unique_tmp_dir("prune-hookless-refuse");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        let k = kratos_good_fixture();
        std::fs::write(&kratos_path, &k).unwrap();
        std::fs::write(&toml_path, config_toml_with("[\"T2\", \"T1\"]")).unwrap();

        let (mut ctx, _buf) = rotate_ctx(kratos_path, toml_path, true);
        let err = prune_webhook_token(&mut ctx).unwrap_err();
        assert!(err.to_string().contains("no audit web_hook"), "err: {err}");
    }

    #[test]
    fn prune_hookless_kratos_with_single_entry_is_a_noop() {
        let dir = unique_tmp_dir("prune-hookless-noop");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        let k = kratos_good_fixture();
        std::fs::write(&kratos_path, &k).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"only-one\"")).unwrap();
        let before = std::fs::read_to_string(&toml_path).unwrap();

        let (mut ctx, buf) = rotate_ctx(kratos_path, toml_path.clone(), true);
        let code = prune_webhook_token(&mut ctx).expect("noop, not a refusal");
        assert_eq!(code, 0);
        assert_eq!(std::fs::read_to_string(&toml_path).unwrap(), before);

        let out = captured_text(&buf);
        assert!(out.contains("nothing to prune"), "out: {out}");
    }

    #[test]
    fn a_crm_hook_before_the_audit_hook_survives_a_rotation() {
        let dir = unique_tmp_dir("rotate-crm-hook");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        let old = with_crm_hook_first(&kratos_with_token("real-prod-token-xyz"));
        std::fs::write(&kratos_path, crate::yamlutil::to_yaml(&old).unwrap()).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"real-prod-token-xyz\"")).unwrap();

        let (mut ctx, _) = rotate_ctx(kratos_path.clone(), toml_path.clone(), true);
        rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");

        let accepted = toml_webhook_array(&std::fs::read_to_string(&toml_path).unwrap());
        assert_eq!(accepted.len(), 2);
        assert_eq!(accepted[1], "real-prod-token-xyz");
        let new = std::fs::read_to_string(&kratos_path).unwrap();
        assert_eq!(new.matches("Bearer crm-token").count(), 1, "{new}");
        assert_eq!(new.matches(accepted[0].as_str()).count(), 1, "{new}");
        assert!(!new.contains("real-prod-token-xyz"), "{new}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- env shadow warnings ----------------------------------------------------

    #[test]
    fn rotate_warns_when_env_shadows_the_webhook_token() {
        let dir = unique_tmp_dir("rotate-env-shadow");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, kratos_with_token("real-prod-token-xyz")).unwrap();
        std::fs::write(&toml_path, config_toml_with("\"real-prod-token-xyz\"")).unwrap();

        // SAFETY: test-only env var, unique name, single-threaded within this test's scope.
        unsafe {
            std::env::set_var("FORSETI_AUDIT__WEBHOOK_TOKEN", "shadow");
        }
        let (mut ctx, buf) = rotate_ctx(kratos_path, toml_path, true);
        rotate_webhook_token(&mut ctx, false).expect("rotate succeeds");
        unsafe {
            std::env::remove_var("FORSETI_AUDIT__WEBHOOK_TOKEN");
        }

        let out = captured_text(&buf);
        assert!(out.contains("FORSETI_AUDIT__WEBHOOK_TOKEN"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- config.toml bootstrap --------------------------------------------------

    #[test]
    fn rotate_non_interactive_missing_config_toml_errors_with_guidance() {
        let dir = unique_tmp_dir("rotate-missing-toml");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let toml_path = dir.join("config.toml"); // never created
        std::fs::write(&kratos_path, kratos_with_token("real-prod-token-xyz")).unwrap();

        let (mut ctx, _buf) = rotate_ctx(kratos_path, toml_path, true);
        let err = rotate_webhook_token(&mut ctx, false).unwrap_err();
        assert!(err.to_string().contains("does not exist"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // rotate/prune kratos-secrets, rotate hydra-system + pairwise-salt.
    // -----------------------------------------------------------------------

    const COOKIE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CIPHER_A: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SYSTEM_A: &str = "cccccccccccccccccccccccccccccccc";
    const SALT_A: &str = "dddddddddddddddddddddddddddddddd";
    const PAGINATION_A: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    fn kratos_scalar_secrets() -> String {
        format!("secrets:\n  cookie: {COOKIE_A}\n  cipher: {CIPHER_A}\n")
    }

    /// A `check_kratos`-clean fixture (mirrors `check.rs`'s
    /// `good_kratos_has_no_warn_or_fail`): rotate/prune tests assert `code ==
    /// 0`, so any FAIL findings here would be noise unrelated to the secret
    /// being exercised. It has no audit `web_hook` either.
    fn kratos_good_fixture() -> String {
        format!(
            r#"session:
  whoami:
    required_aal: highest_available
selfservice:
  flows:
    settings:
      required_aal: highest_available
    recovery:
      enabled: true
    login:
      after:
        password:
          hooks:
            - hook: require_verified_address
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
    - {COOKIE_A}
  cipher:
    - {CIPHER_A}
  pagination:
    - {PAGINATION_A}
courier:
  smtp:
    connection_uri: smtps://user:pass@smtp.example.com:465
"#
        )
    }

    /// A `check_hydra`-clean fixture, for the same reason as
    /// `kratos_good_fixture`.
    fn hydra_good_fixture() -> String {
        format!(
            r#"secrets:
  system:
    - {SYSTEM_A}
urls:
  self:
    issuer: https://hydra.example.com
  login: https://forseti.example.com/oauth/login
  consent: https://forseti.example.com/oauth/consent
  logout: https://forseti.example.com/oauth/logout
oidc:
  subject_identifiers:
    pairwise:
      salt: {SALT_A}
"#
        )
    }

    fn kratos_hydra_fixture(dir: &Path) -> (PathBuf, PathBuf) {
        let kratos_path = dir.join("kratos.yml");
        let hydra_path = dir.join("hydra.yml");
        std::fs::write(&kratos_path, kratos_good_fixture()).unwrap();
        std::fs::write(&hydra_path, hydra_good_fixture()).unwrap();
        (kratos_path, hydra_path)
    }

    // -- rotate_secret_list / prune_secret_list: pure mutations -------------

    #[test]
    fn rotate_secret_list_turns_scalar_cookie_into_two_entry_list_new_first() {
        let mut root: Value = crate::yamlutil::parse_yaml(&kratos_scalar_secrets()).unwrap();
        rotate_secret_list(
            &mut root,
            &["secrets", "cookie"],
            "newcookie1111111111111111111111".to_string(),
        )
        .unwrap();
        let entries = secret_entries(&root, &["secrets", "cookie"]);
        assert_eq!(entries, vec!["newcookie1111111111111111111111", COOKIE_A]);
    }

    #[test]
    fn rotate_secret_list_accumulates_and_check_warns_past_three_entries() {
        let mut root: Value = crate::yamlutil::parse_yaml(&kratos_scalar_secrets()).unwrap();
        rotate_secret_list(&mut root, &["secrets", "cookie"], random_secret(32)).unwrap();
        assert_eq!(secret_entries(&root, &["secrets", "cookie"]).len(), 2);

        rotate_secret_list(&mut root, &["secrets", "cookie"], random_secret(32)).unwrap();
        assert_eq!(secret_entries(&root, &["secrets", "cookie"]).len(), 3);
        let findings = check_secret_lists(&root, false);
        assert!(
            !findings.iter().any(|f| f.key == "secrets.cookie.count"),
            "3 entries must not warn yet: {findings:?}"
        );

        rotate_secret_list(&mut root, &["secrets", "cookie"], random_secret(32)).unwrap();
        assert_eq!(secret_entries(&root, &["secrets", "cookie"]).len(), 4);
        let findings = check_secret_lists(&root, false);
        assert!(
            findings
                .iter()
                .any(|f| f.key == "secrets.cookie.count" && f.severity == Severity::Warn),
            "4 entries must warn: {findings:?}"
        );
    }

    #[test]
    fn cipher_rotation_entries_all_pass_check_secret_lists() {
        let mut root: Value = crate::yamlutil::parse_yaml(&kratos_scalar_secrets()).unwrap();
        rotate_secret_list(&mut root, &["secrets", "cipher"], random_secret(32)).unwrap();
        let findings = check_secret_lists(&root, false);
        let cipher_bad: Vec<_> = findings
            .iter()
            .filter(|f| f.key.starts_with("secrets.cipher") && f.severity != Severity::Ok)
            .collect();
        assert!(cipher_bad.is_empty(), "{cipher_bad:?}");
    }

    #[test]
    fn prune_secret_list_keeps_only_first_entry() {
        let mut root: Value =
            crate::yamlutil::parse_yaml("secrets:\n  cookie:\n    - new\n    - old\n").unwrap();
        prune_secret_list(&mut root, &["secrets", "cookie"]).unwrap();
        assert_eq!(secret_entries(&root, &["secrets", "cookie"]), vec!["new"]);
    }

    #[test]
    fn prune_secret_list_errors_on_single_entry_list() {
        let mut root: Value =
            crate::yamlutil::parse_yaml("secrets:\n  cookie:\n    - only\n").unwrap();
        let err = prune_secret_list(&mut root, &["secrets", "cookie"]).unwrap_err();
        assert!(err.contains("nothing to prune"), "err: {err}");
    }

    #[test]
    fn prune_secret_list_errors_on_bare_scalar() {
        let mut root: Value = crate::yamlutil::parse_yaml(&kratos_scalar_secrets()).unwrap();
        let err = prune_secret_list(&mut root, &["secrets", "cookie"]).unwrap_err();
        assert!(err.contains("nothing to prune"), "err: {err}");
    }

    // -- rotate_kratos_secrets ------------------------------------------------

    #[test]
    fn rotate_kratos_secrets_cookie_only_grows_cookie_leaves_cipher() {
        let dir = unique_tmp_dir("rotate-kratos-cookie-only");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        let cipher_before = secret_entries(&before, &["secrets", "cipher"])[0].to_string();

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = rotate_kratos_secrets(&mut ctx, true, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        let cookie = secret_entries(&root, &["secrets", "cookie"]);
        assert_eq!(cookie.len(), 2, "cookie must grow to 2 entries");
        assert_eq!(
            secret_entries(&root, &["secrets", "cipher"]),
            vec![cipher_before.as_str()],
            "cipher must be untouched"
        );

        let out = captured_text(&buf);
        assert!(!out.contains(cookie[0]), "new cookie leaked: {out}");
        assert!(!out.contains(cookie[1]), "old cookie leaked: {out}");
        assert!(
            !out.contains(PAGINATION_A),
            "pagination secret leaked: {out}"
        );
        assert!(out.contains("<redacted"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rotate_kratos_secrets_neither_flag_rotates_both_lists() {
        let dir = unique_tmp_dir("rotate-kratos-both");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = rotate_kratos_secrets(&mut ctx, false, false).expect("rotate succeeds");
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        assert_eq!(secret_entries(&root, &["secrets", "cookie"]).len(), 2);
        assert_eq!(secret_entries(&root, &["secrets", "cipher"]).len(), 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- prune_kratos_secrets ---------------------------------------------------

    #[test]
    fn prune_kratos_secrets_explicit_flag_errors_on_single_entry() {
        let dir = unique_tmp_dir("prune-kratos-explicit-error");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path, false, true);
        let err = prune_kratos_secrets(&mut ctx, true, false).unwrap_err();
        assert!(err.to_string().contains("nothing to prune"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn prune_kratos_secrets_sweep_reports_nothing_when_both_single_entry() {
        let dir = unique_tmp_dir("prune-kratos-sweep-noop");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before = std::fs::read_to_string(&kratos_path).unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = prune_kratos_secrets(&mut ctx, false, false).expect("sweep noop, not an error");
        assert_eq!(code, 0);
        assert_eq!(std::fs::read_to_string(&kratos_path).unwrap(), before);

        let out = captured_text(&buf);
        assert!(out.contains("nothing to prune"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn prune_kratos_secrets_after_rotation_keeps_only_first_entry_and_warns_cookie_guidance() {
        // Starts from an already-rotated (2-entry) state directly rather than
        // chaining a real rotate call: two guarded writes to the same target
        // within the same wall-clock second would collide on the backup
        // ring's second-granularity filename.
        let dir = unique_tmp_dir("prune-kratos-after-rotate");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let rotated = kratos_good_fixture().replace(
            &format!("cookie:\n    - {COOKIE_A}"),
            &format!("cookie:\n    - new-cookie-2222222222222222222\n    - {COOKIE_A}"),
        );
        std::fs::write(&kratos_path, &rotated).unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = prune_kratos_secrets(&mut ctx, false, false).expect("prune succeeds");
        assert_eq!(code, 0);

        let after_prune: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        assert_eq!(
            secret_entries(&after_prune, &["secrets", "cookie"]),
            vec!["new-cookie-2222222222222222222"]
        );
        assert_eq!(
            secret_entries(&after_prune, &["secrets", "cipher"]).len(),
            1
        );

        let out = captured_text(&buf);
        assert!(out.contains("max session lifetime"), "out: {out}");
        assert!(!out.contains(COOKIE_A), "pruned secret leaked: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- rotate_hydra_system -------------------------------------------------

    #[test]
    fn rotate_hydra_system_grows_system_list_new_first() {
        let dir = unique_tmp_dir("rotate-hydra-system");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&hydra_path).unwrap()).unwrap();
        let system_before = secret_entries(&before, &["secrets", "system"])[0].to_string();

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path.clone(), false, true);
        let code = rotate_hydra_system(&mut ctx).expect("rotate succeeds");
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&hydra_path).unwrap()).unwrap();
        let system = secret_entries(&root, &["secrets", "system"]);
        assert_eq!(system.len(), 2);
        assert_eq!(system[1], system_before);
        assert_ne!(system[0], system_before);

        let out = captured_text(&buf);
        assert!(!out.contains(system[0]), "new secret leaked: {out}");
        assert!(!out.contains(system[1]), "old secret leaked: {out}");
        assert!(
            out.contains("does NOT hot-reload"),
            "runbook must warn Hydra needs a restart: {out}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -- rotate_pairwise_salt -------------------------------------------------

    #[tokio::test]
    async fn rotate_pairwise_salt_non_interactive_without_flag_errors_and_writes_nothing() {
        let dir = unique_tmp_dir("pairwise-no-flag");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before = std::fs::read_to_string(&hydra_path).unwrap();

        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path.clone(), false, true);
        let err = rotate_pairwise_salt(&mut ctx, false, false)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("--i-understand-subs-change"),
            "err: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&hydra_path).unwrap(),
            before,
            "a refused rotation must not write"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rotate_pairwise_salt_yes_alone_does_not_satisfy_the_gate() {
        // captured_ctx's `yes = true` mirrors --yes; the salt gate must ignore it.
        let dir = unique_tmp_dir("pairwise-yes-insufficient");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path, false, true);
        let err = rotate_pairwise_salt(&mut ctx, false, false)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("--i-understand-subs-change"),
            "err: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rotate_pairwise_salt_with_flag_overwrites_scalar_not_a_list() {
        let dir = unique_tmp_dir("pairwise-with-flag");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&hydra_path).unwrap()).unwrap();
        let salt_before = dig_str(
            &before,
            &["oidc", "subject_identifiers", "pairwise", "salt"],
        )
        .unwrap()
        .to_string();

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path.clone(), false, true);
        let code = rotate_pairwise_salt(&mut ctx, true, false)
            .await
            .expect("rotate succeeds");
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&hydra_path).unwrap()).unwrap();
        let salt_node = dig(&root, &["oidc", "subject_identifiers", "pairwise", "salt"]).unwrap();
        assert!(
            salt_node.is_string(),
            "salt must stay a scalar overwrite, not become a rotation list"
        );
        let new_salt = salt_node.as_str().unwrap();
        assert_ne!(new_salt, salt_before);

        let out = captured_text(&buf);
        assert!(!out.contains(&salt_before), "old salt leaked: {out}");
        assert!(!out.contains(new_salt), "new salt leaked: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rotate_pairwise_salt_interactive_wrong_phrase_aborts_without_writing() {
        // No TTY in the test harness: stdin reads EOF immediately, so the typed
        // line is empty and never matches SALT_CONFIRM_PHRASE; this exercises
        // the decline path the same way other interactive prompts do here.
        let dir = unique_tmp_dir("pairwise-interactive-wrong");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before = std::fs::read_to_string(&hydra_path).unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path.clone(), false, true);
        let code = rotate_pairwise_salt(&mut ctx, false, true)
            .await
            .expect("declined, not an error");
        assert_eq!(code, 1);
        assert_eq!(std::fs::read_to_string(&hydra_path).unwrap(), before);

        let out = captured_text(&buf);
        assert!(
            out.contains(SALT_CONFIRM_PHRASE),
            "prompt must show the exact phrase: {out}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rotate_pairwise_salt_probe_degrades_silently_without_admin_url() {
        // The reference hydra.yml templates carry no admin base_url, so the
        // best-effort probe must miss without blocking the rotation.
        let dir = unique_tmp_dir("pairwise-probe-degrade");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path, false, true);
        let code = rotate_pairwise_salt(&mut ctx, true, false)
            .await
            .expect("rotate succeeds");
        assert_eq!(code, 0);

        let out = captured_text(&buf);
        assert!(out.contains("could not query Hydra"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // config smtp set + config restore.
    // -----------------------------------------------------------------------

    #[test]
    fn smtp_set_writes_all_three_keys() {
        let dir = unique_tmp_dir("smtp-set-all");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = smtp_set(
            &mut ctx,
            Some("smtps://newuser:newpass@smtp.new.example.com:465".to_string()),
            Some("no-reply@example.com".to_string()),
            Some("Example Accounts".to_string()),
        )
        .unwrap();
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        assert_eq!(
            dig_str(&root, &["courier", "smtp", "connection_uri"]),
            Some("smtps://newuser:newpass@smtp.new.example.com:465")
        );
        assert_eq!(
            dig_str(&root, &["courier", "smtp", "from_address"]),
            Some("no-reply@example.com")
        );
        assert_eq!(
            dig_str(&root, &["courier", "smtp", "from_name"]),
            Some("Example Accounts")
        );

        let out = captured_text(&buf);
        assert!(!out.contains("newuser:newpass"), "raw URI leaked: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_set_confirmation_echoes_redact_uri_never_raw_uri() {
        let dir = unique_tmp_dir("smtp-set-redact");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path, false, true);
        smtp_set(
            &mut ctx,
            Some("smtps://opuser:oppass@smtp.new.example.com:465".to_string()),
            None,
            None,
        )
        .unwrap();

        let out = captured_text(&buf);
        assert!(!out.contains("opuser:oppass"), "raw URI leaked: {out}");
        assert!(
            out.contains("smtps://***@smtp.new.example.com:465"),
            "confirmation must echo the redact_uri form: {out}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_set_only_from_fields_when_no_uri_given() {
        let dir = unique_tmp_dir("smtp-set-from-only");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let before: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();

        let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        let code = smtp_set(
            &mut ctx,
            None,
            Some("no-reply@example.com".to_string()),
            None,
        )
        .unwrap();
        assert_eq!(code, 0);

        let root: Value =
            crate::yamlutil::parse_yaml(&std::fs::read_to_string(&kratos_path).unwrap()).unwrap();
        assert_eq!(
            dig_str(&root, &["courier", "smtp", "connection_uri"]),
            dig_str(&before, &["courier", "smtp", "connection_uri"]),
            "the URI must be untouched when only --from-address is given"
        );
        assert_eq!(
            dig_str(&root, &["courier", "smtp", "from_address"]),
            Some("no-reply@example.com")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_set_nothing_given_errors() {
        let dir = unique_tmp_dir("smtp-set-nothing");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path, false, true);

        let err = smtp_set(&mut ctx, None, None, None).unwrap_err();
        assert!(err.to_string().contains("nothing to set"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_set_rejects_control_char_uri() {
        let dir = unique_tmp_dir("smtp-set-control-char");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path, false, true);

        let err = smtp_set(
            &mut ctx,
            Some("smtp://h:1025\nselfservice:\n  flows: {}\n".to_string()),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("control characters"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_set_rejects_non_smtp_scheme() {
        let dir = unique_tmp_dir("smtp-set-bad-scheme");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let (mut ctx, _buf) = captured_ctx(kratos_path, hydra_path, false, true);

        let err = smtp_set(
            &mut ctx,
            Some("https://smtp.example.com".to_string()),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.to_string().contains("smtp"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Writes a `<file_name>.bak.<secs>` backup directly (mirrors `io.rs`'s own
    /// tests) so restore tests control exactly which generations exist without
    /// depending on wall-clock second boundaries the way the real `backup()`
    /// (used only for the restore's own pre-overwrite snapshot) does.
    fn write_backup(dir: &Path, file_name: &str, secs: u64, content: &str) -> PathBuf {
        let path = dir.join(format!("{file_name}.bak.{secs}"));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn restore_round_trip_preserves_bytes_verbatim() {
        let dir = unique_tmp_dir("restore-verbatim");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let hydra_path = dir.join("hydra.yml"); // no backups: must be skipped, not restored.

        let v1 = "# a comment the operator left behind\ncourier:\n  smtp:\n    connection_uri: smtp://v1:1025\n";
        write_backup(&dir, "kratos.yml", 1_000, v1);
        std::fs::write(
            &kratos_path,
            "courier:\n  smtp:\n    connection_uri: smtp://v2:1025\n",
        )
        .unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        // This minimal fixture isn't check_kratos-clean (no session/settings
        // AAL etc.), so the post-write check may legitimately report FAILs
        // (exit code 1); this test only cares that the bytes round-trip.
        restore(&mut ctx, Some("1000")).unwrap();

        let restored = std::fs::read_to_string(&kratos_path).unwrap();
        assert_eq!(
            restored, v1,
            "restore must copy the backup's bytes verbatim, comments included"
        );

        let out = captured_text(&buf);
        assert!(out.contains("no backups for Hydra"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_backs_up_current_state_before_overwriting() {
        let dir = unique_tmp_dir("restore-backs-up-current");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let hydra_path = dir.join("hydra.yml");

        let v1 = "courier:\n  smtp:\n    connection_uri: smtp://v1:1025\n";
        let v2 = "courier:\n  smtp:\n    connection_uri: smtp://v2:1025\n";
        write_backup(&dir, "kratos.yml", 1_000, v1);
        std::fs::write(&kratos_path, v2).unwrap();

        let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        restore(&mut ctx, Some("1000")).unwrap();

        let target = Target {
            path: kratos_path.clone(),
        };
        let backups = list_backups(&target).unwrap();
        let v2_backup = backups
            .iter()
            .any(|p| std::fs::read_to_string(p).unwrap() == v2);
        assert!(
            v2_backup,
            "the pre-restore state (v2) must be backed up before restoring v1"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_from_unknown_suffix_errors_listing_available() {
        let dir = unique_tmp_dir("restore-unknown-suffix");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let current = "courier:\n  smtp:\n    connection_uri: smtp://v2:1025\n";
        std::fs::write(&kratos_path, current).unwrap();
        write_backup(&dir, "kratos.yml", 1_000, "v1");
        write_backup(&dir, "kratos.yml", 2_000, "v1b");

        let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), dir.join("hydra.yml"), false, true);
        let err = restore(&mut ctx, Some("9999")).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("9999"), "msg: {msg}");
        assert!(
            msg.contains("1000") && msg.contains("2000"),
            "msg should list the available suffixes: {msg}"
        );

        assert_eq!(
            std::fs::read_to_string(&kratos_path).unwrap(),
            current,
            "a rejected --from must leave every target untouched"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_non_interactive_without_from_errors() {
        let dir = unique_tmp_dir("restore-non-interactive");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        std::fs::write(&kratos_path, "x: 1\n").unwrap();
        write_backup(&dir, "kratos.yml", 1_000, "x: 0\n");

        let (mut ctx, _buf) = captured_ctx(kratos_path, dir.join("hydra.yml"), false, true);
        let err = restore(&mut ctx, None).unwrap_err();
        assert!(err.to_string().contains("--from"), "err: {err}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_dry_run_writes_nothing() {
        let dir = unique_tmp_dir("restore-dry-run");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        std::fs::write(&kratos_path, "x: 1\n").unwrap();
        write_backup(&dir, "kratos.yml", 1_000, "x: 0\n");

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), dir.join("hydra.yml"), true, false);
        let code = restore(&mut ctx, None).unwrap();
        assert_eq!(code, 0);
        assert_eq!(std::fs::read_to_string(&kratos_path).unwrap(), "x: 1\n");

        let out = captured_text(&buf);
        assert!(out.contains("dry-run"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_skips_targets_with_no_backups_at_all() {
        let dir = unique_tmp_dir("restore-skip-empty");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let hydra_path = dir.join("hydra.yml");
        std::fs::write(&kratos_path, "x: 1\n").unwrap();
        std::fs::write(&hydra_path, "y: 1\n").unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path, false, true);
        let code = restore(&mut ctx, None).unwrap();
        assert_eq!(code, 0);

        let out = captured_text(&buf);
        assert!(
            out.contains("no backups found for any target"),
            "out: {out}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_redacts_smtp_uri_in_diff() {
        let dir = unique_tmp_dir("restore-redact-smtp");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let old_uri = "smtps://olduser:oldpass@smtp.example.com:465";
        let new_uri = "smtps://newuser:newpass@smtp.example.com:465";
        write_backup(
            &dir,
            "kratos.yml",
            1_000,
            &format!("courier:\n  smtp:\n    connection_uri: {old_uri}\n"),
        );
        std::fs::write(
            &kratos_path,
            format!("courier:\n  smtp:\n    connection_uri: {new_uri}\n"),
        )
        .unwrap();

        let (mut ctx, buf) = captured_ctx(kratos_path, dir.join("hydra.yml"), true, true);
        restore(&mut ctx, Some("1000")).unwrap();

        let out = captured_text(&buf);
        assert!(!out.contains("olduser:oldpass"), "old creds leaked: {out}");
        assert!(!out.contains("newuser:newpass"), "new creds leaked: {out}");
        assert!(out.contains("<redacted"), "out: {out}");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_includes_config_toml_when_resolvable() {
        let dir = unique_tmp_dir("restore-toml");
        std::fs::create_dir_all(&dir).unwrap();
        let kratos_path = dir.join("kratos.yml");
        let hydra_path = dir.join("hydra.yml");
        let toml_path = dir.join("config.toml");
        std::fs::write(&kratos_path, "x: 1\n").unwrap();
        std::fs::write(&hydra_path, "y: 1\n").unwrap();
        std::fs::write(&toml_path, "[audit]\nwebhook_token = \"new\"\n").unwrap();
        write_backup(
            &dir,
            "config.toml",
            1_000,
            "[audit]\nwebhook_token = \"old\"\n",
        );

        let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut ctx = ModifyCtx {
            kratos: Target { path: kratos_path },
            hydra: Target { path: hydra_path },
            forseti: Some(Target {
                path: toml_path.clone(),
            }),
            dry_run: false,
            yes: true,
            out: Box::new(CapturingWriter(buf.clone())),
            input: Box::new(std::io::empty()),
        };

        let code = restore(&mut ctx, Some("1000")).unwrap();
        assert_eq!(code, 0);
        assert_eq!(
            std::fs::read_to_string(&toml_path).unwrap(),
            "[audit]\nwebhook_token = \"old\"\n"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // No secret in any output, whatever its key or quoting.
    // -----------------------------------------------------------------------

    const LEAKY_KRATOS: &str = r#"# before the rotation: pl4nted-full-line-comment
dsn: postgres://kratos:pl4nted%2Fdsn%40pw@postgres:5432/kratos
secrets:
  default: [pl4nted-default-0123456789]
  cookie:
    - pl4nted-cookie-0123456789 # was pl4nted-trailing-comment
  cipher:
    - "pl4nted-cipher-0123456789abcdefg"
  pagination:
    - 'pl4nted-pagination-0123456789'
courier:
  smtp:
    connection_uri: 'smtps://mailer:pl4nted''smtp@pw@smtp.example.com:465'
  http:
    request_config:
      url: https://mail.example.com/send?token=pl4nted-query
      auth:
        type: basic_auth
        config:
          user: courier
          password: hunter2
selfservice:
  methods:
    password:
      enabled: true
    oidc:
      enabled: true
      config:
        providers:
          - id: github
            provider: github
            client_id: cid
            client_secret: "pl4nted\"quoted\\secret"
            mapper_url: file:///etc/config/kratos/oidc.github.jsonnet
          - id: apple
            provider: apple
            client_id: com.example.accounts.service
            apple_team_id: ABCDE12345
            apple_private_key_id: XYZ9876543
            apple_private_key: |
              -----BEGIN PRIVATE KEY-----
              MIGTpl4ntedMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgVeryABCDEFghi
              pl4nt==
              -----END PRIVATE KEY-----
            mapper_url: file:///etc/config/kratos/oidc.apple.jsonnet
  flows:
    login:
      after:
        password:
          hooks:
            - hook: web_hook
              config:
                url: http://forseti:8081/internal/audit/kratos?action=auth.login
                auth:
                  type: api_key
                  config:
                    name: Authorization
                    value: Bearer pl4nted-audit-hook-token
            - hook: web_hook
              config:
                url: https://crm.example.com/hook
                headers:
                  X-Api-Key: pl4nted-header-key
                auth:
                  type: api_key
                  config:
                    name: X-Crm
                    value: pl4nted-crm-hook-token
"#;

    const LEAKY_HYDRA: &str = r#"dsn: postgres://hydra:pl4nted-hydra-dsn@postgres:5432/hydra
secrets:
  system:
    - pl4nted-system-0123456789
  pagination:
    - pl4nted-hydra-pagination
oidc:
  subject_identifiers:
    pairwise:
      salt: pl4nted-salt-0123456789
oauth2:
  token_hook:
    url: https://hook.example.com
    auth:
      type: api_key
      config:
        in: header
        name: Authorization
        value: Bearer pl4nted-token-hook
"#;

    const LEAKY_TOML: &str = r#"# cookie_secret = "pl4nted-toml-comment"
[database]
url = "postgres://forseti:pl4nted-db@localhost/forseti"

[security]
cookie_secret = ["pl4nted-cookie-new", 'pl4nted"cookie\old']

[email]
provider = "smtp"
pass = "hunter2"
token = "pl4nted-mail-token"
api_key = "pl4nted-mail-api-key"
secret_access_key = "pl4nted-ses-key"

[audit]
webhook_token = "pl4nted-audit-hook-token"
ip_salt = "pl4nted-ip-salt"

[metrics]
scrape_token = "pl4nted-scrape"

[posix]
pam_client_secret = "pl4nted-pam"

[saml]
jackson_api_key = "pl4nted-jackson"
client_secret_verifier = "pl4nted-verifier"

[[identity.oidc_providers]]
id = "google"
client_secret = "pl4nted-google"

[[identity.hooks]]
url = "https://crm.example.com/signup"
headers = { "X-Auth-Token" = "pl4nted-toml-header" }
auth = { type = "basic_auth", config = { user = "crm", password = "pl4nted-basic" } }
"#;

    const PLANTED: &[&str] = &["pl4nt", "hunter2", "cookie\\old", "quoted\\"];

    fn assert_no_planted_secret(what: &str, out: &str) {
        for needle in PLANTED {
            assert!(!out.contains(needle), "{what} printed `{needle}`:\n{out}");
        }
    }

    fn leaky_dir(label: &str) -> PathBuf {
        let dir = unique_tmp_dir(label);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kratos.yml"), LEAKY_KRATOS).unwrap();
        std::fs::write(dir.join("hydra.yml"), LEAKY_HYDRA).unwrap();
        std::fs::write(dir.join("config.toml"), LEAKY_TOML).unwrap();
        dir
    }

    fn leaky_ctx(
        dir: &Path,
        dry_run: bool,
    ) -> (ModifyCtx, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
        let (mut ctx, buf) =
            captured_ctx(dir.join("kratos.yml"), dir.join("hydra.yml"), dry_run, true);
        ctx.forseti = Some(Target {
            path: dir.join("config.toml"),
        });
        (ctx, buf)
    }

    #[test]
    fn smtp_set_prints_no_secret() {
        for dry_run in [true, false] {
            let dir = leaky_dir("leak-smtp");
            let (mut ctx, buf) = leaky_ctx(&dir, dry_run);
            smtp_set(
                &mut ctx,
                Some("smtps://mailer:pl4nted@new/pw@smtp.example.com:465".to_string()),
                Some("no-reply@example.com".to_string()),
                None,
            )
            .unwrap();
            let out = captured_text(&buf);
            assert!(out.contains("from_address: no-reply@example.com"), "{out}");
            assert_no_planted_secret("smtp set", &out);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn rotate_hydra_system_prints_no_secret() {
        for dry_run in [true, false] {
            let dir = leaky_dir("leak-hydra-system");
            let (mut ctx, buf) = leaky_ctx(&dir, dry_run);
            rotate_hydra_system(&mut ctx).unwrap();
            assert_no_planted_secret("rotate hydra-system", &captured_text(&buf));
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[tokio::test]
    async fn oidc_disable_prints_no_secret() {
        for id in ["github", "apple"] {
            let dir = leaky_dir("leak-oidc-disable");
            let (mut ctx, buf) = leaky_ctx(&dir, false);
            oidc_disable(&mut ctx, id, None).await.unwrap();
            assert_no_planted_secret("oidc disable", &captured_text(&buf));
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn rotate_webhook_token_prints_no_secret() {
        let dir = leaky_dir("leak-webhook-token");
        let (mut ctx, buf) = leaky_ctx(&dir, false);
        rotate_webhook_token(&mut ctx, false).unwrap();
        assert_no_planted_secret("rotate webhook-token", &captured_text(&buf));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn restore_prints_no_secret() {
        for dry_run in [true, false] {
            let dir = leaky_dir("leak-restore");
            write_backup(&dir, "kratos.yml", 1_000, "version: v1\n");
            write_backup(&dir, "hydra.yml", 1_000, "version: v1\n");
            write_backup(&dir, "config.toml", 1_000, "[self]\nurl = \"x\"\n");
            let (mut ctx, buf) = leaky_ctx(&dir, dry_run);
            restore(&mut ctx, Some("1000")).unwrap();
            let out = captured_text(&buf);
            assert!(out.contains("-  smtp:"), "the diff is missing: {out}");
            assert_no_planted_secret("restore", &out);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn restore_withholds_the_diff_of_an_unparseable_file() {
        let dir = leaky_dir("leak-restore-broken");
        std::fs::write(
            dir.join("kratos.yml"),
            format!("{LEAKY_KRATOS}\nbroken: [\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("config.toml"),
            format!("{LEAKY_TOML}\nbroken = [\n"),
        )
        .unwrap();
        write_backup(&dir, "kratos.yml", 1_000, "version: v1\n");
        write_backup(&dir, "hydra.yml", 1_000, LEAKY_HYDRA);
        write_backup(&dir, "config.toml", 1_000, LEAKY_TOML);
        let (mut ctx, buf) = leaky_ctx(&dir, false);
        restore(&mut ctx, Some("1000")).unwrap();
        let out = captured_text(&buf);
        assert_eq!(out.matches("withheld").count(), 2, "{out}");
        assert_no_planted_secret("restore", &out);
        assert_eq!(
            std::fs::read_to_string(dir.join("kratos.yml")).unwrap(),
            "version: v1\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parse_errors_quote_no_file_content() {
        let dir = leaky_dir("leak-parse-error");
        std::fs::write(
            dir.join("kratos.yml"),
            LEAKY_KRATOS.replace("cipher:\n    - \"", "cipher:\n    - \"x\" \""),
        )
        .unwrap();
        let (mut ctx, _buf) = leaky_ctx(&dir, true);
        let err = rotate_kratos_secrets(&mut ctx, true, false).unwrap_err();
        assert!(err.to_string().contains("line"), "err: {err}");
        assert_no_planted_secret("the YAML error", &format!("{err:#}"));

        std::fs::write(dir.join("kratos.yml"), LEAKY_KRATOS).unwrap();
        std::fs::write(
            dir.join("config.toml"),
            "[audit]\nwebhook_token = \"pl4nted-token\" x\n",
        )
        .unwrap();
        let err = rotate_webhook_token(&mut ctx, false).unwrap_err();
        assert!(err.to_string().contains("line 2"), "err: {err}");
        assert_no_planted_secret("the TOML error", &format!("{err:#}"));
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // Ownership, cookie fallback, unrecognised hooks.
    // -----------------------------------------------------------------------

    #[test]
    fn a_new_mapper_takes_mode_and_group_of_kratos_yml() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = leaky_dir("mapper-attrs");
        let kratos = dir.join("kratos.yml");
        std::fs::set_permissions(&kratos, std::fs::Permissions::from_mode(0o640)).unwrap();
        let Some(gid) = crate::io::second_group(&kratos) else {
            return;
        };
        std::os::unix::fs::chown(&kratos, None, Some(gid)).unwrap();

        let (mut ctx, _buf) = leaky_ctx(&dir, false);
        oidc_enable(&mut ctx, enable_input("google", None)).unwrap();

        let meta = std::fs::metadata(dir.join("oidc.google.jsonnet")).unwrap();
        assert_eq!((meta.mode() & 0o777, meta.gid()), (0o640, gid));
        assert_eq!(std::fs::metadata(&kratos).unwrap().gid(), gid);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cookie_rotation_keeps_the_default_secret_as_fallback() {
        let dir = unique_tmp_dir("cookie-default");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
        let text = kratos_good_fixture().replace(
            &format!("  cookie:\n    - {COOKIE_A}\n"),
            &format!("  default:\n    - {COOKIE_A}\n    - {SALT_A}\n"),
        );
        std::fs::write(&kratos_path, text).unwrap();

        let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
        rotate_kratos_secrets(&mut ctx, true, false).unwrap();

        let root = load_yaml(&kratos_path).unwrap();
        let cookie = secret_entries(&root, &["secrets", "cookie"]);
        assert_eq!(cookie.len(), 3, "{cookie:?}");
        assert_eq!(cookie[1..], [COOKIE_A, SALT_A]);
        assert_eq!(secret_entries(&root, &["secrets", "default"]).len(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hydra_rotation_warns_when_the_cookie_secret_is_unset() {
        let dir = unique_tmp_dir("hydra-cookie-warning");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);

        let (mut ctx, buf) = captured_ctx(kratos_path.clone(), hydra_path.clone(), false, true);
        rotate_hydra_system(&mut ctx).unwrap();
        let out = captured_text(&buf);
        assert!(out.contains("remembered logins end"), "{out}");
        let root = load_yaml(&hydra_path).unwrap();
        assert!(secret_entries(&root, &["secrets", "cookie"]).is_empty());

        std::fs::write(
            &hydra_path,
            hydra_good_fixture()
                .replace("secrets:\n", &format!("secrets:\n  cookie: [{COOKIE_A}]\n")),
        )
        .unwrap();
        let (mut ctx, buf) = captured_ctx(kratos_path, hydra_path, true, true);
        rotate_hydra_system(&mut ctx).unwrap();
        let out = captured_text(&buf);
        assert!(!out.contains("remembered logins"), "{out}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn webhook_rotation_lists_unrecognised_hooks_with_the_old_token() {
        const OLD: &str = "old-token-0123456789abcdef0123456789";
        const PATH: &str = "selfservice.flows.registration.after.hooks[0].config.auth.config.value";
        let proxied = format!(
            "selfservice:\n  flows:\n    registration:\n      after:\n        hooks:\n          - hook: web_hook\n            config:\n              url: https://gw.example.com/audit\n              auth: {{type: api_key, config: {{name: Authorization, value: Bearer {OLD}}}}}\n"
        );
        let audit = format!(
            "    login:\n      after:\n        hooks:\n          - hook: web_hook\n            config:\n              url: http://f:8081/internal/audit/kratos\n              auth: {{type: api_key, config: {{name: Authorization, value: Bearer {OLD}}}}}\n"
        );
        for kratos in [format!("{proxied}{audit}"), proxied] {
            let dir = unique_tmp_dir("unrecognised-hook");
            std::fs::create_dir_all(&dir).unwrap();
            let (kratos_path, toml_path) = (dir.join("kratos.yml"), dir.join("config.toml"));
            std::fs::write(&kratos_path, &kratos).unwrap();
            std::fs::write(&toml_path, config_toml_with(&format!("\"{OLD}\""))).unwrap();
            let (mut ctx, buf) = rotate_ctx(kratos_path, toml_path, true);
            rotate_webhook_token(&mut ctx, false).unwrap();
            let out = captured_text(&buf);
            assert_eq!(out.matches(PATH).count(), 1, "{out}");
            assert!(!out.contains("flows.login.after.hooks[0]"), "{out}");
            assert!(!out.contains(OLD), "{out}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn cookie_rotation_keeps_a_valid_first_key_pair() {
        for (len, added) in [(16, 1), (24, 1), (32, 1), (36, 2), (44, 2), (64, 2)] {
            let dir = unique_tmp_dir("cookie-pairs");
            std::fs::remove_dir_all(&dir).ok();
            std::fs::create_dir_all(&dir).unwrap();
            let (kratos_path, hydra_path) = kratos_hydra_fixture(&dir);
            let old = "k".repeat(len);
            std::fs::write(&kratos_path, kratos_good_fixture().replace(COOKIE_A, &old)).unwrap();

            let (mut ctx, _buf) = captured_ctx(kratos_path.clone(), hydra_path, false, true);
            rotate_kratos_secrets(&mut ctx, true, false).unwrap();

            let root = load_yaml(&kratos_path).unwrap();
            let cookie = secret_entries(&root, &["secrets", "cookie"]);
            assert_eq!(cookie.len(), added + 1, "{len}: {cookie:?}");
            assert!([16, 24, 32].contains(&cookie[1].len()), "{len}: {cookie:?}");
            assert_eq!(cookie[added], old);
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    struct Refuse;

    impl LineSource for Refuse {
        fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
            buf.push_str("n\n");
            Ok(2)
        }
        fn is_terminal(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_refused_webhook_rotation_changes_neither_file() {
        let dir = leaky_dir("webhook-refused");
        let (mut ctx, buf) = leaky_ctx(&dir, false);
        ctx.yes = false;
        ctx.input = Box::new(Refuse);
        rotate_webhook_token(&mut ctx, true).unwrap_err();

        assert!(!captured_text(&buf).contains("rewrote"));
        for (file, text) in [("config.toml", LEAKY_TOML), ("kratos.yml", LEAKY_KRATOS)] {
            assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), text);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_webhook_rotation_that_stops_halfway_says_so() {
        let dir = leaky_dir("webhook-halfway");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // The backup of kratos.yml fails on a name that is taken.
        for secs in now..now + 30 {
            write_backup(&dir, "kratos.yml", secs, "x: 1\n");
        }
        let (mut ctx, buf) = leaky_ctx(&dir, false);
        let err = rotate_webhook_token(&mut ctx, false)
            .unwrap_err()
            .to_string();

        assert!(err.contains("config.toml has the new token"), "{err}");
        assert!(err.contains("kratos.yml is unchanged"), "{err}");
        assert!(err.contains("again"), "{err}");
        assert!(!captured_text(&buf).contains("rewrote"));
        assert_ne!(
            std::fs::read_to_string(dir.join("config.toml")).unwrap(),
            LEAKY_TOML
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("kratos.yml")).unwrap(),
            LEAKY_KRATOS
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn webhook_rotation_lists_a_token_sent_as_a_header() {
        const OLD: &str = "old-token-0123456789abcdef0123456789";
        let dir = unique_tmp_dir("header-hook");
        std::fs::create_dir_all(&dir).unwrap();
        let (kratos_path, toml_path) = (dir.join("kratos.yml"), dir.join("config.toml"));
        std::fs::write(
            &kratos_path,
            format!("a:\n  hook: web_hook\n  config:\n    url: http://f:8081/internal/audit/kratos\n    headers:\n      authorization: Bearer {OLD}\n"),
        )
        .unwrap();
        std::fs::write(&toml_path, config_toml_with(&format!("\"{OLD}\""))).unwrap();
        let (mut ctx, buf) = rotate_ctx(kratos_path, toml_path, true);
        rotate_webhook_token(&mut ctx, false).unwrap();
        let out = captured_text(&buf);
        assert!(
            out.contains("  - a.config.headers.authorization\n"),
            "{out}"
        );
        assert!(!out.contains(OLD), "{out}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
