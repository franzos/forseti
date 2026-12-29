use std::collections::HashMap;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use toml_edit::{DocumentMut, Item, value};
use url::{Host, Url};

use crate::cli::{InitArgs, PathArgs};

use super::check::{DEFAULT_FORSETI_TOML, load_forseti_toml, webhook_token_entries};
use super::pinned::PinnedFile;
use super::redact::percent_decode;
use super::required::is_bare_origin;
use super::yamlutil::{random_hex_secret, random_secret, reject_control_chars, yaml_scalar};

// ---------------------------------------------------------------------------
// `forseti-config init`: generate the Kratos, Hydra and Forseti config files.
// ---------------------------------------------------------------------------

/// The operator's flag, or a `CHANGEME_*` placeholder that `forseti-config
/// check` FAILs on, with `label` noted in `missing`.
fn or_placeholder(
    opt: Option<&str>,
    thing: &str,
    label: &str,
    missing: &mut Vec<String>,
) -> String {
    opt.map_or_else(
        || {
            missing.push(label.to_string());
            format!("CHANGEME_{thing}")
        },
        str::to_string,
    )
}

fn base_url(opt: Option<&String>) -> Option<&str> {
    opt.map(|s| s.trim_end_matches('/'))
}

/// Dev mailboxes: the playground mailcrab, or any obvious test placeholder.
pub(crate) fn is_dev_smtp(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.contains("mailslurper")
        || lower.contains("mailcrab")
        || lower.contains("test")
        || lower.contains("change-me")
        || lower.contains("changeme")
        || lower.contains("placeholder")
}

fn parse_http_url(label: &str, raw: &str) -> anyhow::Result<Url> {
    let url = Url::parse(raw).with_context(|| format!("invalid value for {label}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        anyhow::bail!("invalid value for {label}: must start with http:// or https://");
    }
    Ok(url)
}

fn validate(args: &InitArgs) -> anyhow::Result<()> {
    let urls = [
        ("--forseti-url", args.forseti_url.as_ref()),
        ("--forseti-internal-url", Some(&args.forseti_internal_url)),
        ("--kratos-public-url", args.kratos_public_url.as_ref()),
        ("--kratos-admin-url", args.kratos_admin_url.as_ref()),
        ("--hydra-public-url", args.hydra_public_url.as_ref()),
        ("--hydra-internal-url", args.hydra_internal_url.as_ref()),
        ("--hydra-admin-url", args.hydra_admin_url.as_ref()),
    ];
    let others = [
        ("--kratos-config-dir", Some(&args.kratos_config_dir)),
        ("--kratos-db-dsn", args.kratos_db_dsn.as_ref()),
        ("--hydra-db-dsn", args.hydra_db_dsn.as_ref()),
        ("--forseti-db-url", args.forseti_db_url.as_ref()),
        ("--smtp-uri", args.smtp_uri.as_ref()),
        ("--smtp-from-address", args.smtp_from_address.as_ref()),
        ("--smtp-from-name", args.smtp_from_name.as_ref()),
        ("--brand-name", Some(&args.brand_name)),
        ("--admin-email", args.admin_email.as_ref()),
    ];
    for (label, opt) in urls.iter().chain(&others) {
        if let Some(v) = opt {
            reject_control_chars(label, v).map_err(anyhow::Error::msg)?;
        }
    }
    for (label, opt) in urls {
        if let Some(v) = opt {
            parse_http_url(label, v)?;
        }
    }
    if !args.kratos_config_dir.starts_with('/') {
        anyhow::bail!("invalid value for --kratos-config-dir: must be an absolute path");
    }
    if let Some(db) = &args.forseti_db_url
        && !["sqlite://", "postgres://", "postgresql://"]
            .iter()
            .any(|scheme| db.starts_with(scheme))
    {
        anyhow::bail!(
            "invalid value for --forseti-db-url: must start with sqlite:// or postgres://"
        );
    }
    if let Some(email) = &args.admin_email
        && !email.contains('@')
    {
        anyhow::bail!("invalid value for --admin-email: not an email address");
    }
    Ok(())
}

/// Values derived from `--forseti-url`.
struct Site {
    url: String,
    host: String,
    https: bool,
    from_address: String,
}

impl Site {
    fn new(args: &InitArgs, missing: &mut Vec<String>) -> Self {
        let parsed = args.forseti_url.as_deref().and_then(|u| Url::parse(u).ok());
        let url = or_placeholder(
            base_url(args.forseti_url.as_ref()),
            "FORSETI_URL",
            "--forseti-url (Forseti public base URL)",
            missing,
        );
        // Single-host: forseti-url's host is the rp.id; multi-subdomain operators narrow it by hand.
        let host = or_placeholder(
            parsed.as_ref().and_then(Url::host_str),
            "RP_ID",
            "webauthn and passkey rp.id (registrable domain)",
            missing,
        );
        Self {
            url,
            https: parsed.is_some_and(|u| u.scheme() == "https"),
            from_address: args
                .smtp_from_address
                .clone()
                .unwrap_or_else(|| format!("no-reply@{host}")),
            host,
        }
    }
}

/// Values only a deployment with Kratos and Hydra has.
struct Ory {
    kratos_public_url: String,
    kratos_admin_url: String,
    hydra_public_url: String,
    /// Shared by the Kratos hooks and `[audit].webhook_token`.
    audit_token: String,
}

impl Ory {
    fn new(args: &InitArgs, audit_token: String, missing: &mut Vec<String>) -> Self {
        Self {
            kratos_public_url: or_placeholder(
                base_url(args.kratos_public_url.as_ref()),
                "KRATOS_PUBLIC_URL",
                "--kratos-public-url",
                missing,
            ),
            kratos_admin_url: or_placeholder(
                base_url(args.kratos_admin_url.as_ref()),
                "KRATOS_ADMIN_URL",
                "--kratos-admin-url",
                missing,
            ),
            hydra_public_url: or_placeholder(
                base_url(args.hydra_public_url.as_ref()),
                "HYDRA_PUBLIC_URL",
                "--hydra-public-url",
                missing,
            ),
            audit_token,
        }
    }
}

/// A `web_hook` list item that reports `action` to Forseti's audit receiver.
fn audit_hook(args: &InitArgs, ory: &Ory, indent: usize, action: &str) -> String {
    let url = yaml_scalar(&format!(
        "{}/internal/audit/kratos?action={action}",
        args.forseti_internal_url.trim_end_matches('/')
    ));
    let body = yaml_scalar(&kratos_file_url(args, PinnedFile::AuditTemplate.name()));
    let token = yaml_scalar(&format!("Bearer {}", ory.audit_token));
    format!(
        "- hook: web_hook
  config:
    url: {url}
    method: POST
    body: {body}
    response:
      ignore: true
    auth:
      type: api_key
      config:
        name: Authorization
        value: {token}
        in: header"
    )
    .lines()
    .map(|line| format!("{:indent$}{line}", ""))
    .collect::<Vec<_>>()
    .join("\n")
}

fn kratos_file_url(args: &InitArgs, file: &str) -> String {
    format!(
        "file://{}/{file}",
        args.kratos_config_dir.trim_end_matches('/')
    )
}

fn render_kratos(args: &InitArgs, site: &Site, ory: &Ory, missing: &mut Vec<String>) -> String {
    let f = &site.url;
    let dsn = yaml_scalar(&or_placeholder(
        args.kratos_db_dsn.as_deref(),
        "KRATOS_DB_DSN",
        "--kratos-db-dsn",
        missing,
    ));
    let smtp_uri = yaml_scalar(&or_placeholder(
        args.smtp_uri.as_deref(),
        "SMTP_URI",
        "--smtp-uri",
        missing,
    ));
    let public_base_url = yaml_scalar(&format!("{}/", ory.kratos_public_url));
    let admin_base_url = yaml_scalar(&format!("{}/", ory.kratos_admin_url));
    let forseti = yaml_scalar(f);
    let forseti_root = yaml_scalar(&format!("{f}/"));
    let forseti_error = yaml_scalar(&format!("{f}/error"));
    let forseti_settings = yaml_scalar(&format!("{f}/settings"));
    let forseti_recovery = yaml_scalar(&format!("{f}/recovery"));
    let forseti_verification = yaml_scalar(&format!("{f}/verification"));
    let forseti_login = yaml_scalar(&format!("{f}/login"));
    let forseti_registration = yaml_scalar(&format!("{f}/registration"));
    let schema_url = yaml_scalar(&kratos_file_url(args, PinnedFile::IdentitySchema.name()));
    let from_address = yaml_scalar(&site.from_address);
    let cookie_secret = yaml_scalar(&random_secret(32));
    let cipher_secret = yaml_scalar(&random_secret(32));
    let pagination_secret = yaml_scalar(&random_secret(32));
    let rp_id = yaml_scalar(&site.host);
    let session_cookie = if site.https {
        "  cookie:\n    name: __Host-ory_kratos_session\n"
    } else {
        ""
    };

    let after = |method: &str, first: &[&str], action: &str| {
        let first: String = first
            .iter()
            .map(|hook| format!("            - hook: {hook}\n"))
            .collect();
        format!(
            "        {method}:\n          hooks:\n{first}{}",
            audit_hook(args, ory, 12, action)
        )
    };
    let settings_after = [
        after("password", &["revoke_active_sessions"], "password.changed"),
        after("totp", &[], "mfa.totp.enrolled"),
        after("lookup_secret", &[], "mfa.lookup.regenerated"),
        after("webauthn", &[], "mfa.webauthn.added"),
        after("profile", &[], "profile.updated"),
    ]
    .join("\n");
    let login_after = ["password", "passkey"]
        .map(|method| after(method, &["require_verified_address"], "auth.login"))
        .join("\n");
    let registration_after = ["password", "passkey", "webauthn", "code"]
        .map(|method| {
            after(
                method,
                &["session", "show_verification_ui"],
                "identity.created",
            )
        })
        .join("\n");
    let recovery_hook = audit_hook(args, ory, 10, "password.recovered");
    let verification_hook = audit_hook(args, ory, 10, "verification.completed");

    let mut out = format!(
        r#"version: v1.3.0

dsn: {dsn}

session:
{session_cookie}  whoami:
    required_aal: highest_available

serve:
  public:
    base_url: {public_base_url}
    cors:
      enabled: true
      allowed_origins:
        - {forseti}
      allowed_methods: [POST, GET, PUT, PATCH, DELETE]
      allowed_headers: [Authorization, Cookie, Content-Type]
      exposed_headers: [Content-Type, Set-Cookie]
  admin:
    base_url: {admin_base_url}

selfservice:
  default_browser_return_url: {forseti_root}
  allowed_return_urls:
    - {forseti}

  methods:
    password:
      enabled: true
    code:
      enabled: true
      config:
        lifespan: 15m
    link:
      enabled: true
      config:
        lifespan: 15m
    totp:
      enabled: true
      config:
        issuer: forseti
    lookup_secret:
      enabled: true
    webauthn:
      enabled: true
      config:
        passwordless: false
        rp:
          id: {rp_id}
          display_name: forseti
          origins:
            - {forseti}
    passkey:
      enabled: true
      config:
        rp:
          id: {rp_id}
          display_name: forseti
          origins:
            - {forseti}

  flows:
    error:
      ui_url: {forseti_error}

    settings:
      ui_url: {forseti_settings}
      privileged_session_max_age: 15m
      required_aal: highest_available
      after:
{settings_after}

    recovery:
      enabled: true
      ui_url: {forseti_recovery}
      after:
        default_browser_return_url: {forseti_root}
        hooks:
{recovery_hook}

    verification:
      enabled: true
      ui_url: {forseti_verification}
      after:
        default_browser_return_url: {forseti_root}
        hooks:
{verification_hook}

    logout:
      after:
        default_browser_return_url: {forseti_login}

    login:
      ui_url: {forseti_login}
      lifespan: 10m
      after:
{login_after}

    registration:
      lifespan: 10m
      ui_url: {forseti_registration}
      after:
{registration_after}

log:
  level: info
  format: text
  leak_sensitive_values: false

secrets:
  cookie:
    - {cookie_secret}
  cipher:
    - {cipher_secret}
  pagination:
    - {pagination_secret}

ciphers:
  algorithm: xchacha20-poly1305

hashers:
  algorithm: bcrypt
  bcrypt:
    cost: 12

identity:
  default_schema_id: default
  schemas:
    - id: default
      url: {schema_url}

courier:
  smtp:
    connection_uri: {smtp_uri}
    from_address: {from_address}
"#,
    );
    if let Some(name) = &args.smtp_from_name {
        out += &format!("    from_name: {}\n", yaml_scalar(name));
    }
    out
}

fn render_hydra(args: &InitArgs, site: &Site, ory: &Ory, missing: &mut Vec<String>) -> String {
    let f = &site.url;
    let dsn = yaml_scalar(&or_placeholder(
        args.hydra_db_dsn.as_deref(),
        "HYDRA_DB_DSN",
        "--hydra-db-dsn",
        missing,
    ));
    let public_url = yaml_scalar(&ory.hydra_public_url);
    let forseti_consent = yaml_scalar(&format!("{f}/oauth/consent"));
    let forseti_login = yaml_scalar(&format!("{f}/oauth/login"));
    let forseti_logout = yaml_scalar(&format!("{f}/oauth/logout"));
    let forseti_error = yaml_scalar(&format!("{f}/error"));
    let forseti_signed_out = yaml_scalar(&format!("{f}/signed-out"));
    let forseti_register = yaml_scalar(&format!("{f}/oauth/register"));
    let forseti_device = yaml_scalar(&format!("{f}/oauth/device"));
    let forseti_device_done = yaml_scalar(&format!("{f}/oauth/device/done"));
    let scopes = forseti_common::SUPPORTED_SCOPES.join(", ");
    let claims = crate::SUPPORTED_CLAIMS.join(", ");
    let system_secret = yaml_scalar(&random_secret(32));
    let cookie_secret = yaml_scalar(&random_secret(32));
    let pairwise_salt = yaml_scalar(&random_secret(32));
    let cookie_names = if site.https {
        "    names:\n      session: __Host-ory_hydra_session\n"
    } else {
        ""
    };
    format!(
        r#"dsn: {dsn}

serve:
  cookies:
    same_site_mode: Lax
{cookie_names}
urls:
  self:
    issuer: {public_url}
  consent: {forseti_consent}
  login:   {forseti_login}
  logout:  {forseti_logout}
  error: {forseti_error}
  post_logout_redirect: {forseti_signed_out}
  registration: {forseti_register}
  device:
    verification: {forseti_device}
    success: {forseti_device_done}

secrets:
  system:
    - {system_secret}
  cookie:
    - {cookie_secret}

oidc:
  subject_identifiers:
    supported_types: [pairwise, public]
    pairwise:
      salt: {pairwise_salt}

  dynamic_client_registration:
    enabled: false

webfinger:
  oidc_discovery:
    supported_scope: [{scopes}]
    supported_claims: [{claims}]

oauth2:
  expose_internal_errors: false
  pkce:
    enforced_for_public_clients: true

strategies:
  access_token: jwt
  scope: exact

ttl:
  access_token: 5m
"#,
    )
}

// ---------------------------------------------------------------------------
// Forseti's config.toml.
// ---------------------------------------------------------------------------

/// `--smtp-uri` in the terms of `[email]`.
struct SmtpRelay {
    host: String,
    port: Option<u16>,
    tls: &'static str,
    user: Option<String>,
    pass: Option<String>,
    /// Query parameters Kratos honours and `[email]` has no key for.
    kratos_only: Vec<&'static str>,
}

impl SmtpRelay {
    fn parse(uri: &str) -> anyhow::Result<Self> {
        let url = Url::parse(uri).context("invalid value for --smtp-uri")?;
        // The spellings Kratos accepts.
        let is_on = |param: &str| {
            url.query_pairs().any(|(k, v)| {
                k == param && matches!(&*v, "1" | "t" | "T" | "true" | "TRUE" | "True")
            })
        };
        let tls = match url.scheme() {
            "smtps" => "implicit",
            "smtp" if is_on("disable_starttls") => "none",
            "smtp" => "start_tls",
            _ => anyhow::bail!("invalid value for --smtp-uri: must start with smtp:// or smtps://"),
        };
        let host = match url.host() {
            Some(Host::Ipv6(ip)) => ip.to_string(),
            Some(host) => host.to_string(),
            None => String::new(),
        };
        if host.is_empty() {
            anyhow::bail!("invalid value for --smtp-uri: no host");
        }
        let mut kratos_only = Vec::new();
        if tls != "none" {
            if is_on("skip_ssl_verify") {
                kratos_only.push("skip_ssl_verify");
            }
            if url
                .query_pairs()
                .any(|(k, v)| k == "server_name" && !v.is_empty())
            {
                kratos_only.push("server_name");
            }
        }
        Ok(Self {
            host,
            port: url.port(),
            tls,
            user: Some(url.username())
                .filter(|user| !user.is_empty())
                .map(percent_decode),
            pass: url.password().map(percent_decode),
            kratos_only,
        })
    }

    /// Forseti refuses to boot with this combination.
    fn sends_credentials_in_the_clear(&self) -> bool {
        self.tls == "none" && self.user.is_some() && self.pass.is_some()
    }
}

fn section(pairs: impl IntoIterator<Item = (&'static str, toml_edit::Value)>) -> Item {
    Item::Table(pairs.into_iter().collect())
}

fn render_config(
    args: &InitArgs,
    site: &Site,
    smtp: Option<&SmtpRelay>,
    bind: SocketAddr,
) -> DocumentMut {
    let mut doc = DocumentMut::new();
    doc["self"] = section([
        ("url", site.url.as_str().into()),
        ("bind", bind.to_string().into()),
    ]);
    if site.https {
        doc["proxy"] = section([("trust_forwarded_for", true.into())]);
    }
    doc["brand"] = section([("name", args.brand_name.as_str().into())]);
    doc["admin"] = section([("allowed_emails", args.admin_email.iter().collect())]);
    let default_db = if args.standalone {
        "sqlite://data/forseti.db"
    } else {
        "sqlite://./forseti.db"
    };
    let db = args.forseti_db_url.as_deref().unwrap_or(default_db);
    doc["database"] = section([("url", db.into())]);
    doc["security"] = section([("cookie_secret", random_hex_secret().into())]);
    doc["audit"] = section([("ip_salt", random_hex_secret().into())]);
    doc["email"] = email_section(args, site, smtp);
    doc
}

fn email_section(args: &InitArgs, site: &Site, smtp: Option<&SmtpRelay>) -> Item {
    let enabled = smtp.is_none_or(|relay| !relay.sends_credentials_in_the_clear());
    let mut email = section([
        ("enabled", enabled.into()),
        ("from_address", site.from_address.as_str().into()),
    ]);
    if let Some(name) = &args.smtp_from_name {
        email["from_name"] = value(name);
    }
    email["provider"] = value("smtp");
    email["host"] = value(smtp.map_or("CHANGEME_SMTP_HOST", |relay| &relay.host));
    email["tls"] = value(smtp.map_or("start_tls", |relay| relay.tls));
    if let Some(relay) = smtp {
        if let Some(port) = relay.port {
            email["port"] = value(i64::from(port));
        }
        if let Some(user) = &relay.user {
            email["user"] = value(user);
        }
        if let Some(pass) = &relay.pass {
            email["pass"] = value(pass);
        }
    }
    email
}

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const PUBLIC_PORT: u16 = 3000;

/// `[self].bind` and `[internal].bind`: loopback when Kratos reaches Forseti over loopback.
fn binds(internal_url: &Url) -> (SocketAddr, SocketAddr) {
    let loopback = match internal_url.host() {
        Some(Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        Some(Host::Domain("localhost")) => Some(LOCALHOST),
        _ => None,
    }
    .filter(IpAddr::is_loopback);
    let port = internal_url.port_or_known_default().unwrap_or(8081);
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    (
        SocketAddr::new(loopback.map_or(any, |_| LOCALHOST), PUBLIC_PORT),
        SocketAddr::new(loopback.unwrap_or(any), port),
    )
}

/// Hydra's public API as Forseti reaches it. Through the proxy, Forseti's own
/// discovery fetch would land on Forseti again.
fn hydra_internal_url(args: &InitArgs) -> Option<String> {
    if let Some(url) = base_url(args.hydra_internal_url.as_ref()) {
        return Some(url.to_string());
    }
    let mut url = Url::parse(args.hydra_admin_url.as_deref()?).ok()?;
    url.set_port(Some(4444)).ok()?;
    url.set_path("");
    Some(url.as_str().trim_end_matches('/').to_string())
}

fn add_ory_sections(
    doc: &mut DocumentMut,
    args: &InitArgs,
    site: &Site,
    ory: &Ory,
    internal_bind: SocketAddr,
    missing: &mut Vec<String>,
) {
    doc["kratos"] = section([
        ("public_url", ory.kratos_public_url.as_str().into()),
        ("admin_url", ory.kratos_admin_url.as_str().into()),
    ]);
    let public_url = or_placeholder(
        hydra_internal_url(args).as_deref(),
        "HYDRA_INTERNAL_URL",
        "--hydra-internal-url",
        missing,
    );
    let admin_url = or_placeholder(
        base_url(args.hydra_admin_url.as_ref()),
        "HYDRA_ADMIN_URL",
        "--hydra-admin-url",
        missing,
    );
    let front_proxy = Url::parse(&ory.hydra_public_url)
        .is_ok_and(|issuer| Url::parse(&format!("{}/hydra", site.url)) == Ok(issuer));
    doc["hydra"] = section([
        ("public_url", public_url.into()),
        ("admin_url", admin_url.into()),
        ("issuer", ory.hydra_public_url.as_str().into()),
        ("front_proxy", front_proxy.into()),
    ]);
    doc["internal"] = section([("bind", internal_bind.to_string().into())]);
    doc["audit"]["webhook_token"] = value(&ory.audit_token);
}

// ---------------------------------------------------------------------------
// Writing.
// ---------------------------------------------------------------------------

/// Write `contents` to `path` truncating any existing file, owner-only (0600)
/// on Unix so the embedded secrets aren't world-readable.
#[cfg(unix)]
pub(crate) fn write_secret_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        // Emptied only once the mode is set, which fails for a file someone else owns.
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.set_len(0)?;
    f.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
pub(crate) fn write_secret_file(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)
}

pub(crate) fn init(args: &InitArgs, paths: &PathArgs) -> i32 {
    match run(
        args,
        paths.forseti_config.as_deref(),
        &mut std::io::stdout(),
    ) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    }
}

fn write_file(
    out: &mut dyn Write,
    path: &Path,
    write: impl FnOnce(&Path) -> std::io::Result<()>,
) -> anyhow::Result<()> {
    write(path).with_context(|| format!("writing {}", path.display()))?;
    writeln!(out, "Wrote {}", path.display())?;
    Ok(())
}

/// `--forseti-out`, else the config file Forseti itself would load, else
/// `config.toml` beside `kratos.yml`.
fn forseti_out(args: &InitArgs, forseti_config: Option<&Path>) -> PathBuf {
    args.forseti_out
        .as_deref()
        .or(forseti_config.filter(|path| !path.as_os_str().is_empty()))
        .map_or_else(
            || Path::new(&args.kratos_out).with_file_name(DEFAULT_FORSETI_TOML),
            Path::to_path_buf,
        )
}

#[derive(PartialEq, Eq, Hash)]
enum FileId {
    Existing { dev: u64, ino: u64 },
    New(PathBuf),
}

/// The file a write to `path` ends up in.
fn file_id(path: &Path) -> anyhow::Result<FileId> {
    let failed = || path.display().to_string();
    match std::fs::metadata(path) {
        Ok(m) => {
            return Ok(FileId::Existing {
                dev: m.dev(),
                ino: m.ino(),
            });
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(failed),
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path.file_name().with_context(failed)?;
    let resolved = parent.canonicalize().with_context(failed)?.join(name);
    match resolved.read_link() {
        Ok(target) => file_id(&resolved.with_file_name(target)),
        Err(_) => Ok(FileId::New(resolved)),
    }
}

fn refuse_shared_paths(outputs: &[(&str, &Path)]) -> anyhow::Result<()> {
    let mut seen = HashMap::new();
    for &(what, path) in outputs {
        if let Some(other) = seen.insert(file_id(path)?, what) {
            anyhow::bail!(
                "{} would hold both {other} and {what}; give each its own path",
                path.display()
            );
        }
    }
    Ok(())
}

/// Forseti binds both listeners, so they can share a port only on two specific addresses.
fn refuse_shared_port(own: SocketAddr, internal: SocketAddr) -> anyhow::Result<()> {
    let overlap =
        own.ip() == internal.ip() || own.ip().is_unspecified() || internal.ip().is_unspecified();
    if own.port() == internal.port() && overlap {
        anyhow::bail!(
            "[self].bind {own} and [internal].bind {internal} can't share a port; change --listen \
             or the port in --forseti-internal-url"
        );
    }
    Ok(())
}

fn run(args: &InitArgs, forseti_config: Option<&Path>, out: &mut dyn Write) -> anyhow::Result<()> {
    validate(args)?;
    let smtp = args.smtp_uri.as_deref().map(SmtpRelay::parse).transpose()?;

    let listen: Option<SocketAddr> = args
        .listen
        .as_deref()
        .map(str::parse)
        .transpose()
        .context("invalid value for --listen: expected an IP address and port")?;

    let forseti_out = &forseti_out(args, forseti_config);
    if args.standalone {
        return run_standalone(args, smtp.as_ref(), listen, forseti_out, out);
    }

    let internal_url = parse_http_url("--forseti-internal-url", &args.forseti_internal_url)?;
    let (kratos_out, hydra_out) = (Path::new(&args.kratos_out), Path::new(&args.hydra_out));
    let schema_out = &kratos_out.with_file_name(PinnedFile::IdentitySchema.name());
    let template_out = &kratos_out.with_file_name(PinnedFile::AuditTemplate.name());
    refuse_shared_paths(&[
        ("Forseti's config", forseti_out),
        ("the identity schema", schema_out),
        ("the audit template", template_out),
        ("the Kratos config", kratos_out),
        ("the Hydra config", hydra_out),
    ])?;
    for path in [kratos_out, hydra_out] {
        if path.exists() && !args.force {
            anyhow::bail!(
                "{} already exists; pass --force to overwrite",
                path.display()
            );
        }
    }
    let existing = forseti_out
        .exists()
        .then(|| load_forseti_toml(forseti_out))
        .transpose()?;
    let existing_token = existing
        .as_ref()
        .and_then(|doc| webhook_token_entries(doc).into_iter().next())
        .filter(|token| !token.is_empty());

    let (self_bind, internal_bind) = binds(&internal_url);
    let self_bind = listen.unwrap_or(self_bind);
    if existing.is_none() {
        refuse_shared_port(self_bind, internal_bind)?;
    }

    let mut missing = Vec::new();
    let site = Site::new(args, &mut missing);
    let ory = Ory::new(
        args,
        existing_token.clone().unwrap_or_else(random_hex_secret),
        &mut missing,
    );
    let kratos = render_kratos(args, &site, &ory, &mut missing);
    let hydra = render_hydra(args, &site, &ory, &mut missing);
    let config = existing.is_none().then(|| {
        let mut doc = render_config(args, &site, smtp.as_ref(), self_bind);
        add_ory_sections(&mut doc, args, &site, &ory, internal_bind, &mut missing);
        doc
    });

    // First, so a run that fails further down leaves the token for the next one to reuse.
    let kept = |path: &Path| format!("Kept {}: it already exists", path.display());
    match &config {
        Some(doc) => write_file(out, forseti_out, |p| write_secret_file(p, &doc.to_string()))?,
        None => writeln!(out, "{}", kept(forseti_out))?,
    }
    for (file, path) in [
        (PinnedFile::IdentitySchema, schema_out),
        (PinnedFile::AuditTemplate, template_out),
    ] {
        if path.exists() {
            writeln!(out, "{}", kept(path))?;
        } else {
            write_file(out, path, |p| std::fs::write(p, file.body()))?;
        }
    }
    write_file(out, kratos_out, |p| write_secret_file(p, &kratos))?;
    write_file(out, hydra_out, |p| write_secret_file(p, &hydra))?;

    writeln!(out)?;
    writeln!(
        out,
        "The secrets in these files were generated with a CSPRNG and grant full session and token \
         control. Store the files securely."
    )?;
    if site.https {
        writeln!(
            out,
            "\n--forseti-url is https, so Kratos and Hydra use the __Host- session cookie names."
        )?;
        if let Ok(kratos) = Url::parse(&ory.kratos_public_url)
            && kratos.host_str() != Some(site.host.as_str())
        {
            writeln!(
                out,
                "\nKratos is on another host than Forseti, and a browser sends a __Host- cookie \
                 only to the host that set it, so nobody can sign in with these files as they are. \
                 In {}, remove session.cookie.name and set cookies.domain to a parent domain of \
                 {} and {}; it covers the session and the CSRF cookie, and Forseti needs both.",
                kratos_out.display(),
                site.host,
                kratos.host_str().unwrap_or_default(),
            )?;
        }
    }
    if smtp.as_ref().is_some_and(|relay| relay.port.is_none()) {
        writeln!(
            out,
            "\n--smtp-uri has no port. Kratos has no default for it and can't send mail until \
             courier.smtp.connection_uri in {} names one.",
            kratos_out.display()
        )?;
    }
    if let Some(doc) = &config {
        print_config_notes(out, args, doc, smtp.as_ref())?;
    } else if existing_token.is_none() {
        writeln!(
            out,
            "\n{forseti} has no [audit].webhook_token. Forseti refuses to boot without one, and it \
             has to accept the token in {kratos}'s hooks. Run\n  forseti-config rotate \
             webhook-token --kratos {kratos} --hydra {hydra} --forseti-config {forseti}\nor set \
             FORSETI_AUDIT__WEBHOOK_TOKEN to the token in those hooks.",
            forseti = forseti_out.display(),
            kratos = kratos_out.display(),
            hydra = hydra_out.display(),
        )?;
    }

    print_missing(&missing);

    writeln!(
        out,
        "\nVerify with: forseti-config check --kratos {} --hydra {} --forseti-config {}",
        kratos_out.display(),
        hydra_out.display(),
        forseti_out.display()
    )?;
    Ok(())
}

/// The built-in OAuth server's issuer is `[self].url`, and it takes only a bare origin.
fn require_origin(url: &str) -> anyhow::Result<()> {
    let parsed = parse_http_url("--forseti-url", url)?;
    if !is_bare_origin(parsed.as_str()) {
        anyhow::bail!(
            "invalid value for --forseti-url: with --standalone it is the OAuth issuer and can't \
             have a path, query, fragment or userinfo"
        );
    }
    Ok(())
}

fn run_standalone(
    args: &InitArgs,
    smtp: Option<&SmtpRelay>,
    listen: Option<SocketAddr>,
    forseti_out: &Path,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    if let Some(url) = &args.forseti_url {
        require_origin(url)?;
    }
    if smtp.is_some_and(SmtpRelay::sends_credentials_in_the_clear) {
        anyhow::bail!(
            "--smtp-uri has credentials and disables TLS. Forseti refuses to send them that way, \
             and the standalone build doesn't boot without mail"
        );
    }
    if forseti_out.exists() {
        anyhow::bail!(
            "{} already exists and is never overwritten, not even with --force; pass another path \
             with --forseti-out",
            forseti_out.display()
        );
    }

    let mut missing = Vec::new();
    let site = Site::new(args, &mut missing);
    let bind = listen.unwrap_or(SocketAddr::new(LOCALHOST, PUBLIC_PORT));
    let mut doc = render_config(args, &site, smtp, bind);
    if smtp.is_none() {
        missing.push("--smtp-uri".to_string());
    }
    if args.admin_email.is_none() {
        let email = or_placeholder(None, "ADMIN_EMAIL", "--admin-email", &mut missing);
        doc["admin"]["allowed_emails"] = value(toml_edit::Array::from_iter([email]));
    }
    write_file(out, forseti_out, |p| write_secret_file(p, &doc.to_string()))?;

    writeln!(
        out,
        "\nThe secrets in this file were generated with a CSPRNG and grant full session and token \
         control. Store the file securely, and back it up with the database: \
         [security].cookie_secret decrypts the signing keys and TOTP secrets stored there."
    )?;
    print_proxy_note(out, &doc)?;
    if let Some(relay) = smtp
        && !relay.kratos_only.is_empty()
    {
        writeln!(
            out,
            "\n[email] has no equivalent for {} in --smtp-uri. Forseti checks the relay's \
             certificate against {}.",
            relay.kratos_only.join(" and "),
            relay.host
        )?;
    }
    if args.forseti_db_url.is_none() {
        writeln!(
            out,
            "\n[database].url is a SQLite file in data/ under Forseti's working directory, beside \
             the webhook signing key; pass --forseti-db-url for another database."
        )?;
    }
    print_missing(&missing);
    writeln!(
        out,
        "\nVerify with: forseti-config check --standalone --forseti-config {}",
        forseti_out.display()
    )?;
    Ok(())
}

fn print_missing(missing: &[String]) {
    if missing.is_empty() {
        return;
    }
    eprintln!("\nINCOMPLETE: the following were not supplied and are CHANGEME_* placeholders.");
    eprintln!("Fill them in before deploying:");
    for m in missing {
        eprintln!("  - {m}");
    }
}

fn print_proxy_note(out: &mut dyn Write, doc: &DocumentMut) -> std::io::Result<()> {
    if doc.contains_key("proxy") {
        let bind = doc["self"]["bind"].as_str().unwrap_or_default();
        writeln!(
            out,
            "\nhttps also means a proxy in front of Forseti, so [proxy].trust_forwarded_for is on. \
             Only that proxy may reach {bind}: anyone else who can gets to choose the client IP \
             Forseti sees."
        )?;
    }
    Ok(())
}

fn print_config_notes(
    out: &mut dyn Write,
    args: &InitArgs,
    doc: &DocumentMut,
    smtp: Option<&SmtpRelay>,
) -> std::io::Result<()> {
    print_proxy_note(out, doc)?;
    if smtp.is_some_and(SmtpRelay::sends_credentials_in_the_clear) {
        writeln!(
            out,
            "\n[email] is off: --smtp-uri has credentials and disables TLS, and Forseti refuses to \
             boot with that. Kratos still sends its mail; Forseti sends no invites or claim codes."
        )?;
    }
    if let Some(relay) = smtp
        && !relay.kratos_only.is_empty()
    {
        writeln!(
            out,
            "\n[email] has no equivalent for {} in --smtp-uri, so only Kratos applies it. Forseti \
             checks the relay's certificate against {}.",
            relay.kratos_only.join(" and "),
            relay.host
        )?;
    }
    if args.admin_email.is_none() {
        writeln!(
            out,
            "\n[admin].allowed_emails is empty, so /admin is closed to everyone."
        )?;
    }
    if args.forseti_db_url.is_none() {
        writeln!(
            out,
            "\n[database].url is a SQLite file in Forseti's working directory; pass \
             --forseti-db-url for another database."
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use crate::cli::CheckArgs;

    pub(crate) const FULL_FLAGS: &[&str] = &[
        "--forseti-url=https://accounts.example.com",
        "--kratos-public-url=https://accounts.example.com/kratos",
        "--kratos-admin-url=http://kratos:4434",
        "--hydra-public-url=https://accounts.example.com/hydra",
        "--hydra-admin-url=http://hydra:4445",
        "--kratos-db-dsn=postgres://k:secret@db:5432/kratos",
        "--hydra-db-dsn=postgres://h:secret@db:5432/hydra",
        "--smtp-uri=smtps://user:pass@smtp.example.com:465",
    ];

    /// `kratos.yml` and `hydra.yml` as rendered for `flags`.
    pub(crate) fn rendered(flags: &[&str]) -> (String, String) {
        let args = InitArgs::from_flags(flags);
        let missing = &mut Vec::new();
        let site = Site::new(&args, missing);
        let ory = Ory::new(&args, random_hex_secret(), missing);
        (
            render_kratos(&args, &site, &ory, missing),
            render_hydra(&args, &site, &ory, missing),
        )
    }

    /// `init` into `dir` with `flags`; returns what it printed.
    pub(crate) fn init_in(dir: &Path, flags: &[&str]) -> anyhow::Result<String> {
        std::fs::create_dir_all(dir)?;
        let outs = [
            ("--kratos-out", "kratos.yml"),
            ("--hydra-out", "hydra.yml"),
            ("--forseti-out", "config.toml"),
        ]
        .map(|(flag, name)| format!("{flag}={}", dir.join(name).display()));
        let mut argv = flags.to_vec();
        argv.extend(outs.iter().map(String::as_str));
        let mut out = Vec::new();
        run(&InitArgs::from_flags(&argv), None, &mut out)?;
        Ok(String::from_utf8(out)?)
    }

    /// `init` into `dir` with every value supplied, plus `extra`.
    pub(crate) fn generate(dir: &Path, extra: &[&str]) -> String {
        init_in(dir, &[FULL_FLAGS, extra].concat()).unwrap()
    }

    /// `check --strict` over the files in `dir`.
    pub(crate) fn strict_check(dir: &Path) -> i32 {
        crate::check::check(&CheckArgs {
            paths: PathArgs {
                kratos: Some(dir.join("kratos.yml")),
                hydra: Some(dir.join("hydra.yml")),
                forseti_config: Some(dir.join("config.toml")),
                dry_run: false,
                yes: false,
                follow_symlink: false,
            },
            standalone: false,
            env_file: Vec::new(),
            strict: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::fixtures::{FULL_FLAGS, generate, init_in, rendered, strict_check};
    use super::*;
    use crate::yamlutil::{dig, dig_bool, dig_str, parse_yaml};

    fn tmp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("forseti-init-{}-{label}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        dir
    }

    fn read(dir: &Path, name: &str) -> String {
        std::fs::read_to_string(dir.join(name)).unwrap()
    }

    fn config(dir: &Path) -> DocumentMut {
        read(dir, "config.toml").parse().unwrap()
    }

    fn kratos(flags: &[&str]) -> Value {
        parse_yaml(&rendered(flags).0).expect("kratos yaml parses")
    }

    fn hydra(flags: &[&str]) -> Value {
        parse_yaml(&rendered(flags).1).expect("hydra yaml parses")
    }

    fn hooks<'a>(root: &'a Value, path: &[&str]) -> &'a [Value] {
        dig(root, &["selfservice", "flows"])
            .and_then(|flows| dig(flows, path)?.get("hooks")?.as_array())
            .unwrap_or_else(|| panic!("no hooks at {path:?}"))
    }

    fn hook_token(dir: &Path) -> String {
        let root = parse_yaml(&read(dir, "kratos.yml")).unwrap();
        crate::check::extract_hook_token(&root).unwrap()
    }

    #[test]
    fn generated_config_passes_own_linter() {
        let dir = tmp_dir("linter");
        generate(&dir, &["--smtp-from-name=Example Accounts"]);
        assert_eq!(strict_check(&dir), 0);
        for name in ["kratos.yml", "hydra.yml", "config.toml"] {
            assert!(!read(&dir, name).contains("CHANGEME"), "{name}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn every_audited_flow_reports_its_action_after_the_kratos_hooks() {
        let root = kratos(&[
            "--forseti-internal-url=http://forseti.internal:9081/",
            "--kratos-config-dir=/srv/x/",
        ]);
        let revoke: &[&str] = &["revoke_active_sessions"];
        let verified: &[&str] = &["require_verified_address"];
        let signup: &[&str] = &["session", "show_verification_ui"];
        let expected: [(&[&str], &[&str], &str); 13] = [
            (
                &["settings", "after", "password"],
                revoke,
                "password.changed",
            ),
            (&["settings", "after", "totp"], &[], "mfa.totp.enrolled"),
            (
                &["settings", "after", "lookup_secret"],
                &[],
                "mfa.lookup.regenerated",
            ),
            (
                &["settings", "after", "webauthn"],
                &[],
                "mfa.webauthn.added",
            ),
            (&["settings", "after", "profile"], &[], "profile.updated"),
            (&["recovery", "after"], &[], "password.recovered"),
            (&["verification", "after"], &[], "verification.completed"),
            (&["login", "after", "password"], verified, "auth.login"),
            (&["login", "after", "passkey"], verified, "auth.login"),
            (
                &["registration", "after", "password"],
                signup,
                "identity.created",
            ),
            (
                &["registration", "after", "passkey"],
                signup,
                "identity.created",
            ),
            (
                &["registration", "after", "webauthn"],
                signup,
                "identity.created",
            ),
            (
                &["registration", "after", "code"],
                signup,
                "identity.created",
            ),
        ];
        for (path, first, action) in expected {
            let (audit, before) = hooks(&root, path).split_last().unwrap();
            let before: Vec<_> = before
                .iter()
                .filter_map(|h| dig_str(h, &["hook"]))
                .collect();
            assert_eq!(before, first, "{path:?}");
            let url = format!("http://forseti.internal:9081/internal/audit/kratos?action={action}");
            assert_eq!(dig_str(audit, &["config", "url"]), Some(url.as_str()));
            assert_eq!(
                dig_str(audit, &["config", "body"]),
                Some("file:///srv/x/audit_event.jsonnet")
            );
        }
        assert_eq!(crate::check::collect_hook_tokens(&root).len(), 13);
        assert_eq!(
            root["identity"]["schemas"][0]["url"],
            "file:///srv/x/identity.schema.json"
        );
    }

    #[test]
    fn kratos_offers_passkey_and_code_next_to_link() {
        let root = kratos(FULL_FLAGS);
        for method in ["passkey", "code", "link"] {
            assert_eq!(
                dig_bool(&root, &["selfservice", "methods", method, "enabled"]),
                Some(true),
                "{method}"
            );
        }
        for method in ["passkey", "webauthn"] {
            assert_eq!(
                dig_str(
                    &root,
                    &["selfservice", "methods", method, "config", "rp", "id"]
                ),
                Some("accounts.example.com"),
                "{method}"
            );
        }
    }

    #[test]
    fn hydra_hands_the_device_flow_to_forseti() {
        let device = &hydra(FULL_FLAGS)["urls"]["device"];
        assert_eq!(
            device["verification"],
            "https://accounts.example.com/oauth/device"
        );
        assert_eq!(
            device["success"],
            "https://accounts.example.com/oauth/device/done"
        );
    }

    #[test]
    fn host_cookie_names_and_proxy_trust_need_https() {
        let kratos_name = &["session", "cookie", "name"];
        let hydra_name = &["serve", "cookies", "names", "session"];
        assert_eq!(
            dig_str(&kratos(FULL_FLAGS), kratos_name),
            Some("__Host-ory_kratos_session")
        );
        assert_eq!(
            dig_str(&hydra(FULL_FLAGS), hydra_name),
            Some("__Host-ory_hydra_session")
        );
        let http = &["--forseti-url=http://localhost:3000"];
        assert!(dig(&kratos(http), kratos_name).is_none());
        assert!(dig(&hydra(http), hydra_name).is_none());

        let dir = tmp_dir("proxy");
        let out = generate(&dir, &[]);
        assert_eq!(
            config(&dir)["proxy"]["trust_forwarded_for"].as_bool(),
            Some(true)
        );
        assert!(out.contains("trust_forwarded_for is on"), "{out}");
        std::fs::remove_dir_all(&dir).ok();
        init_in(&dir, http).unwrap();
        assert!(!config(&dir).contains_key("proxy"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn generated_recovery_never_revokes_sessions() {
        let root = kratos(&[]);
        assert!(crate::check::check_recovery_hooks(&root).is_empty());
    }

    #[test]
    fn hydra_is_reached_directly_and_front_proxied_under_the_forseti_url() {
        let dir = tmp_dir("hydra");
        generate(&dir, &[]);
        let doc = config(&dir);
        let hydra = |key: &str| doc["hydra"][key].as_str();
        assert_eq!(hydra("public_url"), Some("http://hydra:4444"));
        assert_eq!(hydra("admin_url"), Some("http://hydra:4445"));
        assert_eq!(hydra("issuer"), Some("https://accounts.example.com/hydra"));
        assert_eq!(doc["hydra"]["front_proxy"].as_bool(), Some(true));
        std::fs::remove_dir_all(&dir).ok();

        init_in(
            &dir,
            &[
                "--forseti-url=https://accounts.example.com",
                "--hydra-public-url=https://hydra.example.com",
                "--hydra-internal-url=http://10.0.0.7:14444/",
            ],
        )
        .unwrap();
        let doc = config(&dir);
        assert_eq!(
            doc["hydra"]["public_url"].as_str(),
            Some("http://10.0.0.7:14444")
        );
        assert_eq!(doc["hydra"]["front_proxy"].as_bool(), Some(false));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn binds_follow_the_internal_url_and_listen() {
        let url = |u: &str| Url::parse(u).unwrap();
        for (internal, own, audit) in [
            ("http://forseti:8081", "0.0.0.0:3000", "0.0.0.0:8081"),
            ("http://10.0.0.5:9000", "0.0.0.0:3000", "0.0.0.0:9000"),
            ("http://localhost:8081", "127.0.0.1:3000", "127.0.0.1:8081"),
            ("http://127.0.0.1:8081", "127.0.0.1:3000", "127.0.0.1:8081"),
            ("http://[::1]:8081", "127.0.0.1:3000", "[::1]:8081"),
        ] {
            assert_eq!(
                binds(&url(internal)),
                (own.parse().unwrap(), audit.parse().unwrap()),
                "{internal}"
            );
        }

        let dir = tmp_dir("listen");
        generate(
            &dir,
            &[
                "--forseti-internal-url=http://127.0.0.1:8081",
                "--listen=0.0.0.0:8300",
            ],
        );
        let doc = config(&dir);
        assert_eq!(doc["self"]["bind"].as_str(), Some("0.0.0.0:8300"));
        assert_eq!(doc["internal"]["bind"].as_str(), Some("127.0.0.1:8081"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn smtp_uri_fills_the_email_section() {
        let email = |uri: &str| {
            let dir = tmp_dir("smtp");
            let out = generate(&dir, &[]);
            assert!(!out.contains("[email] is off"), "{out}");
            std::fs::remove_dir_all(&dir).ok();
            let mut flags = FULL_FLAGS[..7].to_vec();
            let flag = format!("--smtp-uri={uri}");
            flags.push(&flag);
            let out = init_in(&dir, &flags).unwrap();
            let email = config(&dir)["email"].clone();
            let kratos = parse_yaml(&read(&dir, "kratos.yml")).unwrap();
            assert_eq!(
                dig_str(&kratos, &["courier", "smtp", "connection_uri"]),
                Some(uri)
            );
            assert_eq!(
                dig_str(&kratos, &["courier", "smtp", "from_address"]),
                Some("no-reply@accounts.example.com")
            );
            assert_eq!(
                email["from_address"].as_str(),
                Some("no-reply@accounts.example.com")
            );
            std::fs::remove_dir_all(&dir).ok();
            (email, out)
        };

        let (e, _) = email("smtps://us%40er:p%40ss%2Fw+rd@smtp.example.com:465");
        assert_eq!(e["enabled"].as_bool(), Some(true));
        assert_eq!(e["provider"].as_str(), Some("smtp"));
        assert_eq!(e["host"].as_str(), Some("smtp.example.com"));
        assert_eq!(e["port"].as_integer(), Some(465));
        assert_eq!(e["tls"].as_str(), Some("implicit"));
        assert_eq!(e["user"].as_str(), Some("us@er"));
        assert_eq!(e["pass"].as_str(), Some("p@ss/w+rd"));

        let (e, _) = email("smtp://u:p@smtp.example.com:587/");
        assert_eq!(e["tls"].as_str(), Some("start_tls"));

        let (e, out) = email("smtp://mail:1025/?disable_starttls=true");
        assert_eq!(e["tls"].as_str(), Some("none"));
        assert_eq!(e["enabled"].as_bool(), Some(true));
        assert!(e.get("user").is_none());
        assert!(!out.contains("[email] is off"), "{out}");

        let (e, out) = email("smtp://u:p@mail:1025/?disable_starttls=true");
        assert_eq!(e["enabled"].as_bool(), Some(false));
        assert!(out.contains("[email] is off"), "{out}");
    }

    #[test]
    fn an_ipv6_smtp_host_loses_its_brackets() {
        let relay = SmtpRelay::parse("smtps://u:p@[2001:db8::25]:465").unwrap();
        assert_eq!(relay.host, "2001:db8::25");
        assert_eq!((relay.port, relay.tls), (Some(465), "implicit"));
        let relay = SmtpRelay::parse("smtp://[::1]/?disable_starttls=1").unwrap();
        assert_eq!(relay.host, "::1");
        assert_eq!((relay.port, relay.tls), (None, "none"));
    }

    #[test]
    fn smtp_uri_parts_only_one_side_handles_are_reported() {
        let printed = |uri: &str| {
            let dir = tmp_dir("smtp-notes");
            let out = init_in(&dir, &[&format!("--smtp-uri={uri}")]).unwrap();
            std::fs::remove_dir_all(&dir).ok();
            out
        };
        let out = printed("smtps://smtp.example.com");
        assert!(out.contains("--smtp-uri has no port"), "{out}");
        let out = printed("smtps://10.0.0.5:465/?skip_ssl_verify=true&server_name=mx.example.com");
        assert!(!out.contains("has no port"), "{out}");
        assert!(
            out.contains("no equivalent for skip_ssl_verify and server_name"),
            "{out}"
        );
        for uri in [
            "smtps://h:465/?skip_ssl_verify=false",
            "smtp://h:25/?disable_starttls=true&skip_ssl_verify=true",
        ] {
            assert!(!printed(uri).contains("no equivalent"), "{uri}");
        }
    }

    #[test]
    fn kratos_on_its_own_host_needs_a_cookie_domain() {
        let printed = |forseti: &str, kratos: &str| {
            let dir = tmp_dir("cookie-domain");
            let flags = [
                format!("--forseti-url={forseti}"),
                format!("--kratos-public-url={kratos}"),
            ];
            let out = init_in(&dir, &[&flags[0], &flags[1]]).unwrap();
            std::fs::remove_dir_all(&dir).ok();
            out
        };
        let split = "https://kratos.example.com";
        let out = printed("https://accounts.example.com", split);
        assert!(out.contains("set cookies.domain"), "{out}");
        let same = printed(
            "https://accounts.example.com",
            "https://accounts.example.com/kratos",
        );
        assert!(!same.contains("cookies.domain"), "{same}");
        let http = printed("http://accounts.example.com", split);
        assert!(!http.contains("cookies.domain"), "{http}");
    }

    #[test]
    fn listeners_cannot_share_a_port() {
        let dir = tmp_dir("port");
        for (internal, listen) in [
            ("http://forseti:3000", None),
            ("http://127.0.0.1:3000", None),
            ("http://forseti:8081", Some("127.0.0.1:8081")),
            ("http://127.0.0.1:8081", Some("0.0.0.0:8081")),
            ("http://127.0.0.1:8081", Some("[::]:8081")),
        ] {
            let mut flags = vec![format!("--forseti-internal-url={internal}")];
            flags.extend(listen.map(|l| format!("--listen={l}")));
            let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
            let err = init_in(&dir, &flags).unwrap_err().to_string();
            assert!(err.contains("can't share a port"), "{err}");
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        }
        init_in(
            &dir,
            &[
                "--forseti-internal-url=http://127.0.0.1:8081",
                "--listen=10.0.0.5:8081",
            ],
        )
        .unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_config_toml_path_falls_back_in_order() {
        let args = |flags: &[&str]| InitArgs::from_flags(flags);
        let env = Some(Path::new("/srv/forseti.toml"));
        let out = "--forseti-out=/a/mine.toml";
        assert_eq!(forseti_out(&args(&[out]), env), Path::new("/a/mine.toml"));
        let beside = args(&["--kratos-out=/out/kratos.yml"]);
        assert_eq!(forseti_out(&beside, env), Path::new("/srv/forseti.toml"));
        for unset in [None, Some(Path::new(""))] {
            assert_eq!(forseti_out(&beside, unset), Path::new("/out/config.toml"));
            assert_eq!(forseti_out(&args(&[]), unset), Path::new("config.toml"));
        }
    }

    #[test]
    fn the_configured_config_toml_supplies_the_token() {
        let dir = tmp_dir("configured");
        std::fs::create_dir_all(&dir).unwrap();
        let toml = dir.join("elsewhere.toml");
        std::fs::write(&toml, "[audit]\nwebhook_token = \"configured-token\"\n").unwrap();
        let args = InitArgs::from_flags(&[
            &format!("--kratos-out={}", dir.join("kratos.yml").display()),
            &format!("--hydra-out={}", dir.join("hydra.yml").display()),
        ]);
        run(&args, Some(&toml), &mut Vec::new()).unwrap();
        assert_eq!(hook_token(&dir), "configured-token");
        assert!(!dir.join("config.toml").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn two_outputs_in_one_file_are_refused() {
        use std::os::unix::fs::symlink;
        let dir = tmp_dir("shared");
        std::fs::create_dir_all(dir.join("a")).unwrap();
        let config = dir.join("config.toml");
        let at = |name: &str| dir.join(name).display().to_string();
        symlink("config.toml", dir.join("link.yml")).unwrap();
        symlink("link.yml", dir.join("link2.yml")).unwrap();
        symlink(&dir, dir.join("dirlink")).unwrap();

        let refused = |kratos: &str, hydra: &str| {
            let args = InitArgs::from_flags(&[
                "--force",
                &format!("--kratos-out={kratos}"),
                &format!("--hydra-out={hydra}"),
                &format!("--forseti-out={}", config.display()),
            ]);
            let err = run(&args, None, &mut Vec::new()).unwrap_err().to_string();
            assert!(err.contains("would hold both"), "{hydra}: {err}");
            assert!(!dir.join("kratos.yml").exists(), "{hydra}");
        };
        let shared = [
            at("config.toml"),
            at("./config.toml"),
            at("a/../config.toml"),
            at("dirlink/config.toml"),
            at("link.yml"),
            at("link2.yml"),
            at("kratos.yml"),
            at("identity.schema.json"),
            at("a/../audit_event.jsonnet"),
        ];
        for hydra in &shared {
            refused(&at("kratos.yml"), hydra);
        }
        refused(&at("link.yml"), &at("hydra.yml"));
        assert!(!config.exists());

        let body = "[audit]\nwebhook_token = \"mine\"\n";
        std::fs::write(&config, body).unwrap();
        std::fs::hard_link(&config, dir.join("hard.yml")).unwrap();
        for hydra in shared.iter().chain([&at("hard.yml")]) {
            refused(&at("kratos.yml"), hydra);
        }
        assert_eq!(std::fs::read_to_string(&config).unwrap(), body);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_new_config_toml_shares_its_token_with_the_hooks() {
        let dir = tmp_dir("token-new");
        generate(&dir, &[]);
        let token = webhook_token_entries(&config(&dir));
        assert_eq!(token, [hook_token(&dir)]);
        assert_eq!(token[0].len(), 64);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn existing_files_are_kept_and_the_hooks_use_their_token() {
        let dir = tmp_dir("token-existing");
        std::fs::create_dir_all(&dir).unwrap();
        let files = [
            (
                "config.toml",
                "# mine\n[audit]\nwebhook_token = [ \"first-token\", \"second-token\" ]\n",
            ),
            ("identity.schema.json", "{ \"mine\": true }"),
            ("audit_event.jsonnet", "function(ctx) {}"),
            ("kratos.yml", "old: true\n"),
        ];
        for (name, body) in files {
            std::fs::write(dir.join(name), body).unwrap();
        }
        let out = generate(&dir, &["--force"]);
        for (name, body) in &files[..3] {
            assert_eq!(read(&dir, name), *body, "{name}");
            let line = format!("Kept {}", dir.join(name).display());
            assert!(out.contains(&line), "{out}");
        }
        assert_eq!(hook_token(&dir), "first-token");
        assert!(!out.contains("no [audit].webhook_token"), "{out}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_config_toml_without_a_token_is_left_alone_and_reported() {
        for body in [
            "[self]\nurl = \"https://a.example\"\n",
            "[audit]\nwebhook_token = \"\"\n",
        ] {
            let dir = tmp_dir("token-absent");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("config.toml"), body).unwrap();
            let out = generate(&dir, &[]);
            assert_eq!(read(&dir, "config.toml"), body);
            assert_eq!(hook_token(&dir).len(), 64);
            assert!(out.contains("forseti-config rotate webhook-token"), "{out}");
            assert!(out.contains("FORSETI_AUDIT__WEBHOOK_TOKEN"), "{out}");
            assert!(!out.contains(&hook_token(&dir)), "token printed: {out}");
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn a_refused_run_writes_nothing() {
        let entries = |dir: &Path| std::fs::read_dir(dir).unwrap().count();
        for flag in [
            "--forseti-url=accounts.example.com",
            "--forseti-internal-url=forseti:8081",
            "--kratos-config-dir=etc/kratos",
            "--listen=3000",
            "--forseti-db-url=mysql://db/forseti",
            "--admin-email=admin",
            "--smtp-uri=http://smtp.example.com",
            "--smtp-uri=smtp://h:1025\nrequired_aal: aal1",
        ] {
            let dir = tmp_dir("refused");
            let err = init_in(&dir, &[flag]).unwrap_err().to_string();
            assert!(err.contains(flag.split_once('=').unwrap().0), "{err}");
            assert_eq!(entries(&dir), 0, "{flag}");
        }

        let dir = tmp_dir("refused-files");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.toml"), "not toml").unwrap();
        init_in(&dir, &[]).unwrap_err();
        assert_eq!(entries(&dir), 1);
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        std::fs::write(dir.join("hydra.yml"), "").unwrap();
        let err = init_in(&dir, &[]).unwrap_err().to_string();
        assert!(err.contains("--force"), "{err}");
        assert_eq!(entries(&dir), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    fn standalone(dir: &Path, flags: &[&str]) -> anyhow::Result<String> {
        std::fs::create_dir_all(dir)?;
        let config = format!("--forseti-out={}", dir.join("config.toml").display());
        let url = "--forseti-url=https://accounts.example.com/";
        let args = InitArgs::from_flags(&[&["--standalone", url, &config], flags].concat());
        let mut out = Vec::new();
        run(&args, None, &mut out)?;
        Ok(String::from_utf8(out)?)
    }

    #[test]
    fn standalone_writes_only_a_complete_config_toml() {
        let dir = tmp_dir("standalone");
        let out = standalone(
            &dir,
            &[
                "--smtp-uri=smtp://u:p%40ss@smtp.example.com:587",
                "--admin-email=ops@example.com",
            ],
        )
        .unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let doc = config(&dir);
        let sections: Vec<_> = doc.iter().map(|(name, _)| name).collect();
        assert_eq!(
            sections,
            [
                "self", "proxy", "brand", "admin", "database", "security", "audit", "email"
            ]
        );
        for (section, key, expected) in [
            ("self", "url", "https://accounts.example.com"),
            ("self", "bind", "127.0.0.1:3000"),
            ("brand", "name", "Forseti"),
            ("database", "url", "sqlite://data/forseti.db"),
            ("email", "from_address", "no-reply@accounts.example.com"),
            ("email", "host", "smtp.example.com"),
            ("email", "pass", "p@ss"),
        ] {
            assert_eq!(doc[section][key].as_str(), Some(expected), "{key}");
        }
        assert_eq!(doc["email"]["enabled"].as_bool(), Some(true));
        assert_eq!(
            doc["admin"]["allowed_emails"][0].as_str(),
            Some("ops@example.com")
        );
        let secret = |section: &str, key: &str| doc[section][key].as_str().unwrap().to_string();
        let (cookie, salt) = (
            secret("security", "cookie_secret"),
            secret("audit", "ip_salt"),
        );
        assert_eq!((cookie.len(), salt.len()), (64, 64));
        assert_ne!(cookie, salt);
        assert!(doc["audit"].get("webhook_token").is_none());
        assert!(!doc.to_string().contains("CHANGEME"));
        assert!(!out.contains(&cookie) && !out.contains("Kratos"), "{out}");
        let path = dir.join("config.toml");
        let verify = format!("check --standalone --forseti-config {}", path.display());
        assert!(
            out.trim_end()
                .ends_with(&format!("Verify with: forseti-config {verify}")),
            "{out}"
        );
        let argv = ["forseti-config"]
            .into_iter()
            .chain(verify.split(' '))
            .chain(["--strict"]);
        let cli = <crate::cli::Cli as clap::Parser>::try_parse_from(argv).unwrap();
        let Some(crate::cli::ConfigCmd::Check(args)) = cli.cmd else {
            panic!("not a check command")
        };
        assert_eq!(crate::check::check(&args), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::metadata(dir.join("config.toml")).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let before = read(&dir, "config.toml");
        let err = standalone(&dir, &["--force"]).unwrap_err().to_string();
        assert!(err.contains("never overwritten"), "{err}");
        assert_eq!(read(&dir, "config.toml"), before);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn standalone_values_follow_the_flags() {
        let dir = tmp_dir("standalone-flags");
        let out = standalone(
            &dir,
            &[
                "--listen=0.0.0.0:3000",
                "--forseti-db-url=postgres://f:pw@db/forseti",
                "--smtp-uri=smtps://smtp.example.com/?skip_ssl_verify=true",
            ],
        )
        .unwrap();
        let doc = config(&dir);
        assert_eq!(doc["self"]["bind"].as_str(), Some("0.0.0.0:3000"));
        assert_eq!(
            doc["database"]["url"].as_str(),
            Some("postgres://f:pw@db/forseti")
        );
        assert!(
            out.contains("no equivalent for skip_ssl_verify in --smtp-uri. Forseti checks"),
            "{out}"
        );
        std::fs::remove_dir_all(&dir).ok();

        standalone(&dir, &[]).unwrap();
        let doc = config(&dir);
        assert_eq!(doc["email"]["host"].as_str(), Some("CHANGEME_SMTP_HOST"));
        assert_eq!(
            doc["admin"]["allowed_emails"][0].as_str(),
            Some("CHANGEME_ADMIN_EMAIL")
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn standalone_refuses_a_config_the_build_would_not_boot_on() {
        let dir = tmp_dir("standalone-refused");
        let clear = "--smtp-uri=smtp://u:p@mail:1025/?disable_starttls=true";
        let err = standalone(&dir, &[clear]).unwrap_err().to_string();
        assert!(err.contains("disables TLS"), "{err}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        for url in [
            "https://a.example/auth",
            "https://a.example/?x=1",
            "https://a.example/#x",
            "https://u:p@a.example",
        ] {
            assert!(require_origin(url).is_err(), "{url}");
        }
        for url in ["http://localhost:13100", "https://a.example/"] {
            require_origin(url).unwrap();
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_values_become_placeholders() {
        let dir = tmp_dir("placeholders");
        init_in(&dir, &[]).unwrap();
        let doc = config(&dir);
        for (section, key) in [
            ("self", "url"),
            ("kratos", "public_url"),
            ("kratos", "admin_url"),
            ("hydra", "public_url"),
            ("hydra", "admin_url"),
            ("hydra", "issuer"),
            ("email", "host"),
        ] {
            let v = doc[section][key].as_str().unwrap();
            assert!(v.starts_with("CHANGEME_"), "[{section}].{key} = {v}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn malicious_value_cannot_inject_sibling_key() {
        // Even without `validate`, the quoting must keep the value in scalar
        // position so settings.required_aal stays highest_available.
        let root = kratos(&[
            "--smtp-uri=smtp://h:1025\nselfservice:\n  flows:\n    settings:\n      required_aal: aal1",
        ]);
        assert_eq!(
            dig_str(&root, &["selfservice", "flows", "settings", "required_aal"]),
            Some("highest_available"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn files_with_secrets_are_0600_and_only_force_overwrites() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tmp_dir("modes");
        let assert_modes = || {
            for name in ["kratos.yml", "hydra.yml", "config.toml"] {
                let mode = std::fs::metadata(dir.join(name))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
        };
        generate(&dir, &[]);
        assert_modes();
        let before = read(&dir, "kratos.yml");
        init_in(&dir, FULL_FLAGS).unwrap_err();
        assert_eq!(read(&dir, "kratos.yml"), before);

        generate(&dir, &["--force"]);
        assert_ne!(read(&dir, "kratos.yml"), before);
        assert_modes();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn generated_configs_are_comment_free() {
        let (k, h) = rendered(&[]);
        for (name, body) in [("kratos", &k), ("hydra", &h)] {
            assert!(
                !body.lines().any(|l| l.trim_start().starts_with('#')),
                "{name} still has comments"
            );
        }
    }
}
