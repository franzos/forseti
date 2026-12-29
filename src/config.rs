//! Runtime configuration for Forseti.
//!
//! Loaded from `config.toml` at the repo root (or `$FORSETI_CONFIG_PATH` if set),
//! with environment-variable overrides under the `FORSETI_` prefix using a
//! double-underscore separator (e.g. `FORSETI_KRATOS__PUBLIC_URL`).

use anyhow::Context;
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use serde::Deserialize;
use serde::de::IgnoredAny;

/// Top-level application configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[cfg(feature = "identity-ory")]
    pub kratos: KratosConfig,
    #[cfg(feature = "oauth-ory")]
    pub hydra: HydraConfig,
    #[serde(rename = "self")]
    pub self_: SelfConfig,
    pub brand: BrandConfig,
    /// Dashboard "Your apps" cards. Optional; section is omitted when empty.
    #[serde(default)]
    pub apps: Vec<AppEntry>,
    /// OAuth2 scope descriptions surfaced on the consent screen.
    #[serde(default)]
    pub oauth: OAuthConfig,
    /// Admin-surface configuration. An empty allowlist closes `/admin/*` until the operator opts in.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Forseti-owned database. Defaulted so a fresh checkout boots against a local sqlite file.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// Audit log configuration. Usable on defaults except `webhook_token`, required for the Kratos receiver.
    #[serde(default)]
    pub audit: AuditConfig,
    /// Internal HTTP listener for machine-to-machine endpoints; separate so the trust boundary is set at the network layer.
    #[serde(default)]
    pub internal: InternalConfig,
    /// Commercial-tier license gate. All fields optional; OSS ships unlicensed with an upsell on gated features.
    #[serde(default)]
    pub license: LicenseConfig,
    /// Identity-management knobs.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// Provider config for Forseti-originated mail (invite + claim-email); Kratos's courier handles its own self-service mail.
    /// `None` (no `[email]` section) or `enabled = false` refuses org invites; the other send sites log + skip.
    #[serde(default)]
    pub email: Option<EmailConfig>,
    /// Forseti-owned member profiles. Off by default; leave off where org-mates shouldn't see each other's data.
    #[serde(default)]
    pub profiles: ProfilesConfig,
    /// Outbound webhook signing (account-deletion fan-out). Payloads are RFC 8417 SETs (EdDSA or ES384); key auto-generated on first boot.
    #[serde(default)]
    pub webhook: WebhookConfig,
    /// Per-IP rate limits for `/claim-email` + `/claim-email/confirm`.
    #[serde(default)]
    pub claim_email: ClaimEmailConfig,
    /// Per-IP rate limits for `/handoff*` plus referrer-cookie TTL; caps probing of which `client_id`s exist in Hydra.
    #[serde(default)]
    pub handoff: HandoffConfig,
    /// One-shot flash cookie + `secret_reveals` row TTLs.
    #[serde(default)]
    pub flash: FlashConfig,
    /// Organizations subsystem knobs (active-org cookie TTL, invite expiry).
    #[serde(default)]
    pub orgs: OrgsConfig,
    /// Accounts subsystem knobs (known-accounts device-chooser cookie TTL).
    #[serde(default)]
    pub accounts: AccountsConfig,
    /// SAML SSO bridge. `None` (default) = feature fully off.
    #[serde(default)]
    pub saml: Option<SamlConfig>,
    /// Whether Forseti sits behind a reverse proxy that strips and re-adds forwarded-for headers.
    /// Consumed by the audit middleware (client IP) and the per-IP rate limiters.
    #[serde(default)]
    pub proxy: ProxyConfig,
    /// Operator-supplied secret material (today only `cookie_secret`).
    #[serde(default)]
    pub security: SecurityConfig,
    /// POSIX account materialisation (Linux auth): uid/gid bands, shell, home prefix, free-tier seat cap.
    #[serde(default)]
    pub posix: PosixConfig,
    /// Prometheus scrape gate for `/metrics` (internal listener only, commercial `observability` feature).
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// Per-IP + global rate limits for `/registration`, applying to every Kratos-flow registration (not just external orgs).
    #[serde(default)]
    pub auth: AuthConfig,
    /// Operator-editable legal pages (privacy/terms/imprint). Optional; unset serves the shipped English defaults.
    #[serde(default)]
    pub legal: LegalConfig,
}

/// Legal-pages override. `dir`, when set, is a directory the operator drops
/// `{doc}.{locale}.md` files into (e.g. `privacy.de.md`); unset serves the
/// embedded English defaults. Validated at boot: a set-but-missing directory
/// hard-fails rather than silently falling through to the defaults.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct LegalConfig {
    pub dir: Option<String>,
}

impl LegalConfig {
    fn validate(&self) -> anyhow::Result<()> {
        let Some(dir) = self.dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let meta = std::fs::metadata(dir)
            .map_err(|e| anyhow::anyhow!("[legal].dir {dir:?} is not readable: {e}"))?;
        if !meta.is_dir() {
            anyhow::bail!("[legal].dir {dir:?} exists but is not a directory");
        }
        Ok(())
    }
}

/// Operator-supplied secrets. `cookie_secret` seeds the HMAC keys for every Forseti-signed cookie;
/// one secret or a list ([`CookieSecrets`]), each a hex string (`openssl rand -hex 32`) or raw
/// bytes, falling back to a per-boot ephemeral key when unset.
/// `frame_ancestors` and `x_frame_options` drive the browser-facing security headers (`src/app.rs`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    pub cookie_secret: Option<CookieSecrets>,
    /// CSP `frame-ancestors` value. `'self'` blocks third-party framing while
    /// leaving same-origin iframes (e.g. embedded widgets) working.
    #[serde(default = "default_frame_ancestors")]
    pub frame_ancestors: String,
    /// Emit `X-Frame-Options: SAMEORIGIN` alongside `frame-ancestors` for
    /// browsers that predate CSP2 frame-ancestors support.
    #[serde(default = "default_true")]
    pub x_frame_options: bool,
    /// Extra `form-action` origins, for destinations Forseti can't derive.
    /// Kratos's own origin, Hydra's, each OAuth client's registered redirect
    /// URIs and the four built-in social providers are already covered; this
    /// is for a provider added to `kratos.yml` by hand, or a host one of them
    /// bounces through.
    #[serde(default)]
    pub extra_form_action: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            cookie_secret: None,
            frame_ancestors: default_frame_ancestors(),
            x_frame_options: default_true(),
            extra_form_action: Vec::new(),
        }
    }
}

/// `[security].cookie_secret`: one secret (string) or a list (array). The first entry seals,
/// signs and MACs; every entry opens and verifies.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum CookieSecrets {
    One(String),
    Many(Vec<String>),
}

impl std::fmt::Debug for CookieSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[redacted; {} entries]", self.entries().len())
    }
}

impl CookieSecrets {
    pub fn entries(&self) -> &[String] {
        match self {
            CookieSecrets::One(s) => std::slice::from_ref(s),
            CookieSecrets::Many(v) => v.as_slice(),
        }
    }

    /// True for a blank string or `[]`.
    pub fn is_unset(&self) -> bool {
        match self {
            CookieSecrets::One(s) => s.trim().is_empty(),
            CookieSecrets::Many(v) => v.is_empty(),
        }
    }
}

impl From<&str> for CookieSecrets {
    fn from(s: &str) -> Self {
        CookieSecrets::One(s.to_string())
    }
}

fn default_frame_ancestors() -> String {
    "'self'".to_string()
}

fn default_true() -> bool {
    true
}

/// Deployment-shape proxy trust. Flip on only when Forseti's listener is
/// reachable solely through a reverse proxy that appends the peer address
/// to `X-Forwarded-For`. See `docs/operator-guide-proxy.md`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub trust_forwarded_for: bool,
    /// Number of proxies between the client and Forseti, each appending one
    /// `X-Forwarded-For` entry. The client is the entry this many from the
    /// right; anything further left is caller-supplied and ignored. `0` is
    /// treated as `1`.
    pub trusted_hops: u8,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            trust_forwarded_for: false,
            trusted_hops: 1,
        }
    }
}

/// POSIX account materialisation knobs. Drives uid/gid allocation and
/// the default shell/home shape when Forseti backs a Linux host's auth.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct PosixConfig {
    /// First uid handed out; accounts allocate monotonically from here.
    pub uid_base: u32,
    /// First gid handed out for auto-created primary/org groups.
    pub gid_base: u32,
    /// Size of the user uid band starting at `uid_base`.
    #[serde(default = "default_user_uid_size")]
    pub user_uid_size: u32,
    /// Size of the user-private gid band starting at `gid_base`.
    #[serde(default = "default_user_gid_size")]
    pub user_gid_size: u32,
    /// Base of the team-gid band. MUST be disjoint from the user gid band.
    #[serde(default = "default_group_gid_base")]
    pub group_gid_base: u32,
    /// Size of the team-gid band.
    #[serde(default = "default_group_gid_size")]
    pub group_gid_size: u32,
    pub default_shell: String,
    /// Home dir is `{home_prefix}/{username}` unless overridden per account.
    pub home_prefix: String,
    /// Free-tier seat cap when no commercial `max_seats` applies.
    pub free_seats: u32,
    /// Confidential OAuth client id Forseti drives the RFC 8628 device grant
    /// as for Linux PAM auth. Created (if absent) by `posix-init-client`.
    pub pam_client_id: String,
    /// Client secret for `pam_client_id`. `None` = let `posix-init-client` mint one (revealed once).
    pub pam_client_secret: Option<Redacted>,
    /// Wall-clock cap (seconds) on a device-auth poll loop. Kept below sshd's `LoginGraceTime` (120s) so an abandoned flow can't pin the login.
    pub device_poll_cap_secs: u64,
    /// `iat` freshness window (seconds) for the device id_token; a replay guard layered on top of `exp`.
    pub id_token_iat_window_secs: u64,
    /// `auth_time` freshness window (seconds) for `force_mfa` hosts; an hours-old AAL2 session shouldn't grant root.
    pub mfa_auth_time_window_secs: u64,
    /// Expected `iss` on the device id_token when it differs from the general issuer config.
    /// Narrow override: [posix].hydra_issuer → [hydra].issuer → [hydra].public_url.
    #[serde(default)]
    pub hydra_issuer: Option<String>,
    /// Master switch for offline auth. Off hides the offline-passphrase surface and provisions no verifiers.
    pub offline_auth_enabled: bool,
    /// TTL (hours) on each provisioned offline verifier; bounds the offline window on a partitioned host.
    pub offline_ttl_hours: u64,
    /// Hard cap (hours) on offline-credential use measured from the last successful online auth, regardless of TTL refreshes.
    pub offline_max_lifetime_hours: u64,
    /// Server-side floor on offline passphrase length; never below [`posix::offline::OFFLINE_MIN_LEN`] (8).
    pub offline_min_len: usize,
    /// Per-client cap on offline-passphrase saves per hour. Each save runs
    /// Argon2id at m=64MiB/t=3, so an unbounded endpoint is a memory-and-CPU
    /// amplifier. `0` disables the limiter.
    #[serde(default = "default_offline_saves_per_hour")]
    pub offline_saves_per_hour: u32,
    /// How many offline-passphrase hashes may run at once, process-wide.
    /// Small on purpose: each one reserves 64 MiB. Saturation returns 503.
    #[serde(default = "default_offline_hash_concurrency")]
    pub offline_hash_concurrency: usize,
    /// Per-source-IP cap on `/posix/v1/*` requests per minute. It runs before
    /// host auth, so hosts behind one NAT share a bucket. `0` disables the limiter.
    #[serde(default = "default_resolver_rate_per_minute")]
    pub resolver_rate_per_minute: u32,
}

fn default_offline_saves_per_hour() -> u32 {
    10
}

fn default_resolver_rate_per_minute() -> u32 {
    600
}

fn default_offline_hash_concurrency() -> usize {
    2
}

impl Default for PosixConfig {
    fn default() -> Self {
        Self {
            uid_base: 1_000_000,
            gid_base: 2_000_000, // disjoint from uid space so uids/gids never numerically collide
            user_uid_size: 1_000_000,
            user_gid_size: 1_000_000,
            group_gid_base: 3_000_000,
            group_gid_size: 1_000_000,
            default_shell: "/bin/sh".to_string(), // Guix has no /bin/bash
            home_prefix: "/home".to_string(),
            free_seats: 25,
            pam_client_id: "forseti-linux-pam".to_string(),
            pam_client_secret: None,
            device_poll_cap_secs: 90,
            id_token_iat_window_secs: 120,
            mfa_auth_time_window_secs: 300,
            hydra_issuer: None,
            offline_auth_enabled: true,
            offline_ttl_hours: 24,
            offline_max_lifetime_hours: 168,
            offline_min_len: 8,
            offline_saves_per_hour: default_offline_saves_per_hour(),
            offline_hash_concurrency: default_offline_hash_concurrency(),
            resolver_rate_per_minute: default_resolver_rate_per_minute(),
        }
    }
}

fn default_user_uid_size() -> u32 {
    1_000_000
}
fn default_user_gid_size() -> u32 {
    1_000_000
}
fn default_group_gid_base() -> u32 {
    3_000_000
}
fn default_group_gid_size() -> u32 {
    1_000_000
}

impl PosixConfig {
    /// Hard invariants: every band must fit below `i32::MAX` (the
    /// `posix_sequences.next` column is an i32, and a band top above it would
    /// wrap to a negative id), and the user-private gid band and the team-gid
    /// band must be disjoint intervals, else a team gid could numerically
    /// collide with a user gid on a host (cross-group ownership collision).
    pub fn validate_bands(&self) -> anyhow::Result<()> {
        for (base_knob, size_knob, base, size) in [
            (
                "uid_base",
                "user_uid_size",
                self.uid_base,
                self.user_uid_size,
            ),
            (
                "gid_base",
                "user_gid_size",
                self.gid_base,
                self.user_gid_size,
            ),
            (
                "group_gid_base",
                "group_gid_size",
                self.group_gid_base,
                self.group_gid_size,
            ),
        ] {
            let end = base.saturating_add(size);
            anyhow::ensure!(
                end <= i32::MAX as u32,
                "[posix].{base_knob} + {size_knob} = {end} exceeds the {} id ceiling; ids would wrap negative",
                i32::MAX
            );
        }

        let user_gid_end = self.gid_base.saturating_add(self.user_gid_size);
        let team_gid_end = self.group_gid_base.saturating_add(self.group_gid_size);
        let disjoint = user_gid_end <= self.group_gid_base || team_gid_end <= self.gid_base;
        anyhow::ensure!(
            disjoint,
            "posix gid bands overlap: user [{}, {}) vs team [{}, {})",
            self.gid_base,
            user_gid_end,
            self.group_gid_base,
            team_gid_end
        );
        Ok(())
    }
}

#[cfg(feature = "identity-ory")]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KratosConfig {
    /// Browser-facing public API, e.g. `http://127.0.0.1:4433`.
    pub public_url: String,
    /// Server-only admin API, e.g. `http://kratos:4434`.
    pub admin_url: String,
}

#[cfg(feature = "oauth-ory")]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HydraConfig {
    pub public_url: String,
    pub admin_url: String,
    /// Reverse-proxy `/hydra/{path}` to `public_url` so Forseti owns the issuer origin (dev parity with the prod haproxy topology).
    #[serde(default)]
    pub front_proxy: bool,
    /// Hydra's advertised issuer (`urls.self.issuer`) when it differs from `public_url`,
    /// e.g. `http://host:3000/hydra` behind a front proxy. Drives the CSP `form-action`
    /// origin ([hydra].issuer → [posix].hydra_issuer → [hydra].public_url), the well-known
    /// path-insertion discovery routes and the CIMD shim redirect base.
    #[serde(default)]
    pub issuer: Option<String>,
}

#[cfg(feature = "oauth-ory")]
impl HydraConfig {
    /// The effective issuer: `[hydra].issuer` when set, else `public_url`.
    pub fn issuer_or_public(&self) -> &str {
        self.issuer.as_deref().unwrap_or(&self.public_url)
    }

    /// Path component of the effective issuer without surrounding slashes
    /// (`Some("hydra")` for `http://host:3000/hydra`), `None` when path-less.
    pub fn issuer_path(&self) -> Option<&str> {
        let issuer = self.issuer_or_public();
        let after_scheme = issuer.split_once("://").map_or(issuer, |(_, rest)| rest);
        let (_, path) = after_scheme.split_once('/')?;
        let path = path.trim_matches('/');
        (!path.is_empty()).then_some(path)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfConfig {
    /// Forseti's own externally reachable URL (used for `return_to` round-trips).
    pub url: String,
    /// Public listener bind address.
    #[serde(default = "default_self_bind")]
    pub bind: String,
}

fn default_self_bind() -> String {
    "0.0.0.0:3000".to_string()
}

impl SelfConfig {
    /// Whether Forseti is served over HTTPS externally. Drives cookie
    /// hardening (`Secure` attribute) so the dev playground over plain HTTP
    /// keeps working while production deployments don't leak cookies over
    /// unencrypted transport.
    pub fn is_https(&self) -> bool {
        self.url.starts_with("https://")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrandConfig {
    #[serde(default = "default_brand_name")]
    pub name: String,
    #[allow(dead_code)]
    pub support_email: Option<String>,
    pub logo_url: Option<String>,
    /// Intro paragraph rendered on `/oauth/consent` above the scope list.
    /// Empty means the localised default.
    #[serde(default)]
    pub consent_intro: String,
    #[serde(default)]
    pub theme_preset: Option<String>,
    #[serde(default)]
    pub brand_primary: Option<String>,
    #[serde(default)]
    pub brand_on_primary: Option<String>,
    #[serde(default)]
    pub brand_secondary: Option<String>,
    /// Operator identity string shown on pre-auth cards; never tenant-derived.
    #[serde(default)]
    pub operator_trust_anchor: Option<String>,
}

impl BrandConfig {
    /// `logo_url` lands in a CSS `url("...")` sink; only absolute http/https
    /// URLs are accepted so exotic schemes never reach the template.
    pub fn validate_logo_url(&self) -> anyhow::Result<()> {
        let Some(raw) = self
            .logo_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(());
        };
        let parsed = url::Url::parse(raw)
            .map_err(|e| anyhow::anyhow!("[brand].logo_url {raw:?} is not a valid URL: {e}"))?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "[brand].logo_url {raw:?} must be an http:// or https:// URL"
        );
        Ok(())
    }
}

fn default_brand_name() -> String {
    "Forseti".to_string()
}

/// One card on the dashboard "Your apps" section. Configured per deployment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEntry {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub url: String,
}

/// OAuth2 bridge settings (consent UI copy in particular).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthConfig {
    /// Map of scope name → human-readable description for the consent screen.
    /// Unknown scopes fall back to the raw scope name.
    #[serde(default)]
    pub scope_descriptions: std::collections::HashMap<String, String>,
    /// DEPRECATED: the consent-time audience allow-list lives in the
    /// `resource_registry` table now (managed at `/admin/resources`). Entries
    /// listed here are imported into the registry once at startup
    /// (`created_by = 'config-import'`, idempotent) and the key's presence
    /// logs a deprecation warning; the values are never read at consent time.
    /// Remove the key once the rows are visible in the admin UI.
    #[serde(default)]
    pub allowed_resource_audiences: Vec<String>,
    /// Per-IP rate limit on `/oauth/device` (the RFC 8628 verification screen),
    /// max requests per minute. The screen is session-gated; this is
    /// defence-in-depth against grinding low-entropy user codes. `None` falls
    /// back to the code-side default (20). Set to `0` to disable the bucket.
    #[serde(default)]
    pub device_verify_ip_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on `/oauth/device`, max requests per hour, in parallel
    /// with the per-minute bucket. `None` falls back to 120. Set to `0` to
    /// disable the per-hour bucket.
    #[serde(default)]
    pub device_verify_ip_rate_per_hour: Option<u32>,
    /// Per-IP rate limit on each of the built-in OAuth server's token, device
    /// authorization, revocation, introspection, userinfo and JWKS endpoints,
    /// max requests per minute. `None` falls back to the code-side default
    /// (300). Set to `0` to disable the per-minute bucket. Read only with
    /// `oauth-native`.
    #[serde(default)]
    pub token_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on the same endpoints, max requests per hour, in
    /// parallel with the per-minute bucket. `None` falls back to 3000. Set to
    /// `0` to disable the per-hour bucket. Read only with `oauth-native`.
    #[serde(default)]
    pub token_rate_per_hour: Option<u32>,
    /// Per-IP rate limit on the built-in OAuth server's authorization
    /// endpoints (one bucket) and its logout endpoint (another), max requests
    /// per minute. `None` falls back to 120. Set to `0` to disable the
    /// per-minute bucket. Read only with `oauth-native`.
    #[serde(default)]
    pub authorize_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on the same endpoints, max requests per hour, in
    /// parallel with the per-minute bucket. `None` falls back to 1200. Set to
    /// `0` to disable the per-hour bucket. Read only with `oauth-native`.
    #[serde(default)]
    pub authorize_rate_per_hour: Option<u32>,
    /// Access token lifetime of the built-in OAuth server, in seconds. `None`
    /// falls back to 300. Read only with `oauth-native`.
    #[serde(default)]
    #[cfg_attr(not(feature = "oauth-native"), allow(dead_code))]
    pub access_token_ttl_secs: Option<u32>,
    /// ID token lifetime of the built-in OAuth server, in seconds. `None`
    /// falls back to 3600. Read only with `oauth-native`.
    #[serde(default)]
    #[cfg_attr(not(feature = "oauth-native"), allow(dead_code))]
    pub id_token_ttl_secs: Option<u32>,
    /// Refresh token lifetime of the built-in OAuth server, in seconds,
    /// counted from each rotation. `None` falls back to 2592000 (30 days).
    /// Read only with `oauth-native`.
    #[serde(default)]
    #[cfg_attr(not(feature = "oauth-native"), allow(dead_code))]
    pub refresh_token_ttl_secs: Option<u32>,
    /// How long after consent the built-in OAuth server's refresh tokens of
    /// one grant can last, in seconds. `None` falls back to 7776000 (90
    /// days). Read only with `oauth-native`.
    #[serde(default)]
    #[cfg_attr(not(feature = "oauth-native"), allow(dead_code))]
    pub refresh_token_max_age_secs: Option<u32>,
    /// How far ahead the `exp` of a JWT bearer grant assertion may be, in
    /// seconds. `None` falls back to 300. Read only with `oauth-native`.
    #[serde(default)]
    #[cfg_attr(not(feature = "oauth-native"), allow(dead_code))]
    pub jwt_bearer_assertion_max_age_secs: Option<u32>,
    /// How long Hydra remembers the login SSO session, in seconds. Mainly
    /// governs `prompt=none` silent renewals, since Forseti re-validates the
    /// live Kratos session on every login regardless; it should track the
    /// Kratos `session.lifespan` so Hydra isn't the limiting factor. `None`
    /// falls back to 86400 (24h, matching Kratos's default). `0` remembers for
    /// the maximum duration Hydra allows. Separate from consent grants, which
    /// persist indefinitely once the user opts to be remembered.
    #[serde(default)]
    pub login_session_remember_for: Option<i64>,
    /// CIMD (URL-shaped client_id) shim settings; see [`CimdConfig`].
    #[serde(default)]
    pub cimd: CimdConfig,
}

/// `[oauth.cimd]` — settings for the CIMD authorization shim.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CimdConfig {
    /// Let the CIMD document fetcher hit `http://` and loopback/private-IP
    /// targets. Test/dev escape hatch for loopback fixture servers — it stands
    /// the SSRF guard down, so never enable it in production.
    #[serde(default)]
    pub allow_private_targets: bool,
    /// Extra scope entries unioned into every CIMD client's Hydra `scope`
    /// ceiling, after the built-in `openid offline offline_access`. They also
    /// join the allowlist for request scopes, with the built-in scopes, the
    /// scopes Forseti supports, the keys of `[oauth].scope_descriptions` and
    /// the document's own `scope`; any other requested scope stays off the row
    /// and Hydra answers `invalid_scope`. The union is capped at 256 entries.
    /// Scope stays a ceiling: consent is the actual authorization. Empty by
    /// default.
    #[serde(default)]
    pub client_scope_extra: Vec<String>,
    /// When non-empty, only client_id URLs whose host matches one of these
    /// entries exactly (case-insensitive) may use the shim; everything else is
    /// rejected with 400. Empty (the default) accepts any HTTPS client_id
    /// host, consent-gated per the MCP open-client model.
    #[serde(default)]
    pub allowed_client_hosts: Vec<String>,
    /// Per-IP rate limit on authorization requests naming a CIMD `client_id`
    /// without a metadata row, or rejected ones naming a known one, max per
    /// minute. `None` falls back to the code-side default (10). Set to `0` to disable
    /// the per-minute bucket.
    #[serde(default)]
    pub ip_rate_per_minute: Option<u32>,
    /// The same per-IP limit, max requests per hour, in parallel with the
    /// per-minute bucket. `None` falls back to 100. Set to
    /// `0` to disable the per-hour bucket.
    #[serde(default)]
    pub ip_rate_per_hour: Option<u32>,
    /// Global (all-callers-share-one-bucket) limit on first sightings of a
    /// `client_id` at `/oauth2/authorize`, max per minute: requests for a
    /// client_id with no metadata row yet, which trigger a document fetch.
    /// Known clients don't count here. `None` falls back to 40. Set to
    /// `0` to disable.
    #[serde(default)]
    pub global_rate_per_minute: Option<u32>,
    /// Global limit on first sightings of a `client_id`, max per hour, in
    /// parallel with the per-minute window. `None` falls back to 400. Set to
    /// `0` to disable the window.
    #[serde(default)]
    pub global_rate_per_hour: Option<u32>,
    /// Ceiling on how many CIMD clients may exist in total. Rate limits bound
    /// the request rate but not the standing count: every distinct client_id
    /// URL leaves a permanent Hydra client and metadata row behind, so without
    /// a cap a patient unauthenticated caller still fills the tables. Refuses
    /// only *new* registrations; existing clients keep working. `None` falls
    /// back to 500. Set to `0` for no ceiling.
    #[serde(default)]
    pub max_clients: Option<u32>,
    /// Ceiling on CIMD clients per client_id host, so one host can't consume
    /// the global ceiling on its own. `None` falls back to 250. Set to `0` for
    /// no per-host ceiling.
    #[serde(default)]
    pub max_clients_per_host: Option<u32>,
}

impl CimdConfig {
    /// Refuses `allow_private_targets` on a production-shaped `[self].url`.
    pub fn validate(&self, self_url: &str) -> Result<(), String> {
        if self.allow_private_targets && DatabaseConfig::looks_like_production(self_url) {
            return Err(
                "oauth.cimd.allow_private_targets is enabled; it disables the SSRF guard \
                 on CIMD document fetches and is refused on a public https URL"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Admin-surface gating: emails allowed through `/admin/*`; everyone else gets 403 even with a valid session.
/// AAL2 is enforced separately at the route guard. A config allowlist (not a Kratos role) keeps admin membership
/// in version-controllable declarative config; adding an admin needs a config reload, not a DB write.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Matched ASCII-case-insensitively against the session's `traits.email`.
    /// Empty list = nobody is an admin.
    #[serde(default)]
    pub allowed_emails: Vec<String>,
}

impl AdminConfig {
    /// Case-insensitive membership test. Empty list → always false.
    /// Runs per authenticated request, so it compares in place rather than allocating.
    pub fn is_admin(&self, email: &str) -> bool {
        if email.is_empty() {
            return false;
        }
        self.allowed_emails
            .iter()
            .any(|e| e.eq_ignore_ascii_case(email))
    }

    /// Actor-authorization form of [`Self::is_admin`]: the allowlisted address
    /// must additionally be verified on the acting identity. Kratos issues a
    /// session at registration, so a plain allowlist match would hand operator
    /// rights to anyone who signs up as an allowlisted address they don't own.
    ///
    /// Use this for every decision that *grants* the actor something. The raw
    /// [`Self::is_admin`] stays correct for protective checks that refuse to
    /// touch an allowlisted address.
    pub fn is_admin_actor(
        &self,
        email: &str,
        addrs: Option<&[crate::backend::identity::VerifiableAddress]>,
    ) -> bool {
        self.is_admin(email) && crate::backend::identity::address_is_verified(addrs, email)
    }
}

/// Forseti-owned database, separate from the Kratos/Hydra Postgres. The URL scheme picks the backend
/// (`sqlite://...` or `postgres://...`); default sqlite at `./forseti.db` for self-hoster ergonomics.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `sqlite://path/to/file.db` or `postgres://user:pass@host/db`.
    #[serde(default = "default_database_url")]
    pub url: String,
    /// Operator opt-out for the boot-time migration run. Set to `true` (env:
    /// `FORSETI_DATABASE__SKIP_MIGRATIONS=true`) when schema changes are gated
    /// through a deploy pipeline rather than the running binary.
    #[serde(default)]
    pub skip_migrations: bool,
    /// Postgres pool ceiling. `None` leaves deadpool's default (twice the
    /// CPU count). Ignored for sqlite, whose pool is fixed at 8.
    #[serde(default)]
    pub max_connections: Option<usize>,
    /// How long a request waits for a free connection before failing with a
    /// pool error instead of hanging. Applies to both backends.
    #[serde(default = "default_acquire_timeout_secs")]
    pub acquire_timeout_secs: u64,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_database_url(),
            skip_migrations: false,
            max_connections: None,
            acquire_timeout_secs: default_acquire_timeout_secs(),
        }
    }
}

fn default_acquire_timeout_secs() -> u64 {
    30
}

fn default_database_url() -> String {
    "sqlite://./forseti.db".to_string()
}

/// Backend selector parsed from the URL scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseBackend {
    Sqlite,
    Postgres,
}

impl DatabaseConfig {
    /// Pick the backend from the URL scheme. Falls back to sqlite on parse
    /// failure (matches the default URL shape).
    pub fn backend(&self) -> DatabaseBackend {
        if self.url.starts_with("postgres://") || self.url.starts_with("postgresql://") {
            DatabaseBackend::Postgres
        } else {
            DatabaseBackend::Sqlite
        }
    }

    /// Production-shaped deployment check, see [`forseti_common::looks_like_production`].
    pub fn looks_like_production(self_url: &str) -> bool {
        forseti_common::looks_like_production(self_url)
    }
}

#[cfg(feature = "identity-ory")]
pub use forseti_common::WEBHOOK_TOKEN_MIN_LEN;

/// One token (string) or an accept list (array) during rotation. The
/// receiver in `audit::kratos_webhook` accepts a request when the presented
/// bearer matches any entry, so an operator can add a new token, roll it
/// out, then drop the old one with no window where valid tokens 401.
#[cfg(feature = "identity-ory")]
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum WebhookTokens {
    One(String),
    Many(Vec<String>),
}

/// Manual `Debug` (instead of wrapping the entries in [`Redacted`]) so the
/// constant-time matcher and boot validation keep working on plain `&[String]`.
#[cfg(feature = "identity-ory")]
impl std::fmt::Debug for WebhookTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[redacted; {} entries]", self.entries().len())
    }
}

#[cfg(feature = "identity-ory")]
impl WebhookTokens {
    pub fn entries(&self) -> &[String] {
        match self {
            WebhookTokens::One(s) => std::slice::from_ref(s),
            WebhookTokens::Many(v) => v.as_slice(),
        }
    }

    /// True for the unconfigured default (`""` or `[]`); boot refuses to start in this state.
    pub fn is_unset(&self) -> bool {
        match self {
            WebhookTokens::One(s) => s.is_empty(),
            WebhookTokens::Many(v) => v.is_empty(),
        }
    }

    /// Rejects an empty entry or a duplicate. Called from boot validation
    /// once `is_unset` has already passed. Error text never echoes the
    /// token value.
    ///
    /// A placeholder is refused only on a production-shaped deployment: the
    /// shipped dev and CI configs carry one on purpose, and `forseti-config check`
    /// flags it everywhere.
    pub fn validate(&self, self_url: &str) -> Result<(), String> {
        let entries = self.entries();
        if entries.iter().any(|t| t.is_empty()) {
            return Err("audit.webhook_token contains an empty entry".to_string());
        }
        let mut seen = std::collections::HashSet::with_capacity(entries.len());
        for t in entries.iter() {
            if !seen.insert(t) {
                return Err("audit.webhook_token contains a duplicate entry".to_string());
            }
        }
        if DatabaseConfig::looks_like_production(self_url)
            && entries.iter().any(|t| forseti_common::is_placeholder(t))
        {
            return Err(
                "audit.webhook_token is a placeholder; generate a real secret \
                 (`openssl rand -hex 32`) before serving on a public https URL"
                    .to_string(),
            );
        }
        if DatabaseConfig::looks_like_production(self_url)
            && entries.iter().any(|t| t.len() < WEBHOOK_TOKEN_MIN_LEN)
        {
            return Err(format!(
                "audit.webhook_token has an entry shorter than {WEBHOOK_TOKEN_MIN_LEN} bytes; \
                 generate a real secret (`openssl rand -hex 32`) before serving on a public https URL"
            ));
        }
        Ok(())
    }

    /// Entries shorter than [`WEBHOOK_TOKEN_MIN_LEN`]; warned about at boot on a
    /// non-production URL only, since `validate` refuses them on production.
    pub fn weak_entries(&self) -> usize {
        self.entries()
            .iter()
            .filter(|t| t.len() < WEBHOOK_TOKEN_MIN_LEN)
            .count()
    }
}

#[cfg(feature = "identity-ory")]
impl Default for WebhookTokens {
    fn default() -> Self {
        WebhookTokens::One(String::new())
    }
}

/// Audit log configuration.
///
/// `webhook_token` (Ory build only) gates the `/internal/audit/kratos` receiver and must match the Kratos config;
/// a single string or an array of strings (accept-list, for zero-loss rotation) — see
/// [`WebhookTokens`]. Forseti refuses to boot when unset. `ip_salt` is optional (derived from the
/// operator cookie secret via `audit::ip_salt()` when unset). `audit_retention_days` is the
/// `audit-prune` default.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[cfg(feature = "identity-ory")]
    #[serde(default)]
    pub webhook_token: WebhookTokens,
    /// Accepted and ignored so one config file serves every build.
    #[cfg(not(feature = "identity-ory"))]
    #[serde(default)]
    #[allow(dead_code)]
    pub webhook_token: IgnoredAny,
    #[serde(default)]
    pub ip_salt: Option<String>,
    #[serde(default = "default_audit_retention_days")]
    pub audit_retention_days: i64,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            #[cfg(feature = "identity-ory")]
            webhook_token: WebhookTokens::default(),
            #[cfg(not(feature = "identity-ory"))]
            webhook_token: IgnoredAny,
            ip_salt: None,
            audit_retention_days: default_audit_retention_days(),
        }
    }
}

/// Internal listener (today: the audit webhook receiver). Default `127.0.0.1:8081` keeps it host-local;
/// containerised deployments override `bind` so Kratos in another container can reach it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InternalConfig {
    #[serde(default = "default_internal_bind")]
    pub bind: String,
    /// `X-Forwarded-For` trust for this listener only; `[proxy]` governs the
    /// public one. Its callers are machines, so a forwarded chain is usually
    /// caller-supplied. Hop count is shared with `[proxy].trusted_hops`.
    #[serde(default)]
    pub trust_forwarded_for: bool,
}

impl Default for InternalConfig {
    fn default() -> Self {
        Self {
            bind: default_internal_bind(),
            trust_forwarded_for: false,
        }
    }
}

fn default_internal_bind() -> String {
    "127.0.0.1:8081".to_string()
}

/// Forseti-originated mail (invite + claim-email). Wraps polymail's
/// [`ProviderConfig`] (transport + credentials, flattened in so provider
/// fields sit directly under `[email]`) and adds the sender identity plus an
/// on/off switch. Kratos's courier handles its own self-service mail.
///
/// No `derive(Debug)`: `ProviderConfig` derives its own `Debug` that prints
/// the token/pass verbatim, so the manual impl below masks the provider block.
#[derive(Clone, Deserialize)]
pub struct EmailConfig {
    /// When false, org invites are refused and the other send sites log the
    /// would-be recipient/subject without contacting the provider. Defaults
    /// true when the section is present; an absent section has the same effect.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// From address. Falls back to `noreply@<self.url host>` when unset.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub from_address: Option<String>,
    /// Optional display name paired with `from_address`.
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub from_name: Option<String>,
    #[serde(flatten)]
    pub provider: polymail::ProviderConfig,
}

impl std::fmt::Debug for EmailConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailConfig")
            .field("enabled", &self.enabled)
            .field("from_address", &self.from_address)
            .field("from_name", &self.from_name)
            .field("provider", &"[redacted]")
            .finish()
    }
}

/// serde helper: treat an empty string in TOML/env as `None` so a blank
/// `from_address = ""` doesn't defeat the `noreply@<host>` fallback.
fn empty_string_as_none<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(de)?;
    Ok(opt.filter(|s| !s.is_empty()))
}

/// String newtype whose `Debug` prints `[redacted]` so secrets can't leak
/// through a struct's derived `Debug`. Deref to `&str` keeps read sites
/// ergonomic.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct Redacted(pub String);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

impl std::ops::Deref for Redacted {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<String> for Redacted {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Redacted {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProfilesConfig {
    /// Gates the extended-profile form, the public `/users/{id}` view, the roster link, and the `extended_profile` scope.
    #[serde(default)]
    pub enabled: bool,
}

fn default_audit_retention_days() -> i64 {
    90
}

/// Commercial-tier configuration. The grace window is fixed ([`crate::commercial::GRACE_DAYS`]); the
/// signed license blob lives in the `forseti_license` table and activates at `/admin/license`, not here.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseConfig {
    /// "Upgrade" CTA URL on the upsell page and lock badges; empty falls back to a `brand.support_email` mailto.
    #[serde(default)]
    pub purchase_url: String,
}

/// `/metrics` scrape gate (internal listener only). Requires both a license with the
/// `observability` feature AND this bearer token; `None` disables the endpoint (404).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Bearer token a Prometheus scraper must present. When unset, /metrics is disabled (404).
    pub scrape_token: Option<Redacted>,
}

/// SAML SSO bridge (commercial, opt-in). Absent = `/sso/*` unmounted, zero SAML footprint. The bridge
/// (Jackson / Ory Polis) is operator-deployed; Forseti only orchestrates against it. See `docs/commercial/saml.md`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlConfig {
    /// Browser-facing base URL of the Jackson instance, e.g.
    /// `https://sso.example.com` or `http://127.0.0.1:5225` in dev.
    pub jackson_url: String,
    /// Server-to-server base URL override (container-network address).
    /// Defaults to `jackson_url`.
    #[serde(default)]
    pub jackson_internal_url: Option<String>,
    /// One of Jackson's `JACKSON_API_KEYS` values; authorises connection CRUD.
    pub jackson_api_key: Redacted,
    /// Jackson's `CLIENT_SECRET_VERIFIER`; the OAuth2 client_secret paired
    /// with the dynamic `tenant=…&product=…` client_id.
    pub client_secret_verifier: Redacted,
    /// Kratos identity schema for JIT-provisioned identities.
    #[serde(default = "default_saml_schema_id")]
    pub identity_schema_id: String,
    /// SP entity id handed to the customer's IdP admin; must match Jackson's
    /// `samlAudience`. `None` ⇒ Jackson's default (`sp_entity_id()`).
    #[serde(default)]
    pub sp_entity_id: Option<String>,
}

/// Jackson's default `samlAudience`: the SP entity id the customer's IdP admin configures when `[saml].sp_entity_id` is unset.
pub const DEFAULT_SP_ENTITY_ID: &str = "https://saml.boxyhq.com";

impl SamlConfig {
    pub fn internal_url(&self) -> &str {
        self.jackson_internal_url
            .as_deref()
            .unwrap_or(&self.jackson_url)
    }

    /// Configured SP entity id or Jackson's default. Single source of the
    /// default so the admin page and operator docs can't drift.
    pub fn sp_entity_id(&self) -> &str {
        self.sp_entity_id.as_deref().unwrap_or(DEFAULT_SP_ENTITY_ID)
    }
}

fn default_saml_schema_id() -> String {
    "default".to_string()
}

/// Identity-management knobs, defaulted so OSS ships sane values without `[identity]`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// `unverified-prune` window: identities whose addresses are all unverified and older than this many days are deleted.
    /// Default 7 keeps an unverified squatter from blocking the legitimate owner; dial up for slower onboarding.
    #[serde(default = "default_unverified_ttl_days")]
    pub unverified_ttl_days: i64,
    /// Minutes after sign-in during which settings changes need no re-authentication.
    /// Must match Kratos's `selfservice.flows.settings.privileged_session_max_age` on the Ory build.
    #[serde(default = "default_privileged_session_minutes")]
    pub privileged_session_minutes: u32,
    /// Absolute lifetime of a sign-in session, in hours.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_session_lifespan_hours")]
    pub session_lifespan_hours: u32,
    /// Shortest accepted password, in characters (8 to 256).
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_password_min_length")]
    pub password_min_length: usize,
    /// Reject passwords found in the HaveIBeenPwned range API. A failed lookup lets the password through.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_password_breach_check")]
    pub password_breach_check: bool,
    /// Login form submits per client IP per minute; `0` turns the bucket off.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_login_ip_rate_per_minute")]
    pub login_ip_rate_per_minute: u32,
    /// Login form submits per client IP per hour; `0` turns the bucket off.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_login_ip_rate_per_hour")]
    pub login_ip_rate_per_hour: u32,
    /// Password attempts per email address per 15 minutes, counted whether or not the account
    /// exists; `0` turns the limit off.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_login_identifier_rate_per_15m")]
    pub login_identifier_rate_per_15m: u32,
    /// Self-registration: password and passkey sign-up and provider sign-up for an address without
    /// an account. Off, accounts come only from SAML just-in-time sign-in.
    #[serde(default = "default_registration_enabled")]
    pub registration_enabled: bool,
    /// Upstream sign-in providers, `[[identity.oidc_providers]]`.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default)]
    pub oidc_providers: Vec<OidcProviderConfig>,
    /// Directory of mail template overrides, `<kind>/` and `<kind>/<locale>/`.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default)]
    pub mail_template_dir: Option<String>,
    /// Request headers a flow hook receives, matched ignoring case; Kratos's list by default.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default = "default_hook_header_allowlist")]
    pub hook_header_allowlist: Vec<String>,
    /// Sign-in by a code mailed to a verified address (Kratos `code.passwordless_enabled`).
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default)]
    pub code_passwordless_enabled: bool,
    /// Flow webhooks, `[[identity.hooks]]`, in Kratos's `web_hook` shape.
    #[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
    #[serde(default)]
    pub hooks: Vec<HookConfig>,
}

/// One `[[identity.hooks]]` entry; checked at boot by `identity_native::hooks::Hooks::load`.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    pub flow: crate::backend::identity::FlowKind,
    #[serde(default)]
    pub when: HookWhen,
    /// Methods an `after` hook fires on; empty fires on every method.
    #[serde(default)]
    pub methods: Vec<String>,
    pub url: String,
    pub method: String,
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    /// Jsonnet template, `file://` or `base64://`; without one the ctx is sent as JSON.
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub auth: Option<HookAuthConfig>,
    #[serde(default)]
    pub response: HookResponseConfig,
    #[serde(default)]
    pub can_interrupt: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookWhen {
    /// On completion of the flow.
    #[default]
    After,
    /// When the flow is created; always blocking.
    Before,
}

#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookResponseConfig {
    /// Deliver through the webhook outbox without waiting for the response.
    #[serde(default)]
    pub ignore: bool,
    /// Refused at boot: there are no traits to rewrite.
    #[serde(default)]
    pub parse: bool,
}

/// Kratos's `auth = { type, config }`.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(
    tag = "type",
    content = "config",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HookAuthConfig {
    BasicAuth(BasicAuthConfig),
    ApiKey(ApiKeyConfig),
}

/// `password` or `password_env`, the name of an environment variable read at boot.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicAuthConfig {
    pub user: String,
    #[serde(default)]
    pub password: Option<Redacted>,
    #[serde(default)]
    pub password_env: Option<String>,
}

/// `value` or `value_env`, the name of an environment variable read at boot.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiKeyConfig {
    pub name: String,
    #[serde(default)]
    pub value: Option<Redacted>,
    #[serde(default)]
    pub value_env: Option<String>,
    #[serde(rename = "in")]
    pub in_: ApiKeyIn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiKeyIn {
    Header,
    Cookie,
}

/// Kratos's `clients.web_hook.header_allowlist` default.
fn default_hook_header_allowlist() -> Vec<String> {
    [
        "accept",
        "accept-encoding",
        "accept-language",
        "content-length",
        "content-type",
        "origin",
        "priority",
        "referer",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
        "true-client-ip",
        "user-agent",
    ]
    .map(str::to_string)
    .to_vec()
}

/// Protocol of an upstream sign-in provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OidcProviderKind {
    /// OpenID Connect with discovery from `issuer`.
    Oidc,
    /// GitHub OAuth2: no ID token, the profile comes from the REST API.
    Github,
}

/// One `[[identity.oidc_providers]]` entry; checked at boot by
/// `identity_native::upstream::Upstream::from_config`.
#[cfg_attr(not(feature = "identity-native"), allow(dead_code))]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderConfig {
    /// Stable id: in the callback path, on provider links and in `idp_hint`.
    pub id: String,
    pub kind: OidcProviderKind,
    /// Discovery issuer, `oidc` only; compared verbatim with the document's `issuer`.
    #[serde(default)]
    pub issuer: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<Redacted>,
    /// Name of an environment variable holding the client secret.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Requested scopes; defaults per kind.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    /// The only ID token `alg` accepted, `oidc` only; unset accepts the default set.
    #[serde(default)]
    pub id_token_signed_response_alg: Option<String>,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            unverified_ttl_days: default_unverified_ttl_days(),
            privileged_session_minutes: default_privileged_session_minutes(),
            session_lifespan_hours: default_session_lifespan_hours(),
            password_min_length: default_password_min_length(),
            password_breach_check: default_password_breach_check(),
            login_ip_rate_per_minute: default_login_ip_rate_per_minute(),
            login_ip_rate_per_hour: default_login_ip_rate_per_hour(),
            login_identifier_rate_per_15m: default_login_identifier_rate_per_15m(),
            registration_enabled: default_registration_enabled(),
            oidc_providers: Vec::new(),
            mail_template_dir: None,
            hook_header_allowlist: default_hook_header_allowlist(),
            code_passwordless_enabled: false,
            hooks: Vec::new(),
        }
    }
}

impl IdentityConfig {
    pub fn privileged_window(&self) -> chrono::Duration {
        chrono::Duration::minutes(i64::from(self.privileged_session_minutes))
    }
}

/// `[identity]` keys only the native identity backend reads that differ from their default.
#[cfg(feature = "identity-ory")]
pub fn native_only_identity_keys_set(identity: &IdentityConfig) -> Vec<&'static str> {
    let IdentityConfig {
        unverified_ttl_days: _,
        privileged_session_minutes: _,
        // Warned about on its own, with the Kratos setting that replaces it.
        registration_enabled: _,
        session_lifespan_hours,
        password_min_length,
        password_breach_check,
        login_ip_rate_per_minute,
        login_ip_rate_per_hour,
        login_identifier_rate_per_15m,
        oidc_providers,
        mail_template_dir,
        hook_header_allowlist,
        code_passwordless_enabled,
        hooks,
    } = identity;
    let d = IdentityConfig::default();
    [
        (
            "session_lifespan_hours",
            *session_lifespan_hours != d.session_lifespan_hours,
        ),
        (
            "password_min_length",
            *password_min_length != d.password_min_length,
        ),
        (
            "password_breach_check",
            *password_breach_check != d.password_breach_check,
        ),
        (
            "login_ip_rate_per_minute",
            *login_ip_rate_per_minute != d.login_ip_rate_per_minute,
        ),
        (
            "login_ip_rate_per_hour",
            *login_ip_rate_per_hour != d.login_ip_rate_per_hour,
        ),
        (
            "login_identifier_rate_per_15m",
            *login_identifier_rate_per_15m != d.login_identifier_rate_per_15m,
        ),
        ("oidc_providers", !oidc_providers.is_empty()),
        ("mail_template_dir", mail_template_dir.is_some()),
        (
            "hook_header_allowlist",
            *hook_header_allowlist != d.hook_header_allowlist,
        ),
        (
            "code_passwordless_enabled",
            *code_passwordless_enabled != d.code_passwordless_enabled,
        ),
        ("hooks", !hooks.is_empty()),
    ]
    .into_iter()
    .filter_map(|(key, set)| set.then_some(key))
    .collect()
}

/// `[oauth]` keys only the built-in OAuth server reads that are set.
#[cfg(feature = "oauth-ory")]
pub fn native_only_oauth_keys_set(oauth: &OAuthConfig) -> Vec<&'static str> {
    let OAuthConfig {
        scope_descriptions: _,
        allowed_resource_audiences: _,
        device_verify_ip_rate_per_minute: _,
        device_verify_ip_rate_per_hour: _,
        login_session_remember_for: _,
        cimd: _,
        token_rate_per_minute,
        token_rate_per_hour,
        authorize_rate_per_minute,
        authorize_rate_per_hour,
        access_token_ttl_secs,
        id_token_ttl_secs,
        refresh_token_ttl_secs,
        refresh_token_max_age_secs,
        jwt_bearer_assertion_max_age_secs,
    } = oauth;
    [
        ("token_rate_per_minute", token_rate_per_minute.is_some()),
        ("token_rate_per_hour", token_rate_per_hour.is_some()),
        (
            "authorize_rate_per_minute",
            authorize_rate_per_minute.is_some(),
        ),
        ("authorize_rate_per_hour", authorize_rate_per_hour.is_some()),
        ("access_token_ttl_secs", access_token_ttl_secs.is_some()),
        ("id_token_ttl_secs", id_token_ttl_secs.is_some()),
        ("refresh_token_ttl_secs", refresh_token_ttl_secs.is_some()),
        (
            "refresh_token_max_age_secs",
            refresh_token_max_age_secs.is_some(),
        ),
        (
            "jwt_bearer_assertion_max_age_secs",
            jwt_bearer_assertion_max_age_secs.is_some(),
        ),
    ]
    .into_iter()
    .filter_map(|(key, set)| set.then_some(key))
    .collect()
}

fn default_unverified_ttl_days() -> i64 {
    7
}

fn default_privileged_session_minutes() -> u32 {
    15
}

fn default_session_lifespan_hours() -> u32 {
    24
}

fn default_password_min_length() -> usize {
    15
}

fn default_password_breach_check() -> bool {
    true
}

fn default_login_ip_rate_per_minute() -> u32 {
    20
}

fn default_login_ip_rate_per_hour() -> u32 {
    200
}

fn default_login_identifier_rate_per_15m() -> u32 {
    10
}

fn default_registration_enabled() -> bool {
    true
}

/// `[webhook].signing_alg`; any other value fails the config load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub enum WebhookSigningAlg {
    /// Ed25519 (RFC 8037).
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA on P-384 with SHA-384.
    #[serde(rename = "ES384")]
    Es384,
}

/// Outbound-webhook signing. One key (Ed25519 or P-384) signs every account-lifecycle SET (`src/webhook/`);
/// receivers verify via `/.well-known/webhook-jwks.json`. A missing `signing_key_path` is auto-generated `0600` on boot.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    #[serde(default = "default_webhook_signing_key_path")]
    pub signing_key_path: String,
    /// Algorithm of the key at `signing_key_path`.
    #[serde(default)]
    pub signing_alg: WebhookSigningAlg,
    /// JWKS file of public keys published beside the signing key, for overlap during a key change.
    #[serde(default)]
    pub verification_jwks_path: Option<String>,
    /// Worker poll interval (seconds); trades delivery latency against DB pressure.
    #[serde(default = "default_webhook_tick_seconds")]
    pub tick_seconds: u64,
    /// Maximum delivery attempts before a row is dead-lettered.
    #[serde(default = "default_webhook_max_attempts")]
    pub max_attempts: i32,
    /// Hard age cap (hours); a row older than this is dead-lettered regardless of `max_attempts` (clock skew / dead receivers).
    #[serde(default = "default_webhook_max_age_hours")]
    pub max_age_hours: i64,
    /// Exponential-backoff ceiling (seconds). Retries grow as `60s * 2^attempts`, capped here, with +-25% jitter.
    #[serde(default = "default_webhook_backoff_cap_seconds")]
    pub backoff_cap_seconds: i64,
    /// Claim lease on an outbox row (seconds). A worker crashing between claim and send frees the row after this window.
    #[serde(default = "default_webhook_claim_lease_seconds")]
    pub claim_lease_seconds: i64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            signing_key_path: default_webhook_signing_key_path(),
            signing_alg: WebhookSigningAlg::default(),
            verification_jwks_path: None,
            tick_seconds: default_webhook_tick_seconds(),
            max_attempts: default_webhook_max_attempts(),
            max_age_hours: default_webhook_max_age_hours(),
            backoff_cap_seconds: default_webhook_backoff_cap_seconds(),
            claim_lease_seconds: default_webhook_claim_lease_seconds(),
        }
    }
}

impl WebhookConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=3600).contains(&self.tick_seconds) {
            return Err(format!(
                "[webhook].tick_seconds must be between 1 and 3600, got {}",
                self.tick_seconds
            ));
        }
        if !(1..=64).contains(&self.max_attempts) {
            return Err(format!(
                "[webhook].max_attempts must be between 1 and 64, got {}",
                self.max_attempts
            ));
        }
        if self.max_age_hours < 1 {
            return Err(format!(
                "[webhook].max_age_hours must be at least 1, got {}",
                self.max_age_hours
            ));
        }
        if self.backoff_cap_seconds < 60 {
            return Err(format!(
                "[webhook].backoff_cap_seconds must be at least 60, got {}",
                self.backoff_cap_seconds
            ));
        }
        if !(15..=3600).contains(&self.claim_lease_seconds) {
            return Err(format!(
                "[webhook].claim_lease_seconds must be between 15 and 3600, got {}",
                self.claim_lease_seconds
            ));
        }
        Ok(())
    }
}

fn default_webhook_signing_key_path() -> String {
    "data/webhook-signing-key.pem".to_string()
}

fn default_webhook_tick_seconds() -> u64 {
    5
}

fn default_webhook_max_attempts() -> i32 {
    12
}

fn default_webhook_max_age_hours() -> i64 {
    72
}

fn default_webhook_backoff_cap_seconds() -> i64 {
    6 * 60 * 60
}

fn default_webhook_claim_lease_seconds() -> i64 {
    60
}

/// Per-IP rate limits for the `/claim-email` flow. The per-mint attempt cap bounds one mint; this caps
/// repeated minting so the 40-bit confirm code can't be ground in parallel. Dial up in dev so integration
/// tests sharing the loopback bucket don't 429.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimEmailConfig {
    #[serde(default = "default_claim_email_per_minute")]
    pub rate_limit_per_minute: u32,
    #[serde(default = "default_claim_email_per_hour")]
    pub rate_limit_per_hour: u32,
    /// Claim codes that may be mailed to one address per hour, whatever IP
    /// asks. The per-IP governor above can't bound this. `0` disables.
    #[serde(default = "default_claim_sends_per_recipient_per_hour")]
    pub sends_per_recipient_per_hour: usize,
}

impl Default for ClaimEmailConfig {
    fn default() -> Self {
        Self {
            rate_limit_per_minute: default_claim_email_per_minute(),
            rate_limit_per_hour: default_claim_email_per_hour(),
            sends_per_recipient_per_hour: default_claim_sends_per_recipient_per_hour(),
        }
    }
}

fn default_claim_email_per_minute() -> u32 {
    5
}

fn default_claim_sends_per_recipient_per_hour() -> usize {
    3
}

fn default_claim_email_per_hour() -> u32 {
    30
}

/// Per-IP rate limits for `/handoff*`. The handler hits Hydra's admin API on every entry; this caps
/// probing of which `client_id`s exist. Defaults stay well above any legitimate once-per-session pattern.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffConfig {
    #[serde(default = "default_handoff_per_minute")]
    pub rate_limit_per_minute: u32,
    #[serde(default = "default_handoff_per_hour")]
    pub rate_limit_per_hour: u32,
    /// TTL for the signed `forseti_app_referrer` cookie driving the "Return to <App>" banner.
    #[serde(default = "default_handoff_referrer_ttl_seconds")]
    pub referrer_cookie_ttl_seconds: u64,
}

impl Default for HandoffConfig {
    fn default() -> Self {
        Self {
            rate_limit_per_minute: default_handoff_per_minute(),
            rate_limit_per_hour: default_handoff_per_hour(),
            referrer_cookie_ttl_seconds: default_handoff_referrer_ttl_seconds(),
        }
    }
}

fn default_handoff_per_minute() -> u32 {
    30
}

fn default_handoff_per_hour() -> u32 {
    300
}

fn default_handoff_referrer_ttl_seconds() -> u64 {
    60 * 60
}

/// Flash cookie + secret-reveal TTLs. Both default to 60s: enough to follow a redirect, short enough that a navigated-away admin loses the reveal.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlashConfig {
    #[serde(default = "default_flash_cookie_ttl_seconds")]
    pub cookie_ttl_seconds: u64,
    #[serde(default = "default_flash_reveal_ttl_seconds")]
    pub reveal_ttl_seconds: u64,
}

impl Default for FlashConfig {
    fn default() -> Self {
        Self {
            cookie_ttl_seconds: default_flash_cookie_ttl_seconds(),
            reveal_ttl_seconds: default_flash_reveal_ttl_seconds(),
        }
    }
}

fn default_flash_cookie_ttl_seconds() -> u64 {
    60
}

fn default_flash_reveal_ttl_seconds() -> u64 {
    60
}

/// Accounts subsystem TTLs: `known_accounts_cookie_ttl_seconds` is the validity
/// of the signed `forseti_known_accounts` device chooser cookie.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountsConfig {
    #[serde(default = "default_known_accounts_cookie_ttl_seconds")]
    pub known_accounts_cookie_ttl_seconds: u64,
}

impl Default for AccountsConfig {
    fn default() -> Self {
        Self {
            known_accounts_cookie_ttl_seconds: default_known_accounts_cookie_ttl_seconds(),
        }
    }
}

// 90 days: a device-convenience list, intentionally longer-lived than the
// short active-org selection cookie.
fn default_known_accounts_cookie_ttl_seconds() -> u64 {
    60 * 60 * 24 * 90
}

/// Per-IP + global rate limits for `/registration` (`src/auth/mod.rs`). Applies to every
/// Kratos-flow registration, not just external-org self-serve joins — `/registration` has
/// no per-org dimension in the URL, so a per-org bucket isn't cheaply buildable here.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Per-IP rate limit on `GET /registration`, max requests per minute. `None`
    /// falls back to 30. Set to `0` to disable the bucket.
    #[serde(default)]
    pub registration_ip_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on `GET /registration`, max requests per hour, in parallel
    /// with the per-minute bucket. `None` falls back to 300. Set to `0` to disable the bucket.
    #[serde(default)]
    pub registration_ip_rate_per_hour: Option<u32>,
    /// Global (all-callers-share-one-bucket) rate limit on `GET /registration`,
    /// max requests per minute. Bounds total traffic even when `trust_xff` trusts
    /// a spoofable header. `None` falls back to 120. Set to `0` to disable the bucket.
    #[serde(default)]
    pub registration_global_rate_per_minute: Option<u32>,
    /// Global rate limit on `GET /registration`, max requests per hour, in
    /// parallel with the per-minute global bucket. `None` falls back to 1200.
    /// Set to `0` to disable the bucket.
    #[serde(default)]
    pub registration_global_rate_per_hour: Option<u32>,
}

/// Organizations subsystem TTLs: `active_org_cookie_ttl_seconds` (signed `forseti_active_org` cookie validity)
/// and `invite_ttl_days` (how long a minted invitation stays claimable).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrgsConfig {
    #[serde(default = "default_active_org_cookie_ttl_seconds")]
    pub active_org_cookie_ttl_seconds: u64,
    #[serde(default = "default_invite_ttl_days")]
    pub invite_ttl_days: i64,
    /// Invites per recipient address per hour, across all orgs. Stops one
    /// address being buried under invite mail. `0` disables.
    #[serde(default = "default_invites_per_recipient_per_hour")]
    pub invites_per_recipient_per_hour: usize,
    /// Invites one org may mint per hour, and invites plus domain mails one person may
    /// send per hour across orgs. Bounds a compromised owner account (or an
    /// over-enthusiastic script) rather than the recipient. `0` disables.
    #[serde(default = "default_invites_per_org_per_hour")]
    pub invites_per_org_per_hour: usize,
    /// Per-IP rate limit on `GET /branding/{slug}/logo`, max requests per minute.
    /// `None` falls back to the code-side default (60). Set to `0` to disable the per-minute bucket.
    #[serde(default)]
    pub logo_ip_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on `GET /branding/{slug}/logo`, max requests per hour, in parallel
    /// with the per-minute bucket. `None` falls back to 600. Set to `0` to disable the per-hour bucket.
    #[serde(default)]
    pub logo_ip_rate_per_hour: Option<u32>,
    /// Org-name denylist (create + rename). Case-insensitive, confusable-folded
    /// whole-word match against the submitted name. `None` falls back to
    /// `crate::orgs::reserved_names::RESERVED_NAMES_DEFAULT`.
    #[serde(default)]
    pub reserved_names: Option<Vec<String>>,
    /// Per-IP rate limit on `GET /o/{slug}`, max requests per minute. `None`
    /// falls back to 60. Set to `0` to disable the bucket.
    #[serde(default)]
    pub landing_ip_rate_per_minute: Option<u32>,
    /// Per-IP rate limit on `GET /o/{slug}`, max requests per hour, in parallel
    /// with the per-minute bucket. `None` falls back to 600. Set to `0` to disable the bucket.
    #[serde(default)]
    pub landing_ip_rate_per_hour: Option<u32>,
    /// Global rate limit on `GET /o/{slug}`, max requests per minute, shared
    /// across every slug and caller. `None` falls back to 300. Set to `0` to disable the bucket.
    #[serde(default)]
    pub landing_global_rate_per_minute: Option<u32>,
    /// Global rate limit on `GET /o/{slug}`, max requests per hour, in parallel
    /// with the per-minute global bucket. `None` falls back to 3000.
    /// Set to `0` to disable the bucket.
    #[serde(default)]
    pub landing_global_rate_per_hour: Option<u32>,
    /// Individually operator-disableable domain-ownership proof methods for
    /// internal-org email-domain auto-join. All default to enabled.
    #[serde(default = "default_true")]
    pub domain_verify_http_file_enabled: bool,
    #[serde(default = "default_true")]
    pub domain_verify_dns_txt_enabled: bool,
    #[serde(default = "default_true")]
    pub domain_verify_email_enabled: bool,
    /// Total timeout for the HTTP well-known-file fetch. `None` falls back
    /// to the code-side default (10s).
    #[serde(default)]
    pub domain_verify_http_timeout_seconds: Option<u64>,
    /// Per-org ceiling on `org_allowed_domains` rows (pending + verified
    /// combined), so an owner can't grow an unbounded row set or fan out
    /// unbounded challenge emails via the email method.
    #[serde(default = "default_domain_max_per_org")]
    pub domain_max_per_org: u32,
}

fn default_invites_per_recipient_per_hour() -> usize {
    5
}

fn default_invites_per_org_per_hour() -> usize {
    100
}

impl Default for OrgsConfig {
    fn default() -> Self {
        Self {
            active_org_cookie_ttl_seconds: default_active_org_cookie_ttl_seconds(),
            invites_per_recipient_per_hour: default_invites_per_recipient_per_hour(),
            invites_per_org_per_hour: default_invites_per_org_per_hour(),
            invite_ttl_days: default_invite_ttl_days(),
            logo_ip_rate_per_minute: None,
            logo_ip_rate_per_hour: None,
            reserved_names: None,
            landing_ip_rate_per_minute: None,
            landing_ip_rate_per_hour: None,
            landing_global_rate_per_minute: None,
            landing_global_rate_per_hour: None,
            domain_verify_http_file_enabled: true,
            domain_verify_dns_txt_enabled: true,
            domain_verify_email_enabled: true,
            domain_verify_http_timeout_seconds: None,
            domain_max_per_org: default_domain_max_per_org(),
        }
    }
}

fn default_active_org_cookie_ttl_seconds() -> u64 {
    60 * 60 * 24 * 30
}

fn default_invite_ttl_days() -> i64 {
    7
}

fn default_domain_max_per_org() -> u32 {
    100
}

/// Sanity ceilings for rate-limit knobs: a typo like `per_window = 1_000_000` is clamped at load with a warn, so it can't silently disable protection.
const RATE_LIMIT_PER_MINUTE_CEILING: u32 = 1_000;
const RATE_LIMIT_PER_HOUR_CEILING: u32 = 10_000;

fn clamp_rate(field: &str, value: u32, ceiling: u32) -> u32 {
    if value > ceiling {
        tracing::warn!(
            field = field,
            configured = value,
            ceiling = ceiling,
            "rate-limit value exceeds ceiling; clamping (operator misconfig?)"
        );
        ceiling
    } else {
        value
    }
}

/// Every `AppConfig` field name across all feature builds.
const TOP_LEVEL_KEYS: &[&str] = &[
    "kratos",
    "hydra",
    "self",
    "brand",
    "apps",
    "oauth",
    "admin",
    "database",
    "audit",
    "internal",
    "license",
    "identity",
    "email",
    "profiles",
    "webhook",
    "claim_email",
    "handoff",
    "flash",
    "orgs",
    "accounts",
    "saml",
    "proxy",
    "security",
    "posix",
    "metrics",
    "auth",
    "legal",
];

/// Top-level keys of `toml` that no build reads. `AppConfig` can't deny
/// them itself: the `FORSETI_` env provider lands unrelated variables there.
fn unknown_top_level_keys(toml: impl figment::Provider) -> Vec<String> {
    Figment::from(toml)
        .extract::<std::collections::BTreeMap<String, IgnoredAny>>()
        .map(|keys| {
            keys.into_keys()
                .filter(|k| !TOP_LEVEL_KEYS.contains(&k.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

impl AppConfig {
    /// Proxy trust as the internal listener applies it.
    pub fn internal_proxy(&self) -> ProxyConfig {
        ProxyConfig {
            trust_forwarded_for: self.internal.trust_forwarded_for,
            trusted_hops: self.proxy.trusted_hops,
        }
    }

    /// Load config from `config.toml` (or `$FORSETI_CONFIG_PATH`) plus `FORSETI_*` env overrides.
    /// An explicitly set `FORSETI_CONFIG_PATH` that doesn't exist is a hard error; the default
    /// path staying absent is tolerated (env-only deployments).
    pub fn load() -> anyhow::Result<Self> {
        let explicit = std::env::var("FORSETI_CONFIG_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let path = explicit.clone().unwrap_or_else(|| "config.toml".into());
        if explicit.is_some() && !std::path::Path::new(&path).is_file() {
            anyhow::bail!("FORSETI_CONFIG_PATH is set to {path:?}, which is not a readable file");
        }
        let mut cfg = Self::extract(&path, Env::prefixed("FORSETI_").split("__"))?;
        let unknown = unknown_top_level_keys(Toml::file(&path));
        if !unknown.is_empty() {
            tracing::warn!(
                path = %path,
                keys = ?unknown,
                "config file has unknown top-level keys; they are ignored"
            );
        }
        cfg.clamp_rate_limits();
        cfg.brand.validate_logo_url()?;
        cfg.validate_email()?;
        cfg.legal.validate()?;
        Ok(cfg)
    }

    fn extract(path: &str, env: impl figment::Provider) -> anyhow::Result<Self> {
        Figment::new()
            .merge(Toml::file(path))
            .merge(env)
            .extract()
            .with_context(|| {
                let cwd = std::env::current_dir().unwrap_or_default();
                // `Toml::file` searches the parent directories too.
                if cwd.ancestors().any(|dir| dir.join(path).is_file()) {
                    return format!("loading config from {path}");
                }
                format!(
                    "no config file at {} or in a parent directory; set FORSETI_CONFIG_PATH to one, or create one with `forseti-config init`",
                    cwd.join(path).display()
                )
            })
    }

    /// Fail fast on a mis-wired `[email]` section. polymail already rejects
    /// unknown providers at deserialize and credentials-over-plaintext in
    /// `build()`; this covers the app-side gaps: an enabled API provider with a
    /// blank token/api_key (serde accepts `""`, env is meant to fill it), a
    /// missing `from_address`, and any transport/credential error polymail's
    /// `build()` reports.
    fn validate_email(&self) -> anyhow::Result<()> {
        use polymail::ProviderConfig;
        let Some(email) = self.email.as_ref() else {
            return Ok(());
        };
        if !email.enabled {
            return Ok(());
        }
        if email.from_address.is_none() {
            anyhow::bail!("[email] enabled but from_address is unset");
        }
        let blank_secret = match &email.provider {
            ProviderConfig::Lettermint { token } | ProviderConfig::Postmark { token } => {
                token.is_empty()
            }
            ProviderConfig::Sendgrid { api_key } => api_key.is_empty(),
            ProviderConfig::Smtp { .. } => false,
        };
        if blank_secret {
            anyhow::bail!(
                "[email] enabled but the provider token/api_key is empty; set it via FORSETI_EMAIL__TOKEN / FORSETI_EMAIL__API_KEY"
            );
        }
        email
            .provider
            .clone()
            .build()
            .map_err(|e| anyhow::anyhow!("[email] provider misconfigured: {e}"))?;
        Ok(())
    }

    /// Clamp every rate-limit-bearing knob to its sanity ceiling.
    /// `0` is preserved (it's the documented "disable bucket" sentinel).
    fn clamp_rate_limits(&mut self) {
        let required: [(&str, &mut u32, u32); 5] = [
            (
                "claim_email.rate_limit_per_minute",
                &mut self.claim_email.rate_limit_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "claim_email.rate_limit_per_hour",
                &mut self.claim_email.rate_limit_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "handoff.rate_limit_per_minute",
                &mut self.handoff.rate_limit_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "handoff.rate_limit_per_hour",
                &mut self.handoff.rate_limit_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "posix.resolver_rate_per_minute",
                &mut self.posix.resolver_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
        ];
        for (field, value, ceiling) in required {
            *value = clamp_rate(field, *value, ceiling);
        }
        #[cfg(feature = "identity-native")]
        for (field, value, ceiling) in [
            (
                "identity.login_ip_rate_per_minute",
                &mut self.identity.login_ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "identity.login_ip_rate_per_hour",
                &mut self.identity.login_ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "identity.login_identifier_rate_per_15m",
                &mut self.identity.login_identifier_rate_per_15m,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
        ] {
            *value = clamp_rate(field, *value, ceiling);
        }

        let optional: [(&str, &mut Option<u32>, u32); 20] = [
            (
                "oauth.cimd.ip_rate_per_minute",
                &mut self.oauth.cimd.ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "oauth.cimd.ip_rate_per_hour",
                &mut self.oauth.cimd.ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "oauth.cimd.global_rate_per_minute",
                &mut self.oauth.cimd.global_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "oauth.cimd.global_rate_per_hour",
                &mut self.oauth.cimd.global_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "oauth.device_verify_ip_rate_per_minute",
                &mut self.oauth.device_verify_ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "oauth.device_verify_ip_rate_per_hour",
                &mut self.oauth.device_verify_ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "oauth.token_rate_per_minute",
                &mut self.oauth.token_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "oauth.token_rate_per_hour",
                &mut self.oauth.token_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "oauth.authorize_rate_per_minute",
                &mut self.oauth.authorize_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "oauth.authorize_rate_per_hour",
                &mut self.oauth.authorize_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "orgs.logo_ip_rate_per_minute",
                &mut self.orgs.logo_ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "orgs.logo_ip_rate_per_hour",
                &mut self.orgs.logo_ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "orgs.landing_ip_rate_per_minute",
                &mut self.orgs.landing_ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "orgs.landing_ip_rate_per_hour",
                &mut self.orgs.landing_ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "orgs.landing_global_rate_per_minute",
                &mut self.orgs.landing_global_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "orgs.landing_global_rate_per_hour",
                &mut self.orgs.landing_global_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "auth.registration_ip_rate_per_minute",
                &mut self.auth.registration_ip_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "auth.registration_ip_rate_per_hour",
                &mut self.auth.registration_ip_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
            (
                "auth.registration_global_rate_per_minute",
                &mut self.auth.registration_global_rate_per_minute,
                RATE_LIMIT_PER_MINUTE_CEILING,
            ),
            (
                "auth.registration_global_rate_per_hour",
                &mut self.auth.registration_global_rate_per_hour,
                RATE_LIMIT_PER_HOUR_CEILING,
            ),
        ];
        for (field, value, ceiling) in optional {
            if let Some(v) = *value {
                *value = Some(clamp_rate(field, v, ceiling));
            }
        }
    }
}

#[cfg(test)]
impl AppConfig {
    /// Reusable test config: every sub-config from its `Default`, with the
    /// four no-default sections (kratos/hydra/self/brand) stubbed. Mutate the
    /// fields a given test cares about rather than hand-building the literal.
    pub(crate) fn test_fixture() -> Self {
        Self {
            #[cfg(feature = "identity-ory")]
            kratos: KratosConfig {
                public_url: "http://kratos:4433".into(),
                admin_url: "http://kratos:4434".into(),
            },
            #[cfg(feature = "oauth-ory")]
            hydra: HydraConfig {
                public_url: "http://hydra:4444".into(),
                admin_url: "http://hydra:4445".into(),
                front_proxy: false,
                issuer: None,
            },
            self_: SelfConfig {
                url: "http://localhost:3000".into(),
                bind: default_self_bind(),
            },
            brand: BrandConfig {
                name: "Test".into(),
                support_email: None,
                logo_url: None,
                consent_intro: String::new(),
                theme_preset: None,
                brand_primary: None,
                brand_on_primary: None,
                brand_secondary: None,
                operator_trust_anchor: None,
            },
            apps: Vec::new(),
            oauth: OAuthConfig::default(),
            admin: AdminConfig::default(),
            database: DatabaseConfig::default(),
            audit: AuditConfig::default(),
            internal: InternalConfig::default(),
            license: LicenseConfig::default(),
            identity: IdentityConfig {
                password_breach_check: false,
                ..IdentityConfig::default()
            },
            email: None,
            profiles: ProfilesConfig::default(),
            webhook: WebhookConfig::default(),
            claim_email: ClaimEmailConfig::default(),
            handoff: HandoffConfig::default(),
            flash: FlashConfig::default(),
            orgs: OrgsConfig::default(),
            accounts: AccountsConfig::default(),
            saml: None,
            proxy: ProxyConfig::default(),
            security: SecurityConfig::default(),
            posix: PosixConfig::default(),
            metrics: MetricsConfig::default(),
            auth: AuthConfig::default(),
            legal: LegalConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin_cfg(emails: &[&str]) -> AdminConfig {
        AdminConfig {
            allowed_emails: emails.iter().map(|s| s.to_string()).collect(),
        }
    }

    // --- AdminConfig::is_admin ---------------------------------------------

    #[test]
    fn is_admin_exact_match() {
        let cfg = admin_cfg(&["admin@example.com"]);
        assert!(cfg.is_admin("admin@example.com"));
    }

    #[test]
    fn is_admin_case_insensitive() {
        let cfg = admin_cfg(&["Admin@Example.com"]);
        assert!(cfg.is_admin("admin@example.com"));
        assert!(cfg.is_admin("ADMIN@EXAMPLE.COM"));
    }

    #[test]
    fn is_admin_rejects_non_member() {
        let cfg = admin_cfg(&["admin@example.com"]);
        assert!(!cfg.is_admin("user@example.com"));
    }

    #[test]
    fn is_admin_empty_email_false() {
        let cfg = admin_cfg(&["admin@example.com"]);
        assert!(!cfg.is_admin(""));
    }

    #[test]
    fn is_admin_empty_allowlist_always_false() {
        let cfg = admin_cfg(&[]);
        assert!(!cfg.is_admin("admin@example.com"));
        assert!(!cfg.is_admin(""));
    }

    // --- HydraConfig issuer helpers ----------------------------------------

    #[cfg(feature = "oauth-ory")]
    fn hydra_cfg(public_url: &str, issuer: Option<&str>) -> HydraConfig {
        HydraConfig {
            public_url: public_url.to_string(),
            admin_url: "http://hydra:4445".to_string(),
            front_proxy: false,
            issuer: issuer.map(str::to_string),
        }
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn issuer_or_public_prefers_issuer() {
        let cfg = hydra_cfg(
            "http://localhost:4444",
            Some("http://host.containers.internal:3000/hydra"),
        );
        assert_eq!(
            cfg.issuer_or_public(),
            "http://host.containers.internal:3000/hydra"
        );
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn issuer_or_public_falls_back_to_public_url() {
        let cfg = hydra_cfg("http://localhost:4444", None);
        assert_eq!(cfg.issuer_or_public(), "http://localhost:4444");
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn issuer_path_extracts_path_segment() {
        let cfg = hydra_cfg("http://localhost:4444", Some("http://host:3000/hydra"));
        assert_eq!(cfg.issuer_path(), Some("hydra"));
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn issuer_path_none_for_pathless_issuer() {
        let cfg = hydra_cfg("http://localhost:4444", Some("http://host:4444"));
        assert_eq!(cfg.issuer_path(), None);
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn issuer_path_trims_trailing_slash() {
        let cfg = hydra_cfg("http://localhost:4444", Some("http://host:3000/hydra/"));
        assert_eq!(cfg.issuer_path(), Some("hydra"));
        let bare = hydra_cfg("http://localhost:4444/", None);
        assert_eq!(bare.issuer_path(), None);
    }

    // --- DatabaseConfig::looks_like_production -----------------------------

    #[test]
    fn looks_like_production_true_for_public_https() {
        assert!(DatabaseConfig::looks_like_production(
            "https://forseti.example.com"
        ));
        assert!(DatabaseConfig::looks_like_production(
            "https://forseti.example.com/"
        ));
    }

    #[test]
    fn looks_like_production_false_for_http() {
        assert!(!DatabaseConfig::looks_like_production(
            "http://forseti.example.com"
        ));
    }

    #[test]
    fn looks_like_production_false_for_localhost() {
        assert!(!DatabaseConfig::looks_like_production("https://localhost"));
        assert!(!DatabaseConfig::looks_like_production("https://127.0.0.1"));
        assert!(!DatabaseConfig::looks_like_production("https://[::1]"));
    }

    #[test]
    fn looks_like_production_false_for_rfc1918() {
        assert!(!DatabaseConfig::looks_like_production("https://10.0.0.5"));
        assert!(!DatabaseConfig::looks_like_production(
            "https://192.168.1.1"
        ));
        assert!(!DatabaseConfig::looks_like_production("https://172.16.0.1"));
    }

    #[test]
    fn looks_like_production_false_for_ipv6_link_local() {
        assert!(!DatabaseConfig::looks_like_production("https://[fe80::1]/"));
    }

    #[test]
    fn looks_like_production_false_for_ipv6_ula() {
        assert!(!DatabaseConfig::looks_like_production("https://[fc00::1]/"));
    }

    #[test]
    fn looks_like_production_true_for_ipv6_documentation_prefix() {
        // 2001:db8::/32 is RFC 3849 documentation space, reserved for
        // examples, not private use. Treated as production-shaped.
        assert!(DatabaseConfig::looks_like_production(
            "https://[2001:db8::1]/"
        ));
    }

    #[test]
    fn looks_like_production_false_for_malformed_url() {
        assert!(!DatabaseConfig::looks_like_production("not a url"));
        assert!(!DatabaseConfig::looks_like_production(""));
    }

    #[test]
    fn database_backend_picks_postgres() {
        let cfg = DatabaseConfig {
            url: "postgres://u:p@host/db".into(),
            skip_migrations: false,
            ..DatabaseConfig::default()
        };
        assert_eq!(cfg.backend(), DatabaseBackend::Postgres);
        let cfg2 = DatabaseConfig {
            url: "postgresql://u:p@host/db".into(),
            skip_migrations: false,
            ..DatabaseConfig::default()
        };
        assert_eq!(cfg2.backend(), DatabaseBackend::Postgres);
    }

    #[test]
    fn database_backend_defaults_sqlite() {
        let cfg = DatabaseConfig {
            url: "sqlite://./forseti.db".into(),
            skip_migrations: false,
            ..DatabaseConfig::default()
        };
        assert_eq!(cfg.backend(), DatabaseBackend::Sqlite);
        let cfg2 = DatabaseConfig {
            url: "garbage".into(),
            skip_migrations: false,
            ..DatabaseConfig::default()
        };
        assert_eq!(cfg2.backend(), DatabaseBackend::Sqlite);
    }

    // --- SelfConfig::is_https ----------------------------------------------

    #[test]
    fn is_https_true_for_https() {
        let c = SelfConfig {
            url: "https://forseti.example.com".into(),
            bind: default_self_bind(),
        };
        assert!(c.is_https());
    }

    #[test]
    fn is_https_false_for_http() {
        let c = SelfConfig {
            url: "http://forseti.example.com".into(),
            bind: default_self_bind(),
        };
        assert!(!c.is_https());
    }

    #[test]
    fn self_bind_defaults_to_all_interfaces_port_3000() {
        assert_eq!(default_self_bind(), "0.0.0.0:3000");
        let c: SelfConfig = serde_json::from_str(r#"{"url": "http://localhost:3000"}"#).unwrap();
        assert_eq!(c.bind, "0.0.0.0:3000");
        let c: SelfConfig =
            serde_json::from_str(r#"{"url": "http://localhost:3000", "bind": "127.0.0.1:8300"}"#)
                .unwrap();
        assert_eq!(c.bind, "127.0.0.1:8300");
    }

    // --- BrandConfig::validate_logo_url --------------------------------------

    fn brand_with_logo(url: Option<&str>) -> BrandConfig {
        let mut b = AppConfig::test_fixture().brand;
        b.logo_url = url.map(str::to_string);
        b
    }

    #[test]
    fn logo_url_unset_or_blank_is_valid() {
        assert!(brand_with_logo(None).validate_logo_url().is_ok());
        assert!(brand_with_logo(Some("")).validate_logo_url().is_ok());
        assert!(brand_with_logo(Some("  ")).validate_logo_url().is_ok());
    }

    #[test]
    fn logo_url_http_and_https_are_valid() {
        assert!(
            brand_with_logo(Some("https://example.com/logo.svg"))
                .validate_logo_url()
                .is_ok()
        );
        assert!(
            brand_with_logo(Some("http://example.com/logo.png"))
                .validate_logo_url()
                .is_ok()
        );
    }

    #[test]
    fn logo_url_rejects_non_http_schemes_and_garbage() {
        assert!(
            brand_with_logo(Some("javascript:alert(1)"))
                .validate_logo_url()
                .is_err()
        );
        assert!(
            brand_with_logo(Some("data:image/svg+xml,<svg/>"))
                .validate_logo_url()
                .is_err()
        );
        assert!(
            brand_with_logo(Some("/static/logo.svg"))
                .validate_logo_url()
                .is_err()
        );
        assert!(
            brand_with_logo(Some("not a url"))
                .validate_logo_url()
                .is_err()
        );
    }

    // --- PosixConfig -------------------------------------------------------

    #[test]
    fn posix_config_defaults() {
        let p = PosixConfig::default();
        assert_eq!(p.uid_base, 1_000_000);
        assert_eq!(p.gid_base, 2_000_000);
        assert_eq!(p.default_shell, "/bin/sh");
        assert_eq!(p.home_prefix, "/home");
        assert_eq!(p.free_seats, 25);
        assert_eq!(p.pam_client_id, "forseti-linux-pam");
        assert!(p.pam_client_secret.is_none());
        assert_eq!(p.device_poll_cap_secs, 90);
        assert_eq!(p.id_token_iat_window_secs, 120);
        assert_eq!(p.mfa_auth_time_window_secs, 300);
    }

    #[test]
    fn posix_default_bands_are_disjoint() {
        let p = PosixConfig::default();
        // user gid band [gid_base, gid_base+size) must not overlap team-gid band.
        assert!(p.group_gid_base >= p.gid_base + p.user_gid_size);
        assert!(p.validate_bands().is_ok());
    }

    #[test]
    fn posix_overlapping_bands_rejected() {
        let mut p = PosixConfig::default();
        p.group_gid_base = p.gid_base; // overlap the user gid band
        assert!(p.validate_bands().is_err());
    }

    #[test]
    fn posix_bands_above_i32_ceiling_rejected() {
        let p = PosixConfig {
            uid_base: i32::MAX as u32,
            ..Default::default()
        };
        assert!(p.validate_bands().is_err());

        let p = PosixConfig {
            gid_base: 3_000_000_000,
            group_gid_base: 4_000_000_000,
            ..Default::default()
        };
        assert!(p.validate_bands().is_err());
    }

    // --- clamp_rate_limits -------------------------------------------------

    #[test]
    fn clamp_rate_under_ceiling_is_noop() {
        assert_eq!(clamp_rate("x", 0, 1_000), 0);
        assert_eq!(clamp_rate("x", 50, 1_000), 50);
        assert_eq!(clamp_rate("x", 1_000, 1_000), 1_000);
    }

    #[test]
    fn clamp_rate_over_ceiling_clamps() {
        assert_eq!(clamp_rate("x", 1_001, 1_000), 1_000);
        assert_eq!(clamp_rate("x", 1_000_000, 1_000), 1_000);
        assert_eq!(clamp_rate("x", u32::MAX, 10_000), 10_000);
    }

    #[test]
    fn rate_knobs_are_clamped() {
        let mut cfg = AppConfig::test_fixture();
        cfg.oauth.token_rate_per_minute = Some(1_000_000);
        cfg.oauth.token_rate_per_hour = Some(u32::MAX);
        cfg.oauth.authorize_rate_per_minute = Some(1_000_000);
        cfg.oauth.authorize_rate_per_hour = Some(u32::MAX);
        cfg.posix.resolver_rate_per_minute = 5_000;
        cfg.clamp_rate_limits();
        assert_eq!(cfg.oauth.token_rate_per_minute, Some(1_000));
        assert_eq!(cfg.oauth.token_rate_per_hour, Some(10_000));
        assert_eq!(cfg.oauth.authorize_rate_per_minute, Some(1_000));
        assert_eq!(cfg.oauth.authorize_rate_per_hour, Some(10_000));
        assert_eq!(cfg.posix.resolver_rate_per_minute, 1_000);

        let mut off = AppConfig::test_fixture();
        off.oauth.token_rate_per_minute = Some(0);
        off.posix.resolver_rate_per_minute = 0;
        off.clamp_rate_limits();
        assert_eq!(off.oauth.token_rate_per_minute, Some(0));
        assert_eq!(off.oauth.token_rate_per_hour, None);
        assert_eq!(off.posix.resolver_rate_per_minute, 0);
    }

    #[test]
    fn rate_knobs_parse_and_default() {
        let posix: PosixConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(posix.resolver_rate_per_minute, 600);
        let posix: PosixConfig = serde_json::from_str(r#"{"resolver_rate_per_minute":0}"#).unwrap();
        assert_eq!(posix.resolver_rate_per_minute, 0);
        let oauth: OAuthConfig =
            serde_json::from_str(r#"{"token_rate_per_minute":5,"token_rate_per_hour":0}"#).unwrap();
        assert_eq!(oauth.token_rate_per_minute, Some(5));
        assert_eq!(oauth.token_rate_per_hour, Some(0));
    }

    // --- EmailConfig / validate_email --------------------------------------

    fn email_cfg(json: &str) -> EmailConfig {
        serde_json::from_str(json).expect("EmailConfig should deserialize")
    }

    #[test]
    fn email_config_flattens_provider_and_defaults_enabled() {
        let cfg = email_cfg(
            r#"{"from_address":"no-reply@example.com","provider":"smtp","host":"127.0.0.1","port":1025,"tls":"none"}"#,
        );
        assert!(cfg.enabled, "enabled defaults true when section present");
        assert_eq!(cfg.from_address.as_deref(), Some("no-reply@example.com"));
        assert!(matches!(
            cfg.provider,
            polymail::ProviderConfig::Smtp { .. }
        ));
    }

    #[test]
    fn email_config_blank_from_address_is_none() {
        let cfg = email_cfg(r#"{"from_address":"","provider":"lettermint","token":"lm_x"}"#);
        assert!(cfg.from_address.is_none());
    }

    #[test]
    fn email_config_debug_masks_provider() {
        let cfg = email_cfg(r#"{"provider":"lettermint","token":"lm_supersecret"}"#);
        let dump = format!("{cfg:?}");
        assert!(!dump.contains("lm_supersecret"), "token leaked: {dump}");
        assert!(dump.contains("[redacted]"));
    }

    #[test]
    fn secret_config_fields_debug_print_redacted() {
        let mut cfg = AppConfig::test_fixture();
        cfg.security.cookie_secret = Some("cookie_s3cret".into());
        cfg.posix.pam_client_secret = Some("pam_s3cret".into());
        cfg.metrics.scrape_token = Some("scrape_s3cret".into());
        #[cfg(feature = "identity-ory")]
        {
            cfg.audit.webhook_token = WebhookTokens::Many(vec!["hook_s3cret".into()]);
        }
        let dump = format!("{cfg:?}");
        for secret in [
            "cookie_s3cret",
            "pam_s3cret",
            "scrape_s3cret",
            "hook_s3cret",
        ] {
            assert!(!dump.contains(secret), "secret leaked: {dump}");
        }
        assert!(dump.contains("[redacted]"));
    }

    fn cfg_with_email(email: Option<EmailConfig>) -> AppConfig {
        let mut c = AppConfig::test_fixture();
        c.email = email;
        c
    }

    #[test]
    fn validate_email_ok_when_absent_or_disabled() {
        assert!(cfg_with_email(None).validate_email().is_ok());
        let disabled = email_cfg(r#"{"enabled":false,"provider":"sendgrid","api_key":""}"#);
        assert!(cfg_with_email(Some(disabled)).validate_email().is_ok());
    }

    #[test]
    fn validate_email_rejects_enabled_with_blank_secret() {
        let cfg = email_cfg(r#"{"from_address":"a@b.com","provider":"sendgrid","api_key":""}"#);
        assert!(cfg_with_email(Some(cfg)).validate_email().is_err());
    }

    #[test]
    fn validate_email_rejects_missing_from_address() {
        let cfg = email_cfg(r#"{"provider":"lettermint","token":"lm_x"}"#);
        assert!(cfg_with_email(Some(cfg)).validate_email().is_err());
    }

    // Under a runtime because building the SMTP provider spins up a lettre
    // connection pool whose `Drop` needs one (production runs `load()` inside
    // `#[tokio::main]`, so this mirrors reality).
    #[tokio::test]
    async fn validate_email_accepts_well_formed_smtp() {
        let cfg = email_cfg(
            r#"{"from_address":"a@b.com","provider":"smtp","host":"127.0.0.1","port":1025,"tls":"none"}"#,
        );
        assert!(cfg_with_email(Some(cfg)).validate_email().is_ok());
    }

    #[test]
    fn hooks_parse_from_toml_in_kratos_shape() {
        #[derive(Deserialize)]
        struct I {
            identity: IdentityConfig,
        }
        let parse = |toml: &str| {
            Figment::new()
                .merge(Toml::string(toml))
                .extract::<I>()
                .map(|i| i.identity.hooks)
        };
        let hooks = parse(
            r#"
            [[identity.hooks]]
            flow = "registration"
            methods = ["password", "oidc"]
            url = "https://hooks.example.com/signup"
            method = "POST"
            headers = { "X-Source" = "forseti" }
            body = "file:///etc/forseti/signup.jsonnet"
            response = { ignore = true }
            auth = { type = "basic_auth", config = { user = "forseti", password = "s3cret" } }

            [[identity.hooks]]
            flow = "login"
            when = "before"
            url = "http://10.0.0.5/check"
            method = "PUT"
            can_interrupt = true
            [identity.hooks.auth]
            type = "api_key"
            config = { name = "X-Api-Key", value_env = "HOOK_KEY", in = "cookie" }
            "#,
        )
        .unwrap();
        let [signup, check] = &hooks[..] else {
            panic!("two hooks");
        };
        assert_eq!(
            signup.flow,
            crate::backend::identity::FlowKind::Registration
        );
        assert_eq!(signup.when, HookWhen::After);
        assert_eq!(signup.methods, ["password", "oidc"]);
        assert_eq!(signup.headers["X-Source"], "forseti");
        assert!(signup.response.ignore && !signup.response.parse && !signup.can_interrupt);
        let Some(HookAuthConfig::BasicAuth(basic)) = &signup.auth else {
            panic!("basic auth");
        };
        assert_eq!(
            (&*basic.user, basic.password.as_deref()),
            ("forseti", Some("s3cret"))
        );
        assert!(!format!("{signup:?}").contains("s3cret"));

        assert_eq!(check.when, HookWhen::Before);
        assert!(check.can_interrupt && check.body.is_none());
        let Some(HookAuthConfig::ApiKey(key)) = &check.auth else {
            panic!("api key");
        };
        assert_eq!(key.value_env.as_deref(), Some("HOOK_KEY"));
        assert_eq!(key.in_, ApiKeyIn::Cookie);

        let base = "[[identity.hooks]]\nflow = \"login\"\nurl = \"https://h\"\nmethod = \"POST\"\n";
        assert!(parse(base).is_ok());
        for extra in [
            "id = \"x\"",
            "flow_kind = \"login\"",
            "response = { ignore = true, retry = 3 }",
            "auth = { type = \"bearer\", config = { token = \"t\" } }",
            "auth = { type = \"api_key\", config = { name = \"n\", value = \"v\" } }",
            "auth = { type = \"basic_auth\", config = { user = \"u\" }, extra = 1 }",
        ] {
            assert!(parse(&format!("{base}{extra}\n")).is_err(), "{extra}");
        }
        assert!(parse(&base.replace("login", "logout")).is_err());
    }

    #[test]
    fn oidc_providers_parse_from_toml() {
        #[derive(Deserialize)]
        struct I {
            identity: IdentityConfig,
        }
        let i: I = Figment::new()
            .merge(Toml::string(
                r#"
                [[identity.oidc_providers]]
                id = "google"
                kind = "oidc"
                issuer = "https://accounts.google.com"
                client_id = "c"
                client_secret = "s3cret"

                [[identity.oidc_providers]]
                id = "github"
                kind = "github"
                client_id = "c"
                client_secret_env = "GH"
                scopes = ["user:email"]
                "#,
            ))
            .extract()
            .unwrap();
        let [google, github] = &i.identity.oidc_providers[..] else {
            panic!("two providers");
        };
        assert_eq!(google.kind, OidcProviderKind::Oidc);
        assert_eq!(
            google.issuer.as_deref(),
            Some("https://accounts.google.com")
        );
        assert_eq!(google.scopes, None);
        assert!(!format!("{google:?}").contains("s3cret"));
        assert_eq!(github.kind, OidcProviderKind::Github);
        assert_eq!(github.client_secret_env.as_deref(), Some("GH"));
        assert_eq!(
            github.scopes.as_deref(),
            Some(&["user:email".to_string()][..])
        );
        assert!(IdentityConfig::default().oidc_providers.is_empty());
    }

    // --- AppConfig::extract --------------------------------------------

    const REQUIRED_KEYS: &str = r#"
        [kratos]
        public_url = "http://kratos:4433"
        admin_url = "http://kratos:4434"
        [hydra]
        public_url = "http://hydra:4444"
        admin_url = "http://hydra:4445"
        [self]
        url = "http://localhost:3000"
        [brand]
        name = "Test"
    "#;

    fn scratch_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("forseti-config-{}.toml", uuid::Uuid::new_v4()))
    }

    #[test]
    fn a_missing_config_file_is_named_with_the_ways_out() {
        let path = scratch_path();
        let path = path.to_str().unwrap();
        let err = AppConfig::extract(path, Toml::string("")).unwrap_err();
        let context = err.to_string();
        for part in [path, "FORSETI_CONFIG_PATH", "forseti-config init"] {
            assert!(context.contains(part), "{part} not in: {context}");
        }
        assert!(format!("{err:#}").contains("missing field"));
    }

    #[test]
    fn the_environment_alone_is_a_complete_config() {
        let path = scratch_path();
        let cfg = AppConfig::extract(path.to_str().unwrap(), Toml::string(REQUIRED_KEYS)).unwrap();
        assert_eq!(cfg.brand.name, "Test");
    }

    #[test]
    fn an_incomplete_config_file_is_not_reported_as_missing() {
        let path = scratch_path();
        std::fs::write(&path, "[brand]\nname = \"Test\"\n").unwrap();
        let err = AppConfig::extract(path.to_str().unwrap(), Toml::string("")).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            err.to_string(),
            format!("loading config from {}", path.display())
        );
    }

    // --- WebhookTokens -------------------------------------------------

    #[cfg(feature = "identity-ory")]
    #[derive(Deserialize)]
    struct W {
        webhook_token: WebhookTokens,
    }

    // Exercises the real load path (figment + toml), not just serde, since
    // `AppConfig::load()` goes through `Figment::new().merge(Toml::file(..))`.
    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_deserializes_single_string() {
        let w: W = Figment::new()
            .merge(Toml::string(r#"webhook_token = "a""#))
            .extract()
            .expect("single string should deserialize as One");
        assert_eq!(w.webhook_token.entries(), ["a"]);
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_deserializes_array() {
        let w: W = Figment::new()
            .merge(Toml::string(r#"webhook_token = ["a", "b"]"#))
            .extract()
            .expect("array should deserialize as Many");
        assert_eq!(w.webhook_token.entries(), ["a", "b"]);
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_default_is_unset() {
        assert!(WebhookTokens::default().is_unset());
        assert!(WebhookTokens::One(String::new()).is_unset());
        assert!(WebhookTokens::Many(Vec::new()).is_unset());
        assert!(!WebhookTokens::One("a".into()).is_unset());
        assert!(!WebhookTokens::Many(vec!["a".into()]).is_unset());
    }

    /// A deployment shape `looks_like_production` says no to, so the
    /// placeholder rule stays out of the way of the other assertions.
    const DEV_URL: &str = "http://localhost:3000";
    const PROD_URL: &str = "https://forseti.example.com";

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_validate_rejects_empty_entry() {
        let t = WebhookTokens::Many(vec!["a".into(), String::new()]);
        assert!(t.validate(DEV_URL).is_err());
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_validate_rejects_duplicate_entries() {
        let t = WebhookTokens::Many(vec!["a".into(), "a".into()]);
        assert!(t.validate(DEV_URL).is_err());
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_validate_accepts_distinct_nonempty_entries() {
        let t = WebhookTokens::Many(vec!["a".into(), "b".into()]);
        assert!(t.validate(DEV_URL).is_ok());
        assert!(WebhookTokens::One("a".into()).validate(DEV_URL).is_ok());
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_placeholder_refused_only_on_production_shape() {
        let t = WebhookTokens::One("dev-playground-token-change-me".into());
        assert!(
            t.validate(DEV_URL).is_ok(),
            "the shipped dev/CI configs carry this on purpose"
        );
        assert!(t.validate(PROD_URL).is_err());
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_real_secret_passes_on_production_shape() {
        let t = WebhookTokens::One("f".repeat(64));
        assert!(t.validate(PROD_URL).is_ok());
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn webhook_tokens_short_entry_refused_on_production_shape() {
        let t = WebhookTokens::Many(vec!["hook_s3cret".into(), "g".repeat(32)]);
        assert_eq!(t.weak_entries(), 1);
        assert!(t.validate(DEV_URL).is_ok());
        let err = t.validate(PROD_URL).expect_err("short entry on production");
        assert!(!err.contains("hook_s3cret"), "token leaked: {err}");
    }

    #[test]
    fn cimd_allow_private_targets_refused_on_production_shape() {
        let c = CimdConfig {
            allow_private_targets: true,
            ..CimdConfig::default()
        };
        let err = c
            .validate(PROD_URL)
            .expect_err("private targets on production");
        assert!(err.contains("oauth.cimd.allow_private_targets"), "{err}");
    }

    #[test]
    fn cimd_allow_private_targets_accepted_on_dev_shape() {
        let c = CimdConfig {
            allow_private_targets: true,
            ..CimdConfig::default()
        };
        assert!(c.validate(DEV_URL).is_ok());
    }

    #[test]
    fn cimd_private_targets_off_is_fine_anywhere() {
        let c = CimdConfig::default();
        assert!(c.validate(DEV_URL).is_ok());
        assert!(c.validate(PROD_URL).is_ok());
    }

    // --- Unknown keys ------------------------------------------------------

    /// Valid on every feature set: `[kratos]` and `[hydra]` are required on the
    /// Ory builds and accepted as unread tables on the native ones.
    const BASE_TOML: &str = r#"
        [kratos]
        public_url = "http://kratos:4433"
        admin_url = "http://kratos:4434"

        [hydra]
        public_url = "http://hydra:4444"
        admin_url = "http://hydra:4445"

        [self]
        url = "http://localhost:3000"

        [brand]
        name = "Test"
    "#;

    fn parse_with(extra: &str) -> Result<AppConfig, figment::Error> {
        Figment::new()
            .merge(Toml::string(BASE_TOML))
            .merge(Toml::string(extra))
            .extract()
    }

    #[test]
    fn cookie_secret_accepts_a_string_or_a_list() {
        let entries = |cfg: AppConfig| cfg.security.cookie_secret.unwrap().entries().to_vec();
        let one = parse_with("[security]\ncookie_secret = \"a\"").unwrap();
        assert_eq!(entries(one), ["a"]);
        let many = parse_with("[security]\ncookie_secret = [\"a\", \"b\"]").unwrap();
        assert_eq!(entries(many), ["a", "b"]);
        assert!(parse_with("").unwrap().security.cookie_secret.is_none());
        assert!(parse_with("[security]\ncookie_secret = 1").is_err());

        // `Env` parses each value the same way before merging it.
        let from_env = |raw: &str| -> AppConfig {
            Figment::new()
                .merge(Toml::string(BASE_TOML))
                .merge(figment::providers::Serialized::default(
                    "security.cookie_secret",
                    raw.parse::<figment::value::Value>().unwrap(),
                ))
                .extract()
                .unwrap()
        };
        let hex = "ab".repeat(32);
        assert_eq!(entries(from_env(&hex)), [hex]);
        assert_eq!(entries(from_env("[\"a\", \"b\"]")), ["a", "b"]);

        assert!(CookieSecrets::One("  ".into()).is_unset());
        assert!(CookieSecrets::Many(Vec::new()).is_unset());
        assert!(!CookieSecrets::Many(vec![String::new()]).is_unset());
        let dump = format!("{:?}", CookieSecrets::Many(vec!["s3cret".into()]));
        assert!(!dump.contains("s3cret"), "{dump}");
    }

    #[test]
    fn webhook_signing_alg_accepts_eddsa_and_es384_only() {
        assert_eq!(
            parse_with("").unwrap().webhook.signing_alg,
            WebhookSigningAlg::EdDsa
        );
        for (value, alg) in [
            ("EdDSA", WebhookSigningAlg::EdDsa),
            ("ES384", WebhookSigningAlg::Es384),
        ] {
            let cfg = parse_with(&format!("[webhook]\nsigning_alg = \"{value}\"")).unwrap();
            assert_eq!(cfg.webhook.signing_alg, alg);
        }
        for value in ["RS256", "ES256", "es384", ""] {
            let err = parse_with(&format!("[webhook]\nsigning_alg = \"{value}\""))
                .expect_err(value)
                .to_string();
            assert!(
                err.contains("`EdDSA` or `ES384`") && err.contains("webhook.signing_alg"),
                "{value}: {err}"
            );
        }
    }

    #[test]
    fn an_emailed_code_is_no_second_factor_setting() {
        let err = parse_with("[identity]\ncode_mfa_enabled = true")
            .expect_err("unknown [identity] key")
            .to_string();
        assert!(err.contains("code_mfa_enabled"), "{err}");
    }

    #[test]
    fn unknown_key_in_a_section_names_the_key() {
        parse_with("").expect("base config parses");
        let err = parse_with("[proxy]\ntrust_forwarded = true")
            .expect_err("unknown [proxy] key")
            .to_string();
        assert!(err.contains("trust_forwarded"), "{err}");
        assert!(err.contains("proxy"), "{err}");

        let mut sections = vec![
            "[legal]",
            "[security]",
            "[proxy]",
            "[posix]",
            "[self]",
            "[brand]",
            "[[apps]]\nname = \"a\"\nurl = \"https://a.example\"",
            "[oauth]",
            "[oauth.cimd]",
            "[admin]",
            "[database]",
            "[audit]",
            "[internal]",
            "[profiles]",
            "[license]",
            "[metrics]",
            "[saml]\njackson_url = \"http://j\"\njackson_api_key = \"k\"\nclient_secret_verifier = \"v\"",
            "[identity]",
            "[webhook]",
            "[claim_email]",
            "[handoff]",
            "[flash]",
            "[accounts]",
            "[auth]",
            "[orgs]",
        ];
        #[cfg(feature = "identity-ory")]
        sections.push("[kratos]");
        #[cfg(feature = "oauth-ory")]
        sections.push("[hydra]");
        sections
            .push("[[identity.oidc_providers]]\nid = \"g\"\nkind = \"oidc\"\nclient_id = \"c\"");
        for section in sections {
            let err = parse_with(&format!("{section}\nbogus_knob = 1"))
                .err()
                .unwrap_or_else(|| panic!("{section} accepted an unknown key"))
                .to_string();
            assert!(err.contains("bogus_knob"), "{section}: {err}");
        }
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn other_backend_keys_are_accepted() {
        let cfg = parse_with(
            r#"
            [identity]
            privileged_session_minutes = 20
            session_lifespan_hours = 24
            password_min_length = 12
            password_breach_check = true
            login_ip_rate_per_minute = 20
            login_ip_rate_per_hour = 200
            login_identifier_rate_per_15m = 10
            registration_enabled = false

            [[identity.oidc_providers]]
            id = "google"
            kind = "oidc"
            issuer = "https://accounts.google.com"
            client_id = "c"
            client_secret_env = "GOOGLE_SECRET"
            "#,
        )
        .expect("native identity keys are accepted on the Ory identity build");
        assert_eq!(cfg.identity.privileged_session_minutes, 20);
        assert!(!cfg.identity.registration_enabled);
    }

    #[test]
    fn identity_config_parses_native_keys_on_every_build() {
        let cfg = parse_with(
            r#"
            [identity]
            session_lifespan_hours = 48
            password_min_length = 12
            password_breach_check = false
            login_ip_rate_per_minute = 30
            login_ip_rate_per_hour = 300
            login_identifier_rate_per_15m = 5
            registration_enabled = false

            [[identity.oidc_providers]]
            id = "google"
            kind = "oidc"
            issuer = "https://accounts.google.com"
            client_id = "c"
            "#,
        )
        .expect("native identity keys parse");
        let i = &cfg.identity;
        assert_eq!(i.session_lifespan_hours, 48);
        assert_eq!(i.password_min_length, 12);
        assert!(!i.password_breach_check);
        assert_eq!(i.login_ip_rate_per_minute, 30);
        assert_eq!(i.login_ip_rate_per_hour, 300);
        assert_eq!(i.login_identifier_rate_per_15m, 5);
        assert!(!i.registration_enabled);
        let [google] = &i.oidc_providers[..] else {
            panic!("one provider");
        };
        assert_eq!(google.kind, OidcProviderKind::Oidc);
    }

    #[test]
    fn oauth_lifetime_keys_parse_on_every_build() {
        let o = parse_with(
            "[oauth]\naccess_token_ttl_secs = 600\nid_token_ttl_secs = 7200\n\
             refresh_token_ttl_secs = 86400\nrefresh_token_max_age_secs = 604800\n\
             jwt_bearer_assertion_max_age_secs = 900",
        )
        .expect("lifetime keys parse")
        .oauth;
        assert_eq!(
            (
                o.access_token_ttl_secs,
                o.id_token_ttl_secs,
                o.refresh_token_ttl_secs,
                o.refresh_token_max_age_secs,
                o.jwt_bearer_assertion_max_age_secs
            ),
            (
                Some(600),
                Some(7200),
                Some(86_400),
                Some(604_800),
                Some(900)
            )
        );
        let unset = parse_with("").unwrap().oauth;
        assert_eq!(unset.access_token_ttl_secs, None);
        assert_eq!(unset.refresh_token_max_age_secs, None);
        assert_eq!(unset.jwt_bearer_assertion_max_age_secs, None);
    }

    #[test]
    fn registration_defaults_open() {
        assert!(IdentityConfig::default().registration_enabled);
        assert!(parse_with("").unwrap().identity.registration_enabled);
        assert!(
            parse_with("[identity]\nprivileged_session_minutes = 20")
                .unwrap()
                .identity
                .registration_enabled
        );
        assert!(AppConfig::test_fixture().identity.registration_enabled);
    }

    #[test]
    fn breach_check_defaults_on() {
        assert!(IdentityConfig::default().password_breach_check);
        assert!(parse_with("").unwrap().identity.password_breach_check);
        assert!(
            parse_with("[identity]\nprivileged_session_minutes = 20")
                .unwrap()
                .identity
                .password_breach_check
        );
        assert!(
            !AppConfig::test_fixture().identity.password_breach_check,
            "tests never call HaveIBeenPwned"
        );
    }

    #[cfg(feature = "identity-native")]
    #[test]
    fn other_backend_keys_are_accepted() {
        for token in [r#""dev-token""#, r#"["a", "b"]"#] {
            let cfg = parse_with(&format!(
                "[audit]\nwebhook_token = {token}\naudit_retention_days = 30"
            ))
            .expect("[audit].webhook_token is accepted on the native identity build");
            assert_eq!(cfg.audit.audit_retention_days, 30);
        }
    }

    /// Captures the field list serde derives for a struct.
    struct FieldProbe<'a>(&'a mut &'static [&'static str]);

    impl<'de> serde::Deserializer<'de> for FieldProbe<'_> {
        type Error = serde::de::value::Error;

        fn deserialize_any<V: serde::de::Visitor<'de>>(
            self,
            _: V,
        ) -> Result<V::Value, Self::Error> {
            Err(serde::de::Error::custom("probe"))
        }

        fn deserialize_struct<V: serde::de::Visitor<'de>>(
            self,
            _: &'static str,
            fields: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Self::Error> {
            *self.0 = fields;
            Err(serde::de::Error::custom("probe"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map enum identifier ignored_any
        }
    }

    #[test]
    fn unknown_top_level_keys_are_listed() {
        let mut fields: &'static [&'static str] = &[];
        let _ = AppConfig::deserialize(FieldProbe(&mut fields));
        assert!(fields.contains(&"self"), "{fields:?}");
        for field in fields {
            assert!(TOP_LEVEL_KEYS.contains(field), "{field} missing");
        }
        for backend in ["kratos", "hydra"] {
            assert!(TOP_LEVEL_KEYS.contains(&backend), "{backend} missing");
        }

        assert!(unknown_top_level_keys(Toml::string(BASE_TOML)).is_empty());
        let unknown = unknown_top_level_keys(Toml::string(&format!(
            "{BASE_TOML}\n[smtp]\nhost = \"x\"\n[proxy]\ntrust_forwarded_for = true\n[telemetry]\non = true"
        )));
        assert_eq!(unknown, ["smtp", "telemetry"]);
    }

    fn assert_parses_cleanly(file: &str) {
        let path = format!("{}/{file}", env!("CARGO_MANIFEST_DIR"));
        Figment::new()
            .merge(Toml::file(&path))
            .extract::<AppConfig>()
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        let unknown = unknown_top_level_keys(Toml::file(&path));
        assert!(
            unknown.is_empty(),
            "{file}: unknown top-level keys {unknown:?}"
        );
    }

    #[test]
    fn shipped_configs_parse_without_warnings() {
        assert_parses_cleanly("config.example.toml");
        assert_parses_cleanly("config.ci.toml");
        #[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
        assert_parses_cleanly("config.ci.native.toml");
        #[cfg(all(feature = "identity-native", feature = "oauth-ory"))]
        assert_parses_cleanly("config.ci.native-saml-hooks.toml");
        #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
        assert_parses_cleanly("config.ci.native-oauth.toml");
        #[cfg(all(feature = "identity-native", feature = "oauth-native"))]
        assert_parses_cleanly("config.ci.native-oauth-codes.toml");
        #[cfg(all(feature = "identity-ory", feature = "oauth-native"))]
        assert_parses_cleanly("config.ci.kratos-native-oauth.toml");
    }

    #[test]
    fn webhook_ranges_reject_zero_tick_and_a_short_lease() {
        assert!(WebhookConfig::default().validate().is_ok());

        let zero_tick = WebhookConfig {
            tick_seconds: 0,
            ..WebhookConfig::default()
        };
        let err = zero_tick.validate().expect_err("zero tick");
        assert!(err.contains("[webhook].tick_seconds"), "{err}");

        let short_lease = WebhookConfig {
            claim_lease_seconds: 14,
            ..WebhookConfig::default()
        };
        let err = short_lease.validate().expect_err("short lease");
        assert!(err.contains("[webhook].claim_lease_seconds"), "{err}");

        for bad in [
            WebhookConfig {
                tick_seconds: 3601,
                ..WebhookConfig::default()
            },
            WebhookConfig {
                max_attempts: 0,
                ..WebhookConfig::default()
            },
            WebhookConfig {
                max_attempts: 65,
                ..WebhookConfig::default()
            },
            WebhookConfig {
                max_age_hours: 0,
                ..WebhookConfig::default()
            },
            WebhookConfig {
                backoff_cap_seconds: 59,
                ..WebhookConfig::default()
            },
            WebhookConfig {
                claim_lease_seconds: 3601,
                ..WebhookConfig::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }

        let edges = WebhookConfig {
            tick_seconds: 3600,
            max_attempts: 64,
            max_age_hours: 1,
            backoff_cap_seconds: 60,
            claim_lease_seconds: 15,
            ..WebhookConfig::default()
        };
        assert!(edges.validate().is_ok());
    }

    #[test]
    fn identity_default_matches_an_empty_table() {
        let parsed: IdentityConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            format!("{parsed:?}"),
            format!("{:?}", IdentityConfig::default())
        );
    }

    #[cfg(feature = "identity-ory")]
    #[test]
    fn native_only_identity_keys_are_listed_when_set() {
        assert!(native_only_identity_keys_set(&IdentityConfig::default()).is_empty());
        let shared: IdentityConfig = serde_json::from_str(
            r#"{"unverified_ttl_days": 30, "privileged_session_minutes": 5, "registration_enabled": false}"#,
        )
        .unwrap();
        assert!(native_only_identity_keys_set(&shared).is_empty());
        for (key, value) in [
            ("session_lifespan_hours", "48"),
            ("password_min_length", "12"),
            ("password_breach_check", "false"),
            ("login_ip_rate_per_minute", "0"),
            ("login_ip_rate_per_hour", "0"),
            ("login_identifier_rate_per_15m", "0"),
            (
                "oidc_providers",
                r#"[{"id": "gh", "kind": "github", "client_id": "c"}]"#,
            ),
            ("mail_template_dir", r#""/etc/forseti/mail""#),
            ("hook_header_allowlist", r#"["accept"]"#),
            ("code_passwordless_enabled", "true"),
            (
                "hooks",
                r#"[{"flow": "login", "url": "https://h.example/", "method": "POST"}]"#,
            ),
        ] {
            let identity: IdentityConfig =
                serde_json::from_str(&format!(r#"{{"{key}": {value}}}"#)).unwrap();
            assert_eq!(native_only_identity_keys_set(&identity), [key], "{key}");
        }
    }

    #[cfg(feature = "oauth-ory")]
    #[test]
    fn native_only_oauth_keys_are_listed_when_set() {
        assert!(native_only_oauth_keys_set(&OAuthConfig::default()).is_empty());
        let shared: OAuthConfig = serde_json::from_str(
            r#"{"device_verify_ip_rate_per_minute": 5, "login_session_remember_for": 60}"#,
        )
        .unwrap();
        assert!(native_only_oauth_keys_set(&shared).is_empty());
        for key in [
            "token_rate_per_minute",
            "token_rate_per_hour",
            "authorize_rate_per_minute",
            "authorize_rate_per_hour",
            "access_token_ttl_secs",
            "id_token_ttl_secs",
            "refresh_token_ttl_secs",
            "refresh_token_max_age_secs",
            "jwt_bearer_assertion_max_age_secs",
        ] {
            let oauth: OAuthConfig = serde_json::from_str(&format!(r#"{{"{key}": 300}}"#)).unwrap();
            assert_eq!(native_only_oauth_keys_set(&oauth), [key], "{key}");
        }
    }
}
