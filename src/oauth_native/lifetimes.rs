//! Token lifetimes: the `[oauth]` defaults and the per-client overrides stored under Hydra's
//! lifespan field names.

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::clients::ClientError;
use super::jwt::LOGOUT_TOKEN_TTL_SECS;
use crate::backend::oauth::OAuthClient;
use crate::config::OAuthConfig;

const DEFAULT_ACCESS_TTL_SECS: i64 = 300;
const DEFAULT_ID_TTL_SECS: i64 = 3600;
const DEFAULT_REFRESH_TTL_SECS: i64 = 30 * 24 * 60 * 60;
const DEFAULT_REFRESH_MAX_AGE_SECS: i64 = 90 * 24 * 60 * 60;
const MIN_TTL_SECS: i64 = 60;
/// Longest ID or access token lifetime, global or per client.
const MAX_TOKEN_TTL_SECS: i64 = 24 * 60 * 60;
/// How long a retired signing key outlives the longest refresh family.
const RETIRED_KEY_SLACK_SECS: i64 = 24 * 60 * 60;

/// The grant a token request uses, which picks the client's lifespan fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GrantKind {
    AuthorizationCode,
    RefreshToken,
    DeviceAuthorization,
    ClientCredentials,
    JwtBearer,
}

impl GrantKind {
    fn field_prefix(self) -> &'static str {
        match self {
            Self::AuthorizationCode => "authorization_code_grant",
            Self::RefreshToken => "refresh_token_grant",
            Self::DeviceAuthorization => "device_authorization_grant",
            Self::ClientCredentials => "client_credentials_grant",
            Self::JwtBearer => "jwt_bearer_grant",
        }
    }
}

/// What a lifespan field may hold at most.
#[derive(Clone, Copy)]
enum Cap {
    Token,
    Refresh,
}

/// Hydra's lifespan fields the built-in server reads, checked at registration.
const LIFESPAN_FIELDS: &[(&str, Cap)] = &[
    ("authorization_code_grant_access_token_lifespan", Cap::Token),
    ("authorization_code_grant_id_token_lifespan", Cap::Token),
    (
        "authorization_code_grant_refresh_token_lifespan",
        Cap::Refresh,
    ),
    ("refresh_token_grant_access_token_lifespan", Cap::Token),
    ("refresh_token_grant_id_token_lifespan", Cap::Token),
    ("refresh_token_grant_refresh_token_lifespan", Cap::Refresh),
    (
        "device_authorization_grant_access_token_lifespan",
        Cap::Token,
    ),
    ("device_authorization_grant_id_token_lifespan", Cap::Token),
    (
        "device_authorization_grant_refresh_token_lifespan",
        Cap::Refresh,
    ),
    ("client_credentials_grant_access_token_lifespan", Cap::Token),
    ("jwt_bearer_grant_access_token_lifespan", Cap::Token),
];

/// Lifetimes of the tokens one response mints, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TokenTtls {
    pub(crate) access: i64,
    pub(crate) id: i64,
    pub(crate) refresh: i64,
    /// How long after the grant was given its refresh tokens can last.
    pub(crate) refresh_max_age: i64,
}

impl TokenTtls {
    /// When a refresh token issued at `now` under a grant given at `handled_at` expires: its own
    /// lifetime, cut at the grant's absolute lifetime. `None` once that has passed.
    pub(crate) fn refresh_expiry(
        &self,
        handled_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        let cap = handled_at + chrono::Duration::seconds(self.refresh_max_age);
        let expiry = (now + chrono::Duration::seconds(self.refresh)).min(cap);
        (expiry > now).then_some(expiry)
    }
}

/// The `[oauth]` lifetimes, defaults applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Lifetimes {
    defaults: TokenTtls,
}

impl Lifetimes {
    pub(crate) fn from_config(cfg: &OAuthConfig) -> Self {
        let secs = |v: Option<u32>, default: i64| v.map_or(default, i64::from);
        Self {
            defaults: TokenTtls {
                access: secs(cfg.access_token_ttl_secs, DEFAULT_ACCESS_TTL_SECS),
                id: secs(cfg.id_token_ttl_secs, DEFAULT_ID_TTL_SECS),
                refresh: secs(cfg.refresh_token_ttl_secs, DEFAULT_REFRESH_TTL_SECS),
                refresh_max_age: secs(cfg.refresh_token_max_age_secs, DEFAULT_REFRESH_MAX_AGE_SECS),
            },
        }
    }

    /// The boot checks; `maintenance_interval` is how often the signing keys are reloaded.
    pub(crate) fn check(&self, maintenance_interval: std::time::Duration) -> Result<(), String> {
        let d = &self.defaults;
        for (key, value) in [
            ("access_token_ttl_secs", d.access),
            ("id_token_ttl_secs", d.id),
            ("refresh_token_ttl_secs", d.refresh),
            ("refresh_token_max_age_secs", d.refresh_max_age),
        ] {
            if value < MIN_TTL_SECS {
                return Err(format!(
                    "[oauth].{key} must be at least {MIN_TTL_SECS} seconds; got {value}."
                ));
            }
        }
        if d.access > d.id {
            return Err(
                "[oauth].access_token_ttl_secs must not exceed [oauth].id_token_ttl_secs."
                    .to_string(),
            );
        }
        if d.id > MAX_TOKEN_TTL_SECS {
            return Err(format!(
                "[oauth].id_token_ttl_secs must be at most {MAX_TOKEN_TTL_SECS} seconds."
            ));
        }
        if d.id < LOGOUT_TOKEN_TTL_SECS {
            return Err(format!(
                "[oauth].id_token_ttl_secs must be at least {LOGOUT_TOKEN_TTL_SECS} seconds, the \
                 lifetime of a back-channel logout token."
            ));
        }
        if d.refresh > d.refresh_max_age {
            return Err("[oauth].refresh_token_ttl_secs must not exceed \
                 [oauth].refresh_token_max_age_secs."
                .to_string());
        }
        let reload = i64::try_from(maintenance_interval.as_secs()).unwrap_or(i64::MAX);
        if d.refresh < d.id.saturating_add(reload) {
            return Err(format!(
                "[oauth].refresh_token_ttl_secs must be at least [oauth].id_token_ttl_secs plus \
                 {reload} seconds, the signing key reload interval."
            ));
        }
        Ok(())
    }

    /// How long a retired signing key is kept: the absolute refresh lifetime plus a day, so an
    /// ID token of any live refresh family still verifies as `id_token_hint`.
    pub(crate) fn retired_key_grace(&self) -> chrono::Duration {
        chrono::Duration::seconds(self.defaults.refresh_max_age + RETIRED_KEY_SLACK_SECS)
    }

    /// The lifetimes for `client` on `kind`: its lifespan overrides where set and readable,
    /// clamped to the caps, else the defaults.
    pub(crate) fn for_client(&self, client: &OAuthClient, kind: GrantKind) -> TokenTtls {
        let d = self.defaults;
        let prefix = kind.field_prefix();
        let field = |token: &str, cap: i64, default: i64| {
            client
                .extra
                .get(&format!("{prefix}_{token}_token_lifespan"))
                .and_then(Value::as_str)
                .and_then(go_duration_secs)
                .filter(|s| *s > 0)
                .map_or(default, |s| s.min(cap))
        };
        TokenTtls {
            access: field("access", MAX_TOKEN_TTL_SECS, d.access),
            id: field("id", MAX_TOKEN_TTL_SECS, d.id),
            refresh: field("refresh", d.refresh_max_age, d.refresh),
            refresh_max_age: d.refresh_max_age,
        }
    }

    /// Every lifespan field `client` sets is `null` or a Go duration of at least a second, at most
    /// 24 hours for ID and access tokens and at most the absolute refresh lifetime for refresh tokens.
    pub(crate) fn check_client(&self, client: &OAuthClient) -> Result<(), ClientError> {
        for (name, cap) in LIFESPAN_FIELDS {
            let secs = match client.extra.get(*name) {
                None | Some(Value::Null) => continue,
                Some(Value::String(raw)) => go_duration_secs(raw).filter(|s| *s > 0),
                Some(_) => None,
            };
            let Some(secs) = secs else {
                return Err(ClientError::Invalid(
                    "token lifespans must be Go durations of at least one second, such as 1h or 30m",
                ));
            };
            let within = match cap {
                Cap::Token => secs <= MAX_TOKEN_TTL_SECS,
                Cap::Refresh => secs <= self.defaults.refresh_max_age,
            };
            if !within {
                return Err(ClientError::Invalid(
                    "ID and access token lifespans may be at most 24h, refresh token lifespans at \
                     most [oauth].refresh_token_max_age_secs",
                ));
            }
        }
        Ok(())
    }
}

/// Whole seconds of a duration in the form Hydra's `NullDuration` allows,
/// `^([0-9]+([.][0-9]+)?(ns|us|µs|ms|s|m|h))+$`, as Go's `time.ParseDuration` reads it.
fn go_duration_secs(raw: &str) -> Option<i64> {
    // `ms` before `m`.
    const UNITS: [(&str, u128); 7] = [
        ("ns", 1),
        ("us", 1_000),
        ("µs", 1_000),
        ("ms", 1_000_000),
        ("s", 1_000_000_000),
        ("m", 60_000_000_000),
        ("h", 3_600_000_000_000),
    ];
    const MAX_FRACTION_DIGITS: usize = 18;
    let digits = |s: &str| s.bytes().take_while(u8::is_ascii_digit).count();
    let mut rest = raw;
    let mut nanos: u128 = 0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let (whole, tail) = rest.split_at(digits(rest));
        if whole.is_empty() {
            return None;
        }
        let (fraction, tail) = match tail.strip_prefix('.') {
            Some(t) => match digits(t) {
                0 => return None,
                n => t.split_at(n),
            },
            None => ("", tail),
        };
        let (unit, tail) = UNITS
            .iter()
            .find_map(|(name, nanos)| tail.strip_prefix(name).map(|t| (*nanos, t)))?;
        let fraction = &fraction[..fraction.len().min(MAX_FRACTION_DIGITS)];
        let fraction_nanos = if fraction.is_empty() {
            0
        } else {
            let scale = 10u128.pow(u32::try_from(fraction.len()).ok()?);
            fraction.parse::<u128>().ok()? * unit / scale
        };
        let part = whole
            .parse::<u128>()
            .ok()?
            .checked_mul(unit)?
            .checked_add(fraction_nanos)?;
        nanos = nanos.checked_add(part)?;
        rest = tail;
    }
    i64::try_from(nanos / 1_000_000_000).ok()
}

#[cfg(test)]
mod tests;
