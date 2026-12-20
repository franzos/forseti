//! `/` handler: the post-login landing page (Recent Activity sidebar +
//! Account health tile). Both side-panels are best-effort; upstream failures
//! fold to safe defaults so the page always renders.

use askama::Template;
use axum::{extract::State, response::Response};

use crate::backend::IdentityBackend;
use crate::backend::identity::Session;
use crate::config::AppEntry;
use crate::extractors::RequireSession;
use crate::format::{humanise_timestamp, humanise_user_agent};
use crate::page_chrome::PageChrome;
use crate::page_chrome::{ReqLocale, ThemedChrome};
use crate::render::render;
use crate::state::AppState;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    chrome: PageChrome,
    needs_verification: bool,
    apps: Vec<AppEntry>,
    /// Recent sign-in events, newest first, from Kratos's session history.
    /// Empty when the admin API call fails.
    activity: Vec<ActivityEvent>,
    health: AccountHealth,
    /// `Some` when a verified-domain address resolves to a proven `auto_join`
    /// org the caller isn't a member of: renders the explicit join prompt.
    domain_prompt: Option<crate::orgs::domain_prompt::ProvenJoin>,
    /// Identity created within the last hour: greet, don't welcome "back".
    new_account: bool,
}

struct ActivityEvent {
    title: String,
    detail: String,
    when: String,
    /// Full ISO timestamp shown on hover, preserved when `when` is humanised.
    when_full: String,
    /// Full user-agent shown on hover; `detail` shows the parsed form.
    ua_full: String,
}

struct AccountHealth {
    email_verified: bool,
    two_factor_enabled: bool,
    /// Device factor enrolled but no recovery codes: losing the device means
    /// permanent lockout. Drives a backstop notice.
    two_factor_without_recovery_codes: bool,
    active_sessions: usize,
    linked_providers: usize,
}

pub(crate) async fn root(
    State(state): State<AppState>,
    sess: RequireSession,
    ReqLocale(locale): ReqLocale,
    themed: ThemedChrome,
) -> Response {
    let session = sess.session;
    let identity_id = sess.identity_id;
    let email = sess.email;
    let session_identity = session.identity.as_ref().map(|id| id.id.clone());

    let (sessions, identity, domain_prompt) = tokio::join!(
        async {
            match session_identity.as_deref() {
                Some(id) => state.identity.list_identity_sessions(id).await,
                None => Err(anyhow::anyhow!("session has no identity id")),
            }
        },
        async {
            match session_identity.as_deref() {
                Some(id) => state.identity.admin_get_identity_full(id).await,
                None => Err(anyhow::anyhow!("session has no identity id")),
            }
        },
        crate::orgs::domain_prompt::resolve_prompt(&state.db, &session, &identity_id, &email),
    );
    let sessions = sessions.unwrap_or_else(|e| {
        tracing::warn!(error = ?e, "list_identity_sessions failed; activity feed empty, active_sessions=0");
        Vec::new()
    });

    render(&DashboardTemplate {
        chrome: themed.chrome,
        needs_verification: session.needs_verification(),
        apps: state.cfg.apps.clone(),
        activity: build_activity_feed(&sessions, &locale),
        health: build_account_health(&session, &sessions, identity),
        domain_prompt,
        new_account: session.is_new_account(chrono::Utc::now()),
    })
}

/// "Recent Activity" payload from the identity's session history (most recent 5).
fn build_activity_feed(
    sessions: &[Session],
    locale: &crate::locale::LanguageIdentifier,
) -> Vec<ActivityEvent> {
    let mut sorted: Vec<&Session> = sessions.iter().collect();
    // Newest first by authenticated_at; sessions without that field fall to the bottom.
    sorted.sort_by(|a, b| b.authenticated_at.cmp(&a.authenticated_at));
    sorted
        .into_iter()
        .take(5)
        .map(|s| {
            let device = s
                .devices
                .as_ref()
                .and_then(|d| d.first())
                .cloned()
                .unwrap_or_default();
            let ua_full = device.user_agent.unwrap_or_default();
            let ip = device.ip_address.unwrap_or_default();
            let ua_pretty = humanise_user_agent(locale, &ua_full);
            let detail = match (ua_pretty.is_empty(), ip.is_empty()) {
                (false, false) => format!("{ua_pretty} \u{00b7} {ip}"),
                (false, true) => ua_pretty,
                (true, false) => ip,
                (true, true) => crate::i18n::lookup(locale, "format-device-unknown"),
            };
            let when_full = s
                .authenticated_at
                .clone()
                .unwrap_or_else(|| "—".to_string());
            let when = humanise_timestamp(locale, &when_full);
            ActivityEvent {
                title: crate::i18n::lookup(locale, "dashboard-activity-signin-title"),
                detail,
                when,
                when_full,
                ua_full,
            }
        })
        .collect()
}

/// "Account health" tile from the session, the admin identity (credentials),
/// and the identity's sessions. Best-effort: failures fold to `false` / `0`.
fn build_account_health(
    session: &Session,
    sessions: &[Session],
    identity: anyhow::Result<crate::backend::identity::Identity>,
) -> AccountHealth {
    let (two_factor_enabled, two_factor_without_recovery_codes, linked_providers) = match identity {
        Ok(identity) => {
            let (two_factor, without_codes) = second_factor_badges(&identity);
            let creds = identity.credentials.unwrap_or_default();
            let oidc_count = creds
                .get("oidc")
                .and_then(|c| c.identifiers.as_ref().map(|ids| ids.len()))
                .unwrap_or(0);
            (two_factor, without_codes, oidc_count)
        }
        Err(e) => {
            tracing::warn!(error = ?e, "admin_get_identity_full failed; health 2FA/oidc=0");
            (false, false, 0)
        }
    };

    AccountHealth {
        email_verified: !session.needs_verification(),
        two_factor_enabled,
        two_factor_without_recovery_codes,
        active_sessions: active_session_count(sessions, chrono::Utc::now()),
        linked_providers,
    }
}

/// Kratos keeps `active` set on an expired session, so the expiry is checked too.
fn active_session_count(sessions: &[Session], now: chrono::DateTime<chrono::Utc>) -> usize {
    sessions
        .iter()
        .filter(|s| s.active == Some(true))
        .filter(|s| {
            s.expires_at
                .as_deref()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .is_none_or(|t| t >= now)
        })
        .count()
}

/// True when a second factor is enrolled. Kratos seeds `webauthn.identifiers`
/// on every password identity (not enrolment), so test `config.credentials`.
fn creds_indicate_second_factor(
    creds: &std::collections::HashMap<String, crate::backend::identity::Credential>,
) -> bool {
    if creds.contains_key("totp") || creds.contains_key("lookup_secret") {
        return true;
    }
    ["webauthn", "passkey"].iter().any(|k| {
        creds
            .get(*k)
            .and_then(|c| c.config.as_ref())
            .and_then(|cfg| cfg.get("credentials"))
            .and_then(|v| v.as_array())
            .map(|arr| !arr.is_empty())
            .unwrap_or(false)
    })
}

/// Whether a second factor is enrolled, and whether it lacks recovery codes: a
/// device second factor (TOTP/WebAuthn) with no `lookup_secret` is the
/// self-lockout trap. The backend's `has_second_factor` wins over the
/// credential config shape when it gives one.
pub(crate) fn second_factor_badges(identity: &crate::backend::identity::Identity) -> (bool, bool) {
    let empty = std::collections::HashMap::new();
    let creds = identity.credentials.as_ref().unwrap_or(&empty);
    let two_factor = identity
        .has_second_factor
        .unwrap_or_else(|| creds_indicate_second_factor(creds));
    (
        two_factor,
        two_factor && !creds.contains_key("lookup_secret"),
    )
}

#[cfg(test)]
mod tests {
    //! Locks the "2FA enabled" badge helper against the WebAuthn pre-stub
    //! false-positive: Kratos seeds `credentials.webauthn.identifiers` with the
    //! user's email on every password identity, so an `identifiers.is_empty()`
    //! check flips the badge on for users who never enrolled.
    use super::{active_session_count, creds_indicate_second_factor, second_factor_badges};
    use crate::backend::identity::{Credential, Identity, Session};
    use std::collections::HashMap;

    fn empty_cred() -> Credential {
        Credential::default()
    }

    fn identity(creds: HashMap<String, Credential>, has_second_factor: Option<bool>) -> Identity {
        Identity {
            credentials: Some(creds),
            has_second_factor,
            ..Default::default()
        }
    }

    /// Pre-stub: `identifiers` seeded but `config` carries no `credentials`
    /// array, so 2FA is off.
    fn webauthn_pre_stub() -> Credential {
        Credential {
            identifiers: Some(vec!["user@example.com".to_string()]),
            config: Some(serde_json::json!({ "user_handle": "abc=" })),
            ..Default::default()
        }
    }

    /// Attested credential: non-empty `config.credentials` array.
    fn webauthn_enrolled() -> Credential {
        Credential {
            config: Some(serde_json::json!({
                "user_handle": "abc=",
                "credentials": [{ "id": "..." }],
            })),
            ..Default::default()
        }
    }

    #[test]
    fn active_count_skips_inactive_and_expired_sessions() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
            .unwrap()
            .to_utc();
        let session = |active, expires_at: Option<&str>| Session {
            active,
            expires_at: expires_at.map(str::to_string),
            ..Default::default()
        };
        let sessions = [
            session(Some(true), Some("2026-12-20T00:00:00Z")),
            session(Some(true), None),
            session(Some(true), Some("2026-12-19T11:59:59Z")),
            session(Some(false), Some("2026-12-20T00:00:00Z")),
            session(None, Some("2026-12-20T00:00:00Z")),
        ];
        assert_eq!(active_session_count(&sessions, now), 2);
        assert_eq!(active_session_count(&[], now), 0);
    }

    #[test]
    fn password_only_is_not_second_factor() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        assert!(!creds_indicate_second_factor(&creds));
    }

    #[test]
    fn password_plus_webauthn_pre_stub_is_not_second_factor() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        creds.insert("webauthn".to_string(), webauthn_pre_stub());
        assert!(
            !creds_indicate_second_factor(&creds),
            "webauthn pre-stub (config.user_handle only) must NOT count as 2FA"
        );
    }

    #[test]
    fn totp_enrolled_is_second_factor() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        creds.insert("totp".to_string(), empty_cred());
        assert!(creds_indicate_second_factor(&creds));
    }

    #[test]
    fn password_plus_lookup_secret_is_second_factor() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        creds.insert("lookup_secret".to_string(), empty_cred());
        assert!(creds_indicate_second_factor(&creds));
    }

    #[test]
    fn webauthn_with_attested_credentials_is_second_factor() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        creds.insert("webauthn".to_string(), webauthn_enrolled());
        assert!(creds_indicate_second_factor(&creds));
    }

    #[test]
    fn device_factor_without_lookup_needs_recovery_codes() {
        let mut creds = HashMap::new();
        creds.insert("totp".to_string(), empty_cred());
        assert_eq!(second_factor_badges(&identity(creds, None)), (true, true));
    }

    #[test]
    fn lookup_secret_present_clears_recovery_warning() {
        let mut creds = HashMap::new();
        creds.insert("totp".to_string(), empty_cred());
        creds.insert("lookup_secret".to_string(), empty_cred());
        assert_eq!(second_factor_badges(&identity(creds, None)), (true, false));
    }

    #[test]
    fn no_second_factor_does_not_need_recovery_codes() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        assert_eq!(second_factor_badges(&identity(creds, None)), (false, false));
    }

    #[test]
    fn the_backend_fact_wins_over_the_config_shape() {
        let mut creds = HashMap::new();
        creds.insert("password".to_string(), empty_cred());
        creds.insert("webauthn".to_string(), empty_cred());
        assert_eq!(
            second_factor_badges(&identity(creds.clone(), Some(true))),
            (true, true)
        );
        creds.insert("lookup_secret".to_string(), empty_cred());
        assert_eq!(
            second_factor_badges(&identity(creds.clone(), Some(true))),
            (true, false)
        );
        creds.insert("passkey".to_string(), webauthn_enrolled());
        assert_eq!(
            second_factor_badges(&identity(creds, Some(false))),
            (false, false)
        );
    }
}
