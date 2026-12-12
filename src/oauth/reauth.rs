//! RP-driven re-authentication for the Hydra login bridge: OIDC Core's
//! `prompt=login` and `max_age` (3.1.2.1).
//!
//! Hydra does not act on either parameter itself: it stamps `auth_time` at the
//! moment `accept_login_request` is called. The asks are read from the login
//! request's [`OidcContext`] and enforced by bouncing through Kratos with
//! `refresh=true`.
//!
//! The bounce needs a terminator, or `prompt=login` re-fires on the way back
//! and loops. [`ReauthMark`] is a signed cookie carrying a hash of the
//! challenge, the session's `auth_time` as it stood when we bounced, and the
//! moment we bounced. The ask counts as satisfied only once `auth_time` has moved past
//! the recorded value AND lands at or after the bounce — so the credential was
//! proven in response to this redirect, not before it. Replaying an old mark
//! buys nothing, and a mark cannot be transplanted onto another challenge.

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::backend::identity::Session;
use crate::backend::oauth::OidcContext;
use crate::secrets::Secrets;
use crate::signed_cookie::SignedCookie;

/// Longer than a Kratos login flow's 10m lifespan, so a user who takes their
/// time on the login screen still lands back inside the mark's window.
const REAUTH_MARK_TTL_SECS: u64 = 900;

/// Ceiling on a parsed `max_age`, in seconds (100 years). Keeps the
/// milliseconds conversion inside `i64` on an RP-controlled value; any window
/// this wide is indistinguishable from no window at all.
const MAX_AGE_CAP_SECS: i64 = 100 * 365 * 24 * 60 * 60;

pub(crate) fn reauth_mark_cookie<'a>(secure: bool) -> SignedCookie<'a> {
    SignedCookie {
        name: "forseti_oauth_reauth",
        salt: b"forseti::oauth-reauth::v1",
        ttl_secs: REAUTH_MARK_TTL_SECS,
        secure,
        path: "/",
    }
}

/// Signed-cookie payload proving we already bounced this exact login
/// challenge, and what the session's `auth_time` was before we did.
#[derive(Debug, Serialize, Deserialize)]
struct ReauthMark {
    /// [`challenge_hash`] of the login challenge, so a mark minted for one
    /// flow can't satisfy another. A challenge can outgrow a cookie.
    h: String,
    /// RFC 3339 `auth_time` at bounce time; empty when the session had none.
    t: String,
    /// RFC 3339 moment of the bounce. An authentication older than this
    /// happened before we asked for one and does not satisfy the ask.
    #[serde(default)]
    b: String,
}

/// Lowercase hex SHA-256 of a login challenge.
fn challenge_hash(challenge: &str) -> String {
    hex::encode(Sha256::digest(challenge.as_bytes()))
}

/// The `Set-Cookie` recording a bounce for `challenge` at `now`, with the
/// session's `auth_time` as it stood.
pub(crate) fn mark_set_cookie(
    secrets: &Secrets,
    secure: bool,
    challenge: &str,
    auth_time: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    now_secs: u64,
) -> String {
    // Cookie payload, not a DB timestamp; parsed back by parse_rfc3339.
    #[allow(clippy::disallowed_methods)]
    let payload = serde_json::to_vec(&ReauthMark {
        h: challenge_hash(challenge),
        t: auth_time.map(|t| t.to_rfc3339()).unwrap_or_default(),
        b: now.to_rfc3339(),
    })
    .unwrap_or_default();
    let cookie = reauth_mark_cookie(secure);
    cookie.set_header(&cookie.encode(secrets, &payload, now_secs))
}

/// The browser's mark for `challenge`, if it holds a valid one.
pub(crate) fn read_mark(
    secrets: &Secrets,
    headers: &HeaderMap,
    secure: bool,
    challenge: &str,
    now_secs: u64,
) -> Option<Mark> {
    reauth_mark_cookie(secure)
        .decode(secrets, headers, now_secs)
        .and_then(|b| serde_json::from_slice::<ReauthMark>(&b).ok())
        .filter(|m| m.h == challenge_hash(challenge))
        .map(|m| Mark {
            prior_auth_time: parse_rfc3339(&m.t),
            bounced_at: parse_rfc3339(&m.b),
        })
}

/// A decoded [`ReauthMark`] for this challenge.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mark {
    pub(crate) prior_auth_time: Option<DateTime<Utc>>,
    pub(crate) bounced_at: Option<DateTime<Utc>>,
}

/// What the RP asked for, as far as re-authentication goes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ReauthAsk {
    /// `prompt` contains the `login` value.
    pub(crate) prompt_login: bool,
    /// `max_age=<seconds>`. A negative or unparseable value is ignored, per
    /// OIDC Core's "MAY be ignored if not a valid number".
    pub(crate) max_age: Option<i64>,
}

impl ReauthAsk {
    pub(crate) fn is_empty(&self) -> bool {
        !self.prompt_login && self.max_age.is_none()
    }

    /// The ask in the request's OIDC parameters; a negative `max_age` is ignored.
    pub(crate) fn from_context(ctx: Option<&OidcContext>) -> Self {
        let Some(ctx) = ctx else {
            return Self::default();
        };
        Self {
            prompt_login: ctx.prompt.iter().any(|p| p == "login"),
            // Clamped: the window is compared in milliseconds, and an RP-supplied
            // value near `i64::MAX` would overflow the conversion. Anything past
            // the cap already means "don't care".
            max_age: ctx
                .max_age
                .filter(|n| *n >= 0)
                .map(|n| n.min(MAX_AGE_CAP_SECS)),
        }
    }
}

/// When the user last proved a credential on this session: the later of the
/// session's `authenticated_at` and the newest `completed_at` across its
/// authentication methods. Kratos updates `authenticated_at` on an AAL2
/// step-up, but taking the max means a step-up counts even if it did not.
pub(crate) fn session_auth_time(session: &Session) -> Option<DateTime<Utc>> {
    let authenticated_at = session.authenticated_at.as_deref().and_then(parse_rfc3339);
    let newest_method = session.authentication_methods.as_ref().and_then(|methods| {
        methods
            .iter()
            .filter_map(|m| m.completed_at.as_deref().and_then(parse_rfc3339))
            .max()
    });
    match (authenticated_at, newest_method) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

pub(crate) fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Outcome of the re-authentication check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReauthDecision {
    /// Accept the login request as-is.
    Proceed,
    /// Bounce through Kratos with `refresh=true` before accepting.
    Reauthenticate,
}

/// True when the session was authenticated in response to our own bounce:
/// `auth_time` moved strictly past what the mark recorded, and landed at or
/// after the bounce itself.
///
/// Both halves matter. Without the first, a static `auth_time` would satisfy
/// the ask forever; without the second, an authentication that happened
/// *before* we asked — a step-up completed in another tab for a different
/// challenge, say — would count, since `auth_time` is a property of the whole
/// Kratos session rather than of this flow.
fn reauthenticated_for_us(mark: Mark, auth_time: DateTime<Utc>) -> bool {
    let moved = mark.prior_auth_time.is_none_or(|p| auth_time > p);
    let after_bounce = mark.bounced_at.is_none_or(|b| auth_time >= b);
    moved && after_bounce
}

/// Decide whether the RP's ask is already satisfied.
///
/// `mark` is the record of our last bounce for this challenge (`None` when we
/// haven't bounced). It is a loop-breaker, not a blanket exemption:
///
/// - `prompt=login` has no window of its own, so a re-authentication made in
///   response to our bounce is what satisfies it.
/// - `max_age` is enforced on its own terms either way. The mark only widens
///   it by the redirect round-trip the user just made, which is the slack
///   inherent in asking them to authenticate and then measuring how long ago
///   they did.
///
/// A session with no readable `auth_time` fails closed: any ask re-authenticates.
pub(crate) fn decide(
    ask: &ReauthAsk,
    auth_time: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    mark: Option<Mark>,
) -> ReauthDecision {
    if ask.is_empty() {
        return ReauthDecision::Proceed;
    }
    let Some(auth_time) = auth_time else {
        return ReauthDecision::Reauthenticate;
    };
    let fresh_for_us = mark.is_some_and(|m| reauthenticated_for_us(m, auth_time));

    if ask.prompt_login && !fresh_for_us {
        return ReauthDecision::Reauthenticate;
    }
    if let Some(max_age) = ask.max_age {
        // Millisecond precision on purpose: `max_age=0` means "reauthenticate
        // now" (OIDC Core 3.1.2.1), and whole-second truncation would let a
        // session authenticated 200ms ago satisfy it. `saturating_mul` because
        // `max_age` is RP-supplied.
        let elapsed_ms = now.signed_duration_since(auth_time).num_milliseconds();
        if elapsed_ms > max_age.saturating_mul(1000) && !fresh_for_us {
            return ReauthDecision::Reauthenticate;
        }
    }
    ReauthDecision::Proceed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::identity::AuthMethod;

    fn t(s: &str) -> DateTime<Utc> {
        parse_rfc3339(s).expect("test timestamp parses")
    }

    /// A mark recording `prior` as the session's auth_time, bounced at `at`.
    fn mark(prior: &str, at: &str) -> Mark {
        Mark {
            prior_auth_time: Some(t(prior)),
            bounced_at: Some(t(at)),
        }
    }

    fn ask(prompt: &[&str], max_age: Option<i64>) -> ReauthAsk {
        ReauthAsk::from_context(Some(&OidcContext {
            prompt: prompt.iter().map(ToString::to_string).collect(),
            max_age,
            ..OidcContext::default()
        }))
    }

    #[test]
    fn no_params_is_an_empty_ask() {
        assert!(ask(&[], None).is_empty());
        assert!(ReauthAsk::from_context(None).is_empty());
    }

    #[test]
    fn prompt_login_is_read_among_other_values() {
        assert!(ask(&["consent", "login"], None).prompt_login);
    }

    #[test]
    fn prompt_consent_alone_is_not_a_login_ask() {
        let a = ask(&["consent"], None);
        assert!(!a.prompt_login);
        assert!(a.is_empty());
    }

    #[test]
    fn prompt_none_is_not_a_login_ask() {
        assert!(!ask(&["none"], None).prompt_login);
    }

    #[test]
    fn max_age_is_kept_negative_is_ignored_and_huge_is_capped() {
        assert_eq!(ask(&[], Some(300)).max_age, Some(300));
        assert_eq!(ask(&[], Some(0)).max_age, Some(0));
        assert_eq!(ask(&[], Some(-5)).max_age, None);
        assert_eq!(ask(&[], Some(i64::MAX)).max_age, Some(MAX_AGE_CAP_SECS));
    }

    #[test]
    fn empty_ask_always_proceeds() {
        let d = decide(
            &ReauthAsk::default(),
            Some(t("2020-01-01T00:00:00Z")),
            t("2026-01-01T00:00:00Z"),
            None,
        );
        assert_eq!(d, ReauthDecision::Proceed);
    }

    #[test]
    fn prompt_login_bounces_a_live_session() {
        let ask = ReauthAsk {
            prompt_login: true,
            max_age: None,
        };
        let now = t("2026-01-01T12:00:00Z");
        // Authenticated one second ago — still has to re-authenticate.
        let d = decide(&ask, Some(t("2026-01-01T11:59:59Z")), now, None);
        assert_eq!(d, ReauthDecision::Reauthenticate);
    }

    #[test]
    fn prompt_login_is_satisfied_once_auth_time_moves_past_the_mark() {
        let ask = ReauthAsk {
            prompt_login: true,
            max_age: None,
        };
        let now = t("2026-01-01T12:00:00Z");
        let after = t("2026-01-01T11:59:00Z");
        assert_eq!(
            decide(
                &ask,
                Some(after),
                now,
                Some(mark("2026-01-01T11:00:00Z", "2026-01-01T11:58:00Z"))
            ),
            ReauthDecision::Proceed
        );
    }

    #[test]
    fn a_replayed_mark_does_not_satisfy_prompt_login() {
        let ask = ReauthAsk {
            prompt_login: true,
            max_age: None,
        };
        let now = t("2026-01-01T12:00:00Z");
        let auth = t("2026-01-01T11:00:00Z");
        // The mark records the same auth_time the session still carries: the
        // user came back without authenticating.
        assert_eq!(
            decide(
                &ask,
                Some(auth),
                now,
                Some(mark("2026-01-01T11:00:00Z", "2026-01-01T11:30:00Z"))
            ),
            ReauthDecision::Reauthenticate
        );
    }

    #[test]
    fn max_age_bounces_a_stale_session_and_accepts_a_fresh_one() {
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(300),
        };
        let now = t("2026-01-01T12:00:00Z");
        assert_eq!(
            decide(&ask, Some(t("2026-01-01T11:50:00Z")), now, None),
            ReauthDecision::Reauthenticate,
            "600s old against max_age=300"
        );
        assert_eq!(
            decide(&ask, Some(t("2026-01-01T11:58:00Z")), now, None),
            ReauthDecision::Proceed,
            "120s old against max_age=300"
        );
    }

    #[test]
    fn max_age_boundary_is_inclusive() {
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(300),
        };
        let now = t("2026-01-01T12:00:00Z");
        assert_eq!(
            decide(&ask, Some(t("2026-01-01T11:55:00Z")), now, None),
            ReauthDecision::Proceed,
            "exactly max_age old is still within the window"
        );
    }

    #[test]
    fn max_age_zero_bounces_a_session_authenticated_this_second() {
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(0),
        };
        let now = t("2026-01-01T12:00:00.400Z");
        assert_eq!(
            decide(&ask, Some(t("2026-01-01T12:00:00.200Z")), now, None),
            ReauthDecision::Reauthenticate,
            "200ms is still older than a zero-second window"
        );
    }

    #[test]
    fn max_age_zero_terminates_via_the_mark() {
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(0),
        };
        let now = t("2026-01-01T12:00:00Z");
        assert_eq!(
            decide(&ask, Some(t("2026-01-01T11:00:00Z")), now, None),
            ReauthDecision::Reauthenticate
        );
        // After the bounce the session is newer than the mark and newer than
        // the bounce itself, so max_age=0 doesn't loop.
        assert_eq!(
            decide(
                &ask,
                Some(t("2026-01-01T11:59:59Z")),
                now,
                Some(mark("2026-01-01T11:00:00Z", "2026-01-01T11:59:58Z"))
            ),
            ReauthDecision::Proceed
        );
    }

    #[test]
    fn an_authentication_predating_the_bounce_does_not_satisfy_the_ask() {
        // The cross-tab case: a step-up completed for a DIFFERENT challenge
        // moves the session-wide auth_time, but it happened before we asked
        // this user to authenticate, so it must not count.
        let ask = ReauthAsk {
            prompt_login: true,
            max_age: None,
        };
        let now = t("2026-01-01T12:00:00Z");
        assert_eq!(
            decide(
                &ask,
                // Newer than the recorded prior, but earlier than the bounce.
                Some(t("2026-01-01T11:30:00Z")),
                now,
                Some(mark("2026-01-01T11:00:00Z", "2026-01-01T11:45:00Z"))
            ),
            ReauthDecision::Reauthenticate
        );
    }

    #[test]
    fn a_mark_does_not_excuse_a_stale_max_age() {
        // A mark is a loop-breaker, not a blanket exemption: an authentication
        // that happened long before the bounce still fails the window.
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(60),
        };
        let now = t("2026-01-01T12:00:00Z");
        assert_eq!(
            decide(
                &ask,
                Some(t("2026-01-01T11:30:00Z")),
                now,
                Some(mark("2026-01-01T11:00:00Z", "2026-01-01T11:50:00Z"))
            ),
            ReauthDecision::Reauthenticate,
            "30 minutes old against max_age=60, mark or no mark"
        );
    }

    #[test]
    fn max_age_is_capped_so_the_millisecond_conversion_cannot_overflow() {
        let huge = ask(&[], Some(i64::MAX));
        let capped = huge.max_age.expect("a huge max_age is kept");
        assert!(capped <= MAX_AGE_CAP_SECS);
        // The comparison must not overflow or panic.
        assert_eq!(
            decide(
                &huge,
                Some(t("2020-01-01T00:00:00Z")),
                t("2026-01-01T00:00:00Z"),
                None
            ),
            ReauthDecision::Proceed
        );
    }

    #[test]
    fn a_session_without_auth_time_fails_closed() {
        let ask = ReauthAsk {
            prompt_login: false,
            max_age: Some(3600),
        };
        assert_eq!(
            decide(&ask, None, t("2026-01-01T12:00:00Z"), None),
            ReauthDecision::Reauthenticate
        );
    }

    #[test]
    fn auth_time_takes_the_newest_of_session_and_methods() {
        let totp = AuthMethod {
            completed_at: Some("2026-01-01T11:30:00Z".to_string()),
            ..Default::default()
        };
        let pwd = AuthMethod {
            completed_at: Some("2026-01-01T10:00:00Z".to_string()),
            ..Default::default()
        };
        let session = Session {
            id: "sess-1".to_string(),
            authenticated_at: Some("2026-01-01T10:00:00Z".to_string()),
            authentication_methods: Some(vec![pwd, totp]),
            ..Default::default()
        };
        assert_eq!(
            session_auth_time(&session),
            Some(t("2026-01-01T11:30:00Z")),
            "a later second-factor completion is the real auth_time"
        );
    }

    fn browser_with(set_cookie: &str) -> HeaderMap {
        let pair = set_cookie.split(';').next().unwrap_or_default();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            pair.parse().expect("cookie header"),
        );
        headers
    }

    #[test]
    fn a_mark_is_read_back_only_for_its_own_challenge() {
        let secrets = Secrets::single(b"operator-secret-32-bytes-of-key!");
        let prior = t("2026-01-01T11:00:00Z");
        let now = t("2026-01-01T12:00:00Z");
        let set = mark_set_cookie(&secrets, false, "challenge-a", Some(prior), now, 1_000);
        let headers = browser_with(&set);
        let read = read_mark(&secrets, &headers, false, "challenge-a", 1_001).expect("own mark");
        assert_eq!(read.prior_auth_time, Some(prior));
        assert_eq!(read.bounced_at, Some(now));
        assert!(read_mark(&secrets, &headers, false, "challenge-b", 1_001).is_none());
    }

    #[test]
    fn a_long_challenge_yields_a_small_mark_cookie() {
        let secrets = Secrets::single(b"operator-secret-32-bytes-of-key!");
        let challenge = "c".repeat(10 * 1024);
        let now = Utc::now();
        let set = mark_set_cookie(&secrets, true, &challenge, Some(now), now, 1_000);
        let short = mark_set_cookie(&secrets, true, "c", Some(now), now, 1_000);
        assert!(set.len() < 512, "{} bytes", set.len());
        assert_eq!(set.len(), short.len());
        assert!(read_mark(&secrets, &browser_with(&set), true, &challenge, 1_001).is_some());
    }

    #[test]
    fn auth_time_is_none_without_any_timestamp() {
        let session = Session {
            id: "sess-1".to_string(),
            ..Default::default()
        };
        assert_eq!(session_auth_time(&session), None);
    }
}
