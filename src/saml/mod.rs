//! Enterprise SAML SSO via a Jackson / Ory Polis bridge (commercial).
//!
//! Forseti is the OAuth2 client to Jackson; Jackson owns the SAML leg
//! (assertion validation, XML-DSIG, IdP quirks). The identity backend
//! hands the browser its session (`IdentityBackend::establish_browser_session`,
//! or `IdentityBackend::run_flow_hooks` when flow hooks run around the sign-in).

pub mod db;
pub mod flow;
pub mod jackson;

use axum::Router;
use axum::middleware::from_fn;
use axum::routing::get;

use crate::signed_cookie::SignedCookie;
use crate::state::AppState;

/// Mounted by `app::run` only when `[saml]` is configured.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sso/{slug}", get(flow::start))
        .route("/sso/callback", get(flow::callback))
        .route("/sso/confirm", get(flow::confirm))
        .route_layer(from_fn(crate::web::detached))
}

const STATE_COOKIE: &str = "forseti_saml_state";
/// `__Host-` keeps a sibling subdomain from setting it, and needs `Path=/`.
const STATE_COOKIE_SECURE: &str = "__Host-forseti_saml_state";

/// CSRF/replay binding for the authorize round-trip. 10 minutes is
/// generous for an IdP login including a slow MFA prompt.
pub(crate) fn state_cookie(secure: bool) -> SignedCookie<'static> {
    SignedCookie {
        name: if secure {
            STATE_COOKIE_SECURE
        } else {
            STATE_COOKIE
        },
        salt: b"forseti::saml_state::v1",
        ttl_secs: 600,
        secure,
        path: "/",
    }
}

const PENDING_LINK_COOKIE: &str = "forseti_saml_pending";
/// `__Host-` keeps a sibling subdomain from setting it.
const PENDING_LINK_COOKIE_SECURE: &str = "__Host-forseti_saml_pending";

/// Carries a pending link across the credential-confirmation bounce: the
/// assertion has been validated and resolved to an existing identity, but
/// nothing is written until the user proves they hold that identity. Same 10
/// minutes as the authorize round-trip, for the same reason (the user may be
/// walking through a password plus a second factor).
///
/// Path is `/` rather than `/sso`, because the bounce goes out to `/login` and
/// Kratos, and the cookie has to survive the round trip.
pub(crate) fn pending_link_cookie(secure: bool) -> SignedCookie<'static> {
    SignedCookie {
        name: if secure {
            PENDING_LINK_COOKIE_SECURE
        } else {
            PENDING_LINK_COOKIE
        },
        salt: b"forseti::saml_pending::v1",
        ttl_secs: 600,
        secure,
        path: "/",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::Secrets;
    use crate::signed_cookie::unix_seconds_now;
    use axum::http::{HeaderMap, header};

    fn headers(cookie: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, cookie.parse().unwrap());
        h
    }

    #[test]
    fn the_pending_link_cookie_takes_the_host_prefix_on_https() {
        assert_eq!(
            pending_link_cookie(true).name,
            "__Host-forseti_saml_pending"
        );
        assert_eq!(pending_link_cookie(false).name, "forseti_saml_pending");
        let line = pending_link_cookie(true).set_header("v");
        assert!(line.starts_with("__Host-forseti_saml_pending=v;"), "{line}");
        assert!(
            line.split("; ").any(|a| a == "Secure") && line.split("; ").any(|a| a == "Path=/"),
            "{line}"
        );
        assert!(!line.contains("Domain"), "{line}");
        let cleared = pending_link_cookie(true).clear_header();
        assert!(
            cleared.starts_with("__Host-forseti_saml_pending=;"),
            "{cleared}"
        );
    }

    #[test]
    fn the_state_cookie_takes_the_host_prefix_on_https() {
        assert_eq!(state_cookie(false).name, "forseti_saml_state");
        for line in [
            state_cookie(true).set_header("v"),
            state_cookie(true).clear_header(),
        ] {
            assert!(line.starts_with("__Host-forseti_saml_state="), "{line}");
            assert!(
                line.split("; ").any(|a| a == "Secure") && line.split("; ").any(|a| a == "Path=/"),
                "{line}"
            );
            assert!(!line.contains("Domain"), "{line}");
        }
    }

    #[test]
    fn an_https_pending_link_round_trips_and_ignores_the_plain_name() {
        let secrets = Secrets::single(&[7; 32]);
        let codec = pending_link_cookie(true);
        let value = codec.encode(&secrets, b"payload", unix_seconds_now());
        let read = |cookie: &str| codec.decode(&secrets, &headers(cookie), unix_seconds_now());
        assert_eq!(
            read(&format!("__Host-forseti_saml_pending={value}")).as_deref(),
            Some(&b"payload"[..])
        );
        let plain = pending_link_cookie(false).encode(&secrets, b"payload", unix_seconds_now());
        assert!(read(&format!("forseti_saml_pending={plain}")).is_none());
    }
}
