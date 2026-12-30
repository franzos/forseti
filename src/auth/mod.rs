//! Public Kratos self-service flow handlers: registration, login, recovery,
//! verification, logout, and the `/error` landing page.

use axum::Router;
use axum::http::HeaderMap;
use axum::routing::{get, post};

use crate::backend::OAuthBackend;
use crate::backend::oauth::LoginRequest;
use crate::config::{AuthConfig, ProxyConfig};
use crate::page_chrome::PageChrome;
use crate::rate_limit;
use crate::state::AppState;

pub(crate) mod error;
pub(crate) mod idp_hint;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod recovery;
pub(crate) mod registration;
pub(crate) mod verification;

/// Per-IP rate-limit defaults for `GET /registration`, used when
/// `[auth].registration_ip_rate_per_*` is unset. This bounds signup-page
/// renders, not account creation (the browser POSTs straight to Kratos), so
/// the per-IP window has to tolerate many legitimate users sharing one egress
/// IP behind a corporate NAT / CGNAT; the global bucket below is the real
/// abuse backstop.
const DEFAULT_REGISTRATION_IP_RATE_PER_MINUTE: u32 = 30;
const DEFAULT_REGISTRATION_IP_RATE_PER_HOUR: u32 = 300;
/// Global (all-callers-share-one-bucket) defaults, bounding total traffic
/// regardless of claimed source IP.
const DEFAULT_REGISTRATION_GLOBAL_RATE_PER_MINUTE: u32 = 120;
const DEFAULT_REGISTRATION_GLOBAL_RATE_PER_HOUR: u32 = 1200;

/// An OIDC `login_hint` worth showing: email-shaped, internationalised
/// addresses (RFC 6531) included. Anything else (the account switcher's
/// identity UUIDs) is ignored.
pub(crate) fn email_login_hint(raw: &str) -> Option<&str> {
    let ok = raw.len() <= 254
        && raw.contains('@')
        && !raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ',' | ';' | '"' | '\\'));
    ok.then_some(raw)
}

/// Bytes a hint cookie keeps as-is; everything else is percent-encoded, since
/// cookie values are limited to a US-ASCII subset (RFC 6265 §4.1.1).
const HINT_COOKIE_ENCODE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'@')
    .remove(b'.')
    .remove(b'-')
    .remove(b'_')
    .remove(b'+');

/// One-shot cookie carrying a `login_hint` across Kratos's flow-init hop,
/// scoped to `path`. `None` value clears it.
pub(crate) fn hint_cookie(name: &str, path: &str, value: Option<&str>, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    match value {
        Some(v) => {
            let v = percent_encoding::utf8_percent_encode(v, HINT_COOKIE_ENCODE);
            format!("{name}={v}; Path={path}; Max-Age=600; HttpOnly; SameSite=Lax{secure_attr}")
        }
        None => format!("{name}=; Path={path}; Max-Age=0; HttpOnly; SameSite=Lax{secure_attr}"),
    }
}

/// The `login_hint` a [`hint_cookie`] carried, decoded and re-validated.
pub(crate) fn decode_hint_cookie(raw: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .ok()?;
    email_login_hint(&decoded).map(str::to_string)
}

pub(crate) fn router(proxy_cfg: &ProxyConfig, auth_cfg: &AuthConfig) -> Router<AppState> {
    Router::new()
        .route("/login", get(login::login))
        .merge(registration_router(proxy_cfg, auth_cfg))
        .route("/recovery", get(recovery::recovery))
        .route("/verification", get(verification::verification))
        .route("/error", get(error::error_page))
        .route("/logout", post(logout::logout))
        .route("/signed-out", get(logout::signed_out))
}

/// `GET /registration` under a paired per-IP + global rate limit. The browser
/// POSTs registration straight to Kratos's own public endpoint (Forseti never
/// sees it), so this only bounds page renders — see the operator guide.
fn registration_router(proxy_cfg: &ProxyConfig, auth_cfg: &AuthConfig) -> Router<AppState> {
    let r = Router::new().route("/registration", get(registration::registration));
    registration_rate_limit(r, proxy_cfg, auth_cfg)
}

/// The `[auth].registration_*` bucket sizes, defaults applied.
pub(crate) struct RegistrationLimits {
    pub(crate) ip_per_minute: u32,
    pub(crate) ip_per_hour: u32,
    pub(crate) global_per_minute: u32,
    pub(crate) global_per_hour: u32,
}

pub(crate) fn registration_limits(auth_cfg: &AuthConfig) -> RegistrationLimits {
    RegistrationLimits {
        ip_per_minute: auth_cfg
            .registration_ip_rate_per_minute
            .unwrap_or(DEFAULT_REGISTRATION_IP_RATE_PER_MINUTE),
        ip_per_hour: auth_cfg
            .registration_ip_rate_per_hour
            .unwrap_or(DEFAULT_REGISTRATION_IP_RATE_PER_HOUR),
        global_per_minute: auth_cfg
            .registration_global_rate_per_minute
            .unwrap_or(DEFAULT_REGISTRATION_GLOBAL_RATE_PER_MINUTE),
        global_per_hour: auth_cfg
            .registration_global_rate_per_hour
            .unwrap_or(DEFAULT_REGISTRATION_GLOBAL_RATE_PER_HOUR),
    }
}

/// The `[auth].registration_*` per-IP and global buckets, with their defaults, on `r`.
fn registration_rate_limit(
    r: Router<AppState>,
    proxy_cfg: &ProxyConfig,
    auth_cfg: &AuthConfig,
) -> Router<AppState> {
    let limits = registration_limits(auth_cfg);
    rate_limit::dual_window_with_global(
        r,
        proxy_cfg,
        limits.ip_per_minute,
        limits.ip_per_hour,
        limits.global_per_minute,
        limits.global_per_hour,
        rate_limit::plain_text_error("registration"),
    )
}

/// Canonical `/login?aal=aal2&return_to=…` step-up URL.
pub(crate) fn aal2_step_up_url(return_to: &str) -> String {
    format!(
        "/login?aal=aal2&return_to={}",
        crate::web::urlencode(return_to)
    )
}

/// The `return_to` of a restarted flow: the query's, else the gone flow's if same-origin.
pub(crate) fn restart_return_to<'a>(
    cfg: &crate::config::AppConfig,
    query: Option<&'a str>,
    gone: Option<&'a str>,
) -> Option<&'a str> {
    query.or_else(|| gone.filter(|rt| crate::web::safe_return_to(cfg, rt) == *rt))
}

/// The authorization request a sign-in page continues to; `None` for a sign-in
/// to Forseti itself.
pub(crate) async fn continuing_request(
    state: &AppState,
    return_to: Option<&str>,
) -> Option<LoginRequest> {
    let challenge = login_challenge_in(&state.cfg, return_to?)?;
    state.oauth.get_login_request(&challenge).await.ok()
}

/// The app `request` signs in to, named on the card so the user knows where
/// they are signing in. `client_name` is whatever the registrant chose, so
/// Forseti's own sign-in page names only operator-vouched clients and
/// org-vouched ones of the Default org; the rest stay generic.
pub(crate) async fn continuing_app_name(
    state: &AppState,
    request: Option<&LoginRequest>,
) -> Option<String> {
    let client = &request?.client;
    let row = crate::oauth_client_metadata::get(&state.db, client.client_id.as_deref()?)
        .await
        .ok()??;
    if !names_on_card(&row) {
        return None;
    }
    client.client_name.clone().filter(|n| !n.trim().is_empty())
}

/// `chrome` in the branding of the org `request` names, or, without a request,
/// of the one in the brand-hint cookie of `page`.
pub(crate) async fn themed(
    state: &AppState,
    headers: &HeaderMap,
    chrome: PageChrome,
    request: Option<&LoginRequest>,
    page: &str,
) -> PageChrome {
    let org = match request {
        Some(req) => crate::oauth::login::parse_organization_id_param(&req.request_url),
        None => crate::theming::brand_hint::read_brand_hint(headers, &state.cookie_secret, page),
    };
    crate::theming::theme_chrome_for_org_ref(&state.db, &state.cfg.brand, chrome, org.as_deref())
        .await
}

fn names_on_card(row: &crate::oauth_client_metadata::Row) -> bool {
    row.is_admin_vouched() || (row.is_org_vouched() && row.org_id == crate::orgs::DEFAULT_ORG_ID)
}

/// `login_challenge` of a same-origin `/oauth/login` return target.
fn login_challenge_in(cfg: &crate::config::AppConfig, return_to: &str) -> Option<String> {
    let safe = crate::web::safe_return_to(cfg, return_to);
    let url = url::Url::parse(&cfg.self_.url).ok()?.join(safe).ok()?;
    if url.path() != "/oauth/login" {
        return None;
    }
    url.query_pairs()
        .find(|(k, _)| k == "login_challenge")
        .map(|(_, v)| v.into_owned())
        .filter(|c| !c.is_empty())
}

#[cfg(test)]
mod continuing_app_tests {
    use super::{login_challenge_in, names_on_card};
    use crate::config::AppConfig;

    fn cfg() -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.self_.url = "https://id.example.com".into();
        cfg
    }

    #[test]
    fn reads_the_challenge_from_an_oauth_login_return() {
        assert_eq!(
            login_challenge_in(
                &cfg(),
                "https://id.example.com/oauth/login?login_challenge=abc"
            )
            .as_deref(),
            Some("abc")
        );
        assert_eq!(
            login_challenge_in(&cfg(), "/oauth/login?login_challenge=abc").as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn ignores_other_paths_and_foreign_origins() {
        assert_eq!(login_challenge_in(&cfg(), "/invite/finalize?token=t"), None);
        assert_eq!(
            login_challenge_in(
                &cfg(),
                "https://evil.example/oauth/login?login_challenge=abc"
            ),
            None
        );
        assert_eq!(login_challenge_in(&cfg(), "/oauth/login"), None);
    }

    #[tokio::test]
    async fn a_reviewed_cimd_client_is_not_named_on_the_card() {
        use crate::oauth_client_metadata as ocm;
        let db = crate::db::test_pool().await;
        let cimd = "https://app.example.com/client.json";
        ocm::insert_or_get_cimd(&db, cimd, chrono::Utc::now())
            .await
            .expect("insert cimd");
        ocm::mark_verified(&db, cimd, "op@example.com", ocm::source::ADMIN)
            .await
            .expect("verify cimd");
        let row = ocm::get(&db, cimd).await.expect("get").expect("row");
        assert!(row.is_reviewed_cimd());
        assert!(!names_on_card(&row));
    }

    #[tokio::test]
    async fn an_org_vouched_client_is_named_for_the_default_org_only() {
        use crate::oauth_client_metadata as ocm;
        let db = crate::db::test_pool().await;
        for (org, source, named) in [
            ("acme-id", ocm::source::ORG, false),
            ("acme-id", ocm::source::ADMIN, true),
            (crate::orgs::DEFAULT_ORG_ID, ocm::source::ORG, true),
        ] {
            let id = format!("{org}-{source}");
            let now = chrono::Utc::now();
            ocm::insert_form_created(&db, &id, "o@example.com", org, None, source, now)
                .await
                .expect("insert");
            let row = ocm::get(&db, &id).await.expect("get").expect("row");
            assert_eq!(names_on_card(&row), named, "{id}");
        }
    }
}

#[cfg(all(test, feature = "identity-ory"))]
mod expired_flow_tests {
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use serde_json::json;
    use tower::ServiceExt as _;

    use crate::config::AppConfig;
    use crate::state::AppState;

    const APP_RETURN: &str = "http://localhost:3000/oauth/login?login_challenge=a%2Bb%3D&x=1";

    /// Kratos v26.2.0's answer to `GET /self-service/<kind>/flows` for an expired browser flow.
    fn expired(return_to: &str) -> serde_json::Value {
        json!({"error": {
            "id": "self_service_flow_expired",
            "code": 410,
            "status": "Gone",
            "reason": "The login flow has expired. Redirect the user to the login flow init endpoint to initialize a new login flow.",
            "details": {
                "redirect_to": "http://kratos.test/self-service/login/browser",
                "return_to": return_to,
            },
            "message": "The requested resource is no longer available because it has expired or been deleted.",
        }})
    }

    #[tokio::test]
    async fn reloading_an_expired_flow_keeps_its_return_to() {
        let answer = Arc::new(Mutex::new((StatusCode::OK, String::new())));
        let canned = Arc::clone(&answer);
        let kratos = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            let (status, body) = if uri.path() == "/sessions/whoami" {
                (StatusCode::UNAUTHORIZED, String::new())
            } else {
                canned.lock().unwrap().clone()
            };
            async move { (status, body) }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, kratos).await.unwrap() });

        let cfg = AppConfig::test_fixture();
        let router = super::router(&cfg.proxy, &cfg.auth);
        let db = crate::db::test_pool().await;
        let identity = crate::ory::test_kratos_backend(&base, &base);
        let app = router.with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

        let kept = format!("?return_to={}", crate::web::urlencode(APP_RETURN));
        let own = expired(APP_RETURN).to_string();
        let (gone, none) = (StatusCode::GONE, "");
        for (status, body, query, want) in [
            (gone, own.clone(), "", kept.as_str()),
            (
                gone,
                own.clone(),
                "&return_to=%2Fhosts",
                "?return_to=%2Fhosts",
            ),
            (gone, expired("").to_string(), "", none),
            (
                gone,
                expired("https://evil.example/x").to_string(),
                "",
                none,
            ),
            (gone, "{}".to_string(), "", none),
            (gone, "not json".to_string(), "", none),
            (StatusCode::NOT_FOUND, own.clone(), "", none),
            (StatusCode::FORBIDDEN, own, "", none),
        ] {
            *answer.lock().unwrap() = (status, body.clone());
            for kind in ["login", "registration", "recovery", "verification"] {
                let mut req = Request::get(format!("/{kind}?flow=f{query}"))
                    .body(Body::empty())
                    .unwrap();
                let peer = std::net::SocketAddr::from(([192, 0, 2, 1], 443));
                req.extensions_mut()
                    .insert(axum::extract::ConnectInfo(peer));
                let resp = app.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::SEE_OTHER, "{kind} {status}");
                assert_eq!(
                    resp.headers()[header::LOCATION],
                    format!("{base}/self-service/{kind}/browser{want}"),
                    "{kind} {status} {body}"
                );
            }
        }
    }
}

#[cfg(test)]
mod hint_cookie_tests {
    use super::{decode_hint_cookie, hint_cookie};

    fn cookie_value(set_cookie: &str) -> &str {
        let pair = set_cookie.split(';').next().unwrap();
        pair.split_once('=').unwrap().1
    }

    #[test]
    fn decode_hint_cookie_roundtrips_an_international_address() {
        for hint in ["jürgen@bücher.example", "a+tag@example.com"] {
            let set = hint_cookie("h", "/login", Some(hint), true);
            let value = cookie_value(&set);
            assert!(value.is_ascii(), "{value}");
            assert_eq!(decode_hint_cookie(value).as_deref(), Some(hint));
        }
    }

    #[test]
    fn undecodable_hint_cookie_is_ignored() {
        assert_eq!(decode_hint_cookie("%FF%FE@example.com"), None);
        assert_eq!(decode_hint_cookie("a%3Bb@example.com"), None);
        assert_eq!(decode_hint_cookie("no-at-sign"), None);
    }
}
