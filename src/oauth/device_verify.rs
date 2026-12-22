//! `/oauth/device` — the browser-facing device-verification screen (RFC 8628).
//!
//! The human lands here (`verification_uri`) with `?user_code=…`, plus
//! `device_challenge=…` when Hydra redirects. A code with a POSIX
//! `device_sessions` row gets the host-bound "did YOU start this login as
//! `<username>` on `<hostname>`?" panel (the RFC 8628 §5.4 phishing
//! mitigation) and only its named target may approve it. Any other code gets
//! a confirm form, and the OAuth backend's device row decides on POST.
//!
//! On confirm the OAuth backend accepts the code, which drives the login +
//! consent leg (consent never auto-skips for a device flow; see `consent.rs`).
//! The native backend binds that leg to the browser that confirmed the code.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::csrf::CsrfForm;
use crate::extractors::RequireSession;
use crate::page_chrome::{Chrome, PageChrome, ReqLocale};
use crate::posix::db;
use crate::render::render;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceVerifyQuery {
    /// Absent when the user navigated to `/oauth/device` directly (bare
    /// code-entry form).
    #[serde(default)]
    device_challenge: Option<String>,
    #[serde(default)]
    user_code: Option<String>,
}

#[derive(Template)]
#[template(path = "oauth/device_verify.html")]
struct DeviceVerifyTemplate {
    chrome: PageChrome,
    device_challenge: String,
    user_code: String,
    /// Target + host from the device session. `None` when no session matches
    /// the `user_code`; the template then shows the confirm form, or the
    /// code-entry prompt when there's no code.
    target: Option<VerifyTarget>,
    /// A pending session matched the `user_code` but names someone else. The
    /// template swaps the consent panel for a cancel prompt, so the person
    /// holding the code can end the flow instead of leaving the terminal to
    /// hang until expiry. Nothing about the target is disclosed.
    foreign: bool,
}

struct VerifyTarget {
    username: String,
    hostname: String,
    host_id: String,
}

#[derive(Template)]
#[template(path = "oauth/device_done.html")]
struct DeviceDoneTemplate {
    chrome: PageChrome,
    error: bool,
    /// Deliberately refused rather than failed. Kept apart from `error` so the
    /// page doesn't tell someone who just cancelled that their code expired.
    cancelled: bool,
}

impl DeviceDoneTemplate {
    fn error(chrome: PageChrome) -> Self {
        Self {
            chrome,
            error: true,
            cancelled: false,
        }
    }

    fn cancelled(chrome: PageChrome) -> Self {
        Self {
            chrome,
            error: false,
            cancelled: true,
        }
    }
}

/// `GET /oauth/device` — render the verification screen, showing the host +
/// target account looked up by `user_code`. Gated behind a Kratos session
/// (RFC 8628 §3.3: the user authenticates at the verification URI) so the
/// host-bound `(username, hostname)` target is never disclosed to an
/// unauthenticated caller guessing user codes. A signed-in caller who isn't
/// the named account is treated as "no match": the panel is suppressed rather
/// than disclosing someone else's `(username, hostname)`.
pub(crate) async fn device_verify(
    State(state): State<AppState>,
    session: RequireSession,
    Query(query): Query<DeviceVerifyQuery>,
    Chrome(chrome): Chrome,
) -> Response {
    let user_code = query.user_code.unwrap_or_default();
    let device_challenge = query.device_challenge.unwrap_or_default();
    if user_code.len() > MAX_USER_CODE_LEN {
        return render(&DeviceDoneTemplate::error(chrome));
    }

    let mut foreign = false;
    let target = if user_code.is_empty() {
        None
    } else {
        match load_target(&state, &user_code).await {
            Some(t) => {
                if approver_is_target(&state, &session.identity_id, &t).await {
                    Some(t)
                } else {
                    tracing::warn!(
                        identity_id = %session.identity_id,
                        "device_verify: signed-in identity is not the named target; hiding it"
                    );
                    foreign = true;
                    None
                }
            }
            None => None,
        }
    };

    render(&DeviceVerifyTemplate {
        chrome,
        device_challenge,
        user_code,
        target,
        foreign,
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceVerifyForm {
    #[cfg(feature = "oauth-ory")]
    #[serde(default)]
    device_challenge: String,
    user_code: String,
}

/// Room for an issued user code typed with spaces or dashes.
const MAX_USER_CODE_LEN: usize = 32;

/// `POST /oauth/device` — accept the user code with the OAuth backend, which
/// then drives login + consent. On success we follow its `redirect_to`. A code
/// with a POSIX device session is approvable only by its named target; any
/// other code is the backend's to accept or refuse.
pub(crate) async fn device_verify_submit(
    State(state): State<AppState>,
    session: RequireSession,
    ReqLocale(locale): ReqLocale,
    #[cfg(feature = "oauth-native")] headers: axum::http::HeaderMap,
    CsrfForm(form): CsrfForm<DeviceVerifyForm>,
) -> Response {
    let refuse = || {
        render(&DeviceDoneTemplate::error(anon_chrome(
            &state,
            locale.clone(),
        )))
    };
    if form.user_code.is_empty() || form.user_code.len() > MAX_USER_CODE_LEN {
        return refuse();
    }
    // Hydra refuses a user code without the challenge it issued.
    #[cfg(feature = "oauth-ory")]
    if form.device_challenge.is_empty() {
        return refuse();
    }

    match load_target(&state, &form.user_code).await {
        Some(target) => {
            if !approver_is_target(&state, &session.identity_id, &target).await {
                tracing::warn!(
                    identity_id = %session.identity_id,
                    "device_verify: refusing approval by an identity that is not the named target"
                );
                return refuse();
            }
        }
        // A POSIX session in any status keeps its code off the generic path.
        None => match db::user_code_has_device_session(&state.db, &form.user_code).await {
            Ok(false) => {}
            Ok(true) => return refuse(),
            Err(e) => {
                tracing::error!(error = ?e, "device_verify: session lookup failed");
                return refuse();
            }
        },
    }

    #[cfg(feature = "oauth-ory")]
    let accepted = state
        .oauth
        .accept_user_code_request(&form.device_challenge, &form.user_code)
        .await
        .map(|redirect| (redirect, Vec::new()));
    #[cfg(feature = "oauth-native")]
    let accepted = state
        .oauth
        .accept_user_code_in_browser(&form.user_code, &headers, state.cfg.self_.is_https())
        .await;
    match accepted {
        Ok((redirect, cookies)) if !redirect.redirect_to.is_empty() => {
            let mut resp = Redirect::to(&redirect.redirect_to).into_response();
            for cookie in cookies {
                crate::web::append_set_cookie(&mut resp, Some(cookie));
            }
            resp
        }
        Ok(_) => Redirect::to("/oauth/device/done").into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "device_verify: accept_user_code_request failed");
            refuse()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceCancelForm {
    user_code: String,
}

/// `POST /oauth/device/cancel` — refuse a flow that names someone else.
///
/// Without this the wrong signed-in user has no way to answer: approval is
/// (correctly) refused, but the session stays `pending` and the terminal that
/// started it hangs until the code expires. Denying the Forseti row is enough
/// for the daemon to fail fast — `device_poll` reports a settled `denied`
/// before it ever asks Hydra — so Hydra's own request is left to expire.
///
/// Restricted to non-targets. Someone who holds the `user_code` and is signed
/// in as anyone else can end that flow, which is the point; the target's own
/// "no, that wasn't me" is the existing decline path on the approval screen.
pub(crate) async fn device_cancel(
    State(state): State<AppState>,
    session: RequireSession,
    ReqLocale(locale): ReqLocale,
    CsrfForm(form): CsrfForm<DeviceCancelForm>,
) -> Response {
    let chrome = anon_chrome(&state, locale);
    let Some(target) = load_target(&state, &form.user_code).await else {
        return render(&DeviceDoneTemplate::error(chrome));
    };
    if approver_is_target(&state, &session.identity_id, &target).await {
        return render(&DeviceDoneTemplate::error(chrome));
    }

    let device_code = match db::device_session_by_user_code(&state.db, &form.user_code).await {
        Ok(Some(s)) => s.device_code,
        _ => return render(&DeviceDoneTemplate::error(chrome)),
    };
    match db::deny_device_session(&state.db, &device_code).await {
        Ok(_) => {
            tracing::info!(
                identity_id = %session.identity_id,
                "device_verify: non-target cancelled a device login"
            );
            render(&DeviceDoneTemplate::cancelled(chrome))
        }
        Err(e) => {
            tracing::error!(error = ?e, "device_verify: cancel failed to deny the session");
            render(&DeviceDoneTemplate::error(chrome))
        }
    }
}

/// `GET /oauth/device/done` — the "approved, return to your device"
/// page. `?error=1` renders the expired/failed variant, `?cancelled=1` the
/// one for a sign-in the user denied. It only renders; nothing is settled here.
#[derive(Debug, Deserialize)]
pub(crate) struct DeviceDoneQuery {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    cancelled: Option<String>,
}

pub(crate) async fn device_done(
    Query(query): Query<DeviceDoneQuery>,
    Chrome(chrome): Chrome,
) -> Response {
    let error = query.error.is_some();
    render(&DeviceDoneTemplate {
        chrome,
        error,
        cancelled: !error && query.cancelled.is_some(),
    })
}

/// Look up the device session by `user_code` and project it to the host-bound
/// consent panel. `None` when no session matches.
async fn load_target(state: &AppState, user_code: &str) -> Option<VerifyTarget> {
    let session = match db::device_session_by_user_code(&state.db, user_code).await {
        Ok(Some(s)) => s,
        Ok(None) => return None,
        Err(e) => {
            tracing::error!(error = ?e, "device_verify: session lookup failed");
            return None;
        }
    };
    // Fall back to the id if the host row is gone (revoked between init and
    // approval).
    let hostname = match db::host_by_id(&state.db, &session.host_id).await {
        Ok(Some(h)) => h.hostname,
        _ => session.host_id.clone(),
    };
    Some(VerifyTarget {
        username: session.requested_username,
        hostname,
        host_id: session.host_id,
    })
}

/// Anonymous chrome for the POST error path (the `Chrome` extractor isn't
/// available once the request body is consumed).
fn anon_chrome(state: &AppState, locale: crate::locale::LanguageIdentifier) -> PageChrome {
    PageChrome::from_parts(state, String::new(), None, String::new(), locale)
}

/// Resolve the approver's POSIX account and require it to BE the account the
/// device flow named. Mirrors the named-target rule of `evaluate_binding` in
/// `src/posix/device.rs`, which still re-runs the full binding (enabled, host
/// scope, force_mfa) at poll time; this only moves the username check forward
/// to approval so a wrong signed-in user can't approve, or read, a flow that
/// isn't theirs. A lookup error fails closed.
async fn approver_is_target(state: &AppState, identity_id: &str, target: &VerifyTarget) -> bool {
    let account = match db::account_by_identity(&state.db, identity_id).await {
        Ok(a) => a,
        Err(e) => {
            tracing::error!(error = ?e, "device_verify: account lookup failed");
            return false;
        }
    };
    approver_matches(
        account.as_ref().map(|a| a.username.as_str()),
        &target.username,
    )
}

/// Pure half of [`approver_is_target`]: no account, or a different username,
/// never approves. Byte-exact comparison, like `evaluate_binding`.
fn approver_matches(account_username: Option<&str>, requested_username: &str) -> bool {
    account_username == Some(requested_username)
}

#[cfg(test)]
mod tests {
    use super::{DeviceDoneTemplate, DeviceVerifyTemplate, VerifyTarget, approver_matches};

    fn chrome() -> crate::page_chrome::PageChrome {
        crate::page_chrome::PageChrome::from_brand_with_admin(
            crate::config::AppConfig::test_fixture().brand,
            String::new(),
            "csrf".to_string(),
            false,
            crate::locale::default_locale(),
        )
    }

    fn verify_html(user_code: &str, target: Option<VerifyTarget>, foreign: bool) -> String {
        askama::Template::render(&DeviceVerifyTemplate {
            chrome: chrome(),
            device_challenge: "dc".to_string(),
            user_code: user_code.to_string(),
            target,
            foreign,
        })
        .unwrap()
    }

    fn assert_no_linux_wording(page: &str) {
        for s in ["Linux", "terminal", "login"] {
            assert!(!page.contains(s), "{s}: {page}");
        }
    }

    #[test]
    fn the_code_entry_form_reads_right_for_any_device() {
        let page = verify_html("", None, false);
        assert!(page.contains("<title>Connect a device"), "{page}");
        assert!(page.contains("Enter the code shown on your device to continue."));
        assert!(!page.contains("matches the one shown"));
        assert_no_linux_wording(&page);
    }

    #[test]
    fn the_confirm_form_asks_to_match_the_code_on_the_device() {
        let page = verify_html("BCDF-GHJK", None, false);
        assert!(page.contains("<title>Connect a device"), "{page}");
        assert!(page.contains("Check that this code matches the one shown on your device."));
        assert!(!page.contains("Enter the code shown"));
        assert_no_linux_wording(&page);
    }

    #[test]
    fn the_pam_panels_keep_the_linux_wording() {
        let target = VerifyTarget {
            username: "alice".to_string(),
            hostname: "box".to_string(),
            host_id: "h1".to_string(),
        };
        let page = verify_html("BCDF-GHJK", Some(target), false);
        assert!(page.contains("<title>Approve Linux login"), "{page}");
        assert!(page.contains("Approve a Linux login"));
        assert!(page.contains("Linux login as alice on host box (host h1)."));
        assert!(!page.contains("Connect a device"));

        let page = verify_html("BCDF-GHJK", None, true);
        assert!(page.contains("<title>Approve Linux login"), "{page}");
        assert!(
            page.contains("This login isn&#39;t for your account."),
            "{page}"
        );
        assert!(!page.contains("Connect a device"));
    }

    #[test]
    fn the_done_pages_name_the_device_not_a_terminal() {
        let render = |error, cancelled| {
            askama::Template::render(&DeviceDoneTemplate {
                chrome: chrome(),
                error,
                cancelled,
            })
            .unwrap()
        };
        let ok = render(false, false);
        assert!(ok.contains("Sign-in approved"), "{ok}");
        assert!(ok.contains("You can return to your device, the sign-in will continue there."));
        let error = render(true, false);
        assert!(error.contains("Sign-in not approved"), "{error}");
        assert!(error.contains("Start the sign-in again on your device to get a fresh code."));
        let cancelled = render(false, true);
        assert!(cancelled.contains("Sign-in cancelled"), "{cancelled}");
        assert!(
            cancelled
                .contains("The device that started this sign-in has been told it was refused.")
        );
        for page in [ok, error, cancelled] {
            assert_no_linux_wording(&page);
        }
    }

    /// A test state on whichever OAuth backend is built; on the Hydra build its admin API accepts
    /// every device challenge.
    async fn state() -> crate::state::AppState {
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.self_.url = "https://id.example.com/".to_string();
        #[cfg(feature = "identity-ory")]
        {
            cfg.kratos.public_url = "http://127.0.0.1:1".to_string();
        }
        #[cfg(feature = "oauth-ory")]
        {
            let hydra = axum::Router::new().fallback(|| async {
                axum::Json(serde_json::json!({ "redirect_to": "https://hydra.test/login" }))
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            cfg.hydra.admin_url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, hydra).await.unwrap() });
        }
        let db = crate::db::test_pool().await;
        let secret = crate::secrets::Secrets::single(&[0x42; 32]);
        let identity = crate::backend::build_identity(&cfg, &db, &secret);
        crate::state::AppState::for_test(cfg, db, identity, &[0x42; 32])
    }

    fn alice() -> crate::extractors::RequireSession {
        crate::extractors::RequireSession {
            session: crate::backend::identity::Session::default(),
            identity_id: "alice".to_string(),
            email: "alice@example.com".to_string(),
        }
    }

    async fn body(resp: axum::response::Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    /// `code` padded with spaces, which the native server ignores, to `len` bytes.
    fn padded(code: &str, len: usize) -> String {
        format!("{code:<len$}")
    }

    #[tokio::test]
    async fn the_verification_page_refuses_a_code_over_32_bytes() {
        use axum::extract::{Query, State};
        let state = state().await;
        let get = |user_code: String| {
            super::device_verify(
                State(state.clone()),
                alice(),
                Query(super::DeviceVerifyQuery {
                    device_challenge: None,
                    user_code: Some(user_code),
                }),
                crate::page_chrome::Chrome(chrome()),
            )
        };
        let page = body(get(padded("BCDF-GHJK", 32)).await).await;
        assert!(page.contains("<title>Connect a device"), "{page}");
        let page = body(get(padded("BCDF-GHJK", 33)).await).await;
        assert!(page.contains("Sign-in not approved"), "{page}");
        assert!(!page.contains("method=\"POST\""), "{page}");
    }

    #[tokio::test]
    async fn the_confirmation_refuses_a_code_over_32_bytes_before_the_backend_sees_it() {
        use axum::extract::State;
        use axum::http::StatusCode;
        let state = state().await;
        #[cfg(feature = "oauth-native")]
        let user_code = {
            use crate::backend::OAuthBackend;
            let pam = crate::oauth::device::pam_client_model("pam", Some("pam-secret"));
            state.oauth.create_client(pam).await.unwrap();
            state
                .oauth
                .device_authorization("pam", "pam-secret", "openid")
                .await
                .unwrap()
                .user_code
        };
        #[cfg(feature = "oauth-ory")]
        let user_code = "BCDF-GHJK".to_string();
        let post = |user_code: String| {
            let form = serde_json::from_value(serde_json::json!({
                "device_challenge": "dc",
                "user_code": user_code,
            }))
            .unwrap();
            super::device_verify_submit(
                State(state.clone()),
                alice(),
                crate::page_chrome::ReqLocale(crate::locale::default_locale()),
                #[cfg(feature = "oauth-native")]
                axum::http::HeaderMap::new(),
                crate::csrf::CsrfForm(form),
            )
        };
        let resp = post(padded(&user_code, 33)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(axum::http::header::SET_COOKIE).is_none());
        assert!(body(resp).await.contains("Sign-in not approved"));
        let resp = post(padded(&user_code, 32)).await;
        assert_eq!(
            resp.status(),
            StatusCode::SEE_OTHER,
            "the backend accepts it"
        );
    }

    #[test]
    fn named_target_approves_own_flow() {
        assert!(approver_matches(Some("alice"), "alice"));
    }

    #[test]
    fn other_account_cannot_approve() {
        assert!(!approver_matches(Some("bob"), "alice"));
    }

    #[test]
    fn identity_without_posix_account_cannot_approve() {
        assert!(!approver_matches(None, "alice"));
    }

    #[test]
    fn username_match_is_case_sensitive() {
        assert!(!approver_matches(Some("Alice"), "alice"));
    }
}
