//! Cross-cutting handler utilities used by more than one feature module
//! (version constant, return-to validation, `FlowQuery`, error-boundary template, cookie helpers).

use askama::Template;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use tracing::Instrument as _;

use crate::config::AppConfig;
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

/// Package version surfaced in the layout footer, resolved at compile time from `Cargo.toml`.
pub(crate) const FORSETI_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Form-urlencode one path segment or query value.
pub(crate) fn urlencode<T: AsRef<str>>(s: T) -> String {
    url::form_urlencoded::byte_serialize(s.as_ref().as_bytes()).collect()
}

/// Validate a `?return_to=` before redirecting to it, guarding the post-login short-circuit
/// against open redirects (e.g. `/login?return_to=https://attacker.example/phish`).
/// Safe when path-only (`/` but not `//` or `/\`) or an absolute URL whose origin matches
/// `cfg.self_.url`; anything else falls back to `/` and logs a warn.
pub(crate) fn safe_return_to<'a>(cfg: &AppConfig, raw: &'a str) -> &'a str {
    safe_return_to_for_origin(&cfg.self_.url, raw)
}

/// [`safe_return_to`] against an explicit self URL instead of the loaded config.
pub fn safe_return_to_for_origin<'a>(self_url: &str, raw: &'a str) -> &'a str {
    if raw.is_empty() {
        return "/";
    }
    // Control chars (e.g. CR/LF from a decoded `%0d%0a`) would panic `Redirect::to` when it
    // builds the `HeaderValue`; reject before either branch can hand `raw` back to a caller.
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        tracing::warn!("rejected return_to with control characters");
        return "/";
    }
    // Path-only: `/` but not `//` (scheme-relative) or `/\` (browsers may normalise backslash as slash).
    if let Some(rest) = raw.strip_prefix('/') {
        if rest.starts_with('/') || rest.starts_with('\\') {
            tracing::warn!(return_to = raw, "rejected open-redirect return_to");
            return "/";
        }
        return raw;
    }
    // Compare canonical origins; string-prefix matching would be fooled by `https://forseti.example.com.attacker.tld`.
    if let (Ok(forseti), Ok(candidate)) = (url::Url::parse(self_url), url::Url::parse(raw))
        && candidate.origin() == forseti.origin()
    {
        return raw;
    }
    tracing::warn!(return_to = raw, "rejected open-redirect return_to");
    "/"
}

#[derive(Template)]
#[template(path = "error_boundary.html")]
pub(crate) struct ErrorBoundaryTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) error_title: String,
    pub(crate) error_body: String,
    pub(crate) cta_href: String,
    pub(crate) cta_label: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct FlowQuery {
    pub(crate) flow: Option<String>,
    pub(crate) return_to: Option<String>,
    /// `aal=aal2` requests a step-up: login must not short-circuit on a valid `aal1` session
    /// but forward into a Kratos flow demanding the second factor.
    pub(crate) aal: Option<String>,
    /// `refresh=true` forces privileged-session re-auth: login must fall through to Kratos even when
    /// `whoami` returns a session, else the user livelocks at `privileged_session_max_age`.
    #[serde(default, deserialize_with = "deserialize_bool_str")]
    pub(crate) refresh: Option<bool>,
    /// Forwarded from `/oauth/login` (Hydra's `request_url`) so `/login` can
    /// theme itself from the org's public branding; ignored by every other
    /// consumer of `FlowQuery`.
    pub(crate) organization_id: Option<String>,
    /// OIDC `login_hint` forwarded from `/oauth/login`; shown only when
    /// email-shaped ([`crate::auth::email_login_hint`]).
    pub(crate) login_hint: Option<String>,
    /// Upstream provider to hand off to, forwarded from `/oauth/login`; see
    /// [`crate::auth::idp_hint`].
    pub(crate) idp_hint: Option<String>,
}

/// Coerce bare query strings (`true`/`1`/`yes`/`on`) to `Option<bool>`, since the default
/// deserializer expects JSON-ish tokens the browser doesn't send.
pub(crate) fn deserialize_bool_str<'de, D>(de: D) -> std::result::Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(de)?;
    Ok(opt.map(|s| matches!(s.as_str(), "true" | "1" | "yes" | "on")))
}

/// Append (never replace) an optional `Set-Cookie` so it composes with any cookie the response
/// already carries. No-op on `None`; a malformed cookie string is dropped silently.
pub(crate) fn append_set_cookie(resp: &mut Response, cookie: Option<String>) {
    if let Some(value) = cookie
        && let Ok(hv) = axum::http::HeaderValue::from_str(&value)
    {
        resp.headers_mut()
            .append(axum::http::header::SET_COOKIE, hv);
    }
}

/// Serve `value` as a JSON file download named `filename`.
pub(crate) fn download_json(filename: &str, value: &serde_json::Value) -> Response {
    use axum::http::header;
    let body = serde_json::to_vec_pretty(value).unwrap_or_default();
    (
        [
            (
                header::CONTENT_TYPE,
                "application/json; charset=utf-8".to_string(),
            ),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
        ],
        body,
    )
        .into_response()
}

pub(crate) fn render_error_boundary(
    state: &AppState,
    locale: &crate::locale::LanguageIdentifier,
    title: &str,
    body: &str,
    cta_href: impl Into<String>,
    cta_label: impl Into<String>,
) -> Response {
    render(&ErrorBoundaryTemplate {
        chrome: PageChrome::from_parts(state, String::new(), None, String::new(), locale.clone()),
        error_title: title.to_string(),
        error_body: body.to_string(),
        cta_href: cta_href.into(),
        cta_label: cta_label.into(),
    })
}

/// Gate for a client-supplied URL (`client_uri`, `logo_uri`) before it is
/// rendered as an `href` or `<img src>` on an authenticated page. Dynamic
/// and CIMD registration make these attacker-controllable, Askama escapes
/// quotes but not schemes, and the CSP carries no `script-src`, so an
/// unchecked value is a `javascript:` link or a tracking beacon. Requires
/// https, no userinfo, and a public-looking DNS name: IP-literal hosts and
/// obviously internal names are dropped. `allow_private` (the CIMD dev
/// hatch) additionally admits http and any host. `None` on any failure.
pub fn safe_external_uri(raw: &str, allow_private: bool) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    match parsed.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => return None,
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host()?;
    let is_localhost = |d: &str| {
        let d = d.trim_end_matches('.').to_ascii_lowercase();
        d == "localhost" || d.ends_with(".localhost")
    };
    if allow_private {
        // The hatch admits private hosts, but a name that resolves to the
        // viewer's own machine is never a legitimate registration target.
        return match host {
            url::Host::Domain(d) if is_localhost(d) => None,
            _ => Some(raw.to_string()),
        };
    }
    let host = match host {
        url::Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => return None,
    };
    if is_localhost(&host)
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || !host.contains('.')
    {
        return None;
    }
    Some(raw.to_string())
}

/// Runs `fut` in its own task, so dropping the caller (request timeout, client disconnect) does
/// not cancel it midway.
pub(crate) async fn run_detached<F>(fut: F) -> F::Output
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(out) => out,
        Err(e) => match e.try_into_panic() {
            Ok(payload) => std::panic::resume_unwind(payload),
            // Only a runtime shutdown cancels the task, and nobody is left to answer.
            Err(_) => std::future::pending().await,
        },
    }
}

/// axum's default body limit; no route behind [`detached`] raises it.
const DETACHED_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;

/// Middleware: the request runs to its end when the client is gone or the request timed out.
pub(crate) async fn detached(req: Request, next: Next) -> Response {
    let (parts, body) = req.into_parts();
    // Read before the spawn, so the request timeout still ends a stalled upload.
    let Ok(body) = axum::body::to_bytes(body, DETACHED_BODY_LIMIT_BYTES).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "The request body is larger than 2 MiB.",
        )
            .into_response();
    };
    let req = Request::from_parts(parts, Body::from(body));
    run_detached(next.run(req).in_current_span()).await
}

/// [`detached`] for the methods that aren't safe (RFC 9110 9.2.1).
pub(crate) async fn detached_writes(req: Request, next: Next) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    detached(req, next).await
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::Method;
    use axum::middleware::from_fn;
    use axum::routing::any;
    use futures_util::FutureExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::config::AppConfig;

    #[tokio::test]
    async fn detached_future_survives_dropped_caller() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let caller = tokio::spawn(run_detached(async move {
            let _ = started_tx.send(());
            let _ = release_rx.await;
            let _ = done_tx.send(());
        }));
        started_rx.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release_tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), done_rx)
            .await
            .expect("detached task did not finish")
            .expect("detached task dropped before completing");
    }

    #[tokio::test]
    #[should_panic(expected = "boom")]
    async fn detached_panic_is_resumed() {
        run_detached(async { panic!("boom") }).await;
    }

    #[test]
    fn a_detached_task_cut_by_the_runtime_never_answers() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut caller = Box::pin(run_detached(std::future::pending::<()>()));
        let entered = rt.enter();
        assert!((&mut caller).now_or_never().is_none());
        drop(entered);
        drop(rt);
        assert!((&mut caller).now_or_never().is_none());
    }

    fn request(method: Method) -> Request {
        Request::builder()
            .method(method)
            .uri("/")
            .body(Body::empty())
            .unwrap()
    }

    /// Drops the request while its handler runs; `true` when the handler still gets to its end.
    async fn finishes_without_its_caller(method: Method) -> bool {
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(1);
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let released = release.clone();
        let app = Router::new()
            .route(
                "/",
                any(move || {
                    let (started, done) = (started_tx.clone(), done_tx.clone());
                    let released = released.clone();
                    async move {
                        started.send(()).await.unwrap();
                        released.notified().await;
                        done.send(()).await.unwrap();
                    }
                }),
            )
            .route_layer(from_fn(detached_writes));
        let caller = tokio::spawn(app.oneshot(request(method)));
        started_rx.recv().await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        release.notify_one();
        done_rx.recv().await.is_some()
    }

    #[tokio::test]
    async fn a_write_finishes_without_its_caller() {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(
                finishes_without_its_caller(method.clone()).await,
                "{method}"
            );
        }
    }

    #[tokio::test]
    async fn a_read_stops_with_its_caller() {
        for method in [Method::GET, Method::HEAD] {
            assert!(
                !finishes_without_its_caller(method.clone()).await,
                "{method}"
            );
        }
    }

    #[tokio::test]
    async fn a_stalled_upload_ends_with_its_caller() {
        let (chunk_tx, chunk_rx) = tokio::sync::mpsc::channel::<Result<&str, std::io::Error>>(1);
        chunk_tx.send(Ok("half")).await.unwrap();
        let body = futures_util::stream::unfold(chunk_rx, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        let app = Router::new()
            .route("/", any(|_: String| async {}))
            .route_layer(from_fn(detached_writes));
        let req = Request::post("/").body(Body::from_stream(body)).unwrap();
        let caller = tokio::spawn(app.oneshot(req));
        // The second send returns once the first chunk was read.
        chunk_tx.send(Ok("more")).await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(5), chunk_tx.closed())
            .await
            .expect("the body is still being read");
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_refused() {
        let app = Router::new()
            .route("/", any(|| async {}))
            .route_layer(from_fn(detached_writes));
        let body = vec![0; DETACHED_BODY_LIMIT_BYTES + 1];
        let req = Request::post("/").body(Body::from(body)).unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let text = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(text, "The request body is larger than 2 MiB.");
    }

    #[tokio::test]
    async fn a_detached_handler_runs_in_the_request_span() {
        let _guard = tracing::subscriber::set_default(tracing_subscriber::registry());
        let app = Router::new()
            .route(
                "/",
                any(|| async {
                    let span = tracing::Span::current();
                    assert_eq!(span.metadata().map(|m| m.name()), Some("request"));
                }),
            )
            .route_layer(from_fn(detached));
        let resp = app
            .oneshot(request(Method::GET))
            .instrument(tracing::info_span!("request"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_panic_in_a_detached_handler_is_a_500() {
        async fn boom() {
            panic!("boom");
        }
        let app = Router::new()
            .route("/", any(boom))
            .route_layer(from_fn(detached_writes))
            .layer(tower_http::catch_panic::CatchPanicLayer::new());
        let resp = app.oneshot(request(Method::POST)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn the_gets_that_write_are_detached() {
        let native = include_str!("identity_native/routes.rs");
        let settings = include_str!("settings/mod.rs");
        let oauth = include_str!("oauth/mod.rs");
        for (file, handler) in [
            (oauth, "consent::oauth_consent"),
            (native, "callback"),
            (native, "provider_link"),
            (
                settings,
                "resource_claims::settings_resource_claims_callback",
            ),
        ] {
            let file: String = file.split_whitespace().collect();
            let mount = format!("get({handler}).layer(from_fn(crate::web::detached))");
            assert!(file.contains(&mount), "{handler}");
        }
        let saml = include_str!("saml/mod.rs");
        let router = &saml[..saml.find("fn state_cookie").unwrap()];
        assert!(router.contains(".route_layer(from_fn(crate::web::detached))"));
    }

    fn safe(raw: &str) -> Option<String> {
        safe_external_uri(raw, false)
    }

    #[test]
    fn safe_external_uri_accepts_https_public_hosts() {
        assert_eq!(
            safe("https://cdn.bank.app/logo.png").as_deref(),
            Some("https://cdn.bank.app/logo.png")
        );
        assert_eq!(
            safe("https://bank.app:8443/logo.svg").as_deref(),
            Some("https://bank.app:8443/logo.svg")
        );
    }

    #[test]
    fn safe_external_uri_rejects_non_https_and_malformed() {
        assert!(safe("http://bank.app/logo.png").is_none());
        assert!(safe("javascript:alert(1)").is_none());
        assert!(safe("JavaScript:alert(1)").is_none());
        assert!(safe("data:text/html,<script>alert(1)</script>").is_none());
        assert!(safe("file:///etc/passwd").is_none());
        assert!(safe("/relative/logo.png").is_none());
        assert!(safe("").is_none());
    }

    #[test]
    fn safe_external_uri_rejects_ip_literal_hosts() {
        assert!(safe("https://127.0.0.1/logo.png").is_none());
        assert!(safe("https://10.0.0.1/logo.png").is_none());
        assert!(safe("https://169.254.169.254/latest/meta-data/").is_none());
        assert!(safe("https://8.8.8.8/logo.png").is_none());
        assert!(safe("https://[::1]/logo.png").is_none());
        assert!(safe("https://[fe80::1]/logo.png").is_none());
    }

    #[test]
    fn safe_external_uri_rejects_internal_names() {
        assert!(safe("https://localhost/logo.png").is_none());
        assert!(safe("https://LOCALHOST/logo.png").is_none());
        assert!(safe("https://foo.localhost/logo.png").is_none());
        assert!(safe("https://printer.local/logo.png").is_none());
        assert!(safe("https://vault.internal/logo.png").is_none());
        assert!(safe("https://intranet/logo.png").is_none());
        assert!(safe("https://localhost./logo.png").is_none());
    }

    #[test]
    fn safe_external_uri_rejects_userinfo() {
        assert!(safe("https://user:pass@bank.app/logo.png").is_none());
        assert!(safe("https://user@bank.app/logo.png").is_none());
    }

    #[test]
    fn safe_external_uri_private_hatch_admits_http_loopback_only_for_real_urls() {
        assert_eq!(
            safe_external_uri("http://127.0.0.1/app", true).as_deref(),
            Some("http://127.0.0.1/app")
        );
        assert_eq!(
            safe_external_uri("http://10.0.0.5:8080/app", true).as_deref(),
            Some("http://10.0.0.5:8080/app")
        );
        assert!(safe_external_uri("javascript:alert(1)", true).is_none());
        assert!(safe_external_uri("http://user:pw@127.0.0.1/app", true).is_none());
    }

    /// C24 (round-3 review): `localhost` names the viewer's own machine, so the
    /// private hatch must not admit it either.
    #[test]
    fn safe_external_uri_refuses_localhost_names_even_in_the_private_hatch() {
        for raw in [
            "http://localhost:8080/app",
            "https://LOCALHOST./app",
            "http://app.localhost/",
        ] {
            assert!(safe_external_uri(raw, true).is_none(), "{raw}");
            assert!(safe_external_uri(raw, false).is_none(), "{raw}");
        }
    }

    fn cfg_with_self_url(url: &str) -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.self_.url = url.into();
        cfg
    }

    #[test]
    fn safe_return_to_accepts_path() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "/dashboard"), "/dashboard");
    }

    #[test]
    fn safe_return_to_accepts_path_with_query_and_fragment() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "/foo?a=1&b=2"), "/foo?a=1&b=2");
        assert_eq!(safe_return_to(&cfg, "/foo#bar"), "/foo#bar");
    }

    #[test]
    fn safe_return_to_rejects_protocol_relative() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "//evil.com"), "/");
        assert_eq!(safe_return_to(&cfg, "//evil.com/path"), "/");
    }

    #[test]
    fn safe_return_to_rejects_absolute_url_to_other_origin() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "https://evil.example/x"), "/");
        assert_eq!(safe_return_to(&cfg, "http://forseti.example.com/x"), "/");
    }

    #[test]
    fn safe_return_to_rejects_javascript_scheme() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "javascript:alert(1)"), "/");
    }

    #[test]
    fn safe_return_to_handles_empty() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, ""), "/");
    }

    #[test]
    fn safe_return_to_rejects_backslash_trickery() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        // Some browsers normalise `\` as `/` so `/\evil.com` could become
        // `//evil.com`, must be rejected.
        assert_eq!(safe_return_to(&cfg, "/\\evil.com"), "/");
    }

    #[test]
    fn safe_return_to_accepts_same_origin_absolute() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(
            safe_return_to(&cfg, "https://forseti.example.com/dashboard"),
            "https://forseti.example.com/dashboard"
        );
        // Trailing slash on Forseti url should not affect matching.
        let cfg2 = cfg_with_self_url("https://forseti.example.com/");
        assert_eq!(
            safe_return_to(&cfg2, "https://forseti.example.com/dashboard"),
            "https://forseti.example.com/dashboard"
        );
    }

    #[test]
    fn safe_return_to_rejects_prefix_collision() {
        // `forseti.example.com.evil.com` starts with `forseti.example.com` but
        // the next char is `.` (neither `/` nor `?`), so it must reject.
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(
            safe_return_to(&cfg, "https://forseti.example.com.evil.com/x"),
            "/"
        );
    }

    #[test]
    fn safe_return_to_rejects_control_chars() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        // A decoded `%0d%0a` reaching `Redirect::to` would panic on the invalid HeaderValue.
        assert_eq!(safe_return_to(&cfg, "/foo\r\nSet-Cookie: x=1"), "/");
        assert_eq!(safe_return_to(&cfg, "/foo\x00bar"), "/");
        assert_eq!(safe_return_to(&cfg, "/foo\x7f"), "/");
    }

    #[test]
    fn safe_return_to_accepts_just_root() {
        let cfg = cfg_with_self_url("https://forseti.example.com");
        assert_eq!(safe_return_to(&cfg, "/"), "/");
    }
}
