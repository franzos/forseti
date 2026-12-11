//! Terminate a form-submission navigation before handing back to Hydra.
//!
//! `form-action` is checked only on navigations of type `form-submission`
//! (CSP3 §6.4.1.1), but Chrome and Safari apply that check to every hop of the
//! submission's redirect chain — Firefox to none (w3c/webappsec-csp#8, open
//! since 2015). A consent grant used to 303 straight into Hydra, so the chain
//! ran on to the client's `redirect_uri` and to wherever the client bounced
//! next, and Forseti had to name all of it in the header. It can't: a client's
//! post-callback hosts aren't in its metadata, and CSP3 §2.4.1 reports only
//! the pre-redirect URL, so a blocked hop never names itself. Tailscale takes
//! its callback on `login.tailscale.com` and then bounces to
//! `console.tailscale.com`; the user landed on a dead page while the server
//! logged a completed flow.
//!
//! Answering the POST with a document instead of a 303 ends the submission
//! navigation on Forseti's own origin. The continuation is a declarative
//! refresh — navigation type "other", which no browser checks against
//! `form-action`, and which the HTML spec performs with `historyHandling:
//! "replace"`, so the back button doesn't land on a spent challenge. No script
//! is involved; the link is there for a client that strips the refresh.

use askama::Template;
use axum::response::{IntoResponse, Redirect, Response};

use crate::backend::oauth::LogoutAccepted;
use crate::locale::LanguageIdentifier;
use crate::render::render;

/// Seconds the page waits for front-channel logout frames before it continues.
const FRAME_DELAY_SECS: u32 = 3;

#[derive(Template)]
#[template(path = "oauth/continue.html")]
struct ContinueTemplate {
    lang: String,
    dir: &'static str,
    target: String,
    heading: String,
    continue_label: String,
    /// Front-channel logout URLs, each loaded in a hidden iframe.
    frames: Vec<String>,
    /// Refresh delay in seconds.
    delay: u32,
}

impl ContinueTemplate {
    fn new(target: &str, locale: &LanguageIdentifier) -> Self {
        Self {
            lang: locale.to_string(),
            dir: crate::locale::dir_for(locale),
            target: target.to_string(),
            heading: crate::i18n::lookup(locale, "oauth-continue-heading"),
            continue_label: crate::i18n::lookup(locale, "common-action-continue"),
            frames: Vec::new(),
            delay: 0,
        }
    }
}

/// Continue a flow at `target` from a fresh navigation.
///
/// `target` is Hydra's `redirect_to`. Non-HTTP(S) can't reach here — Hydra
/// mints it — but the fallback link would honour a `javascript:` URL that the
/// declarative refresh itself refuses, so the scheme is checked rather than
/// assumed.
pub(crate) fn continue_to(target: &str, locale: &LanguageIdentifier) -> Response {
    if !is_http_url(target) {
        tracing::error!(target, "refusing to continue to a non-HTTP(S) target");
        return Redirect::to("/error").into_response();
    }
    render(&ContinueTemplate::new(target, locale))
}

/// Continue to `accepted.redirect_to` after loading each front-channel logout URL in a hidden
/// iframe (OIDC Front-Channel Logout 1.0 section 3); non-HTTP(S) URLs are dropped.
pub(crate) fn continue_after_logout(
    accepted: &LogoutAccepted,
    locale: &LanguageIdentifier,
) -> Response {
    let target = accepted.redirect_to.as_str();
    if !is_http_url(target) {
        tracing::error!(target, "refusing to continue to a non-HTTP(S) target");
        return Redirect::to("/error").into_response();
    }
    let (frames, dropped): (Vec<String>, Vec<String>) = accepted
        .frontchannel_logout_urls
        .iter()
        .cloned()
        .partition(|u| is_http_url(u));
    if !dropped.is_empty() {
        tracing::warn!(
            count = dropped.len(),
            "dropped non-HTTP(S) front-channel logout URLs"
        );
    }
    let delay = if frames.is_empty() {
        0
    } else {
        FRAME_DELAY_SECS
    };
    render(&ContinueTemplate {
        frames,
        delay,
        ..ContinueTemplate::new(target, locale)
    })
}

/// Continue to a private-use scheme `target` (RFC 8252 section 7.1) whose scheme the caller has
/// already checked. Never logs `target`: it carries an authorization code.
#[cfg(feature = "oauth-native")]
pub(crate) fn continue_to_app(target: &str, locale: &LanguageIdentifier) -> Response {
    render(&ContinueTemplate::new(target, locale))
}

pub(crate) fn is_http_url(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::http::StatusCode;

    fn en() -> LanguageIdentifier {
        crate::locale::default_locale()
    }

    async fn body_of(resp: Response) -> String {
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn continues_with_a_document_not_a_redirect() {
        let resp = continue_to("https://hydra.example.com/oauth2/auth?x=1", &en());
        // A 3xx here would put the hop back inside the form submission and
        // re-open the blocked-navigation bug.
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_of(resp).await;
        assert!(body.contains(r#"http-equiv="refresh""#));
        assert!(body.contains("https://hydra.example.com/oauth2/auth?x=1"));
    }

    /// Hydra's `redirect_to` always carries a query string, so an unescaped
    /// `&` or `"` would either truncate the target or break out of the
    /// attribute.
    #[tokio::test]
    async fn escapes_the_target_in_both_the_refresh_and_the_link() {
        let resp = continue_to("https://app.example.com/cb?code=a&state=b\"c", &en());
        let body = body_of(resp).await;
        assert!(
            !body.contains("state=b\"c"),
            "raw quote escaped the attribute"
        );
        assert_eq!(
            body.matches("code=a&#38;state=b&#34;c").count(),
            2,
            "both the refresh and the link carry the escaped target"
        );
    }

    fn accepted(target: &str, frames: &[&str]) -> LogoutAccepted {
        LogoutAccepted {
            redirect_to: target.to_string(),
            frontchannel_logout_urls: frames.iter().map(|f| f.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn without_frames_the_logout_page_is_the_plain_continue_page() {
        let target = "https://app.example/bye?state=a&b";
        let plain = body_of(continue_to(target, &en())).await;
        let after = body_of(continue_after_logout(&accepted(target, &[]), &en())).await;
        assert_eq!(after, plain);
        let heading = crate::i18n::lookup(&en(), "oauth-continue-heading");
        let label = crate::i18n::lookup(&en(), "common-action-continue");
        let escaped = "https://app.example/bye?state=a&#38;b";
        let golden = format!(
            r#"<!DOCTYPE html>
<html lang="{lang}" dir="ltr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta http-equiv="refresh" content="0; url={escaped}">
<title>{heading}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 1rem;
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
    font-size: 0.875rem;
    background: #fbfbfc;
    color: #1b1b1f;
  }}
  @media (prefers-color-scheme: dark) {{
    body {{ background: #131316; color: #e5e1e6; }}
  }}
</style>
</head>
<body>
<p>{heading}</p>
<p><a href="{escaped}">{label}</a></p>
</body>
</html>"#,
            lang = en(),
        );
        assert_eq!(after.trim_end(), golden);
        assert!(!after.contains("<iframe"));
    }

    #[tokio::test]
    async fn frames_load_hidden_and_delay_the_refresh() {
        let fcl = "https://rp.example/fcl?t=1&iss=https%3A%2F%2Fid.example&sid=s1";
        let resp = continue_after_logout(
            &accepted(
                "https://id.example/signed-out",
                &[fcl, "http://localhost:8080/fcl", "javascript:alert(1)"],
            ),
            &en(),
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let body = body_of(resp).await;
        assert!(body.contains(r#"content="3; url=https://id.example/signed-out""#));
        assert!(body.contains(
            r#"<iframe src="https://rp.example/fcl?t=1&#38;iss=https%3A%2F%2Fid.example&#38;sid=s1" hidden></iframe>"#
        ));
        assert!(body.contains(r#"<iframe src="http://localhost:8080/fcl" hidden></iframe>"#));
        assert_eq!(body.matches("<iframe").count(), 2, "{body}");
        assert!(!body.contains("javascript:"));
    }

    #[tokio::test]
    async fn only_non_http_frames_leave_no_delay() {
        let body = body_of(continue_after_logout(
            &accepted("https://id.example/signed-out", &["data:text/html,x"]),
            &en(),
        ))
        .await;
        assert!(body.contains(r#"content="0; url="#));
        assert!(!body.contains("<iframe"));
    }

    #[tokio::test]
    async fn a_frame_url_cannot_break_out_of_its_attribute() {
        let body = body_of(continue_after_logout(
            &accepted(
                "https://id.example/signed-out",
                &[r#"https://rp.example/f"><script>x</script>'"#],
            ),
            &en(),
        ))
        .await;
        assert!(!body.contains("<script>"), "{body}");
        assert!(!body.contains(r#"f">"#), "{body}");
        assert_eq!(body.matches("<iframe").count(), 1);
    }

    #[tokio::test]
    async fn refuses_a_non_http_logout_target() {
        let resp = continue_after_logout(&accepted("javascript:alert(1)", &[]), &en());
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn refuses_a_non_http_target() {
        for raw in ["javascript:alert(1)", "data:text/html,x", "not a url"] {
            let resp = continue_to(raw, &en());
            assert_eq!(
                resp.status(),
                StatusCode::SEE_OTHER,
                "{raw} should not be rendered into the page"
            );
        }
    }
}
