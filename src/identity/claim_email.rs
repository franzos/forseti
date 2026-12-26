//! Hand-rolled "claim this email" flow.
//!
//! When registration fails because an unverified identity already exists
//! with the requested email, the user can navigate to `/claim-email` and
//! kick off a verification-by-code dance:
//!
//! 1. GET `/claim-email` renders a form asking for the email + the new
//!    password they intend to use for the replacement account.
//! 2. POST `/claim-email` looks up the conflicting identity via Kratos
//!    admin, refuses if it's already verified, mints an 8-character code into
//!    a `secret_reveals` row, and emails it via Kratos courier.
//! 3. GET `/claim-email/confirm?token=<...>` renders a code-entry form.
//! 4. POST `/claim-email/confirm` validates the code → deletes the old
//!    unverified identity → redirects to Kratos registration with the
//!    same email pre-filled.
//!
//! Kratos doesn't ship this UX out of the box.

use askama::Template;
use axum::Router;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use super::delete::{DeleteActor, DeleteEnv, DeleteReason, DeleteRequest, delete_identity};
use crate::audit_metadata;
use crate::backend::IdentityBackend;
use crate::backend::identity::Identity;
use crate::config::{ClaimEmailConfig, ProxyConfig};
use crate::csrf::CsrfForm;
use crate::db::DbPool;
use crate::extractors::Csrf;
use crate::flash::{self, CLAIM_CODE_TTL_SECONDS, ClaimAttempt, SecretReveal};
use crate::page_chrome::PageChrome;
use crate::rate_limit;
use crate::render::render;
use crate::short_code;
use crate::state::AppState;

/// Code submissions counted per minted claim, correct or not; past it the user has to mint a
/// fresh code.
const MAX_CLAIM_CODE_ATTEMPTS: i32 = 5;

/// Construct the claim-email sub-router with per-IP rate limits
/// attached. Rate-limit values come from `[claim_email]` in config
/// (defaults 5/min + 30/hour); see `crate::config::ClaimEmailConfig`
/// for the rationale.
pub(crate) fn router(proxy_cfg: &ProxyConfig, claim_cfg: &ClaimEmailConfig) -> Router<AppState> {
    let r = Router::new()
        .route("/claim-email", get(claim_get).post(claim_post))
        .route("/claim-email/confirm", get(confirm_get).post(confirm_post));

    rate_limit::dual_window_with_backstop(
        r,
        proxy_cfg,
        claim_cfg.rate_limit_per_minute,
        claim_cfg.rate_limit_per_hour,
        rate_limit::plain_text_error("claim-email"),
    )
}

/// A claim deletes an unverified account so its address can be registered again.
fn registration_closed(state: &AppState) -> Option<Response> {
    (!state.identity.registration_enabled()).then(|| Redirect::to("/login").into_response())
}

#[derive(Template)]
#[template(path = "identity/claim_email.html")]
struct ClaimEmailTemplate {
    chrome: PageChrome,
    error: Option<String>,
    /// Set after a successful POST — drives the "If an unverified account
    /// exists..." info banner. Returned for both the "found unverified"
    /// and "not found / already verified" branches so the response shape
    /// can't be used to enumerate the identity store.
    info: Option<String>,
}

async fn claim_get(
    State(state): State<AppState>,
    csrf: Csrf,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    if let Some(closed) = registration_closed(&state) {
        return closed;
    }
    render(&ClaimEmailTemplate {
        chrome: PageChrome::from_parts(&state, String::new(), None, csrf.0, locale),
        error: None,
        info: None,
    })
}

#[derive(Debug, Deserialize)]
struct ClaimForm {
    email: String,
}

async fn claim_post(
    State(state): State<AppState>,
    csrf: Csrf,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<ClaimForm>,
) -> Response {
    if let Some(closed) = registration_closed(&state) {
        return closed;
    }
    let email = form.email.trim().to_lowercase();
    if !crate::mailer::is_valid_email(&email) {
        let msg = crate::i18n::lookup(&locale, "claim-error-invalid-email");
        return render_claim_error(&state, &csrf.0, locale, &msg);
    }

    // Always redirect to /claim-email/confirm with a token, regardless of
    // whether an actionable unverified identity exists. The decoy-token
    // branch (no match / verified / admin-allowlisted) hands the user a
    // random 32-hex string the confirm form will treat as expired on
    // submit — making the response indistinguishable from the
    // "real claim minted" branch.
    //
    // SMTP delivery is fire-and-forget for the same reason: SMTP latency
    // is the loudest timing signal between branches. The legitimate user
    // gets the email asynchronously; the attacker can't time the delivery.
    let identities = state
        .identity
        .list_identities(50, None, Some(&email))
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = ?e, "claim-email: identity lookup failed; serving decoy");
            Vec::new()
        });
    let unverified = identities.iter().find(|i| {
        i.verifiable_addresses
            .as_ref()
            .map(|addrs| {
                addrs
                    .iter()
                    .any(|a| a.value.to_lowercase() == email && !a.verified)
            })
            .unwrap_or(false)
    });
    let token = match unverified {
        // Over the per-recipient quota: fall through to the decoy branch
        // rather than answering differently. The whole point of this flow is
        // that every branch looks alike, so a throttle that announced itself
        // would hand an attacker the enumeration oracle the decoys exist to
        // deny. The mail simply doesn't go out.
        Some(target)
            if !state.cfg.admin.is_admin(&email) && !state.limits.claim_recipient.admit(&email) =>
        {
            tracing::warn!(
                target_identity = %target.id,
                "claim-email: per-recipient quota exhausted; serving decoy without sending",
            );
            decoy_token_with_write(&state).await
        }
        Some(target) if !state.cfg.admin.is_admin(&email) => {
            let code = short_code::generate();
            let reveal = SecretReveal::ClaimEmailCode {
                code: code.clone(),
                identity_id: target.id.clone(),
            };
            match flash::store_secret_reveal(&state.db, state.cfg.flash.reveal_ttl_seconds, reveal)
                .await
            {
                Ok(t) => {
                    let cfg = state.cfg.clone();
                    let mailer = state.mailer.clone();
                    let db = state.db.clone();
                    let token_for_task = t.clone();
                    let email_for_task = email.clone();
                    tokio::spawn(async move {
                        if let Err(e) =
                            send_claim_email_code(&mailer, &email_for_task, &code, &cfg).await
                        {
                            tracing::warn!(
                                error = %format!("{e:#}"),
                                "claim-email: courier dispatch failed; consuming reveal",
                            );
                            let _ = flash::take_secret_reveal(
                                &db,
                                CLAIM_CODE_TTL_SECONDS,
                                &token_for_task,
                            )
                            .await;
                        }
                    });
                    tracing::info!(target_identity = %target.id, "claim-email: minted claim code");
                    t
                }
                Err(e) => {
                    // Storage failed — fall through to a decoy token so the
                    // response shape is preserved. The user will hit the
                    // expired-code path on submit and can retry.
                    tracing::error!(error = ?e, "claim-email: stage reveal failed; serving decoy");
                    decoy_token()
                }
            }
        }
        Some(target) => {
            // Admin-allowlisted email: refuse silently.
            tracing::warn!(
                target_identity = %target.id,
                "claim-email: refused — target email is in admin.allowed_emails",
            );
            decoy_token_with_write(&state).await
        }
        None => {
            tracing::info!("claim-email: no actionable unverified identity; serving decoy");
            decoy_token_with_write(&state).await
        }
    };

    Redirect::to(&format!("/claim-email/confirm?token={}", token)).into_response()
}

/// Random 32-hex-char string that intentionally does not correspond to a
/// stored `secret_reveals` row. The confirm POST treats unknown tokens
/// as expired, so the user-visible UX matches a real-but-stale claim.
fn decoy_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 16] = rand::rng().random();
    hex::encode(bytes)
}

/// Decoy that mirrors the found-unverified branch's synchronous `store_secret_reveal`
/// write so the two paths can't be told apart by response latency (anti-enumeration).
/// The stored row is orphaned — the returned token is unrelated, so confirm sees an
/// unknown token and renders the same expired-claim UX — and is pruned by TTL.
async fn decoy_token_with_write(state: &AppState) -> String {
    let reveal = SecretReveal::ClaimEmailCode {
        code: short_code::generate(),
        identity_id: String::new(),
    };
    let _ = flash::store_secret_reveal(&state.db, state.cfg.flash.reveal_ttl_seconds, reveal).await;
    decoy_token()
}

fn render_claim_error(
    state: &AppState,
    csrf_token: &str,
    locale: crate::locale::LanguageIdentifier,
    msg: &str,
) -> Response {
    render(&ClaimEmailTemplate {
        chrome: PageChrome::from_parts(state, String::new(), None, csrf_token.to_string(), locale),
        error: Some(msg.to_string()),
        info: None,
    })
}

#[derive(Template)]
#[template(path = "identity/claim_email_confirm.html")]
struct ClaimConfirmTemplate {
    chrome: PageChrome,
    token: String,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ConfirmQuery {
    token: Option<String>,
}

async fn confirm_get(
    State(state): State<AppState>,
    Query(q): Query<ConfirmQuery>,
    csrf: Csrf,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    if let Some(closed) = registration_closed(&state) {
        return closed;
    }
    let Some(token) = q.token.filter(|t| !t.is_empty()) else {
        return Redirect::to("/claim-email").into_response();
    };
    render(&ClaimConfirmTemplate {
        chrome: PageChrome::from_parts(&state, String::new(), None, csrf.0, locale),
        token,
        error: None,
    })
}

#[derive(Debug, Deserialize)]
struct ConfirmForm {
    token: String,
    code: String,
}

async fn confirm_post(
    State(state): State<AppState>,
    csrf: Csrf,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
    CsrfForm(form): CsrfForm<ConfirmForm>,
) -> Response {
    if let Some(closed) = registration_closed(&state) {
        return closed;
    }
    let attempt = flash::claim_attempt(
        &state.db,
        CLAIM_CODE_TTL_SECONDS,
        &form.token,
        MAX_CLAIM_CODE_ATTEMPTS,
    )
    .await;
    let (expected_code, target_identity) = match attempt {
        Ok(ClaimAttempt::Payload(SecretReveal::ClaimEmailCode { code, identity_id })) => {
            (code, identity_id)
        }
        Ok(ClaimAttempt::Exhausted) => {
            return render_claim_confirm_error(
                &state,
                &csrf.0,
                locale.clone(),
                &form.token,
                &crate::i18n::lookup(&locale, "claim-error-too-many-attempts"),
            );
        }
        Ok(ClaimAttempt::Payload(_) | ClaimAttempt::Missing) => {
            return render_claim_confirm_error(
                &state,
                &csrf.0,
                locale.clone(),
                &form.token,
                &crate::i18n::lookup(&locale, "claim-error-code-expired"),
            );
        }
        Err(e) => {
            tracing::error!(error = ?e, "claim-email: attempt count failed");
            return render_claim_confirm_error(
                &state,
                &csrf.0,
                locale.clone(),
                &form.token,
                &crate::i18n::lookup(&locale, "claim-error-service-unavailable"),
            );
        }
    };
    if expected_code.is_empty() || target_identity.is_empty() {
        // Fully consume the broken row before bouncing the user.
        let _ = flash::take_secret_reveal(&state.db, CLAIM_CODE_TTL_SECONDS, &form.token).await;
        return render_claim_confirm_error(
            &state,
            &csrf.0,
            locale.clone(),
            &form.token,
            &crate::i18n::lookup(&locale, "claim-error-invalid-token"),
        );
    }
    if !claim_code_matches(&form.code, &expected_code) {
        let msg = crate::i18n::lookup(&locale, "claim-error-code-mismatch");
        return render_claim_confirm_error(&state, &csrf.0, locale.clone(), &form.token, &msg);
    }
    // After the code match (no lookup oracle), before the take (outage keeps the code).
    let lookup = state
        .identity
        .admin_get_identity_optional(&target_identity)
        .await;
    let lookup_error = lookup.as_ref().err().map(|e| format!("{e:#}"));
    let target_email = match claim_gate(lookup, |e| state.cfg.admin.is_admin(e)) {
        ClaimGate::Unavailable => {
            tracing::error!(
                target_identity = %target_identity,
                error = lookup_error.as_deref().unwrap_or_default(),
                "claim-email: identity re-check failed; code left unconsumed",
            );
            return render_claim_confirm_error(
                &state,
                &csrf.0,
                locale.clone(),
                &form.token,
                &crate::i18n::lookup(&locale, "claim-error-service-unavailable"),
            );
        }
        gate @ (ClaimGate::Gone | ClaimGate::Refuse) => {
            let _ = flash::take_secret_reveal(&state.db, CLAIM_CODE_TTL_SECONDS, &form.token).await;
            if matches!(gate, ClaimGate::Refuse) {
                tracing::warn!(
                    target_identity = %target_identity,
                    "claim-email: refused at confirm; identity verified or in admin allowlist",
                );
            }
            return render_claim_confirm_error(
                &state,
                &csrf.0,
                locale.clone(),
                &form.token,
                &crate::i18n::lookup(&locale, "claim-error-no-longer-claimable"),
            );
        }
        ClaimGate::Proceed { email } => {
            if !take_claim(&state.db, &form.token).await {
                return render_claim_confirm_error(
                    &state,
                    &csrf.0,
                    locale.clone(),
                    &form.token,
                    &crate::i18n::lookup(&locale, "claim-error-code-expired"),
                );
            }
            email
        }
    };

    let metadata = audit_metadata!(
        "reclaim_email" => target_email.clone(),
        "deleted_identity_id" => target_identity.clone(),
    );
    let req = DeleteRequest {
        identity_id: target_identity.clone(),
        reason: DeleteReason::Reclaim,
        actor: DeleteActor::User {
            id: target_identity.clone(),
            email: target_email.clone(),
        },
        force: false,
        ctx: None,
        metadata,
    };
    if let Err(e) = delete_identity(&DeleteEnv::from_state(&state), req).await {
        tracing::error!(error = ?e, "claim-email: delete identity failed");
        return render_claim_confirm_error(
            &state,
            &csrf.0,
            locale.clone(),
            &form.token,
            &crate::i18n::lookup(&locale, "claim-error-release-failed"),
        );
    }

    // Land the user on /registration with the just-released email pre-
    // filled. Two channels: a query param (used when the flow id is
    // already in the URL) AND a short-lived cookie (used after Kratos's
    // browser-init round-trip drops the query string). Cookie scope is
    // /registration so it never leaks to other surfaces.
    use axum_extra::extract::cookie::{Cookie, SameSite};
    let secure = state.cfg.self_.is_https();
    // No Max-Age — session cookie, consumed and cleared by the
    // registration handler on next render.
    let cookie = Cookie::build(("forseti_prefill_email", target_email.clone()))
        .path("/registration")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .build();
    let redirect_url = format!(
        "/registration?prefill_email={}",
        crate::web::urlencode(target_email)
    );
    let mut resp = Redirect::to(&redirect_url).into_response();
    if let Ok(v) = axum::http::HeaderValue::from_str(&cookie.to_string()) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
    }
    resp
}

/// Consumes the claim; only the caller that removed the row may delete the identity.
async fn take_claim(db: &DbPool, token: &str) -> bool {
    flash::take_secret_reveal(db, CLAIM_CODE_TTL_SECONDS, token)
        .await
        .is_some()
}

/// Outcome of the Kratos re-check between a matched code and its consumption.
#[derive(Debug, PartialEq, Eq)]
enum ClaimGate {
    /// Still unverified and not an admin address; `email` is the trait email.
    Proceed {
        email: String,
    },
    /// An address got verified since the mint, or the email is an admin's.
    Refuse,
    Gone,
    /// Kratos could not answer; the code stays usable.
    Unavailable,
}

fn claim_gate(
    lookup: anyhow::Result<Option<Identity>>,
    is_admin: impl Fn(&str) -> bool,
) -> ClaimGate {
    let identity = match lookup {
        Ok(Some(identity)) => identity,
        Ok(None) => return ClaimGate::Gone,
        Err(_) => return ClaimGate::Unavailable,
    };
    let email = identity
        .traits
        .as_ref()
        .and_then(|t| t.get("email").and_then(|v| v.as_str()))
        .unwrap_or_default()
        .to_string();
    let any_verified = identity
        .verifiable_addresses
        .iter()
        .flatten()
        .any(|a| a.verified);
    if any_verified || is_admin(&email) {
        ClaimGate::Refuse
    } else {
        ClaimGate::Proceed { email }
    }
}

fn render_claim_confirm_error(
    state: &AppState,
    csrf_token: &str,
    locale: crate::locale::LanguageIdentifier,
    token: &str,
    msg: &str,
) -> Response {
    render(&ClaimConfirmTemplate {
        chrome: PageChrome::from_parts(state, String::new(), None, csrf_token.to_string(), locale),
        token: token.to_string(),
        error: Some(msg.to_string()),
    })
}

fn claim_code_matches(presented: &str, expected: &str) -> bool {
    // Hash both sides before ct_eq, mirroring the webhook bearer path:
    // subtle's slice impl short-circuits on unequal lengths, which would
    // leak a length oracle. Fixed-length digests dodge that.
    use sha2::Digest;
    let presented_hash = sha2::Sha256::digest(short_code::normalise(presented).as_bytes());
    let expected_hash = sha2::Sha256::digest(short_code::normalise(expected).as_bytes());
    bool::from(subtle::ConstantTimeEq::ct_eq(
        presented_hash.as_slice(),
        expected_hash.as_slice(),
    ))
}

/// Send the email-claim verification code via polymail. Mirrors the org
/// invite mailer — bypasses Kratos's courier because the admin API
/// doesn't expose a one-off send endpoint.
pub async fn send_claim_email_code(
    mailer: &crate::mailer::Transport,
    recipient: &str,
    code: &str,
    cfg: &crate::config::AppConfig,
) -> anyhow::Result<()> {
    let brand_name = &cfg.brand.name;
    let subject = format!("Confirm your email for {brand_name}");
    let body = format!(
        "Hello,\n\nSomeone is trying to register an account on {brand_name} using this email address. The existing account that owns this address hasn't completed verification yet.\n\nIf this was you, enter the following code to claim the email:\n\n  {code}\n\nThe code expires in 15 minutes. If you didn't request this, ignore this email — the existing unverified account will remain in place.\n",
    );
    mailer.send_text(recipient, &subject, &body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::identity::VerifiableAddress;

    fn identity(email: &str, verified: bool) -> Identity {
        Identity {
            id: "id".to_string(),
            schema_id: "default".to_string(),
            traits: Some(serde_json::json!({ "email": email })),
            verifiable_addresses: Some(vec![VerifiableAddress {
                status: "completed".to_string(),
                value: email.to_string(),
                verified,
                via: "email".to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        }
    }

    fn admin(e: &str) -> bool {
        e == "admin@example.com"
    }

    #[tokio::test]
    async fn only_the_first_take_proceeds() {
        let db = crate::db::test_pool().await;
        let reveal = SecretReveal::ClaimEmailCode {
            code: "123456".to_string(),
            identity_id: "id".to_string(),
        };
        let token = flash::store_secret_reveal(&db, 60, reveal).await.unwrap();
        let (a, b) = tokio::join!(take_claim(&db, &token), take_claim(&db, &token));
        assert!(a ^ b);
        assert!(!take_claim(&db, &token).await);
    }

    #[test]
    fn confirm_accepts_a_lowercase_hyphenated_code() {
        assert!(claim_code_matches(" 7k3m-9qxa ", "7K3M9QXA"));
        assert!(claim_code_matches("1oo1 abcd", "1001-ABCD"));
        assert!(claim_code_matches("012345", "012345"));
        assert!(!claim_code_matches("7K3M9QXB", "7K3M9QXA"));
        assert!(!claim_code_matches("", "7K3M9QXA"));
    }

    #[test]
    fn lookup_error_is_unavailable() {
        assert_eq!(
            claim_gate(Err(anyhow::anyhow!("kratos down")), admin),
            ClaimGate::Unavailable
        );
    }

    #[test]
    fn missing_identity_is_gone() {
        assert_eq!(claim_gate(Ok(None), admin), ClaimGate::Gone);
    }

    #[test]
    fn verified_address_is_refused() {
        assert_eq!(
            claim_gate(Ok(Some(identity("user@example.com", true))), admin),
            ClaimGate::Refuse
        );
    }

    #[test]
    fn admin_email_is_refused() {
        assert_eq!(
            claim_gate(Ok(Some(identity("admin@example.com", false))), admin),
            ClaimGate::Refuse
        );
    }

    #[test]
    fn unverified_non_admin_proceeds_with_trait_email() {
        assert_eq!(
            claim_gate(Ok(Some(identity("user@example.com", false))), admin),
            ClaimGate::Proceed {
                email: "user@example.com".to_string()
            }
        );
    }
}

#[cfg(all(test, feature = "identity-native"))]
mod registration_closed_tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use tower::ServiceExt as _;

    use crate::config::AppConfig;
    use crate::state::AppState;

    async fn app(registration_enabled: bool) -> axum::Router {
        app_on(crate::db::test_pool().await, registration_enabled)
    }

    fn app_on(db: crate::db::DbPool, registration_enabled: bool) -> axum::Router {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.registration_enabled = registration_enabled;
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&[7; 32]));
        let router = super::router(&cfg.proxy, &cfg.claim_email);
        router.with_state(AppState::for_test(cfg, db, identity, &[7; 32]))
    }

    async fn send(
        app: &axum::Router,
        req: axum::http::request::Builder,
        body: &str,
    ) -> (StatusCode, Option<String>) {
        let addr: std::net::SocketAddr = "192.0.2.9:443".parse().unwrap();
        let mut req = req
            .header(header::COOKIE, "forseti_csrf=tok")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(addr));
        let resp = app.clone().oneshot(req).await.unwrap();
        let location = resp
            .headers()
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_string());
        (resp.status(), location)
    }

    async fn answers(app: &axum::Router) -> Vec<(StatusCode, Option<String>)> {
        vec![
            send(app, Request::get("/claim-email"), "").await,
            send(
                app,
                Request::post("/claim-email"),
                "_csrf=tok&email=old%40x.test",
            )
            .await,
            send(app, Request::get("/claim-email/confirm?token=abc"), "").await,
            send(
                app,
                Request::post("/claim-email/confirm"),
                "_csrf=tok&token=abc&code=ABCD-EFGH",
            )
            .await,
        ]
    }

    #[tokio::test]
    async fn every_claim_handler_sends_to_login_while_registration_is_closed() {
        let app = app(false).await;
        for answer in answers(&app).await {
            assert_eq!(answer, (StatusCode::SEE_OTHER, Some("/login".to_string())));
        }
    }

    // On the Ory OAuth build the delete asks Hydra first.
    #[cfg(feature = "oauth-native")]
    #[tokio::test]
    async fn a_mailed_code_releases_the_address_after_five_minutes() {
        use crate::backend::IdentityBackend as _;
        use crate::flash::{SecretReveal, store_secret_reveal, tests as reveals};
        use crate::schema::identities;
        use diesel::prelude::*;

        let db = crate::db::test_pool().await;
        let identity = crate::backend::IdentityImpl::for_test(&db)
            .admin_create_identity_verified("default", "old@x.test", "A", "B")
            .await
            .unwrap()
            .expect("the address is free");
        let unverify = async {
            Ok::<_, anyhow::Error>(crate::db_interact!(db, |c| {
                diesel::update(identities::table)
                    .set(identities::email_verified_at.eq(None::<String>))
                    .execute(c)
            })?)
        };
        assert_eq!(unverify.await.unwrap(), 1);
        let reveal = SecretReveal::ClaimEmailCode {
            code: "ABCDEFGH".into(),
            identity_id: identity.id,
        };
        let token = store_secret_reveal(&db, 60, reveal).await.unwrap();
        reveals::age(&db, &token, 5 * 60).await;

        let answer = send(
            &app_on(db, true),
            Request::post("/claim-email/confirm"),
            &format!("_csrf=tok&token={token}&code=ABCD-EFGH"),
        )
        .await;
        let released = "/registration?prefill_email=old%40x.test";
        assert_eq!(answer, (StatusCode::SEE_OTHER, Some(released.to_string())));
    }

    #[tokio::test]
    async fn claim_handlers_serve_while_registration_is_open() {
        let app = app(true).await;
        let answers = answers(&app).await;
        assert_eq!(answers[0], (StatusCode::OK, None));
        assert_eq!(answers[1].0, StatusCode::SEE_OTHER);
        assert!(
            answers[1]
                .1
                .as_deref()
                .is_some_and(|l| l.starts_with("/claim-email/confirm?token=")),
            "{:?}",
            answers[1]
        );
        assert_eq!(answers[2], (StatusCode::OK, None));
        assert_eq!(answers[3], (StatusCode::OK, None));
    }
}
