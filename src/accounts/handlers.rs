//! Account switch and forget handlers.

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::post;
use serde::Deserialize;

use crate::audit::{self, AuditCtx, AuditEvent, action, target_kind};
use crate::backend::IdentityBackend;
use crate::backend::identity::WhoamiOutcome;
use crate::cookies;
use crate::csrf::CsrfForm;
use crate::orgs;
use crate::state::AppState;
use crate::web::append_set_cookie;

#[derive(Debug, Deserialize)]
pub(crate) struct SwitchForm {
    /// Kratos identity UUID to prefill on the login page after teardown.
    identity_id: String,
    #[serde(default)]
    return_to: Option<String>,
}

/// Tear down the current session, confirm it is gone, and redirect to a fresh login.
pub(crate) async fn switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    actx: AuditCtx,
    CsrfForm(form): CsrfForm<SwitchForm>,
) -> Response {
    let cookie = cookies::cookie_header(&headers);
    let secure = state.cfg.self_.is_https();
    let identity_id = uuid::Uuid::parse_str(&form.identity_id)
        .map(|id| id.to_string())
        .unwrap_or_default();

    // Capture the actor's identity before teardown so the audit row records who
    // initiated the switch even after the session is gone.
    let (actor_id, kratos_session_id) = match state.identity.whoami(Some(&cookie)).await {
        Ok(WhoamiOutcome::Ok(session)) => (
            session
                .identity
                .as_ref()
                .map(|i| i.id.clone())
                .unwrap_or_default(),
            session.id.clone(),
        ),
        _ => (String::new(), String::new()),
    };

    state.identity.tear_down_session(&cookie).await;

    // Security gate: re-check whoami after teardown. If the session is still
    // live, something is wrong on the Kratos side; do NOT redirect to login
    // (that would re-grant the old account). Abort to /error instead.
    match state.identity.whoami(Some(&cookie)).await {
        Ok(WhoamiOutcome::None) | Ok(WhoamiOutcome::InsufficientAal) => {}
        Ok(WhoamiOutcome::Ok(_)) => {
            tracing::error!(
                actor_id = %actor_id,
                "account switch: session still live after teardown; aborting"
            );
            return Redirect::to("/error").into_response();
        }
        Err(e) => {
            tracing::error!(error = ?e, "account switch: post-teardown whoami check failed");
            return Redirect::to("/error").into_response();
        }
    }

    if !actor_id.is_empty() {
        crate::oauth::op_sessions::end_op_sessions_for_browser(
            &state.db,
            &state.oauth,
            &actor_id,
            &kratos_session_id,
            crate::oauth::op_sessions::GrantRevocation::Keep,
        )
        .await;
    }

    // Session is confirmed gone; clear the active-org pin on the success path only.
    let clear_org = orgs::cookie::clear_active_org_cookie(secure);

    let mut resp = build_login_redirect(&state, &identity_id, form.return_to.as_deref());
    append_set_cookie(&mut resp, Some(clear_org));

    // Without a session there is nothing to attribute, and anonymous loops can't flood the log.
    if !actor_id.is_empty() {
        let mut ev = AuditEvent::new(action::ACCOUNT_SWITCHED)
            .actor_user(&actor_id, "")
            .with_ctx(&actx);
        if !identity_id.is_empty() {
            ev = ev.target(target_kind::IDENTITY, &identity_id);
        }
        let _ = audit::log(&state.db, ev).await;
    }

    resp
}

fn build_login_redirect(state: &AppState, identity_id: &str, return_to: Option<&str>) -> Response {
    let mut qs = String::new();

    let rt = return_to
        .filter(|r| !r.is_empty())
        .map(|r| crate::safe_return_to(&state.cfg, r));
    if let Some(rt) = rt {
        qs.push_str("?return_to=");
        qs.push_str(&crate::web::urlencode(rt));
    }

    if !identity_id.is_empty() {
        if qs.is_empty() {
            qs.push('?');
        } else {
            qs.push('&');
        }
        qs.push_str("login_hint=");
        qs.push_str(&crate::web::urlencode(identity_id));
    }

    Redirect::to(&format!("/login{qs}")).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct ForgetForm {
    identity_id: String,
    return_to: Option<String>,
}

/// Remove one or all remembered accounts from the device chooser cookie.
pub(crate) async fn forget(
    State(state): State<AppState>,
    headers: HeaderMap,
    CsrfForm(form): CsrfForm<ForgetForm>,
) -> Response {
    let secure = state.cfg.self_.is_https();
    let ttl = state.cfg.accounts.known_accounts_cookie_ttl_seconds;
    let dest =
        crate::safe_return_to(&state.cfg, form.return_to.as_deref().unwrap_or("/")).to_string();

    let set_cookie = if form.identity_id == "*" {
        crate::accounts::cookie::clear_known_accounts_cookie(secure)
    } else {
        let ids =
            crate::accounts::cookie::read_known_account_ids(&headers, &state.cookie_secret, ttl);
        let next = crate::accounts::cookie::remove(ids, &form.identity_id);
        crate::accounts::cookie::set_known_accounts_cookie(&state.cookie_secret, ttl, &next, secure)
    };

    let mut resp = Redirect::to(&dest).into_response();
    crate::web::append_set_cookie(&mut resp, Some(set_cookie));
    resp
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/accounts/switch", post(switch))
        .route("/accounts/forget", post(forget))
}

#[cfg(all(test, feature = "identity-native"))]
mod tests {
    use axum::http::header;

    use super::*;
    use crate::audit::{AuditFilter, AuditRow};
    use crate::config::AppConfig;
    use crate::identity_native::NativeBackend;

    const SECRET: &[u8] = &[0x42; 32];
    const TARGET: &str = "7f3a1c9e-1f0b-4c55-9a53-0d6f2a3b4c5d";

    async fn app() -> AppState {
        let cfg = AppConfig::test_fixture();
        let db = crate::db::test_pool().await;
        let secrets = crate::secrets::Secrets::single(SECRET);
        let identity = NativeBackend::new(&cfg, &db, &secrets);
        AppState::for_test(cfg, db, identity, SECRET)
    }

    /// The identity's id and the session cookie of a new sign-in.
    async fn signed_in(state: &AppState) -> (String, String) {
        let email = format!("{}@switch.test", uuid::Uuid::new_v4());
        let identity = state
            .identity
            .admin_create_identity_verified("default", &email, "A", "B")
            .await
            .unwrap()
            .unwrap();
        let origin = crate::backend::identity::SessionOrigin {
            method: "saml",
            ip: None,
            user_agent: None,
        };
        let session = state
            .identity
            .establish_browser_session(&identity.id, "/", origin)
            .await
            .unwrap();
        let cookie = session.set_cookies[0]
            .split(';')
            .next()
            .unwrap()
            .to_string();
        (identity.id, cookie)
    }

    /// Posts a switch to `identity_id`: the redirect target and the audit rows so far.
    async fn switch_to(
        state: &AppState,
        cookie: &str,
        identity_id: &str,
    ) -> (String, Vec<AuditRow>) {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, cookie.parse().unwrap());
        let form = SwitchForm {
            identity_id: identity_id.to_string(),
            return_to: None,
        };
        let resp = switch(
            State(state.clone()),
            headers,
            AuditCtx::default(),
            CsrfForm(form),
        )
        .await;
        let location = resp.headers()[header::LOCATION].to_str().unwrap();
        let filter = AuditFilter {
            action_exact: Some(action::ACCOUNT_SWITCHED.to_string()),
            limit: 200,
            ..Default::default()
        };
        let (rows, _) = audit::query(&state.db, filter).await.unwrap();
        (location.to_string(), rows)
    }

    #[tokio::test]
    async fn an_anonymous_switch_writes_no_audit_row() {
        let state = app().await;
        let (location, rows) = switch_to(&state, "a=1", TARGET).await;
        assert_eq!(location, format!("/login?login_hint={TARGET}"));
        assert!(rows.is_empty(), "{rows:?}");
    }

    #[tokio::test]
    async fn a_signed_in_switch_is_audited_with_a_uuid_target_only() {
        let state = app().await;
        let (actor, cookie) = signed_in(&state).await;
        let (location, rows) = switch_to(&state, &cookie, TARGET).await;
        assert_eq!(location, format!("/login?login_hint={TARGET}"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].actor_id.as_deref(), Some(actor.as_str()));
        assert_eq!(rows[0].target_id.as_deref(), Some(TARGET));

        let state = app().await;
        let (_, cookie) = signed_in(&state).await;
        let (location, rows) = switch_to(&state, &cookie, &"x".repeat(5000)).await;
        assert_eq!(location, "/login");
        assert_eq!(rows.len(), 1);
        assert_eq!((&rows[0].target_kind, &rows[0].target_id), (&None, &None));
    }
}
