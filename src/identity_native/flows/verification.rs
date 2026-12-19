//! Verification submits: an address asks for a code, a code verifies the address.

use anyhow::{Result, anyhow};
use serde_json::json;

use super::completion::{self, Blocking, Gate};
use super::recovery;
use super::registration::ACCOUNT_EXISTS;
use super::{AfterEffect, FlowRecord, SAVE_ATTEMPTS, Saved, Submission, SubmitOutcome, Submitted};
use crate::audit::{AuditEvent, action, target_kind};
use crate::backend::identity::FlowKind;
use crate::identity_native::codes::Purpose;
use crate::identity_native::mail::{Notice, mail_locale};
use crate::identity_native::session::SessionRow;
use crate::identity_native::store;
use crate::identity_native::ui::Message;
use crate::identity_native::{NativeBackend, RequestMeta, hooks};

/// Kratos's message for a wrong, used, expired or exhausted code.
pub(super) const INVALID_CODE: (u64, &str) = (
    4_070_006,
    "The verification code is invalid or has already been used. Please try again.",
);

pub(super) async fn submit(backend: &NativeBackend, mut s: Submission<'_>) -> Result<Submitted> {
    s.flow.clear_messages();
    if s.flow.row.state == "passed_challenge" {
        return page(backend, s.flow).await;
    }
    let code = s.form.get("code").map(str::trim).unwrap_or_default();
    if s.flow.ctx.upstream.is_some() {
        return super::upstream::signup_code_submit(backend, s.flow, code, s.device, s.req).await;
    }
    if s.flow.ctx.address_change {
        return address_change_submit(backend, s, code).await;
    }
    let email = s.form.get("email").map(str::trim).unwrap_or_default();
    if !code.is_empty() {
        return check_code(backend, s.flow, code, s.session.as_ref(), s.req).await;
    }
    if let Some(problem) = address_problem(email) {
        s.flow.add_node_message("email", problem);
        return page(backend, s.flow).await;
    }
    request_code(
        backend,
        &mut s.flow,
        email,
        Purpose::Verification,
        Some(s.req),
    )
    .await?;
    page(backend, s.flow).await
}

/// Kratos's "Property {property} is missing." under the input.
pub(super) fn missing(property: &str) -> Message {
    Message::error(4_000_002, format!("Property {property} is missing."))
        .with_context(json!({ "property": property }))
}

/// Kratos's schema message for a missing, over-long or malformed address. Characters that let a
/// mail provider read the address as something else are refused here too.
pub(super) fn address_problem(email: &str) -> Option<Message> {
    let len = email.chars().count();
    if email.is_empty() {
        Some(missing("email"))
    } else if len > store::EMAIL_MAX_CHARS {
        Some(too_long(store::EMAIL_MAX_CHARS, len))
    } else if !store::is_mailable(email) {
        Some(Message::error(
            4_000_001,
            format!("{email:?} is not valid \"email\""),
        ))
    } else {
        None
    }
}

/// Kratos's pass-through validation message for an over-long value.
pub(super) fn too_long(max: usize, actual: usize) -> Message {
    Message::error(
        4_000_001,
        format!("length must be <= {max}, but got {actual}"),
    )
}

/// Save and show the flow; a concurrent change shows that change instead.
pub(super) async fn page(backend: &NativeBackend, mut flow: FlowRecord) -> Result<Submitted> {
    let _ = flow.save(&backend.db).await?;
    Ok(SubmitOutcome::Page.into())
}

/// Move the flow to `sent_email` for `email` and mail a code when the address belongs to an
/// active identity that can use it (for verification, one whose address is not verified yet; for
/// sign-in, one whose address is verified) and the address is under its mail quota. Every address
/// gets the same answer. A request that mails nothing retires the flow's earlier code, so a code
/// never outlives the address shown with it.
pub(super) async fn request_code(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    email: &str,
    purpose: Purpose,
    req: Option<&RequestMeta>,
) -> Result<()> {
    flow.ctx.email = Some(email.to_string());
    flow.set_state("sent_email");
    let wanted = |row: &store::IdentityRow| {
        store::is_active(row)
            && match purpose {
                Purpose::Verification => row.email_verified_at.is_none(),
                Purpose::Recovery => true,
                Purpose::Login => row.email_verified_at.is_some(),
            }
    };
    let target = if backend.limiters.recipient.admit(&store::address_key(email)) {
        store::row_by_email(&backend.db, email)
            .await?
            .filter(wanted)
    } else {
        None
    };
    match target {
        Some(row) => {
            let locale = mail_locale(Some(&row), req);
            backend
                .send_code(&flow.row.id, purpose, &row.id, &row.email, &locale)
                .await
        }
        None => backend.retire_code(&flow.row.id, purpose).await,
    }
}

/// A code entered in a browser holding a live session of its identity only verifies the address.
/// Anywhere else it proves the mailbox against whoever registered it: a never-verified identity
/// is reset as a mailed recovery code resets it.
async fn check_code(
    backend: &NativeBackend,
    mut flow: FlowRecord,
    code: &str,
    session: Option<&SessionRow>,
    req: &RequestMeta,
) -> Result<Submitted> {
    let used = backend
        .use_code(&flow.row.id, Purpose::Verification, code)
        .await?;
    // A code without an identity belongs to a provider sign-up and verifies nothing here.
    let Some((used, identity_id)) = used.and_then(|u| {
        let id = u.identity_id.clone()?;
        Some((u, id))
    }) else {
        flow.add_message(Message::error(INVALID_CODE.0, INVALID_CODE.1));
        return page(backend, flow).await;
    };
    let verified = if session.is_some_and(|s| s.identity_id == identity_id) {
        store::mark_verified(&backend.db, &identity_id, &used.address).await?
    } else {
        match recovery::recovered_identity(backend, &flow, &used, false).await? {
            Some((row, Some(reset))) => {
                let done = reset_to_recovery(backend, &mut flow, &row, reset).await;
                return Ok(completed(backend, &mut flow, req, &row, done).await);
            }
            Some((row, None)) => Some(row),
            None => None,
        }
    };
    let Some(row) = verified else {
        flow.add_message(Message::error(INVALID_CODE.0, INVALID_CODE.1));
        return page(backend, flow).await;
    };
    passed(backend, &mut flow).await?;
    let event = AuditEvent::new(action::VERIFICATION_COMPLETED)
        .actor_user(&row.id, &row.email)
        .target(target_kind::IDENTITY, &row.id)
        .metadata(crate::audit_metadata!(
            "source" => "native",
            "flow_id" => flow.row.id,
        ));
    let done = Submitted::new(SubmitOutcome::Page, vec![event]);
    Ok(completed(backend, &mut flow, req, &row, done).await)
}

/// The verification hooks once `row`'s address is verified and `done` would answer. The address
/// stays verified whatever they answer; an interrupt or failure replaces only the answer.
async fn completed(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    req: &RequestMeta,
    row: &store::IdentityRow,
    done: Submitted,
) -> Submitted {
    let ctx = |flow: &_| hooks::ctx::after(flow, req, row, None);
    let gate = completion::blocking(
        backend,
        flow,
        FlowKind::Verification,
        "code",
        Blocking::All,
        ctx,
    );
    let mut stop = match gate.await {
        Ok(Gate::Open | Gate::Passed) => {
            completion::queue(backend, &flow.row, FlowKind::Verification, "code", ctx).await;
            return done;
        }
        Ok(Gate::Stopped(stop)) => stop,
        Err(e) => {
            tracing::error!(error = ?e, flow_id = %flow.row.id, "verification hooks not run");
            completion::failed()
        }
    };
    stop.audit = done.audit;
    stop.after = done.after;
    stop
}

/// Spend the flow of a code whose reset gave the address to `row` and send the browser to
/// recovery, signed in to nothing: any browser may finish this flow, so a session here would sign
/// whoever follows a mailed link in to the account of whoever mailed it. The owner sets a
/// password through a recovery flow bound to their own browser.
async fn reset_to_recovery(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    row: &store::IdentityRow,
    reset: store::Reset,
) -> Submitted {
    // The reset is stored, so its audit row and OAuth after-effect go out whatever happens here.
    match flow.finish_without_return_to(&backend.db).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!(flow_id = %flow.row.id, "verification flow finished elsewhere after a reset");
        }
        Err(e) => {
            tracing::error!(error = ?e, flow_id = %flow.row.id, "verification flow not spent after a reset");
        }
    }
    let event = recovery::recovered_event(
        action::VERIFICATION_COMPLETED,
        row,
        &flow.row.id,
        None,
        Some(&reset),
    );
    Submitted {
        outcome: SubmitOutcome::Redirect {
            location: "/recovery".to_string(),
            set_cookies: Vec::new(),
        },
        audit: vec![event],
        after: Some(AfterEffect::AccountReset {
            previous_id: reset.previous_id,
            identity_id: row.id.clone(),
            email: row.email.clone(),
        }),
    }
}

/// A settings address change's flow, which the dispatcher only lets a live session of its
/// identity submit. A code applies the change; anything else mails a fresh code to the pending
/// address, whatever address the form carries.
async fn address_change_submit(
    backend: &NativeBackend,
    mut s: Submission<'_>,
    code: &str,
) -> Result<Submitted> {
    let session = s.session.take().ok_or_else(|| {
        anyhow!(
            "address change flow {} submitted without a session",
            s.flow.row.id
        )
    })?;
    let req = s.req;
    let mut flow = s.flow;
    let (Some(identity_id), Some(pending)) = (flow.row.identity_id.clone(), flow.ctx.email.clone())
    else {
        return Err(anyhow!(
            "address change flow {} lacks its identity or address",
            flow.row.id
        ));
    };
    if code.is_empty() {
        if backend
            .limiters
            .recipient
            .admit(&store::address_key(&pending))
        {
            let row = store::row_by_id(&backend.db, &identity_id).await?;
            let locale = mail_locale(row.as_ref(), Some(req));
            backend
                .send_code(
                    &flow.row.id,
                    Purpose::Verification,
                    &identity_id,
                    &pending,
                    &locale,
                )
                .await?;
        }
        return page(backend, flow).await;
    }
    let used = backend
        .use_code(&flow.row.id, Purpose::Verification, code)
        .await?;
    // The code row and the flow must agree on the identity and the address being applied.
    let matches = used.is_some_and(|u| {
        u.identity_id.as_deref() == Some(identity_id.as_str())
            && u.address == store::email_norm(&pending)
    });
    if !matches || session.identity_id != identity_id {
        flow.add_message(Message::error(INVALID_CODE.0, INVALID_CODE.1));
        return page(backend, flow).await;
    }
    let writer = store::Writer {
        identity_id: &identity_id,
        session_id: &session.id,
        verified_only: false,
    };
    let row = match store::apply_address_change(&backend.db, writer, &pending).await? {
        store::AddressApplied::Applied { before, after } => {
            backend
                .queue_notice(&before, Notice::AddressChanged, Some(req))
                .await;
            after
        }
        store::AddressApplied::Taken => {
            flow.add_message(Message::error(ACCOUNT_EXISTS.0, ACCOUNT_EXISTS.1));
            return page(backend, flow).await;
        }
        store::AddressApplied::Gone => {
            flow.add_message(Message::error(INVALID_CODE.0, INVALID_CODE.1));
            return page(backend, flow).await;
        }
        store::AddressApplied::SignedOut => {
            return Ok(SubmitOutcome::Redirect {
                location: super::sign_in_for(FlowKind::Verification, &flow.row.id),
                set_cookies: Vec::new(),
            }
            .into());
        }
    };
    if let Err(e) = passed(backend, &mut flow).await {
        // The address is moved, so the browser and the audit row still get it.
        tracing::warn!(error = ?e, flow_id = %flow.row.id, "address change applied; flow state not recorded");
    }
    let event = AuditEvent::new(action::VERIFICATION_COMPLETED)
        .actor_user(&row.id, &row.email)
        .target(target_kind::IDENTITY, &row.id)
        .metadata(crate::audit_metadata!(
            "source" => "native",
            "flow_id" => flow.row.id,
            "kratos_session_id" => session.id,
            "address_change" => "applied",
        ));
    let done = Submitted::new(SubmitOutcome::Page, vec![event]);
    Ok(completed(backend, &mut flow, req, &row, done).await)
}

/// The address is verified whatever else changed on the flow, so the state lands even when the
/// first save lost a race.
async fn passed(backend: &NativeBackend, flow: &mut FlowRecord) -> Result<()> {
    for _ in 0..SAVE_ATTEMPTS {
        flow.clear_messages();
        flow.set_state("passed_challenge");
        if flow.save(&backend.db).await? == Saved::Done {
            return Ok(());
        }
        *flow = backend
            .load_flow(&flow.row.id)
            .await?
            .ok_or_else(|| anyhow!("verification flow {} disappeared", flow.row.id))?;
    }
    Err(anyhow!("verification flow {} kept changing", flow.row.id))
}

/// `verify_known_email`: the signed-in browser's flow at `choose_method` asks for a code for the
/// session's address, as an email submit would.
pub(super) async fn request_for_known(
    backend: &NativeBackend,
    flow_id: &str,
    email: &str,
) -> Result<()> {
    let mut flow = backend
        .load_flow(flow_id)
        .await?
        .ok_or_else(|| anyhow!("verification flow {flow_id} not found"))?;
    if flow.kind() != Some(FlowKind::Verification)
        || flow.is_expired()
        || flow.row.state != "choose_method"
    {
        return Err(anyhow!("flow {flow_id} is not a fresh verification flow"));
    }
    flow.clear_messages();
    request_code(backend, &mut flow, email, Purpose::Verification, None).await?;
    match flow.save(&backend.db).await? {
        Saved::Done => Ok(()),
        Saved::Changed => Err(anyhow!("verification flow {flow_id} changed concurrently")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use diesel::prelude::*;

    use super::super::{AfterEffect, InitParams};
    use super::*;
    use crate::backend::IdentityBackend;
    use crate::backend::identity::{Aal, FlowFetch, WhoamiOutcome};
    use crate::db::DbPool;
    use crate::identity_native::codes::CODE_ATTEMPTS;
    use crate::identity_native::session;
    use crate::identity_native::test_support::{
        Browser, DEVICE, audit_lines, identity_with_password, messages, session_cookie, sql, start,
        submit, wrong_code,
    };
    use crate::schema::{identities, identity_codes};

    async fn setup() -> (DbPool, Arc<NativeBackend>) {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        (db, backend)
    }

    async fn flow(backend: &NativeBackend, browser: &Browser) -> String {
        start(
            backend,
            browser,
            FlowKind::Verification,
            InitParams::default(),
        )
        .await
    }

    async fn ask(backend: &NativeBackend, browser: &Browser, id: &str, email: &str) -> Submitted {
        submit(
            backend,
            browser,
            FlowKind::Verification,
            id,
            &[("method", "code"), ("email", email)],
        )
        .await
    }

    async fn enter(backend: &NativeBackend, browser: &Browser, id: &str, code: &str) -> Submitted {
        submit(
            backend,
            browser,
            FlowKind::Verification,
            id,
            &[("method", "code"), ("code", code)],
        )
        .await
    }

    async fn state(backend: &NativeBackend, id: &str) -> String {
        backend.load_flow(id).await.unwrap().unwrap().row.state
    }

    /// A browser holding a live session of `identity`, as the registering browser does.
    async fn signed_in_as(backend: &NativeBackend, identity: &str) -> (Browser, String) {
        let issued = backend
            .issue_session(identity, "password", None, Aal::Aal1, DEVICE)
            .await
            .unwrap();
        let browser = Browser {
            session: Some(issued.token),
            ..Browser::new()
        };
        (browser, issued.id)
    }

    fn redirect_to(done: &Submitted) -> &str {
        match &done.outcome {
            SubmitOutcome::Redirect { location, .. } => location,
            other => panic!("expected a redirect, got {other:?}"),
        }
    }

    const SQUATTER_RETURN: &str = "/oauth/login?login_challenge=squatter";

    /// A never-verified identity registered by someone signed in as it, with a verification flow
    /// started in that browser carrying its `return_to`, and the code mailed for it.
    async fn squatted(
        backend: &NativeBackend,
        email: &str,
    ) -> (String, Browser, String, String, String) {
        let identity = identity_with_password(&backend.db, email, false).await;
        let (registrant, session_id) = signed_in_as(backend, &identity).await;
        let params = InitParams {
            return_to: Some(SQUATTER_RETURN),
            ..InitParams::default()
        };
        let id = start(backend, &registrant, FlowKind::Verification, params).await;
        ask(backend, &registrant, &id, email).await;
        let code = backend.mailed(email).await.last().unwrap().code.clone();
        (identity, registrant, session_id, id, code)
    }

    /// Live sessions of `identity`.
    async fn live_sessions(db: &DbPool, identity: &str) -> i64 {
        let identity = identity.to_string();
        sql(db, move |c| {
            crate::schema::identity_sessions::table
                .filter(crate::schema::identity_sessions::identity_id.eq(&identity))
                .filter(crate::schema::identity_sessions::revoked_at.is_null())
                .count()
                .get_result(c)
        })
        .await
    }

    /// The answer carries no cookie at all.
    fn sets_no_cookie(done: &Submitted) -> bool {
        match &done.outcome {
            SubmitOutcome::Redirect { set_cookies, .. } => set_cookies.is_empty(),
            SubmitOutcome::Page | SubmitOutcome::Refused(_) => true,
        }
    }

    #[tokio::test]
    async fn a_code_from_a_browser_without_the_registrants_session_resets_and_sends_to_recovery() {
        let (db, backend) = setup().await;
        let (identity, registrant, registrant_session, id, code) =
            squatted(&backend, "owner@x.test").await;
        let done = enter(&backend, &Browser::new(), &id, &code).await;

        assert_eq!(redirect_to(&done), "/recovery");
        assert!(sets_no_cookie(&done) && session_cookie(&done).is_none());
        assert_eq!(live_sessions(&db, &identity).await, 0, "no session at all");
        let row = store::row_by_email(&db, "owner@x.test")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(row.id, identity, "the owner gets a new id");
        assert!(row.email_verified_at.is_some() && row.first_verified_at.is_some());
        assert_eq!(live_sessions(&db, &row.id).await, 0, "no session at all");
        assert_eq!(
            done.after,
            Some(AfterEffect::AccountReset {
                previous_id: identity.clone(),
                identity_id: row.id.clone(),
                email: "owner@x.test".to_string(),
            })
        );
        assert!(
            session::find_live(&db, &registrant_session)
                .await
                .unwrap()
                .is_none(),
            "the registrant's session ended"
        );
        assert!(matches!(
            backend.whoami(Some(&registrant.cookie())).await.unwrap(),
            WhoamiOutcome::None
        ));
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_none(),
            "the registrant's password is gone"
        );
        let old = store::row_by_id(&db, &identity).await.unwrap().unwrap();
        assert_eq!(old.email_norm, format!("reset:{identity}"));
        assert!(!store::is_active(&old));

        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.row.state, "passed_challenge");
        assert_eq!(
            rec.row.return_to, None,
            "the registrant's return_to is dropped"
        );

        let audit = audit_lines(&done);
        assert_eq!(audit.len(), 1);
        for part in [
            "verification.completed",
            "\"unverified_reset\": Bool(true)",
            format!("\"previous_identity_id\": String(\"{identity}\")").as_str(),
            format!("actor_id: Some(\"{}\")", row.id).as_str(),
            format!("target_id: Some(\"{}\")", row.id).as_str(),
            "\"sessions_revoked\": Number(1)",
            "\"methods_removed\": Number(1)",
            id.as_str(),
        ] {
            assert!(audit[0].contains(part), "{part}: {}", audit[0]);
        }
        assert!(!audit[0].contains("kratos_session_id"), "{}", audit[0]);
        assert!(!audit[0].contains(&code));
    }

    #[tokio::test]
    async fn the_registering_browser_keeps_its_session_and_password() {
        let (db, backend) = setup().await;
        let (identity, registrant, registrant_session, id, code) =
            squatted(&backend, "mine@x.test").await;
        let done = enter(&backend, &registrant, &id, &code).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(done.after, None);
        assert_eq!(state(&backend, &id).await, "passed_challenge");
        assert!(verified(&db, "mine@x.test").await);
        assert!(
            session::find_live(&db, &registrant_session)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_some()
        );
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.row.return_to.as_deref(), Some(SQUATTER_RETURN));
        let FlowFetch::Ok(page) = backend
            .get_flow(FlowKind::Verification, &id, &registrant.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        assert!(
            page.form_action.contains("login_challenge=squatter"),
            "the registering browser continues to its return_to: {}",
            page.form_action
        );
        let audit = audit_lines(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("verification.completed"), "{}", audit[0]);
        assert!(!audit[0].contains("unverified_reset"), "{}", audit[0]);
    }

    #[tokio::test]
    async fn a_browser_signed_in_as_another_identity_is_not_the_owner() {
        let (db, backend) = setup().await;
        let (identity, _, registrant_session, id, code) = squatted(&backend, "two@x.test").await;
        let other = identity_with_password(&db, "other@x.test", true).await;
        let (browser, other_session) = signed_in_as(&backend, &other).await;
        let done = enter(&backend, &browser, &id, &code).await;
        assert_eq!(redirect_to(&done), "/recovery");
        assert!(sets_no_cookie(&done));
        let owner = store::row_by_email(&db, "two@x.test")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(owner.id, identity);
        assert_eq!(
            done.after,
            Some(AfterEffect::AccountReset {
                previous_id: identity.clone(),
                identity_id: owner.id.clone(),
                email: "two@x.test".to_string(),
            })
        );
        assert!(
            session::find_live(&db, &registrant_session)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(live_sessions(&db, &identity).await, 0);
        assert_eq!(live_sessions(&db, &owner.id).await, 0);
        assert!(
            session::find_live(&db, &other_session)
                .await
                .unwrap()
                .is_some(),
            "the browser's own session is untouched"
        );
        let WhoamiOutcome::Ok(who) = backend.whoami(Some(&browser.cookie())).await.unwrap() else {
            panic!("still signed in");
        };
        assert_eq!(
            who.identity.unwrap().id,
            other,
            "not signed in as the reset identity"
        );
    }

    #[tokio::test]
    async fn a_previously_verified_identity_gets_no_reset_and_no_session() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "back@x.test", true).await;
        let (holder, holder_session) = signed_in_as(&backend, &identity).await;
        {
            let identity = identity.clone();
            sql(&db, move |c| {
                diesel::update(identities::table.find(&identity))
                    .set(identities::email_verified_at.eq(None::<String>))
                    .execute(c)
            })
            .await;
        }
        let id = flow(&backend, &holder).await;
        ask(&backend, &holder, &id, "back@x.test").await;
        let code = backend.mailed("back@x.test").await[0].code.clone();
        let done = enter(&backend, &Browser::new(), &id, &code).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(&done).is_none());
        assert_eq!(done.after, None);
        assert_eq!(state(&backend, &id).await, "passed_challenge");
        assert!(verified(&db, "back@x.test").await);
        assert!(
            session::find_live(&db, &holder_session)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_some()
        );
        let audit = audit_lines(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("verification.completed"), "{}", audit[0]);
        assert!(!audit[0].contains("unverified_reset"), "{}", audit[0]);
    }

    #[tokio::test]
    async fn a_spent_verification_flow_accepts_no_second_code() {
        let (db, backend) = setup().await;
        let (identity, _, _, id, code) = squatted(&backend, "once@x.test").await;
        let owner = Browser::new();
        let done = enter(&backend, &owner, &id, &code).await;
        assert_eq!(redirect_to(&done), "/recovery");
        let mails = backend.mailed("once@x.test").await.len();

        for browser in [Browser::new(), owner.clone()] {
            let again = enter(&backend, &browser, &id, &code).await;
            assert_eq!(again.outcome, SubmitOutcome::Page);
            assert!(again.audit.is_empty() && again.after.is_none());
            let resend = ask(&backend, &browser, &id, "once@x.test").await;
            assert_eq!(resend.outcome, SubmitOutcome::Page);
            assert!(resend.audit.is_empty());
        }
        assert_eq!(
            backend.mailed("once@x.test").await.len(),
            mails,
            "no resend"
        );
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.row.state, "passed_challenge");
        assert_eq!(
            rec.row.return_to, None,
            "the registrant's return_to is dropped"
        );
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(live_sessions(&db, &identity).await, 0);

        let linked = Browser::new();
        backend
            .prefill_verification_code(&id, &code, &linked.csrf)
            .await
            .unwrap();
        for reader in [Browser::new(), linked] {
            let FlowFetch::Ok(page) = backend
                .get_flow(FlowKind::Verification, &id, &reader.cookie())
                .await
                .unwrap()
            else {
                panic!("readable");
            };
            assert_eq!(page.state, "passed_challenge");
            assert!(
                !page.inputs("code").any(|i| i.name == "email"),
                "no address form"
            );
            assert!(!page.inputs("code").any(|i| i.name == "code"));
            assert_eq!(page.return_to, None);
            assert!(
                page.has_node("code", "continue"),
                "continues to the default target"
            );
            assert!(
                !page.form_action.contains("login_challenge"),
                "{}",
                page.form_action
            );
        }
    }

    #[tokio::test]
    async fn a_wrong_guess_before_the_reset_leaves_no_error_on_the_spent_flow() {
        let (_, backend) = setup().await;
        let (_, _, _, id, code) = squatted(&backend, "typo@x.test").await;
        let owner = Browser::new();
        enter(&backend, &owner, &id, &wrong_code(&code)).await;
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        let done = enter(&backend, &owner, &id, &code).await;
        assert_eq!(redirect_to(&done), "/recovery");
        assert_eq!(messages(&backend, &id).await, (vec![], vec![]));
        let FlowFetch::Ok(page) = backend
            .get_flow(FlowKind::Verification, &id, &owner.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        assert_eq!(
            page.messages.iter().map(|m| m.id).collect::<Vec<_>>(),
            [1_080_002]
        );
    }

    #[tokio::test]
    async fn a_sessionless_code_for_an_address_since_changed_resets_nothing() {
        let (db, backend) = setup().await;
        let (identity, _, registrant_session, id, code) = squatted(&backend, "first@x.test").await;
        readdress(&db, &identity, "second@x.test").await;
        let done = enter(&backend, &Browser::new(), &id, &code).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(&done).is_none() && done.after.is_none());
        assert!(done.audit.is_empty());
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert!(
            session::find_live(&db, &registrant_session)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_some()
        );
        let row = store::row_by_id(&db, &identity).await.unwrap().unwrap();
        assert!(row.email_verified_at.is_none() && row.first_verified_at.is_none());
    }

    #[tokio::test]
    async fn a_sessionless_code_for_a_disabled_identity_resets_nothing() {
        let (db, backend) = setup().await;
        let (identity, _, _, id, code) = squatted(&backend, "off@x.test").await;
        store::set_state(
            &db,
            &identity,
            crate::backend::identity::IdentityState::Inactive,
        )
        .await
        .unwrap();
        let done = enter(&backend, &Browser::new(), &id, &code).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(&done).is_none() && done.after.is_none());
        assert!(done.audit.is_empty());
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert!(
            store::credential(&db, &identity, "password")
                .await
                .unwrap()
                .is_some()
        );
        let row = store::row_by_id(&db, &identity).await.unwrap().unwrap();
        assert!(row.email_verified_at.is_none() && row.first_verified_at.is_none());
    }

    #[tokio::test]
    async fn a_code_from_a_browser_without_a_session_never_signs_it_in() {
        let (db, backend) = setup().await;
        let (squatted_identity, _, _, reset_flow, reset_code) =
            squatted(&backend, "csrf-reset@x.test").await;
        let before = identity_with_password(&db, "csrf-known@x.test", true).await;
        {
            let before = before.clone();
            sql(&db, move |c| {
                diesel::update(identities::table.find(&before))
                    .set(identities::email_verified_at.eq(None::<String>))
                    .execute(c)
            })
            .await;
        }
        let starter = Browser::new();
        let known_flow = flow(&backend, &starter).await;
        ask(&backend, &starter, &known_flow, "csrf-known@x.test").await;
        let known_code = backend.mailed("csrf-known@x.test").await[0].code.clone();
        let (_, _, _, wrong_flow, wrong) = squatted(&backend, "csrf-wrong@x.test").await;

        for (id, code, outcome) in [
            (reset_flow, reset_code, "reset"),
            (known_flow, known_code, "verified before"),
            (wrong_flow, wrong_code(&wrong), "invalid"),
        ] {
            let done = enter(&backend, &Browser::new(), &id, &code).await;
            assert!(sets_no_cookie(&done), "{outcome}: {:?}", done.outcome);
            assert!(session_cookie(&done).is_none(), "{outcome}");
        }
        assert_eq!(live_sessions(&db, &squatted_identity).await, 0);
        assert_eq!(live_sessions(&db, &before).await, 0);
    }

    async fn verified(db: &DbPool, email: &str) -> bool {
        store::row_by_email(db, email)
            .await
            .unwrap()
            .unwrap()
            .email_verified_at
            .is_some()
    }

    async fn attempts(db: &DbPool, flow_id: &str) -> i32 {
        let flow_id = flow_id.to_string();
        let run = async {
            Ok::<i32, anyhow::Error>(crate::db_interact!(db, |c| {
                identity_codes::table
                    .filter(identity_codes::flow_id.eq(&flow_id))
                    .select(identity_codes::attempts)
                    .first(c)
            })?)
        };
        run.await.unwrap()
    }

    #[tokio::test]
    async fn a_mailed_code_verifies_the_address_and_a_wrong_one_counts_an_attempt() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "Ver@X.test", false).await;
        let (browser, _) = signed_in_as(&backend, &identity).await;
        let id = flow(&backend, &browser).await;
        let done = ask(&backend, &browser, &id, " ver@x.TEST ").await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(state(&backend, &id).await, "sent_email");
        let mail = backend.mailed("Ver@X.test").await;
        assert_eq!(mail.len(), 1, "sent to the stored address");
        let code = mail[0].code.clone();
        assert_eq!(code.len(), 8);
        assert_eq!(
            mail[0].subject,
            format!("Use code {code} to verify your account")
        );
        assert!(
            mail[0]
                .body
                .contains(&format!("verification?flow={id}&code={code}"))
        );

        let done = enter(&backend, &browser, &id, &wrong_code(&code)).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(done.audit.is_empty());
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert_eq!(attempts(&db, &id).await, 1);
        assert!(!verified(&db, "ver@x.test").await);

        let done = enter(&backend, &browser, &id, &format!(" {code} ")).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(state(&backend, &id).await, "passed_challenge");
        assert!(messages(&backend, &id).await.0.is_empty());
        assert!(verified(&db, "ver@x.test").await);
        let audit = audit_lines(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("verification.completed"), "{}", audit[0]);
        assert!(!audit[0].contains(&code));

        let FlowFetch::Ok(page) = backend
            .get_flow(FlowKind::Verification, &id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        assert_eq!(page.state, "passed_challenge");
        assert!(page.has_node("code", "continue"));
        assert_eq!(page.messages[0].id, 1_080_002);

        let done = enter(&backend, &browser, &id, &code).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(
            state(&backend, &id).await,
            "passed_challenge",
            "nothing to redo"
        );
    }

    #[tokio::test]
    async fn unknown_verified_and_pending_addresses_get_the_same_answer() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "done@x.test", true).await;
        identity_with_password(&db, "pending@x.test", false).await;
        let mut answers = Vec::new();
        for email in ["nobody@x.test", "done@x.test", "pending@x.test"] {
            let browser = Browser::new();
            let id = flow(&backend, &browser).await;
            let done = ask(&backend, &browser, &id, email).await;
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            answers.push((
                format!("{:?}", done.outcome),
                done.audit.len(),
                rec.row.state,
                rec.ctx.messages,
                rec.ctx.node_messages,
            ));
        }
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
        assert_eq!(answers[0].2, "sent_email");
        assert!(backend.mailed("nobody@x.test").await.is_empty());
        assert!(backend.mailed("done@x.test").await.is_empty());
        assert_eq!(backend.mailed("pending@x.test").await.len(), 1);
        let codes: i64 = {
            let run = async {
                Ok::<i64, anyhow::Error>(crate::db_interact!(db, |c| {
                    identity_codes::table.count().get_result(c)
                })?)
            };
            run.await.unwrap()
        };
        assert_eq!(codes, 1, "only the pending address got a code");
    }

    #[tokio::test]
    async fn after_five_guesses_even_the_right_code_fails() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "guess@x.test", false).await;
        let (browser, _) = signed_in_as(&backend, &identity).await;
        let id = flow(&backend, &browser).await;
        ask(&backend, &browser, &id, "guess@x.test").await;
        let code = backend.mailed("guess@x.test").await[0].code.clone();
        for _ in 0..CODE_ATTEMPTS {
            enter(&backend, &browser, &id, &wrong_code(&code)).await;
        }
        assert_eq!(attempts(&db, &id).await, CODE_ATTEMPTS);
        enter(&backend, &browser, &id, &code).await;
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert_eq!(state(&backend, &id).await, "sent_email");
        assert!(!verified(&db, "guess@x.test").await);
    }

    #[tokio::test]
    async fn an_expired_code_fails() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "late@x.test", false).await;
        let browser = Browser::new();
        let id = flow(&backend, &browser).await;
        ask(&backend, &browser, &id, "late@x.test").await;
        let code = backend.mailed("late@x.test").await[0].code.clone();
        let flow_id = id.clone();
        let run = async {
            Ok::<usize, anyhow::Error>(crate::db_interact!(db, |c| {
                diesel::update(identity_codes::table.filter(identity_codes::flow_id.eq(&flow_id)))
                    .set(identity_codes::expires_at.eq("2020-01-01T00:00:00.000000+00:00"))
                    .execute(c)
            })?)
        };
        assert_eq!(run.await.unwrap(), 1);
        enter(&backend, &browser, &id, &code).await;
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert!(!verified(&db, "late@x.test").await);
    }

    #[tokio::test]
    async fn a_resend_retires_the_earlier_code() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "again@x.test", false).await;
        let (browser, _) = signed_in_as(&backend, &identity).await;
        let id = flow(&backend, &browser).await;
        ask(&backend, &browser, &id, "again@x.test").await;
        // The resend button posts the address it carries next to the hidden method.
        ask(&backend, &browser, &id, "again@x.test").await;
        let mail = backend.mailed("again@x.test").await;
        assert_eq!(mail.len(), 2);
        let (old, new) = (mail[0].code.clone(), mail[1].code.clone());
        if old != new {
            enter(&backend, &browser, &id, &old).await;
            assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
            assert!(!verified(&db, "again@x.test").await);
        }
        enter(&backend, &browser, &id, &new).await;
        assert!(verified(&db, "again@x.test").await);
    }

    #[tokio::test]
    async fn the_recipient_quota_keeps_the_neutral_answer_and_sends_nothing() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "busy@x.test", false).await;
        let browser = Browser::new();
        let id = flow(&backend, &browser).await;
        for _ in 0..crate::identity_native::RECIPIENT_MAILS {
            ask(&backend, &browser, &id, "busy@x.test").await;
        }
        assert_eq!(backend.mailed("busy@x.test").await.len(), 5);
        let other = Browser::new();
        let next = flow(&backend, &other).await;
        let done = ask(&backend, &other, &next, "BUSY@x.test").await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(state(&backend, &next).await, "sent_email");
        assert_eq!(messages(&backend, &next).await, (vec![], vec![]));
        assert_eq!(
            backend.mailed("busy@x.test").await.len(),
            5,
            "no sixth mail"
        );
    }

    #[tokio::test]
    async fn a_submit_without_code_or_address_asks_for_the_address() {
        let (_, backend) = setup().await;
        let browser = Browser::new();
        let id = flow(&backend, &browser).await;
        submit(
            &backend,
            &browser,
            FlowKind::Verification,
            &id,
            &[("method", "code")],
        )
        .await;
        assert_eq!(
            messages(&backend, &id).await.1,
            [("email".to_string(), 4_000_002)]
        );
        assert_eq!(state(&backend, &id).await, "choose_method");
    }

    /// Move the identity to `email` without going through settings, so its codes survive.
    async fn readdress(db: &DbPool, identity: &str, email: &'static str) {
        let identity = identity.to_string();
        let run = async {
            Ok::<usize, anyhow::Error>(crate::db_interact!(db, |c| {
                diesel::update(identities::table.find(&identity))
                    .set((
                        identities::email.eq(email),
                        identities::email_norm.eq(email),
                    ))
                    .execute(c)
            })?)
        };
        run.await.unwrap();
    }

    #[tokio::test]
    async fn a_code_for_an_address_since_changed_verifies_nothing() {
        let (db, backend) = setup().await;
        let attacker = identity_with_password(&db, "mine@x.test", false).await;
        let (browser, _) = signed_in_as(&backend, &attacker).await;
        let id = flow(&backend, &browser).await;
        ask(&backend, &browser, &id, "mine@x.test").await;
        let code = backend.mailed("mine@x.test").await[0].code.clone();

        readdress(&db, &attacker, "victim@x.test").await;
        let mut rec = backend.load_flow(&id).await.unwrap().unwrap();
        rec.ctx.email = Some("victim@x.test".into());
        assert_eq!(rec.save(&db).await.unwrap(), Saved::Done);
        enter(&backend, &browser, &id, &code).await;
        assert_eq!(
            messages(&backend, &id).await.0,
            [4_070_006],
            "the code verifies the address it was mailed to, not the one the flow shows"
        );
        assert!(!verified(&db, "victim@x.test").await);
    }

    #[tokio::test]
    async fn an_address_request_that_mails_nothing_retires_the_flows_code() {
        let (db, backend) = setup().await;
        let attacker = identity_with_password(&db, "mine@x.test", false).await;
        let (browser, _) = signed_in_as(&backend, &attacker).await;
        let id = flow(&backend, &browser).await;
        ask(&backend, &browser, &id, "mine@x.test").await;
        let code = backend.mailed("mine@x.test").await[0].code.clone();

        readdress(&db, &attacker, "victim@x.test").await;
        for _ in 0..crate::identity_native::RECIPIENT_MAILS {
            let other = Browser::new();
            let next = flow(&backend, &other).await;
            ask(&backend, &other, &next, "victim@x.test").await;
        }
        let mailed = backend.mailed("victim@x.test").await.len();
        ask(&backend, &browser, &id, "victim@x.test").await;
        assert_eq!(
            backend.mailed("victim@x.test").await.len(),
            mailed,
            "over the quota"
        );
        assert_eq!(attempts_left(&db, &id).await, None, "the old code is gone");
        enter(&backend, &browser, &id, &code).await;
        assert_eq!(messages(&backend, &id).await.0, [4_070_006]);
        assert!(!verified(&db, "victim@x.test").await);
    }

    async fn attempts_left(db: &DbPool, flow_id: &str) -> Option<i32> {
        let flow_id = flow_id.to_string();
        let run = async {
            Ok::<Option<i32>, anyhow::Error>(crate::db_interact!(db, |c| {
                identity_codes::table
                    .filter(identity_codes::flow_id.eq(&flow_id))
                    .select(identity_codes::attempts)
                    .first(c)
                    .optional()
            })?)
        };
        run.await.unwrap().map(|used| CODE_ATTEMPTS - used)
    }

    #[tokio::test]
    async fn an_over_long_address_is_refused_and_counts_nothing() {
        let (_, backend) = setup().await;
        let browser = Browser::new();
        let id = flow(&backend, &browser).await;
        let long = format!("{}@x.test", "a".repeat(320));
        ask(&backend, &browser, &id, &long).await;
        assert_eq!(
            messages(&backend, &id).await.1,
            [("email".to_string(), 4_000_001)]
        );
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.row.state, "choose_method");
        assert_eq!(rec.ctx.email, None);
    }

    #[tokio::test]
    async fn verify_known_email_moves_a_fresh_flow_to_code_entry() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "known@x.test", false).await;
        let browser = Browser::new();
        let id = flow(&backend, &browser).await;
        let FlowFetch::Ok(page) = backend
            .get_flow(FlowKind::Verification, &id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        backend
            .verify_known_email(&page, "known@x.test", &browser.cookie())
            .await
            .unwrap();
        assert_eq!(state(&backend, &id).await, "sent_email");
        assert_eq!(backend.mailed("known@x.test").await.len(), 1);
        assert!(
            backend
                .verify_known_email(&page, "known@x.test", &browser.cookie())
                .await
                .is_err(),
            "only from choose_method"
        );
        assert_eq!(backend.mailed("known@x.test").await.len(), 1);
    }
}
