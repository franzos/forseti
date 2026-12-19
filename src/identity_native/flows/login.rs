//! Login submits: password, passkey or emailed-code sign-in, refresh of a signed-in session, and
//! the second factor.

use anyhow::{Result, anyhow};
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use webauthn_rs::prelude::AuthenticationResult;

use super::completion::{self, Blocking, Gate};
use super::verification::{address_problem, missing, request_code};
use super::{FINISHED, FlowRecord, Submission, SubmitOutcome, Submitted};
use crate::argon2_pool::HashError;
use crate::audit::{AuditEvent, action, target_kind};
use crate::backend::identity::{Aal, FlowKind};
use crate::identity_native::codes::Purpose;
use crate::identity_native::failures::{self, Charge, Factor};
use crate::identity_native::lookup::{self, LookupConfig};
use crate::identity_native::password::{self, PasswordConfig};
use crate::identity_native::session::{self, Device, Issued, SessionRow, StepUp};
use crate::identity_native::store::keys::{self, Key, KeyKind, KeyUsed};
use crate::identity_native::store::{self, IdentityRow};
use crate::identity_native::totp::{self, TotpConfig};
use crate::identity_native::ui::Message;
use crate::identity_native::webauthn::{self, Refusal, Slot};
use crate::identity_native::{NativeBackend, RequestMeta, errors, hooks};
use crate::schema::{identities, identity_credentials, identity_flows, identity_sessions};
use crate::serialized_txn;

/// Kratos's message ids and English texts for the outcomes below.
pub(super) const INVALID_CREDENTIALS: (u64, &str) = (
    4_000_006,
    "The provided credentials are invalid, check for spelling mistakes in your password or username, email address, or phone number.",
);
pub(super) const NOT_VERIFIED: (u64, &str) = (
    4_000_010,
    "Account not active yet. Did you forget to verify your email address?",
);
const INVALID_TOTP: (u64, &str) = (
    4_000_008,
    "The provided authentication code is invalid, please try again.",
);
const INVALID_LOOKUP: (u64, &str) = (4_000_016, "The backup recovery code is not valid.");
const INVALID_LOGIN_CODE: (u64, &str) = (
    4_010_008,
    "The login code is invalid or has already been used. Please try again.",
);
const NO_STRATEGY: (u64, &str) = (
    4_010_002,
    "Could not find a strategy to log you in with. Did you fill out the form correctly?",
);
const THROTTLED: (u64, &str) = (
    9_000_001,
    "Too many sign-in attempts right now. Please try again in a few minutes.",
);
/// Forseti's own id: Kratos has no permanent lockout.
const DISABLED: (u64, &str) = (
    9_000_003,
    "This sign-in method is disabled after too many failed attempts. Recover your account or ask an administrator to reset your second factor.",
);

/// The answer to a second-factor attempt [`failures::charge_second_factor`] refused with `reason`.
fn refused_factor(reason: &str) -> (u64, &'static str) {
    if reason == "disabled" {
        DISABLED
    } else {
        THROTTLED
    }
}

/// Read-compare-swap rounds before a contended credential update gives up.
const SWAP_ATTEMPTS: usize = 3;

/// A filled `passkey_login` picks the passkey whatever `method` says: the ceremony script submits
/// the form without a button.
pub(super) async fn submit(backend: &NativeBackend, mut s: Submission<'_>) -> Result<Submitted> {
    s.flow.clear_messages();
    let form = s.form;
    let passkey = form.get("passkey_login").filter(|v| !v.is_empty());
    let code = backend.settings.code_passwordless_enabled && form.get("method") == Some("code");
    match (s.session.take(), passkey) {
        (None, Some(response)) => passkey_login(backend, s, response).await,
        (None, None) if code => code_login(backend, s).await,
        (None, None) => password_login(backend, s).await,
        (Some(session), Some(response)) if s.flow.row.refresh != 0 => {
            refresh_passkey(backend, s, session, response).await
        }
        (Some(session), _) if s.flow.row.refresh != 0 => refresh(backend, s, session).await,
        (Some(session), _) => second_factor(backend, s, session).await,
    }
}

fn error((id, text): (u64, &str)) -> Message {
    Message::error(id, text)
}

fn return_to(flow: &FlowRecord) -> String {
    flow.row
        .return_to
        .clone()
        .unwrap_or_else(|| "/".to_string())
}

/// Save the flow with its messages and show it again.
async fn page(
    backend: &NativeBackend,
    mut flow: FlowRecord,
    audit: Vec<AuditEvent>,
) -> Result<Submitted> {
    let _ = flow.save(&backend.db).await?;
    Ok(Submitted::new(SubmitOutcome::Page, audit))
}

async fn reject(
    backend: &NativeBackend,
    mut flow: FlowRecord,
    message: (u64, &str),
    audit: Vec<AuditEvent>,
) -> Result<Submitted> {
    flow.add_message(error(message));
    page(backend, flow, audit).await
}

/// The session behind the flow is gone; the browser starts over.
fn expired() -> Submitted {
    SubmitOutcome::Redirect {
        location: errors::url(errors::FLOW_EXPIRED),
        set_cookies: Vec::new(),
    }
    .into()
}

fn signed_in(location: String, set_cookies: Vec<String>, audit: Vec<AuditEvent>) -> Submitted {
    Submitted::new(
        SubmitOutcome::Redirect {
            location,
            set_cookies,
        },
        audit,
    )
}

/// Record a re-authentication with `method` (through `provider`) on `session` and send the browser
/// to `location` with the session's new token, kept for the session's remaining lifetime.
/// `started` is the instant the attempt began, read before its credential was checked. When a
/// concurrent step-up or re-authentication moved the token first, this one succeeds without a
/// cookie only if that session was authenticated at or after `started`.
pub(super) async fn reauthenticated(
    backend: &NativeBackend,
    session: &SessionRow,
    method: &str,
    provider: Option<&str>,
    started: &str,
    location: String,
    audit: Vec<AuditEvent>,
) -> Result<Submitted> {
    let lifespan = backend.session_lifespan();
    Ok(
        match session::refresh(&backend.db, session, method, provider, lifespan).await? {
            StepUp::Rotated(token, left) => signed_in(
                location,
                vec![session::set_cookie(&token, backend.https, left)],
                audit,
            ),
            StepUp::Superseded => {
                let fresh = session::find_live(&backend.db, &session.id)
                    .await?
                    .is_some_and(|now| now.authenticated_at.as_str() >= started);
                if fresh {
                    signed_in(location, Vec::new(), audit)
                } else {
                    expired()
                }
            }
            StepUp::NotLive => expired(),
        },
    )
}

fn login_event(
    flow: &FlowRecord,
    identity: &IdentityRow,
    session_id: &str,
    method: &str,
) -> AuditEvent {
    AuditEvent::new(action::AUTH_LOGIN)
        .actor_user(&identity.id, &identity.email)
        .target(target_kind::IDENTITY, &identity.id)
        .metadata(crate::audit_metadata!(
            "source" => "native",
            "flow_id" => flow.row.id,
            "kratos_session_id" => session_id,
            "method" => method,
            "refresh" => flow.row.refresh != 0,
        ))
}

/// `identity` is `None` when the identifier names no account.
fn failed_event(
    flow: &FlowRecord,
    identity: Option<&IdentityRow>,
    method: &str,
    reason: &str,
) -> AuditEvent {
    let mut event = AuditEvent::new(action::AUTH_LOGIN_FAILED);
    if let Some(identity) = identity {
        event = event
            .actor_user(&identity.id, &identity.email)
            .target(target_kind::IDENTITY, &identity.id);
    }
    event
        .metadata(crate::audit_metadata!(
            "source" => "native",
            "flow_id" => flow.row.id,
            "method" => method,
        ))
        .failed(reason)
}

fn phc_of(config: Option<&str>) -> Result<Option<String>> {
    config
        .map(|c| {
            serde_json::from_str::<PasswordConfig>(c)
                .map(|p| p.hashed_password)
                .map_err(|e| anyhow!("password credential config is not valid: {e}"))
        })
        .transpose()
}

/// Whether `password` is the identity's; `None` when hashing is at capacity.
async fn password_matches(
    backend: &NativeBackend,
    password: &str,
    phc: Option<String>,
) -> Result<Option<bool>> {
    match password::verify(&backend.hash_permits, password.to_string(), phc).await {
        Ok(ok) => Ok(Some(ok)),
        Err(HashError::Busy) => Ok(None),
        Err(HashError::Failed(e)) => Err(e),
    }
}

/// A password attempt the failure count refuses gets the dummy verify and the wrong-password
/// answer, so the refusal does not show that the account exists.
async fn refuse_password(
    backend: &NativeBackend,
    flow: FlowRecord,
    row: &IdentityRow,
    password: &str,
    reason: &str,
) -> Result<Submitted> {
    if password_matches(backend, password, None).await?.is_none() {
        return reject(backend, flow, THROTTLED, Vec::new()).await;
    }
    let event = failed_event(&flow, Some(row), "password", reason);
    reject(backend, flow, INVALID_CREDENTIALS, vec![event]).await
}

/// Settle `charge` with the outcome of its verification, which `verdict` reads: a match resets
/// the count, a mismatch keeps the charge, and a verification that gave no verdict (hashing at
/// capacity, an error) is refunded.
async fn settle<T>(
    backend: &NativeBackend,
    charge: Option<Charge>,
    outcome: Result<T>,
    verdict: impl FnOnce(&T) -> Option<bool>,
) -> Result<T> {
    let Some(charge) = charge else {
        return outcome;
    };
    let settled = match outcome.as_ref().ok().and_then(verdict) {
        Some(true) => failures::record_success(&backend.db, &charge).await,
        Some(false) => Ok(()),
        None => failures::refund(&backend.db, charge).await,
    };
    let value = outcome?;
    settled?;
    Ok(value)
}

/// `identifier` and `password`. Unknown accounts, wrong passwords, inactive identities and
/// over-long identifiers get the same answer after one Argon2 verify; an unverified address is
/// reported only once the password verified.
async fn password_login(backend: &NativeBackend, mut s: Submission<'_>) -> Result<Submitted> {
    if s.form.get("method") != Some("password") {
        return reject(backend, s.flow, NO_STRATEGY, Vec::new()).await;
    }
    let identifier = s
        .form
        .get("identifier")
        .unwrap_or_default()
        .trim()
        .to_string();
    let password = s.form.get("password").unwrap_or_default();
    if identifier.chars().count() > store::EMAIL_MAX_CHARS {
        s.flow.ctx.identifier = None;
        if password_matches(backend, password, None).await?.is_none() {
            return reject(backend, s.flow, THROTTLED, Vec::new()).await;
        }
        let event = failed_event(&s.flow, None, "password", "invalid_credentials");
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    }
    s.flow.ctx.identifier = Some(identifier.clone());
    if !backend
        .limiters
        .password
        .admit(&store::address_key(&identifier))
    {
        let event = failed_event(&s.flow, None, "password", "throttled");
        return reject(backend, s.flow, THROTTLED, vec![event]).await;
    }
    let target = store::login_target(&backend.db, &identifier).await?;
    let (row, credential) = target.map_or((None, None), |(r, c)| (Some(r), c));
    let (config, version) = credential.map_or((None, None), |(c, v)| (Some(c), Some(v)));
    let phc = phc_of(config.as_deref())?;
    let charge = match row.as_ref().filter(|_| phc.is_some()) {
        Some(known) => match failures::charge(&backend.db, &known.id, Factor::Password).await? {
            Ok(charge) => Some(charge),
            Err(reason) => return refuse_password(backend, s.flow, known, password, reason).await,
        },
        None => None,
    };
    let matched = password_matches(backend, password, phc).await;
    // A match is settled only once the session is issued or refused.
    let (row, version) = match (matched, row, version) {
        (Ok(Some(true)), Some(row), Some(version)) => (row, version),
        (matched, row, _) => {
            if settle(backend, charge, matched, |m| *m).await?.is_none() {
                return reject(backend, s.flow, THROTTLED, Vec::new()).await;
            }
            let event = failed_event(&s.flow, row.as_ref(), "password", "invalid_credentials");
            return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
        }
    };
    let refused = if !store::is_active(&row) {
        Some((INVALID_CREDENTIALS, "invalid_credentials"))
    } else if row.email_verified_at.is_none() {
        Some((NOT_VERIFIED, "address_not_verified"))
    } else {
        None
    };
    if let Some((message, reason)) = refused {
        if let Some(charge) = &charge {
            failures::record_success(&backend.db, charge).await?;
        }
        let event = failed_event(&s.flow, Some(&row), "password", reason);
        return reject(backend, s.flow, message, vec![event]).await;
    }
    let (session, issued) = backend.new_session(&row.id, "password", None, s.device)?;
    let req = s.req;
    let ctx = |flow: &_| hooks::ctx::after(flow, req, &row, Some(&session));
    let gate = completion::blocking(
        backend,
        &mut s.flow,
        FlowKind::Login,
        "password",
        Blocking::All,
        ctx,
    )
    .await;
    // The password was right: a hook's refusal or error is no failed attempt.
    if !matches!(gate, Ok(Gate::Open | Gate::Passed))
        && let Some(charge) = &charge
    {
        failures::record_success(&backend.db, charge).await?;
    }
    if let Gate::Stopped(stop) = gate? {
        return Ok(stop);
    }
    let issued = issue_after_password(backend, &mut s.flow, version, session.clone(), issued).await;
    // A stale read verified the old hash: neither a failure nor a success.
    let issued = settle(backend, charge, issued, |i| {
        (!matches!(i, PasswordSession::Stale)).then_some(true)
    })
    .await?;
    let issued = match issued {
        PasswordSession::Issued(issued) => issued,
        PasswordSession::FlowUsed => return Ok(expired()),
        PasswordSession::Stale => {
            let event = failed_event(&s.flow, Some(&row), "password", "stale");
            return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
        }
    };
    completion::queue(backend, &s.flow.row, FlowKind::Login, "password", ctx).await;
    let event = login_event(&s.flow, &row, &issued.id, "password");
    Ok(signed_in(
        return_to(&s.flow),
        vec![backend.session_set_cookie(&issued.token)],
        vec![event],
    ))
}

/// `method=code`: an `identifier` asks for a sign-in code and is answered the same whatever the
/// address ([`request_code`]); a `code` signs its identity in at AAL1 with method `code`.
async fn code_login(backend: &NativeBackend, mut s: Submission<'_>) -> Result<Submitted> {
    let code = s.form.get("code").map(str::trim).unwrap_or_default();
    if !code.is_empty() && s.form.get("resend").is_none() {
        return check_login_code(backend, s.flow, code, s.device, s.req).await;
    }
    let identifier = s.form.get("identifier").map(str::trim).unwrap_or_default();
    let problem = if identifier.is_empty() {
        Some(missing("identifier"))
    } else {
        address_problem(identifier)
    };
    if let Some(problem) = problem {
        s.flow.set_state("choose_method");
        s.flow.ctx.identifier =
            (identifier.chars().count() <= store::EMAIL_MAX_CHARS).then(|| identifier.to_string());
        s.flow.add_node_message("identifier", problem);
        return page(backend, s.flow, Vec::new()).await;
    }
    request_code(
        backend,
        &mut s.flow,
        identifier,
        Purpose::Login,
        Some(s.req),
    )
    .await?;
    page(backend, s.flow, Vec::new()).await
}

async fn check_login_code(
    backend: &NativeBackend,
    flow: FlowRecord,
    code: &str,
    device: Device<'_>,
    req: &RequestMeta,
) -> Result<Submitted> {
    let Some(row) = use_login_code(backend, &flow.row.id, code).await? else {
        let event = failed_event(&flow, None, "code", "invalid_code");
        return reject(backend, flow, INVALID_LOGIN_CODE, vec![event]).await;
    };
    let used = Used::Address(row.email_norm.clone());
    sign_in(backend, flow, row, "code", used, device, req).await
}

/// The credential a sign-in or step-up just used; after a blocking hook passed it must still be
/// the identity's.
enum Used {
    /// The verified address a code was mailed to, normalised.
    Address(String),
    /// A WebAuthn key row.
    Key(String),
    /// A credential kind: `totp` or `lookup_secret`.
    Credential(&'static str),
}

/// Whether `identity_id` still holds what `used` names.
async fn still_held(backend: &NativeBackend, identity_id: &str, used: &Used) -> Result<bool> {
    Ok(match used {
        Used::Address(address) => store::row_by_id(&backend.db, identity_id)
            .await?
            .is_some_and(|r| r.email_verified_at.is_some() && &r.email_norm == address),
        Used::Key(id) => keys::of_identity(&backend.db, identity_id)
            .await?
            .iter()
            .any(|k| &k.id == id),
        Used::Credential(kind) => store::credential(&backend.db, identity_id, kind)
            .await?
            .is_some(),
    })
}

/// Finish `flow` and sign `row` in at AAL1 with `method`, its credential `used` checked: the login
/// hooks see the session before it is stored. After a hook passed, the identity must still be
/// active with a verified address and hold `used`.
async fn sign_in(
    backend: &NativeBackend,
    mut flow: FlowRecord,
    row: IdentityRow,
    method: &str,
    used: Used,
    device: Device<'_>,
    req: &RequestMeta,
) -> Result<Submitted> {
    let (session, issued) = backend.new_session(&row.id, method, None, device)?;
    let ctx = |flow: &_| hooks::ctx::after(flow, req, &row, Some(&session));
    let gate = completion::blocking(
        backend,
        &mut flow,
        FlowKind::Login,
        method,
        Blocking::All,
        ctx,
    );
    match gate.await? {
        Gate::Stopped(stop) => return Ok(stop),
        Gate::Passed => {
            let now = store::row_by_id(&backend.db, &row.id).await?;
            if !now.is_some_and(|r| store::is_active(&r) && r.email_verified_at.is_some()) {
                let event = failed_event(&flow, Some(&row), method, "invalid_credentials");
                return reject(backend, flow, INVALID_CREDENTIALS, vec![event]).await;
            }
            if !still_held(backend, &row.id, &used).await? {
                return Ok(expired());
            }
        }
        Gate::Open => {}
    }
    if !flow.finish(&backend.db).await? {
        return Ok(expired());
    }
    session::insert(&backend.db, session.clone()).await?;
    completion::queue(backend, &flow.row, FlowKind::Login, method, ctx).await;
    let event = login_event(&flow, &row, &issued.id, method);
    Ok(signed_in(
        return_to(&flow),
        vec![backend.session_set_cookie(&issued.token)],
        vec![event],
    ))
}

/// Spend one guess on the sign-in code of flow `flow_id`; the identity it was mailed to when
/// `code` matches and that identity is still active and holds the address, verified. A wrong code
/// costs only the code's attempts and its address's `code_guesses` budget.
pub(super) async fn use_login_code(
    backend: &NativeBackend,
    flow_id: &str,
    code: &str,
) -> Result<Option<IdentityRow>> {
    let Some(used) = backend.use_code(flow_id, Purpose::Login, code).await? else {
        return Ok(None);
    };
    let Some(identity_id) = used.identity_id else {
        return Ok(None);
    };
    Ok(store::row_by_id(&backend.db, &identity_id)
        .await?
        .filter(|row| {
            store::is_active(row)
                && row.email_verified_at.is_some()
                && row.email_norm == used.address
        }))
}

/// How [`issue_after_password`] ended; nothing is written unless `Issued`.
enum PasswordSession {
    Issued(Issued),
    /// The identity is gone or inactive, or its password credential moved past the version read.
    Stale,
    /// Another request finished the flow first.
    FlowUsed,
}

/// Finish `flow` and store the AAL1 password `session` under the identity row lock, while the
/// identity is active and its password credential is still at `version`, the one verified.
async fn issue_after_password(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    version: i32,
    session: SessionRow,
    issued: Issued,
) -> Result<PasswordSession> {
    let (id, flow_id) = (session.identity_id.clone(), flow.row.id.clone());
    let outcome = serialized_txn!(backend.db, Option<bool>, DieselError, |c| {
        if store::identity_lock(id.clone()).execute(c)? == 0 {
            return Ok(None);
        }
        let row: IdentityRow = identities::table
            .find(&id)
            .select(IdentityRow::as_select())
            .first(c)?;
        let current: Option<i32> = identity_credentials::table
            .filter(identity_credentials::identity_id.eq(&id))
            .filter(identity_credentials::kind.eq("password"))
            .select(identity_credentials::version)
            .first(c)
            .optional()?;
        if !store::is_active(&row) || current != Some(version) {
            return Ok(None);
        }
        let claimed = diesel::update(
            identity_flows::table
                .find(&flow_id)
                .filter(identity_flows::state.ne(FINISHED)),
        )
        .set((
            identity_flows::state.eq(FINISHED),
            identity_flows::version.eq(identity_flows::version + 1),
        ))
        .execute(c)?;
        if claimed == 0 {
            return Ok(Some(false));
        }
        diesel::insert_into(identity_sessions::table)
            .values(&session)
            .execute(c)?;
        Ok(Some(true))
    })?;
    Ok(match outcome {
        None => PasswordSession::Stale,
        Some(false) => PasswordSession::FlowUsed,
        Some(true) => {
            flow.row.state = FINISHED.to_string();
            PasswordSession::Issued(issued)
        }
    })
}

/// Limiter key of an identity's passkey attempts, apart from its second-factor attempts.
fn passkey_budget(identity_id: &str) -> String {
    format!("passkey:{identity_id}")
}

/// A discoverable passkey assertion. Refusals before the signature verifies are anonymous; the
/// account's state is reported only after it.
async fn passkey_login(
    backend: &NativeBackend,
    mut s: Submission<'_>,
    response: &str,
) -> Result<Submitted> {
    let anonymous = |flow: &FlowRecord| failed_event(flow, None, "passkey", "invalid_credentials");
    let Some(rp) = backend.webauthn.as_ref() else {
        let event = anonymous(&s.flow);
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    };
    let Some(ceremony) = backend.take(&mut s.flow, Slot::Passkey).await? else {
        let event = anonymous(&s.flow);
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    };
    let claimed = match webauthn::identify_passkey(rp, response) {
        Ok((assertion, user)) => {
            let credential_id = assertion.get_credential_id().to_vec();
            keys::by_credential_id(&backend.db, &credential_id)
                .await?
                .filter(|r| {
                    r.kind == KeyKind::Passkey.as_str()
                        && uuid::Uuid::parse_str(&r.identity_id).is_ok_and(|id| id == user)
                })
                .map(|row| (assertion, row))
        }
        Err(_) => None,
    };
    let Some((assertion, row)) = claimed else {
        let event = anonymous(&s.flow);
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    };
    let Ok(Key::Passkey(passkey)) = row.key() else {
        // The parse error can quote the credential, so only the row id is logged.
        tracing::warn!(key = %row.id, "webauthn: stored key unreadable");
        let event = anonymous(&s.flow);
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    };
    let verified = webauthn::verify_passkey_login(rp, ceremony, &assertion, &passkey);
    if matches!(verified, Err(Refusal::Invalid)) {
        let event = anonymous(&s.flow);
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    }
    // The signature verified: the row's identity is the sender's.
    let identity = store::row_by_id(&backend.db, &row.identity_id).await?;
    // Charged only now, so assertions that do not verify cannot spend the owner's budget.
    if !backend
        .limiters
        .second_factor
        .admit(&passkey_budget(&row.identity_id))
    {
        let event = failed_event(&s.flow, identity.as_ref(), "passkey", "throttled");
        return reject(backend, s.flow, THROTTLED, vec![event]).await;
    }
    let used = match verified {
        Ok(result) => applied(keys::apply_use(&backend.db, &row, &result).await?),
        Err(refusal) => Err(refusal),
    };
    let identity = match (used, identity) {
        (Ok(()), Some(identity)) if store::is_active(&identity) => identity,
        (used, identity) => {
            let reason = used.err().map_or("invalid_credentials", Refusal::reason);
            let event = failed_event(&s.flow, identity.as_ref(), "passkey", reason);
            return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
        }
    };
    if identity.email_verified_at.is_none() {
        let event = failed_event(&s.flow, Some(&identity), "passkey", "address_not_verified");
        return reject(backend, s.flow, NOT_VERIFIED, vec![event]).await;
    }
    let used = Used::Key(row.id.clone());
    sign_in(backend, s.flow, identity, "passkey", used, s.device, s.req).await
}

/// How [`verify_current_password`] ended.
#[derive(Debug, PartialEq)]
pub(super) enum PasswordCheck {
    Matched,
    /// Wrong, or the identity has no password; the attempt stays counted.
    Mismatch,
    /// The per-address limiter refused the attempt before any verify.
    Limited,
    /// The failure count refused the attempt with this reason, after the dummy verify.
    Refused(&'static str),
    /// Hashing is at capacity; nothing stays counted.
    Busy,
}

/// Check `password` against `row`'s password, charged as a password sign-in: the per-address
/// limiter, the failure count and one Argon2 verify. A match clears the failure count.
pub(super) async fn verify_current_password(
    backend: &NativeBackend,
    row: &IdentityRow,
    password: &str,
) -> Result<PasswordCheck> {
    if !backend
        .limiters
        .password
        .admit(&store::address_key(&row.email))
    {
        return Ok(PasswordCheck::Limited);
    }
    let config = store::credential(&backend.db, &row.id, "password").await?;
    let phc = phc_of(config.as_ref().map(|c| c.config.as_str()))?;
    let charge = if phc.is_some() {
        match failures::charge(&backend.db, &row.id, Factor::Password).await? {
            Ok(charge) => Some(charge),
            Err(reason) => {
                return Ok(match password_matches(backend, password, None).await? {
                    None => PasswordCheck::Busy,
                    Some(_) => PasswordCheck::Refused(reason),
                });
            }
        }
    } else {
        None
    };
    let matched = password_matches(backend, password, phc).await;
    Ok(match settle(backend, charge, matched, |m| *m).await? {
        None => PasswordCheck::Busy,
        Some(true) => PasswordCheck::Matched,
        Some(false) => PasswordCheck::Mismatch,
    })
}

/// The password of the session's identity again. Success advances `authenticated_at`, restarts
/// the lifespan of an AAL1 session and moves the same session to a new token, keeping its AAL; a
/// wrong password changes nothing.
async fn refresh(
    backend: &NativeBackend,
    s: Submission<'_>,
    session: SessionRow,
) -> Result<Submitted> {
    let started = crate::db::now_rfc3339();
    if s.form.get("method") != Some("password") {
        return reject(backend, s.flow, NO_STRATEGY, Vec::new()).await;
    }
    let Some(row) = store::row_by_id(&backend.db, &session.identity_id).await? else {
        return Ok(expired());
    };
    let password = s.form.get("password").unwrap_or_default();
    let matches = match verify_current_password(backend, &row, password).await? {
        PasswordCheck::Matched => true,
        PasswordCheck::Mismatch => false,
        PasswordCheck::Limited => {
            let event = failed_event(&s.flow, Some(&row), "password", "throttled");
            return reject(backend, s.flow, THROTTLED, vec![event]).await;
        }
        PasswordCheck::Refused(reason) => {
            let event = failed_event(&s.flow, Some(&row), "password", reason);
            return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
        }
        PasswordCheck::Busy => return reject(backend, s.flow, THROTTLED, Vec::new()).await,
    };
    if !matches || !store::is_active(&row) {
        let event = failed_event(&s.flow, Some(&row), "password", "invalid_credentials");
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    }
    if row.email_verified_at.is_none() {
        let event = failed_event(&s.flow, Some(&row), "password", "address_not_verified");
        return reject(backend, s.flow, NOT_VERIFIED, vec![event]).await;
    }
    let mut flow = s.flow;
    if !flow.finish(&backend.db).await? {
        return Ok(expired());
    }
    let event = login_event(&flow, &row, &session.id, "password");
    reauthenticated(
        backend,
        &session,
        "password",
        None,
        &started,
        return_to(&flow),
        vec![event],
    )
    .await
}

/// One of the session identity's passkeys, as [`refresh`] takes its password.
async fn refresh_passkey(
    backend: &NativeBackend,
    mut s: Submission<'_>,
    session: SessionRow,
    response: &str,
) -> Result<Submitted> {
    let started = crate::db::now_rfc3339();
    let Some(row) = store::row_by_id(&backend.db, &session.identity_id).await? else {
        return Ok(expired());
    };
    if !backend
        .limiters
        .second_factor
        .admit(&passkey_budget(&row.id))
    {
        let event = failed_event(&s.flow, Some(&row), "passkey", "throttled");
        return reject(backend, s.flow, THROTTLED, vec![event]).await;
    }
    let charge = match failures::charge(&backend.db, &row.id, Factor::Webauthn).await? {
        Ok(charge) => charge,
        Err(reason) => {
            let event = failed_event(&s.flow, Some(&row), "passkey", reason);
            return reject(backend, s.flow, refused_factor(reason), vec![event]).await;
        }
    };
    let used = async {
        let ceremony = backend.take(&mut s.flow, Slot::Passkey).await?;
        Ok::<_, anyhow::Error>(match (backend.webauthn.as_ref(), ceremony) {
            (Some(rp), Some(ceremony)) => {
                match webauthn::verify_passkey_refresh(rp, ceremony, response) {
                    Ok(result) => record_use(backend, &row.id, KeyKind::Passkey, &result).await?,
                    Err(refusal) => Err(refusal),
                }
            }
            _ => Err(Refusal::Invalid),
        })
    }
    .await;
    let used = settle(backend, Some(charge), used, |u| Some(u.is_ok())).await?;
    if let Err(refusal) = used {
        let event = failed_event(&s.flow, Some(&row), "passkey", refusal.reason());
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    }
    if !store::is_active(&row) {
        let event = failed_event(&s.flow, Some(&row), "passkey", "invalid_credentials");
        return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
    }
    if row.email_verified_at.is_none() {
        let event = failed_event(&s.flow, Some(&row), "passkey", "address_not_verified");
        return reject(backend, s.flow, NOT_VERIFIED, vec![event]).await;
    }
    let mut flow = s.flow;
    if !flow.finish(&backend.db).await? {
        return Ok(expired());
    }
    let event = login_event(&flow, &row, &session.id, "passkey");
    reauthenticated(
        backend,
        &session,
        "passkey",
        None,
        &started,
        return_to(&flow),
        vec![event],
    )
    .await
}

/// For an identity with TOTP or a security key, a TOTP code, an unused lookup code or one of its
/// security keys raises the session to AAL2 and moves it to a new token. A filled `webauthn_login`
/// picks the key whatever `method` says: the ceremony script submits the form without a button.
/// With `code_mfa_enabled`, `method=code` or Kratos's bare `address` submit goes to
/// [`code_step_up`]. Like the Ory build, a completed second factor writes no `auth.login` row of
/// its own. A session already at AAL2 has nothing to prove: a code would only advance
/// `authenticated_at`, standing in for the password a re-authentication needs.
async fn second_factor(
    backend: &NativeBackend,
    mut s: Submission<'_>,
    session: SessionRow,
) -> Result<Submitted> {
    if session.aal == Aal::Aal2.as_str() {
        return Ok(expired());
    }
    let key_response = s.form.get("webauthn_login").filter(|v| !v.is_empty());
    let asked = s.form.get("method").unwrap_or_default();
    let code = asked == "code" || (asked.is_empty() && s.form.get("address").is_some());
    if backend.settings.code_mfa_enabled && key_response.is_none() && code {
        return code_step_up(backend, s, session).await;
    }
    let identity_id = session.identity_id.clone();
    if !store::keys::has_credential_second_factor(&backend.db, &identity_id).await? {
        return page(backend, s.flow, Vec::new()).await;
    }
    let method = match (key_response, asked) {
        (Some(_), _) => "webauthn",
        (None, method @ ("totp" | "lookup_secret")) => method,
        _ => return reject(backend, s.flow, NO_STRATEGY, Vec::new()).await,
    };
    let Some(row) = store::row_by_id(&backend.db, &identity_id).await? else {
        return Ok(expired());
    };
    if !backend.limiters.second_factor.admit(&identity_id) {
        let event = failed_event(&s.flow, Some(&row), method, "throttled");
        return reject(backend, s.flow, THROTTLED, vec![event]).await;
    }
    let factor = match method {
        "totp" => Factor::Totp,
        "lookup_secret" => Factor::Lookup,
        _ => Factor::Webauthn,
    };
    let password_first = session::has_method(&session, "password");
    let charged = failures::charge_second_factor(&backend.db, &identity_id, factor, password_first);
    let charge = match charged.await? {
        Ok(charge) => Some(charge),
        Err(reason) => {
            let event = failed_event(&s.flow, Some(&row), method, reason);
            return reject(backend, s.flow, refused_factor(reason), vec![event]).await;
        }
    };
    let used = if let Some(response) = key_response {
        let used = use_key(backend, &mut s.flow, &identity_id, response).await;
        match settle(backend, charge, used, |u| Some(u.is_ok())).await? {
            Ok(key) => Used::Key(key),
            Err(refusal) => {
                let event = failed_event(&s.flow, Some(&row), method, refusal.reason());
                return reject(backend, s.flow, INVALID_CREDENTIALS, vec![event]).await;
            }
        }
    } else {
        let (field, invalid) = match method {
            "totp" => ("totp_code", INVALID_TOTP),
            _ => ("lookup_secret", INVALID_LOOKUP),
        };
        let code = s.form.get(field).unwrap_or_default();
        let accepted = match method {
            "totp" => consume_totp(backend, &identity_id, code).await,
            _ => consume_lookup(backend, &identity_id, code).await,
        };
        let accepted = settle(backend, charge, accepted, |a| Some(*a)).await?;
        if !accepted {
            let event = failed_event(&s.flow, Some(&row), method, "invalid_code");
            s.flow.add_node_message(field, error(invalid));
            return page(backend, s.flow, vec![event]).await;
        }
        Used::Credential(if method == "totp" {
            "totp"
        } else {
            "lookup_secret"
        })
    };
    raise_to_aal2(backend, s.flow, &session, &row, method, used, s.req).await
}

/// `method=code` on a second-factor flow: a request mails a code to the session identity's
/// verified address, never to one from the form; a `code` raises the session to AAL2 with method
/// `code`. Wrong codes cost only the code's attempts and the address's `code_guesses` budget.
async fn code_step_up(
    backend: &NativeBackend,
    mut s: Submission<'_>,
    session: SessionRow,
) -> Result<Submitted> {
    let Some(row) = store::row_by_id(&backend.db, &session.identity_id).await? else {
        return Ok(expired());
    };
    if !store::is_active(&row) || row.email_verified_at.is_none() {
        return reject(backend, s.flow, NO_STRATEGY, Vec::new()).await;
    }
    let code = s.form.get("code").map(str::trim).unwrap_or_default();
    if code.is_empty() || s.form.get("resend").is_some() {
        request_code(
            backend,
            &mut s.flow,
            &row.email,
            Purpose::Login,
            Some(s.req),
        )
        .await?;
        return page(backend, s.flow, Vec::new()).await;
    }
    let mailed_to_this_identity = use_login_code(backend, &s.flow.row.id, code)
        .await?
        .is_some_and(|used| used.id == row.id);
    if !mailed_to_this_identity {
        let event = failed_event(&s.flow, Some(&row), "code", "invalid_code");
        return reject(backend, s.flow, INVALID_LOGIN_CODE, vec![event]).await;
    }
    let used = Used::Address(row.email_norm.clone());
    raise_to_aal2(backend, s.flow, &session, &row, "code", used, s.req).await
}

/// Finish the second-factor `flow` and raise `session` of `row` to AAL2 with `method` on a new
/// token. The login hooks see the raised session before it is stored.
async fn raise_to_aal2(
    backend: &NativeBackend,
    mut flow: FlowRecord,
    session: &SessionRow,
    row: &IdentityRow,
    method: &str,
    used: Used,
    req: &RequestMeta,
) -> Result<Submitted> {
    let raised = session::stepped(session, method, None, Aal::Aal2)?;
    let ctx = |flow: &_| hooks::ctx::after(flow, req, row, Some(&raised));
    let gate = completion::blocking(
        backend,
        &mut flow,
        FlowKind::Login,
        method,
        Blocking::All,
        ctx,
    );
    match gate.await? {
        Gate::Stopped(stop) => return Ok(stop),
        Gate::Passed if !still_held(backend, &row.id, &used).await? => return Ok(expired()),
        Gate::Passed | Gate::Open => {}
    }
    if !flow.finish(&backend.db).await? {
        return Ok(expired());
    }
    let lifespan = backend.session_lifespan();
    match session::step_up(&backend.db, session, method, None, Aal::Aal2, lifespan).await? {
        StepUp::Rotated(token, left) => {
            completion::queue(backend, &flow.row, FlowKind::Login, method, ctx).await;
            Ok(signed_in(
                return_to(&flow),
                vec![session::set_cookie(&token, backend.https, left)],
                Vec::new(),
            ))
        }
        // A concurrent step-up already rotated the token this browser now holds.
        StepUp::Superseded => {
            let raised = session::find_live(&backend.db, &session.id)
                .await?
                .is_some_and(|now| now.aal == Aal::Aal2.as_str());
            Ok(if raised {
                signed_in(return_to(&flow), Vec::new(), Vec::new())
            } else {
                expired()
            })
        }
        StepUp::NotLive => Ok(expired()),
    }
}

/// Accept `code` once: its step must be newer than the last accepted one, and the new step is
/// stored with a compare-and-swap so two requests cannot both use it.
async fn consume_totp(backend: &NativeBackend, identity_id: &str, code: &str) -> Result<bool> {
    for _ in 0..SWAP_ATTEMPTS {
        let Some(cred) = store::credential(&backend.db, identity_id, "totp").await? else {
            return Ok(false);
        };
        let mut config: TotpConfig = serde_json::from_str(&cred.config)
            .map_err(|e| anyhow!("TOTP credential config of {identity_id} is not valid: {e}"))?;
        let secret = config
            .open(&backend.keys.seal, identity_id)
            .ok_or_else(|| anyhow!("TOTP secret of {identity_id} does not open"))?;
        let Some(step) = totp::verify(&secret, code, totp::unix_now()) else {
            return Ok(false);
        };
        if !totp::step_is_fresh(step, config.last_used_step) {
            return Ok(false);
        }
        config.last_used_step = Some(step);
        let next = serde_json::to_string(&config)?;
        if store::swap_credential_config(&backend.db, &cred.id, cred.version, &next).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Mark the unused lookup code `code` matches as used, with a compare-and-swap.
async fn consume_lookup(backend: &NativeBackend, identity_id: &str, code: &str) -> Result<bool> {
    for _ in 0..SWAP_ATTEMPTS {
        let Some(cred) = store::credential(&backend.db, identity_id, "lookup_secret").await? else {
            return Ok(false);
        };
        let mut config: LookupConfig = serde_json::from_str(&cred.config)
            .map_err(|e| anyhow!("lookup credential config of {identity_id} is not valid: {e}"))?;
        let Some(index) =
            lookup::match_unused(&backend.keys.lookup_mac, identity_id, code, &config)
        else {
            return Ok(false);
        };
        config.codes[index].used_at = Some(crate::db::now_rfc3339());
        let next = serde_json::to_string(&config)?;
        if store::swap_credential_config(&backend.db, &cred.id, cred.version, &next).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Verify the security key assertion `response` against the flow's key ceremony, which is spent
/// first, and record the use on the key's current row.
async fn use_key(
    backend: &NativeBackend,
    flow: &mut FlowRecord,
    identity_id: &str,
    response: &str,
) -> Result<Result<String, Refusal>> {
    let Some(rp) = backend.webauthn.as_ref() else {
        return Ok(Err(Refusal::Invalid));
    };
    let Some(ceremony) = backend.take(flow, Slot::Key).await? else {
        return Ok(Err(Refusal::Invalid));
    };
    match webauthn::verify_key_login(rp, ceremony, response) {
        Ok(result) => record_use(backend, identity_id, KeyKind::Webauthn, &result).await,
        Err(refusal) => Ok(Err(refusal)),
    }
}

/// Record the verified use `result` on its key's current row, which must be `identity_id`'s and
/// of `kind`; the row's id.
async fn record_use(
    backend: &NativeBackend,
    identity_id: &str,
    kind: KeyKind,
    result: &AuthenticationResult,
) -> Result<Result<String, Refusal>> {
    // The ceremony holds the keys as they were when the page rendered.
    let row = keys::by_credential_id(&backend.db, result.cred_id().as_slice())
        .await?
        .filter(|r| r.identity_id == identity_id && r.kind == kind.as_str());
    let Some(row) = row else {
        return Ok(Err(Refusal::Invalid));
    };
    Ok(applied(keys::apply_use(&backend.db, &row, result).await?).map(|()| row.id))
}

fn applied(used: KeyUsed) -> Result<(), Refusal> {
    match used {
        KeyUsed::Applied => Ok(()),
        KeyUsed::Replayed => Err(Refusal::Counter),
        KeyUsed::Gone => Err(Refusal::Invalid),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::{Dispatch, Form, InitOutcome, InitParams};
    use super::*;
    use crate::backend::IdentityBackend;
    use crate::backend::identity::{FlowFetch, FlowKind, IdentityState, WhoamiOutcome};
    use crate::config::AppConfig;
    use crate::db::DbPool;
    use crate::identity_native::session::Device;
    use crate::identity_native::test_support::{
        PASSWORD, identity_with_password, plant_lookup_codes, plant_mac_lookup_codes, plant_totp,
        totp_code,
    };

    const DEVICE: Device<'static> = Device {
        ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9))),
        user_agent: Some("Mozilla/5.0 test"),
    };

    async fn setup() -> (DbPool, Arc<NativeBackend>) {
        setup_with(AppConfig::test_fixture()).await
    }

    async fn setup_with(cfg: AppConfig) -> (DbPool, Arc<NativeBackend>) {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
        (db, backend)
    }

    /// A browser: its CSRF token and, once signed in, its session token.
    #[derive(Clone)]
    struct Browser {
        csrf: String,
        session: Option<String>,
    }

    impl Browser {
        fn new() -> Self {
            Self {
                csrf: uuid::Uuid::new_v4().to_string(),
                session: None,
            }
        }

        fn cookie(&self) -> String {
            match &self.session {
                Some(s) => format!("forseti_csrf={}; forseti_session={s}", self.csrf),
                None => format!("forseti_csrf={}", self.csrf),
            }
        }
    }

    async fn start(backend: &NativeBackend, browser: &Browser, params: InitParams<'_>) -> String {
        match backend
            .init_flow(
                FlowKind::Login,
                params,
                &browser.csrf,
                &browser.cookie(),
                &crate::identity_native::RequestMeta::fixture(),
            )
            .await
            .unwrap()
        {
            InitOutcome::Created(id) => id,
            InitOutcome::Redirect(to) => panic!("no flow, redirected to {to}"),
            InitOutcome::Refused(refusal) => panic!("no flow, refused: {refusal:?}"),
        }
    }

    async fn send(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        fields: &[(&str, &str)],
    ) -> Dispatch {
        let form = Form(
            fields
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        );
        backend
            .submit_flow(
                FlowKind::Login,
                id,
                &form,
                &browser.cookie(),
                true,
                DEVICE,
                &crate::identity_native::RequestMeta::fixture(),
            )
            .await
            .unwrap()
    }

    async fn submit(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        fields: &[(&str, &str)],
    ) -> Submitted {
        match send(backend, browser, id, fields).await {
            Dispatch::Done(done) => done,
            other => panic!("submit not handled: {other:?}"),
        }
    }

    async fn password(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        identifier: &str,
        password: &str,
    ) -> Submitted {
        submit(
            backend,
            browser,
            id,
            &[
                ("method", "password"),
                ("identifier", identifier),
                ("password", password),
            ],
        )
        .await
    }

    /// The session token a successful submit sets.
    fn session_cookie(done: &Submitted) -> Option<String> {
        let SubmitOutcome::Redirect { set_cookies, .. } = &done.outcome else {
            return None;
        };
        set_cookies.iter().find_map(|c| {
            c.strip_prefix("forseti_session=")
                .map(|rest| rest.split(';').next().unwrap().to_string())
        })
    }

    /// The `Max-Age` of the session cookie a successful submit sets.
    fn max_age(done: &Submitted) -> i64 {
        let SubmitOutcome::Redirect { set_cookies, .. } = &done.outcome else {
            panic!("expected a redirect");
        };
        let cookie = set_cookies
            .iter()
            .find(|c| c.starts_with("forseti_session="))
            .expect("a session cookie");
        cookie.rsplit("Max-Age=").next().unwrap().parse().unwrap()
    }

    fn location(done: &Submitted) -> &str {
        match &done.outcome {
            SubmitOutcome::Redirect { location, .. } => location,
            other => panic!("expected a redirect, got {other:?}"),
        }
    }

    fn actions(done: &Submitted) -> Vec<String> {
        done.audit.iter().map(|e| format!("{e:?}")).collect()
    }

    /// Flow-level and node message ids saved on the flow.
    async fn messages(backend: &NativeBackend, id: &str) -> (Vec<u64>, Vec<(String, u64)>) {
        let rec = backend.load_flow(id).await.unwrap().unwrap();
        (
            rec.ctx.messages.iter().map(|m| m.id).collect(),
            rec.ctx
                .node_messages
                .iter()
                .map(|n| (n.node.clone(), n.message.id))
                .collect(),
        )
    }

    async fn whoami(backend: &NativeBackend, token: &str) -> WhoamiOutcome {
        backend
            .whoami(Some(&format!("forseti_session={token}")))
            .await
            .unwrap()
    }

    /// A signed-in browser for `email`, through the password form.
    async fn sign_in(backend: &NativeBackend, email: &str) -> Browser {
        let mut browser = Browser::new();
        let id = start(backend, &browser, InitParams::default()).await;
        let done = password(backend, &browser, &id, email, PASSWORD).await;
        browser.session = Some(session_cookie(&done).expect("signed in"));
        browser
    }

    fn aal2() -> InitParams<'static> {
        InitParams {
            return_to: Some("/settings"),
            aal2: true,
            refresh: false,
        }
    }

    #[tokio::test]
    async fn a_password_sign_in_issues_an_aal1_session_and_audits_it() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "Ann@Example.test", true).await;
        let browser = Browser::new();
        let id = start(
            &backend,
            &browser,
            InitParams {
                return_to: Some("/settings/profile"),
                ..InitParams::default()
            },
        )
        .await;
        let done = password(&backend, &browser, &id, " ann@example.TEST ", PASSWORD).await;
        assert_eq!(location(&done), "/settings/profile");
        let token = session_cookie(&done).expect("a session cookie");
        let WhoamiOutcome::Ok(session) = whoami(&backend, &token).await else {
            panic!("the new session is live");
        };
        assert_eq!(session.identity.unwrap().id, identity);
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal1));
        let methods = session.authentication_methods.unwrap();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].method.as_deref(), Some("password"));
        let device = &session.devices.unwrap()[0];
        assert_eq!(device.ip_address.as_deref(), Some("192.0.2.9"));

        let audit = actions(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("action: \"auth.login\""), "{}", audit[0]);
        assert!(audit[0].contains(&session.id));
        assert!(!audit[0].contains(PASSWORD) && !audit[0].contains(&token));

        let other = Browser::new();
        let id = start(&backend, &other, InitParams::default()).await;
        let done = password(&backend, &other, &id, "ann@example.test", PASSWORD).await;
        assert_eq!(location(&done), "/", "no return_to goes home");
    }

    #[tokio::test]
    async fn unknown_accounts_and_wrong_passwords_get_the_same_answer() {
        use crate::argon2_pool::argon2_runs;
        let (db, backend) = setup().await;
        identity_with_password(&db, "known@x.test", true).await;
        identity_with_password(&db, "pending@x.test", false).await;
        let off = identity_with_password(&db, "off@x.test", true).await;
        store::set_state(&db, &off, IdentityState::Inactive)
            .await
            .unwrap();
        let long = format!("{}@x.test", "a".repeat(320));
        let mut seen = Vec::new();
        for (identifier, pw) in [
            ("nobody@x.test", PASSWORD),
            ("known@x.test", "wrong horse battery"),
            ("pending@x.test", "wrong horse battery"),
            ("off@x.test", PASSWORD),
            ("", ""),
            (long.as_str(), PASSWORD),
        ] {
            let browser = Browser::new();
            let id = start(&backend, &browser, InitParams::default()).await;
            let before = argon2_runs::count(&backend.hash_permits);
            let done = password(&backend, &browser, &id, identifier, pw).await;
            assert_eq!(
                argon2_runs::count(&backend.hash_permits) - before,
                1,
                "one Argon2 verify for {identifier:.20}"
            );
            assert_eq!(done.outcome, SubmitOutcome::Page, "{identifier:.20}");
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            let echoed = (identifier.len() <= 320).then_some(identifier);
            assert_eq!(rec.ctx.identifier.as_deref(), echoed);
            let audit = actions(&done);
            assert!(audit[0].contains("auth.login_failed"));
            assert!(audit[0].contains("invalid_credentials"));
            assert!(pw.is_empty() || !audit[0].contains(pw));
            assert!(!audit[0].contains(&long));
            seen.push((rec.row.state, rec.ctx.messages, rec.ctx.node_messages));
        }
        assert_eq!(seen[0].1[0].id, 4_000_006);
        assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
    }

    #[tokio::test]
    async fn an_over_long_identifier_never_reaches_the_attempt_counter() {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.login_identifier_rate_per_15m = 1;
        let (_, backend) = setup_with(cfg).await;
        let long = format!("{}@x.test", "b".repeat(400));
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        for _ in 0..3 {
            password(&backend, &browser, &id, &long, PASSWORD).await;
            assert_eq!(
                messages(&backend, &id).await.0,
                [4_000_006],
                "never 9000001"
            );
        }
    }

    #[tokio::test]
    async fn an_unverified_address_is_reported_only_after_the_password_verified() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "late@x.test", false).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = password(&backend, &browser, &id, "late@x.test", PASSWORD).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(&done).is_none());
        assert_eq!(messages(&backend, &id).await.0, [4_000_010]);
        assert!(actions(&done)[0].contains("address_not_verified"));

        let done = password(&backend, &browser, &id, "late@x.test", "nope nope nope").await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
    }

    #[tokio::test]
    async fn an_inactive_identity_is_a_wrong_password() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "off@x.test", true).await;
        store::set_state(&db, &identity, IdentityState::Inactive)
            .await
            .unwrap();
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = password(&backend, &browser, &id, "off@x.test", PASSWORD).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
    }

    #[tokio::test]
    async fn a_submit_without_the_password_method_is_no_attempt() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "m@x.test", true).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("identifier", "m@x.test"), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [4_010_002]);
    }

    #[tokio::test]
    async fn totp_raises_the_session_to_aal2_and_a_code_works_once() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "t@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let mut browser = sign_in(&backend, "t@x.test").await;
        let aal1 = browser.session.clone().unwrap();
        assert!(matches!(
            whoami(&backend, &aal1).await,
            WhoamiOutcome::InsufficientAal
        ));

        let id = start(&backend, &browser, aal2()).await;
        let code = totp_code(&secret, totp::unix_now());
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(location(&done), "/settings");
        assert!(done.audit.is_empty(), "the step-up writes no login row");
        let rotated = session_cookie(&done).expect("a new cookie");
        assert!(matches!(whoami(&backend, &aal1).await, WhoamiOutcome::None));
        let WhoamiOutcome::Ok(session) = whoami(&backend, &rotated).await else {
            panic!("the rotated token is live");
        };
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal2));
        browser.session = Some(rotated);

        let other = sign_in(&backend, "t@x.test").await;
        let id = start(&backend, &other, aal2()).await;
        let done = submit(
            &backend,
            &other,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page, "a replayed code");
        assert_eq!(
            messages(&backend, &id).await.1,
            [("totp_code".to_string(), 4_000_008)]
        );
        assert!(actions(&done)[0].contains("invalid_code"));
        assert!(!actions(&done)[0].contains(&code));
        let next = totp_code(&secret, totp::unix_now() + totp::STEP_SECS);
        let done = submit(
            &backend,
            &other,
            &id,
            &[("method", "totp"), ("totp_code", &next)],
        )
        .await;
        assert!(session_cookie(&done).is_some(), "a newer step is accepted");
    }

    #[tokio::test]
    async fn a_totp_code_another_request_spent_mid_swap_is_refused_on_retry() {
        use diesel::RunQueryDsl as _;
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "race@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "race@x.test").await;
        let flow = start(&backend, &browser, aal2()).await;
        // A temp trigger plays the concurrent request: when this request swaps from version 0, the
        // same config (the same step spent) lands first and this swap matches no row.
        crate::identity_native::test_support::sql(&db, |c| {
            diesel::sql_query(
                "CREATE TEMP TRIGGER race BEFORE UPDATE OF config ON main.identity_credentials \
                 WHEN OLD.kind = 'totp' AND OLD.version = 0 BEGIN \
                 UPDATE identity_credentials SET config = NEW.config, version = OLD.version + 1 \
                 WHERE id = OLD.id; SELECT RAISE(IGNORE); END",
            )
            .execute(c)
        })
        .await;
        let code = totp_code(&secret, totp::unix_now());
        let done = submit(
            &backend,
            &browser,
            &flow,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(
            done.outcome,
            SubmitOutcome::Page,
            "the retry sees the spent step"
        );
        assert_eq!(
            messages(&backend, &flow).await.1,
            [("totp_code".to_string(), 4_000_008)]
        );
        let cred = store::credential(&db, &identity, "totp")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cred.version, 1, "only the other writer's swap landed");
        assert!(matches!(
            whoami(&backend, browser.session.as_deref().unwrap()).await,
            WhoamiOutcome::InsufficientAal
        ));
    }

    #[tokio::test]
    async fn a_second_factor_on_an_aal2_session_is_refused() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "twice@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let mut browser = sign_in(&backend, "twice@x.test").await;
        let first = start(&backend, &browser, aal2()).await;
        let spare = start(&backend, &browser, aal2()).await;
        let now = totp::unix_now();
        let code = totp_code(&secret, now);
        let done = submit(
            &backend,
            &browser,
            &first,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        browser.session = session_cookie(&done);
        let token = browser.session.clone().unwrap();
        let WhoamiOutcome::Ok(before) = whoami(&backend, &token).await else {
            panic!("live");
        };
        let old = "2026-01-01T00:00:00.000000+00:00";
        backdate(&db, &before.id, old).await.unwrap();

        let next = totp_code(&secret, now + totp::STEP_SECS);
        let done = submit(
            &backend,
            &browser,
            &spare,
            &[("method", "totp"), ("totp_code", &next)],
        )
        .await;
        assert_eq!(location(&done), "/error?id=self_service_flow_expired");
        let WhoamiOutcome::Ok(after) = whoami(&backend, &token).await else {
            panic!("live");
        };
        assert_eq!(
            after.authenticated_at.as_deref(),
            Some(old),
            "a code is no re-authentication"
        );
        let cred = store::credential(&db, &identity, "totp")
            .await
            .unwrap()
            .unwrap();
        let config: TotpConfig = serde_json::from_str(&cred.config).unwrap();
        assert_eq!(
            config.last_used_step,
            Some(totp::step_at(now)),
            "the next code is not spent"
        );
    }

    #[tokio::test]
    async fn a_completed_login_flow_cannot_be_submitted_again() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "once@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = password(&backend, &browser, &id, "once@x.test", PASSWORD).await;
        assert!(session_cookie(&done).is_some());
        let again = send(
            &backend,
            &browser,
            &id,
            &[
                ("method", "password"),
                ("identifier", "once@x.test"),
                ("password", PASSWORD),
            ],
        )
        .await;
        assert!(matches!(again, Dispatch::Expired), "{again:?}");
        assert!(matches!(
            backend
                .get_flow(FlowKind::Login, &id, &browser.cookie())
                .await
                .unwrap(),
            FlowFetch::Gone
        ));

        let mut signed_in = browser.clone();
        signed_in.session = session_cookie(&done);
        let step = start(&backend, &signed_in, aal2()).await;
        let now = totp::unix_now();
        let code = totp_code(&secret, now);
        let done = submit(
            &backend,
            &signed_in,
            &step,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        signed_in.session = session_cookie(&done);
        let next = totp_code(&secret, now + totp::STEP_SECS);
        let again = send(
            &backend,
            &signed_in,
            &step,
            &[("method", "totp"), ("totp_code", &next)],
        )
        .await;
        assert!(matches!(again, Dispatch::Expired), "{again:?}");
    }

    #[tokio::test]
    async fn a_lookup_code_works_once() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "l@x.test", true).await;
        plant_totp(&backend, &identity).await;
        let codes = plant_lookup_codes(&backend, &identity).await;
        let typed = codes[0].to_uppercase().replace('-', " ");

        let browser = sign_in(&backend, "l@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "lookup_secret"), ("lookup_secret", &typed)],
        )
        .await;
        let token = session_cookie(&done).expect("accepted");
        let WhoamiOutcome::Ok(session) = whoami(&backend, &token).await else {
            panic!("live");
        };
        let methods: Vec<_> = session
            .authentication_methods
            .unwrap()
            .into_iter()
            .map(|m| m.method.unwrap())
            .collect();
        assert_eq!(methods, ["password", "lookup_secret"]);

        let other = sign_in(&backend, "l@x.test").await;
        let id = start(&backend, &other, aal2()).await;
        let done = submit(
            &backend,
            &other,
            &id,
            &[("method", "lookup_secret"), ("lookup_secret", &codes[0])],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(
            messages(&backend, &id).await.1,
            [("lookup_secret".to_string(), 4_000_016)]
        );
        let done = submit(
            &backend,
            &other,
            &id,
            &[("method", "lookup_secret"), ("lookup_secret", &codes[1])],
        )
        .await;
        assert!(session_cookie(&done).is_some());
    }

    #[tokio::test]
    async fn a_mac_stored_lookup_code_works_once() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "m@x.test", true).await;
        plant_totp(&backend, &identity).await;
        let codes = plant_mac_lookup_codes(&backend, &identity).await;
        let use_code = |code: &str| {
            let backend = backend.clone();
            let code = code.to_string();
            async move {
                let browser = sign_in(&backend, "m@x.test").await;
                let id = start(&backend, &browser, aal2()).await;
                let done = submit(
                    &backend,
                    &browser,
                    &id,
                    &[("method", "lookup_secret"), ("lookup_secret", &code)],
                )
                .await;
                session_cookie(&done).is_some()
            }
        };
        assert!(use_code(&codes[0].to_uppercase()).await);
        assert!(!use_code(&codes[0]).await, "used up");
        assert!(use_code(&codes[1]).await);
    }

    #[tokio::test]
    async fn a_second_factor_needs_the_session_the_flow_was_made_for() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "own@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        identity_with_password(&db, "else@x.test", true).await;
        let owner = sign_in(&backend, "own@x.test").await;
        let id = start(&backend, &owner, aal2()).await;
        let code = totp_code(&secret, totp::unix_now());
        let fields = [("method", "totp"), ("totp_code", code.as_str())];

        let mut same_identity = owner.clone();
        same_identity.session = sign_in(&backend, "own@x.test").await.session;
        let mut other_identity = owner.clone();
        other_identity.session = sign_in(&backend, "else@x.test").await.session;
        let mut signed_out = owner.clone();
        signed_out.session = None;
        for (browser, want) in [
            (&same_identity, "forged"),
            (&other_identity, "forged"),
            (&signed_out, "expired"),
        ] {
            let got = match send(&backend, browser, &id, &fields).await {
                Dispatch::Forged => "forged",
                Dispatch::Expired => "expired",
                other => panic!("accepted: {other:?}"),
            };
            assert_eq!(got, want);
        }
        let done = submit(&backend, &owner, &id, &fields).await;
        assert!(session_cookie(&done).is_some(), "the code was not spent");
    }

    #[tokio::test]
    async fn a_second_factor_flow_without_totp_fails_cleanly() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "no2fa@x.test", true).await;
        let browser = sign_in(&backend, "no2fa@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", "123456")],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(done.audit.is_empty());
        let WhoamiOutcome::Ok(session) =
            whoami(&backend, browser.session.as_deref().unwrap()).await
        else {
            panic!("the session is untouched");
        };
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal1));
        let FlowFetch::Ok(flow) = backend
            .get_flow(FlowKind::Login, &id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        assert_eq!(
            flow.messages.iter().map(|m| m.id).collect::<Vec<_>>(),
            [1_010_004]
        );
    }

    async fn backdate(db: &DbPool, session_id: &str, at: &str) -> anyhow::Result<()> {
        use crate::schema::identity_sessions;
        use diesel::prelude::*;
        let (id, at) = (session_id.to_string(), at.to_string());
        crate::db_interact!(db, |c| {
            diesel::update(identity_sessions::table.find(&id))
                .set(identity_sessions::authenticated_at.eq(&at))
                .execute(c)
        })?;
        Ok(())
    }

    #[tokio::test]
    async fn refresh_advances_authenticated_at_and_keeps_aal2() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "re@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let mut browser = sign_in(&backend, "re@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        let code = totp_code(&secret, totp::unix_now());
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        browser.session = session_cookie(&done);
        let token = browser.session.clone().unwrap();
        let WhoamiOutcome::Ok(before) = whoami(&backend, &token).await else {
            panic!("live");
        };
        let old = "2026-01-01T00:00:00.000000+00:00";
        backdate(&db, &before.id, old).await.unwrap();

        let refresh = InitParams {
            return_to: Some("http://localhost:3000/oauth/login?login_challenge=c"),
            aal2: false,
            refresh: true,
        };
        let id = start(&backend, &browser, refresh).await;
        let done = submit(
            &backend,
            &browser,
            &id,
            &[
                ("method", "password"),
                ("identifier", "re@x.test"),
                ("password", "wrong horse battery"),
            ],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
        let WhoamiOutcome::Ok(untouched) = whoami(&backend, &token).await else {
            panic!("live");
        };
        assert_eq!(untouched.authenticated_at.as_deref(), Some(old));

        let done = submit(
            &backend,
            &browser,
            &id,
            &[
                ("method", "password"),
                ("identifier", "someone-else@x.test"),
                ("password", PASSWORD),
            ],
        )
        .await;
        assert_eq!(
            location(&done),
            "http://localhost:3000/oauth/login?login_challenge=c"
        );
        let rotated = session_cookie(&done).expect("the session moves to a new token");
        assert_ne!(rotated, token);
        assert!(actions(&done)[0].contains("auth.login"));
        assert!(matches!(
            whoami(&backend, &token).await,
            WhoamiOutcome::None
        ));
        let WhoamiOutcome::Ok(after) = whoami(&backend, &rotated).await else {
            panic!("live");
        };
        assert_eq!(after.id, before.id);
        assert_eq!(after.authenticator_assurance_level, Some(Aal::Aal2));
        assert!(after.authenticated_at.as_deref().unwrap() > old);
        assert_eq!(
            after.expires_at, before.expires_at,
            "one factor does not extend an AAL2 session"
        );
        let ends =
            crate::oauth::reauth::parse_rfc3339(after.expires_at.as_deref().unwrap()).unwrap();
        let left = (ends - chrono::Utc::now()).num_seconds();
        let max_age = max_age(&done);
        assert!(
            max_age > 0 && max_age <= left + 1 && max_age > left - 60,
            "{max_age} {left}"
        );
        let auth_time = crate::oauth::reauth::session_auth_time(&after).unwrap();
        assert!(auth_time > chrono::Utc::now() - chrono::Duration::minutes(1));
    }

    #[tokio::test]
    async fn a_superseded_reauthentication_needs_the_session_authenticated_since_it_began() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "race@x.test", true).await;
        let browser = sign_in(&backend, "race@x.test").await;
        let held = session::find_live_by_token(&db, browser.session.as_deref().unwrap())
            .await
            .unwrap()
            .unwrap();
        let started = crate::db::now_rfc3339();
        let lifespan = backend.session_lifespan();
        let first = session::refresh(&db, &held, "password", None, lifespan).await;
        assert!(matches!(first.unwrap(), StepUp::Rotated(..)));
        let finish = || {
            let (backend, held, started) = (backend.clone(), held.clone(), started.clone());
            async move {
                let to = "/settings".to_string();
                reauthenticated(&backend, &held, "password", None, &started, to, Vec::new())
                    .await
                    .unwrap()
            }
        };

        let done = finish().await;
        assert_eq!(location(&done), "/settings");
        assert!(session_cookie(&done).is_none(), "the winner set the cookie");

        backdate(&db, &held.id, "2026-01-01T00:00:00.000000+00:00")
            .await
            .unwrap();
        let done = finish().await;
        assert_eq!(location(&done), errors::url(errors::FLOW_EXPIRED));
        assert!(session_cookie(&done).is_none());
    }

    #[tokio::test]
    async fn password_attempts_are_throttled_per_address_whether_or_not_it_exists() {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.login_identifier_rate_per_15m = 2;
        let (db, backend) = setup_with(cfg).await;
        identity_with_password(&db, "busy@x.test", true).await;
        let mut throttled = Vec::new();
        for identifier in ["busy@x.test", "ghost@x.test"] {
            let browser = Browser::new();
            let id = start(&backend, &browser, InitParams::default()).await;
            for _ in 0..2 {
                password(&backend, &browser, &id, identifier, "wrong horse battery").await;
                assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
            }
            let shouted = identifier.to_uppercase();
            let done = password(&backend, &browser, &id, &shouted, PASSWORD).await;
            assert_eq!(done.outcome, SubmitOutcome::Page);
            assert!(actions(&done)[0].contains("throttled"));
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            assert_eq!(rec.ctx.messages[0].id, 9_000_001);
            throttled.push((rec.ctx.messages, rec.ctx.node_messages));
        }
        assert_eq!(throttled[0], throttled[1]);

        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        identity_with_password(&db, "free@x.test", true).await;
        let done = password(&backend, &browser, &id, "free@x.test", PASSWORD).await;
        assert!(
            session_cookie(&done).is_some(),
            "other addresses are not affected"
        );
    }

    #[tokio::test]
    async fn second_factor_attempts_are_throttled_per_identity() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "guess@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "guess@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        let wrong = [
            ("method", "lookup_secret"),
            ("lookup_secret", "aaaa-bbbb-cccc"),
        ];
        for _ in 0..SECOND_FACTOR_LIMIT {
            submit(&backend, &browser, &id, &wrong).await;
        }
        let code = totp_code(&secret, totp::unix_now());
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [9_000_001]);
    }

    const SECOND_FACTOR_LIMIT: usize = crate::identity_native::SECOND_FACTOR_ATTEMPTS;

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_attempts_cannot_outrun_the_schedule() {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.login_identifier_rate_per_15m = 100;
        let (db, backend) = setup_with(cfg).await;
        let identity = identity_with_password(&db, "race@x.test", true).await;
        failures::plant(&db, &identity, Factor::Password, 9).await;
        for (step, count) in [(0, 10), (1, 11)] {
            if step == 1 {
                failures::expire_wait(&db, &identity, Factor::Password).await;
            }
            let mut tasks = tokio::task::JoinSet::new();
            for _ in 0..5 {
                let backend = backend.clone();
                tasks.spawn(async move {
                    let browser = Browser::new();
                    let id = start(&backend, &browser, InitParams::default()).await;
                    let done =
                        password(&backend, &browser, &id, "race@x.test", "wrong horse").await;
                    assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
                    actions(&done)[0].contains("invalid_credentials")
                });
            }
            let mut verified = 0;
            while let Some(done) = tasks.join_next().await {
                verified += usize::from(done.unwrap());
            }
            assert_eq!(verified, 1, "one real verification at step {step}");
            assert_eq!(
                failures::count_of(&db, &identity, Factor::Password).await,
                count
            );
        }
    }

    #[tokio::test]
    async fn refused_attempts_are_not_counted() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "nc@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        plant_lookup_codes(&backend, &identity).await;
        let browser = sign_in(&backend, "nc@x.test").await;

        failures::plant(&db, &identity, Factor::Password, 9).await;
        let other = Browser::new();
        let id = start(&backend, &other, InitParams::default()).await;
        for _ in 0..3 {
            password(&backend, &other, &id, "nc@x.test", "wrong horse battery").await;
            assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
        }
        assert_eq!(
            failures::count_of(&db, &identity, Factor::Password).await,
            10,
            "the wrong password in the open state counts, the two refused do not"
        );

        failures::plant(&db, &identity, Factor::Totp, 9).await;
        let id = start(&backend, &browser, aal2()).await;
        let wrong = [("method", "totp"), ("totp_code", "000000")];
        submit(&backend, &browser, &id, &wrong).await;
        assert_eq!(failures::count_of(&db, &identity, Factor::Totp).await, 10);
        let code = totp_code(&secret, totp::unix_now());
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [9_000_001]);
        assert!(actions(&done)[0].contains("throttled"));
        submit(&backend, &browser, &id, &wrong).await;
        assert_eq!(failures::count_of(&db, &identity, Factor::Totp).await, 10);

        failures::plant(&db, &identity, Factor::Totp, 90).await;
        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        assert_eq!(messages(&backend, &id).await.0, [9_000_003]);
        assert!(actions(&done)[0].contains("disabled"));
        assert_eq!(failures::count_of(&db, &identity, Factor::Totp).await, 100);
        submit(
            &backend,
            &browser,
            &id,
            &[
                ("method", "lookup_secret"),
                ("lookup_secret", "aaaa-bbbb-cccc"),
            ],
        )
        .await;
        assert_eq!(
            failures::count_of(&db, &identity, Factor::Lookup).await,
            1,
            "lookup codes count on their own"
        );
    }

    #[tokio::test]
    async fn wait_state_refuses_the_correct_password_as_invalid_credentials() {
        use crate::argon2_pool::argon2_runs;
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "ws@x.test", true).await;
        let signed_in = sign_in(&backend, "ws@x.test").await;
        failures::plant(&db, &identity, Factor::Password, 10).await;
        for (more, reason) in [(0, "throttled"), (90, "disabled")] {
            failures::plant(&db, &identity, Factor::Password, more).await;
            let browser = Browser::new();
            let id = start(&backend, &browser, InitParams::default()).await;
            let before = argon2_runs::count(&backend.hash_permits);
            let done = password(&backend, &browser, &id, "ws@x.test", PASSWORD).await;
            assert_eq!(argon2_runs::count(&backend.hash_permits) - before, 1);
            assert_eq!(done.outcome, SubmitOutcome::Page);
            assert!(session_cookie(&done).is_none());
            assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
            let audit = actions(&done);
            assert!(audit[0].contains("auth.login_failed"), "{}", audit[0]);
            assert!(audit[0].contains(reason), "{}", audit[0]);

            let id = start(&backend, &signed_in, refresh_params()).await;
            let done = submit(
                &backend,
                &signed_in,
                &id,
                &[("method", "password"), ("password", PASSWORD)],
            )
            .await;
            assert_eq!(done.outcome, SubmitOutcome::Page, "refresh: {reason}");
            assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
            assert!(actions(&done)[0].contains(reason));
        }
    }

    #[tokio::test]
    async fn unknown_identifier_answer_is_unchanged() {
        use crate::argon2_pool::argon2_runs;
        let (db, backend) = setup().await;
        let waiting = identity_with_password(&db, "wait@x.test", true).await;
        failures::plant(&db, &waiting, Factor::Password, 10).await;
        let disabled = identity_with_password(&db, "off@x.test", true).await;
        failures::plant(&db, &disabled, Factor::Password, 100).await;
        identity_with_password(&db, "known@x.test", true).await;
        let mut seen = Vec::new();
        for (identifier, pw) in [
            ("nobody@x.test", PASSWORD),
            ("known@x.test", "wrong horse battery"),
            ("wait@x.test", PASSWORD),
            ("off@x.test", PASSWORD),
        ] {
            let browser = Browser::new();
            let id = start(&backend, &browser, InitParams::default()).await;
            let before = argon2_runs::count(&backend.hash_permits);
            let done = password(&backend, &browser, &id, identifier, pw).await;
            assert_eq!(argon2_runs::count(&backend.hash_permits) - before, 1);
            assert_eq!(done.outcome, SubmitOutcome::Page);
            assert!(actions(&done)[0].contains("auth.login_failed"));
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            seen.push((rec.row.state, rec.ctx.messages, rec.ctx.node_messages));
        }
        assert_eq!(seen[0].1[0].id, 4_000_006);
        assert!(seen.iter().all(|s| *s == seen[0]), "{seen:?}");
    }

    use serde_json::Value;

    use crate::identity_native::store::keys::{Key, KeyRow};
    use crate::identity_native::test_authenticator::Authenticator;
    use crate::identity_native::test_support::sql;
    use crate::schema::identity_webauthn_keys;

    const ORIGIN: &str = "http://localhost:3000";
    const RP_ID: &str = "localhost";

    /// A security key registered with the backend's relying party and stored for `identity`.
    async fn plant_security_key(backend: &NativeBackend, identity: &str) -> Authenticator {
        let rp = backend.webauthn.as_ref().unwrap();
        let mut token = Authenticator::security_key();
        let (options, state) = rp
            .start_securitykey_registration(uuid::Uuid::new_v4(), "k", "k", None, None, None)
            .unwrap();
        let response = token.register(RP_ID, ORIGIN, &serde_json::to_value(&options).unwrap());
        let key = rp
            .finish_securitykey_registration(&serde_json::from_value(response).unwrap(), &state)
            .unwrap();
        keys::plant_key(&backend.db, identity, &Key::SecurityKey(key)).await;
        token
    }

    async fn key_row(db: &DbPool, identity: &str) -> KeyRow {
        keys::of_identity(db, identity).await.unwrap().remove(0)
    }

    async fn render(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
    ) -> crate::flow_view::Flow {
        let FlowFetch::Ok(flow) = backend
            .get_flow(FlowKind::Login, id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("readable");
        };
        *flow
    }

    /// The request options the page shows in the node `name`; rendering mints them.
    async fn shown_options(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        name: &str,
    ) -> Value {
        let flow = render(backend, browser, id).await;
        let shown = flow
            .inputs
            .iter()
            .find(|(_, i)| i.name == name)
            .map(|(_, i)| i.value.clone())
            .unwrap_or_else(|| panic!("{name} shown"));
        serde_json::from_str(&shown).unwrap()
    }

    /// The request options the second-factor page shows.
    async fn key_options(backend: &NativeBackend, browser: &Browser, id: &str) -> Value {
        shown_options(backend, browser, id, "webauthn_login_trigger").await
    }

    /// Post `response` as `static/webauthn.js` does: the whole form, no button.
    async fn key_submit(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        response: &Value,
    ) -> Submitted {
        let response = response.to_string();
        submit(
            backend,
            browser,
            id,
            &[("lookup_secret", ""), ("webauthn_login", &response)],
        )
        .await
    }

    /// Answer the page's current options with `token` and post the response.
    async fn use_token(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        token: &mut Authenticator,
    ) -> Submitted {
        let options = key_options(backend, browser, id).await;
        let response = token.assert(RP_ID, ORIGIN, &options);
        key_submit(backend, browser, id, &response).await
    }

    fn method_names(session: &crate::backend::identity::Session) -> Vec<String> {
        session
            .authentication_methods
            .clone()
            .unwrap()
            .into_iter()
            .map(|m| m.method.unwrap())
            .collect()
    }

    /// Refused with 4000006 and one `auth.login_failed` row for `reason`; the session stays AAL1.
    async fn key_refused(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        done: &Submitted,
        reason: &str,
    ) {
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(done).is_none());
        assert_eq!(messages(backend, id).await.0, [4_000_006]);
        let audit = actions(done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("auth.login_failed"), "{}", audit[0]);
        assert!(audit[0].contains(r#"String("webauthn")"#), "{}", audit[0]);
        assert!(audit[0].contains(reason), "{}", audit[0]);
        assert!(matches!(
            whoami(backend, browser.session.as_deref().unwrap()).await,
            WhoamiOutcome::InsufficientAal
        ));
    }

    #[tokio::test]
    async fn a_security_key_raises_the_session_to_aal2_with_method_webauthn() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "k@x.test", true).await;
        let mut token = plant_security_key(&backend, &identity).await;
        let browser = sign_in(&backend, "k@x.test").await;
        let aal1 = browser.session.clone().unwrap();
        assert!(matches!(
            whoami(&backend, &aal1).await,
            WhoamiOutcome::InsufficientAal
        ));

        let id = start(&backend, &browser, aal2()).await;
        token.sign_count = 1;
        let done = use_token(&backend, &browser, &id, &mut token).await;
        assert_eq!(location(&done), "/settings");
        assert!(done.audit.is_empty(), "the step-up writes no login row");
        let rotated = session_cookie(&done).expect("a new cookie");
        assert!(matches!(whoami(&backend, &aal1).await, WhoamiOutcome::None));
        let WhoamiOutcome::Ok(session) = whoami(&backend, &rotated).await else {
            panic!("the rotated token is live");
        };
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal2));
        assert_eq!(method_names(&session), ["password", "webauthn"]);
        let row = key_row(&db, &identity).await;
        assert_eq!((row.sign_count, row.version), (1, 1));
    }

    #[tokio::test]
    async fn a_key_counter_that_does_not_advance_is_refused() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "c@x.test", true).await;
        let mut token = plant_security_key(&backend, &identity).await;
        let (first, second) = (
            sign_in(&backend, "c@x.test").await,
            sign_in(&backend, "c@x.test").await,
        );
        let stale = start(&backend, &first, aal2()).await;
        let stale_options = key_options(&backend, &first, &stale).await;
        let id = start(&backend, &second, aal2()).await;
        token.sign_count = 5;
        let done = use_token(&backend, &second, &id, &mut token).await;
        assert!(session_cookie(&done).is_some());

        // Minted before the use above, so only the stored counter catches this one.
        token.sign_count = 3;
        let response = token.assert(RP_ID, ORIGIN, &stale_options);
        let done = key_submit(&backend, &first, &stale, &response).await;
        key_refused(&backend, &first, &stale, &done, "counter").await;
        let row = key_row(&db, &identity).await;
        assert_eq!(row.sign_count, 5);
        let challenge = stale_options["publicKey"]["challenge"].as_str().unwrap();
        let audit = &actions(&done)[0];
        for material in [row.credential_id.as_str(), challenge] {
            assert!(!audit.contains(material), "{audit}");
        }

        let third = sign_in(&backend, "c@x.test").await;
        let id = start(&backend, &third, aal2()).await;
        let done = use_token(&backend, &third, &id, &mut token).await;
        key_refused(&backend, &third, &id, &done, "counter").await;
        assert_eq!(key_row(&db, &identity).await, row);
    }

    #[tokio::test]
    async fn another_identitys_key_is_refused() {
        let (db, backend) = setup().await;
        let ann = identity_with_password(&db, "ann@x.test", true).await;
        let mut ann_token = plant_security_key(&backend, &ann).await;
        let bob = identity_with_password(&db, "bob@x.test", true).await;
        let mut bob_token = plant_security_key(&backend, &bob).await;
        plant_totp(&backend, &bob).await;
        let browser = sign_in(&backend, "bob@x.test").await;

        let id = start(&backend, &browser, aal2()).await;
        ann_token.sign_count = 1;
        let done = use_token(&backend, &browser, &id, &mut ann_token).await;
        key_refused(&backend, &browser, &id, &done, "invalid_credentials").await;
        assert_eq!(key_row(&db, &ann).await.sign_count, 0);

        // Bob's credential moves to Ann after Bob's page sealed it.
        let options = key_options(&backend, &browser, &id).await;
        let row = key_row(&db, &bob).await;
        let (row_id, owner) = (row.id.clone(), ann.clone());
        sql(&db, move |c| {
            use diesel::prelude::*;
            diesel::update(identity_webauthn_keys::table.find(&row_id))
                .set(identity_webauthn_keys::identity_id.eq(&owner))
                .execute(c)
        })
        .await;
        bob_token.sign_count = 1;
        let response = bob_token.assert(RP_ID, ORIGIN, &options);
        let done = key_submit(&backend, &browser, &id, &response).await;
        key_refused(&backend, &browser, &id, &done, "invalid_credentials").await;
        let moved = keys::of_identity(&db, &ann).await.unwrap();
        assert!(moved.iter().any(|r| r.id == row.id && r.sign_count == 0));
    }

    #[tokio::test]
    async fn a_key_removed_or_no_longer_a_security_key_after_rendering_is_refused() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "gone@x.test", true).await;
        plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "gone@x.test").await;
        for delete in [true, false] {
            let mut token = plant_security_key(&backend, &identity).await;
            let id = start(&backend, &browser, aal2()).await;
            let options = key_options(&backend, &browser, &id).await;
            let row_id = key_row(&db, &identity).await.id;
            sql(&db, move |c| {
                use diesel::prelude::*;
                let target = identity_webauthn_keys::table.find(&row_id);
                if delete {
                    diesel::delete(target).execute(c)
                } else {
                    diesel::update(target)
                        .set(identity_webauthn_keys::kind.eq("passkey"))
                        .execute(c)
                }
            })
            .await;
            token.sign_count = 1;
            let response = token.assert(RP_ID, ORIGIN, &options);
            let done = key_submit(&backend, &browser, &id, &response).await;
            key_refused(&backend, &browser, &id, &done, "invalid_credentials").await;
            if !delete {
                assert_eq!(key_row(&db, &identity).await.sign_count, 0);
            }
        }

        let id = start(&backend, &browser, aal2()).await;
        let mut token = Authenticator::security_key();
        let done = key_submit(
            &backend,
            &browser,
            &id,
            &token.assert(
                RP_ID,
                ORIGIN,
                &serde_json::json!({"publicKey": {"challenge": "AA"}}),
            ),
        )
        .await;
        key_refused(&backend, &browser, &id, &done, "invalid_credentials").await;
    }

    #[tokio::test]
    async fn key_attempts_share_the_second_factor_budget() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "budget@x.test", true).await;
        let mut token = plant_security_key(&backend, &identity).await;
        plant_lookup_codes(&backend, &identity).await;
        let browser = sign_in(&backend, "budget@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        let garbage = serde_json::json!({ "id": "x" });
        for attempt in 0..SECOND_FACTOR_LIMIT {
            if attempt % 2 == 0 {
                key_submit(&backend, &browser, &id, &garbage).await;
            } else {
                let wrong = [
                    ("method", "lookup_secret"),
                    ("lookup_secret", "aaaa-bbbb-cccc"),
                    ("webauthn_login", ""),
                ];
                submit(&backend, &browser, &id, &wrong).await;
            }
        }
        token.sign_count = 1;
        let done = use_token(&backend, &browser, &id, &mut token).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [9_000_001]);
        let audit = actions(&done);
        assert!(audit[0].contains("throttled") && audit[0].contains(r#"String("webauthn")"#));
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert!(
            rec.ctx.key_ceremony.is_some(),
            "a throttled attempt spends no challenge"
        );
        assert_eq!(key_row(&db, &identity).await.sign_count, 0);
        let half = i32::try_from(SECOND_FACTOR_LIMIT / 2).unwrap();
        for factor in [Factor::Webauthn, Factor::Lookup] {
            assert_eq!(failures::count_of(&db, &identity, factor).await, half);
        }
        assert!(matches!(
            whoami(&backend, browser.session.as_deref().unwrap()).await,
            WhoamiOutcome::InsufficientAal
        ));
    }

    #[tokio::test]
    async fn a_key_only_identity_can_use_a_lookup_code() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "only@x.test", true).await;
        plant_security_key(&backend, &identity).await;
        let codes = plant_lookup_codes(&backend, &identity).await;
        let browser = sign_in(&backend, "only@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        key_options(&backend, &browser, &id).await;

        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "webauthn"), ("webauthn_login", "")],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(done.audit.is_empty());
        assert_eq!(messages(&backend, &id).await.0, [4_010_002]);

        let done = submit(
            &backend,
            &browser,
            &id,
            &[
                ("method", "lookup_secret"),
                ("lookup_secret", &codes[0]),
                ("webauthn_login", ""),
            ],
        )
        .await;
        let token = session_cookie(&done).expect("accepted");
        let WhoamiOutcome::Ok(session) = whoami(&backend, &token).await else {
            panic!("live");
        };
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal2));
        assert_eq!(method_names(&session), ["password", "lookup_secret"]);
    }

    /// An identity without a password.
    async fn passwordless(db: &DbPool, email: &str, verified: bool) -> String {
        store::create(db, email, None, None, verified)
            .await
            .unwrap()
            .expect("address is free")
            .id
    }

    /// A passkey of `identity`, its user handle the identity id, registered with `rp` and stored.
    async fn plant_passkey_with(
        rp: &webauthn_rs::prelude::Webauthn,
        db: &DbPool,
        identity: &str,
    ) -> Authenticator {
        let mut token = Authenticator::passkey();
        let user = uuid::Uuid::parse_str(identity).unwrap();
        let (options, state) = rp.start_passkey_registration(user, "p", "p", None).unwrap();
        let response = token.register(RP_ID, ORIGIN, &webauthn::passkey_options(&options));
        let passkey = rp
            .finish_passkey_registration(&serde_json::from_value(response).unwrap(), &state)
            .unwrap();
        keys::plant_key(db, identity, &Key::Passkey(passkey)).await;
        token
    }

    async fn plant_passkey(backend: &NativeBackend, identity: &str) -> Authenticator {
        plant_passkey_with(backend.webauthn.as_ref().unwrap(), &backend.db, identity).await
    }

    /// Post `response` as `static/webauthn.js` does: the whole form, no button.
    async fn passkey_submit(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        response: &Value,
    ) -> Submitted {
        let response = response.to_string();
        submit(
            backend,
            browser,
            id,
            &[
                ("identifier", ""),
                ("password", ""),
                ("passkey_login", &response),
            ],
        )
        .await
    }

    /// Answer the page's current passkey options with `token`, as seen from `origin`.
    async fn use_passkey_from(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        token: &mut Authenticator,
        origin: &str,
    ) -> Submitted {
        let options = shown_options(backend, browser, id, "passkey_challenge").await;
        let response = token.assert(RP_ID, origin, &options);
        passkey_submit(backend, browser, id, &response).await
    }

    async fn use_passkey(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        token: &mut Authenticator,
    ) -> Submitted {
        use_passkey_from(backend, browser, id, token, ORIGIN).await
    }

    /// A browser signed in with `token` on the first login step.
    async fn passkey_sign_in(backend: &NativeBackend, token: &mut Authenticator) -> Browser {
        let mut browser = Browser::new();
        let id = start(backend, &browser, InitParams::default()).await;
        let done = use_passkey(backend, &browser, &id, token).await;
        browser.session = Some(session_cookie(&done).expect("signed in"));
        browser
    }

    /// Shown `message` with one `auth.login_failed` row for `reason`, attributed to `actor`.
    async fn passkey_refused(
        backend: &NativeBackend,
        id: &str,
        done: &Submitted,
        message: u64,
        reason: &str,
        actor: Option<&str>,
    ) {
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(session_cookie(done).is_none());
        assert_eq!(messages(backend, id).await.0, [message]);
        let audit = actions(done);
        assert_eq!(audit.len(), 1);
        let row = &audit[0];
        assert!(row.contains("auth.login_failed"), "{row}");
        assert!(row.contains(r#"String("passkey")"#), "{row}");
        assert!(row.contains(reason), "{row}");
        match actor {
            Some(actor) => assert!(row.contains(&format!("actor_id: Some({actor:?})")), "{row}"),
            None => assert!(row.contains("actor_id: None"), "{row}"),
        }
    }

    fn input_names(flow: &crate::flow_view::Flow) -> Vec<String> {
        flow.inputs.iter().map(|(_, i)| i.name.clone()).collect()
    }

    #[tokio::test]
    async fn a_passkey_signs_in_at_aal1_with_method_passkey() {
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "pk@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        let browser = Browser::new();
        let id = start(
            &backend,
            &browser,
            InitParams {
                return_to: Some("/settings/profile"),
                ..InitParams::default()
            },
        )
        .await;
        let options = shown_options(&backend, &browser, &id, "passkey_challenge").await;
        let response = token.assert(RP_ID, ORIGIN, &options);
        let done = passkey_submit(&backend, &browser, &id, &response).await;
        assert_eq!(location(&done), "/settings/profile");
        let cookie = session_cookie(&done).expect("a session cookie");
        let WhoamiOutcome::Ok(session) = whoami(&backend, &cookie).await else {
            panic!("the new session is live");
        };
        assert_eq!(session.identity.as_ref().unwrap().id, identity);
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal1));
        assert_eq!(method_names(&session), ["passkey"]);

        let audit = actions(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("action: \"auth.login\""), "{}", audit[0]);
        assert!(audit[0].contains(r#"String("passkey")"#), "{}", audit[0]);
        assert!(audit[0].contains(&session.id));
        let row = keys::of_identity(&db, &identity).await.unwrap().remove(0);
        assert_eq!(row.version, 1, "the use is recorded");
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let handle = response["response"]["userHandle"].as_str().unwrap();
        for material in [row.credential_id.as_str(), challenge, handle, &cookie] {
            assert!(!audit[0].contains(material), "{}", audit[0]);
        }

        let again = send(&backend, &browser, &id, &[("passkey_login", "x")]).await;
        assert!(matches!(again, Dispatch::Expired), "{again:?}");
    }

    #[tokio::test]
    async fn a_passkey_sign_in_still_needs_the_second_factor() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "pk2@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        plant_totp(&backend, &identity).await;
        let browser = passkey_sign_in(&backend, &mut token).await;
        let session = browser.session.as_deref().unwrap();
        assert!(matches!(
            whoami(&backend, session).await,
            WhoamiOutcome::InsufficientAal
        ));
    }

    /// Spend the 100th TOTP attempt of `identity` with a wrong code on `browser`'s session.
    async fn exhaust_totp(backend: &NativeBackend, browser: &Browser, identity: &str) {
        failures::plant(&backend.db, identity, Factor::Totp, 99).await;
        failures::expire_wait(&backend.db, identity, Factor::Totp).await;
        let id = start(backend, browser, aal2()).await;
        let wrong = [("method", "totp"), ("totp_code", "000000")];
        submit(backend, browser, &id, &wrong).await;
        assert_eq!(
            failures::count_of(&backend.db, identity, Factor::Totp).await,
            100
        );
    }

    /// A password sign-in of `email` from a fresh browser.
    async fn password_from_elsewhere(backend: &NativeBackend, email: &str) -> Submitted {
        let browser = Browser::new();
        let id = start(backend, &browser, InitParams::default()).await;
        password(backend, &browser, &id, email, PASSWORD).await
    }

    /// The answer to a correct TOTP code on `browser`'s session.
    async fn totp_step_up(backend: &NativeBackend, browser: &Browser, secret: &[u8]) -> Vec<u64> {
        let id = start(backend, browser, aal2()).await;
        let code = totp_code(secret, totp::unix_now() + totp::STEP_SECS);
        submit(
            backend,
            browser,
            &id,
            &[("method", "totp"), ("totp_code", &code)],
        )
        .await;
        messages(backend, &id).await.0
    }

    #[tokio::test]
    async fn totp_at_its_limit_after_a_password_sign_in_disables_the_password() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "both@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "both@x.test").await;
        exhaust_totp(&backend, &browser, &identity).await;

        assert_eq!(totp_step_up(&backend, &browser, &secret).await, [9_000_003]);
        let done = password_from_elsewhere(&backend, "both@x.test").await;
        assert!(session_cookie(&done).is_none());
        assert!(
            actions(&done)[0].contains("disabled"),
            "{}",
            actions(&done)[0]
        );
    }

    #[tokio::test]
    async fn totp_at_its_limit_after_a_passkey_sign_in_leaves_the_password() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "pkl@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = passkey_sign_in(&backend, &mut token).await;
        exhaust_totp(&backend, &browser, &identity).await;

        assert_eq!(totp_step_up(&backend, &browser, &secret).await, [9_000_003]);
        let done = password_from_elsewhere(&backend, "pkl@x.test").await;
        assert!(session_cookie(&done).is_some());
    }

    #[tokio::test]
    async fn a_mailed_recovery_re_enables_the_password_and_not_the_second_factor() {
        let (db, backend) = setup().await;
        let identity = identity_with_password(&db, "rec@x.test", true).await;
        let secret = plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "rec@x.test").await;
        exhaust_totp(&backend, &browser, &identity).await;

        store::verify_recovered(&db, &identity, "rec@x.test", true)
            .await
            .unwrap()
            .unwrap();
        let done = password_from_elsewhere(&backend, "rec@x.test").await;
        let mut signed_in = Browser::new();
        signed_in.session = Some(session_cookie(&done).expect("the password works again"));
        assert_eq!(
            totp_step_up(&backend, &signed_in, &secret).await,
            [9_000_003]
        );
    }

    #[tokio::test]
    async fn a_user_handle_that_is_not_the_credentials_identity_is_refused() {
        let (db, backend) = setup().await;
        let ann = passwordless(&db, "ann@x.test", true).await;
        let mut token = plant_passkey(&backend, &ann).await;
        let bob = passwordless(&db, "bob@x.test", true).await;
        let ann_handle = token.user_handle.clone();
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        for handle in [
            Some(uuid::Uuid::parse_str(&bob).unwrap().as_bytes().to_vec()),
            Some(vec![7; 8]),
            None,
        ] {
            token.user_handle = handle;
            token.resident_key = token.user_handle.is_some();
            let done = use_passkey(&backend, &browser, &id, &mut token).await;
            passkey_refused(&backend, &id, &done, 4_000_006, "invalid_credentials", None).await;
        }
        let row = keys::of_identity(&db, &ann).await.unwrap().remove(0);
        assert_eq!(row.version, 0, "nothing is recorded");

        token.user_handle = ann_handle;
        token.resident_key = true;
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        assert!(session_cookie(&done).is_some(), "the owner's handle works");
    }

    #[tokio::test]
    async fn a_security_key_cannot_sign_in_as_a_passkey() {
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "sk@x.test", true).await;
        let rp = backend.webauthn.as_ref().unwrap();
        let user = uuid::Uuid::parse_str(&identity).unwrap();
        let mut token = Authenticator::security_key();
        // A key that keeps the user handle and verifies the user, so only the kind tells it apart.
        token.resident_key = true;
        token.user_verified = true;
        let (options, state) = rp
            .start_securitykey_registration(user, "k", "k", None, None, None)
            .unwrap();
        let response = token.register(RP_ID, ORIGIN, &serde_json::to_value(&options).unwrap());
        let key = rp
            .finish_securitykey_registration(&serde_json::from_value(response).unwrap(), &state)
            .unwrap();
        keys::plant_key(&db, &identity, &Key::SecurityKey(key)).await;

        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        token.sign_count = 1;
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        passkey_refused(&backend, &id, &done, 4_000_006, "invalid_credentials", None).await;
        assert_eq!(key_row(&db, &identity).await.sign_count, 0);
    }

    #[tokio::test]
    async fn inactive_and_unverified_identities_are_refused_only_after_verification() {
        let (db, backend) = setup().await;
        let off = passwordless(&db, "off@x.test", true).await;
        let mut off_token = plant_passkey(&backend, &off).await;
        store::set_state(&db, &off, IdentityState::Inactive)
            .await
            .unwrap();
        let late = passwordless(&db, "late@x.test", false).await;
        let mut late_token = plant_passkey(&backend, &late).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;

        for token in [&mut off_token, &mut late_token] {
            let done = use_passkey_from(&backend, &browser, &id, token, "http://evil.test").await;
            passkey_refused(&backend, &id, &done, 4_000_006, "invalid_credentials", None).await;
        }

        let done = use_passkey(&backend, &browser, &id, &mut off_token).await;
        passkey_refused(
            &backend,
            &id,
            &done,
            4_000_006,
            "invalid_credentials",
            Some(&off),
        )
        .await;
        let done = use_passkey(&backend, &browser, &id, &mut late_token).await;
        passkey_refused(
            &backend,
            &id,
            &done,
            4_000_010,
            "address_not_verified",
            Some(&late),
        )
        .await;
        for identity in [&off, &late] {
            let row = keys::of_identity(&db, identity).await.unwrap().remove(0);
            assert_eq!(
                row.version, 1,
                "verified and recorded before the state check"
            );
        }
    }

    #[tokio::test]
    async fn passkey_budget_is_charged_after_the_signature_verifies() {
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "count@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        let handle = token.user_handle.clone();
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        token.user_handle = Some(uuid::Uuid::new_v4().as_bytes().to_vec());
        for _ in 0..SECOND_FACTOR_LIMIT {
            let done = use_passkey(&backend, &browser, &id, &mut token).await;
            passkey_refused(&backend, &id, &done, 4_000_006, "invalid_credentials", None).await;
        }
        token.user_handle = handle;
        for _ in 0..2 * SECOND_FACTOR_LIMIT {
            let done =
                use_passkey_from(&backend, &browser, &id, &mut token, "http://evil.test").await;
            passkey_refused(&backend, &id, &done, 4_000_006, "invalid_credentials", None).await;
        }
        for _ in 0..SECOND_FACTOR_LIMIT {
            passkey_sign_in(&backend, &mut token).await;
        }
        let version = key_row(&db, &identity).await.version;
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        passkey_refused(
            &backend,
            &id,
            &done,
            9_000_001,
            "throttled",
            Some(&identity),
        )
        .await;
        assert_eq!(
            key_row(&db, &identity).await.version,
            version,
            "a throttled use is not recorded"
        );
        assert!(
            backend.limiters.second_factor.admit(&identity),
            "the second-factor step keeps its own budget"
        );
    }

    #[tokio::test]
    async fn a_passkey_counter_that_does_not_advance_is_refused() {
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "ctr@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        token.sign_count = 4;
        passkey_sign_in(&backend, &mut token).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        passkey_refused(&backend, &id, &done, 4_000_006, "counter", Some(&identity)).await;
        assert_eq!(key_row(&db, &identity).await.sign_count, 4);
    }

    fn refresh_params() -> InitParams<'static> {
        InitParams {
            return_to: Some("http://localhost:3000/settings"),
            aal2: false,
            refresh: true,
        }
    }

    #[tokio::test]
    async fn a_passkey_refresh_opens_the_privileged_window_on_the_same_session() {
        use super::super::settings::privileged;
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "re-pk@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        let other = passwordless(&db, "other@x.test", true).await;
        let mut other_token = plant_passkey(&backend, &other).await;
        let browser = passkey_sign_in(&backend, &mut token).await;
        let cookie = browser.session.clone().unwrap();
        let WhoamiOutcome::Ok(before) = whoami(&backend, &cookie).await else {
            panic!("live");
        };
        let old = "2026-01-01T00:00:00.000000+00:00";
        backdate(&db, &before.id, old).await.unwrap();
        let live = |db: &DbPool| {
            let (db, id) = (db.clone(), before.id.clone());
            async move { session::find_live(&db, &id).await.unwrap().unwrap() }
        };
        assert!(!privileged(&backend, &live(&db).await));

        let id = start(&backend, &browser, refresh_params()).await;
        let names = input_names(&render(&backend, &browser, &id).await);
        assert!(names.iter().any(|n| n == "passkey_challenge"), "{names:?}");
        assert!(!names.iter().any(|n| n == "password"), "{names:?}");

        let done = use_passkey(&backend, &browser, &id, &mut other_token).await;
        passkey_refused(
            &backend,
            &id,
            &done,
            4_000_006,
            "invalid_credentials",
            Some(&identity),
        )
        .await;
        assert_eq!(live(&db).await.authenticated_at, old);

        submit(
            &backend,
            &browser,
            &id,
            &[("method", "password"), ("password", PASSWORD)],
        )
        .await;
        assert_eq!(messages(&backend, &id).await.0, [4_000_006], "no password");

        let version = key_row(&db, &identity).await.version;
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        assert_eq!(location(&done), "http://localhost:3000/settings");
        let rotated = session_cookie(&done).expect("the session moves to a new token");
        let audit = actions(&done);
        assert!(audit[0].contains("action: \"auth.login\""), "{}", audit[0]);
        assert!(audit[0].contains(r#"String("passkey")"#), "{}", audit[0]);
        assert!(audit[0].contains("Bool(true)"), "{}", audit[0]);
        assert!(matches!(
            whoami(&backend, &cookie).await,
            WhoamiOutcome::None
        ));
        let WhoamiOutcome::Ok(after) = whoami(&backend, &rotated).await else {
            panic!("live");
        };
        assert!(
            after.expires_at > before.expires_at,
            "the lifespan restarts"
        );
        assert_eq!(max_age(&done), backend.session_lifespan().num_seconds());
        assert_eq!(after.id, before.id);
        assert_eq!(after.authenticator_assurance_level, Some(Aal::Aal1));
        assert!(after.authenticated_at.as_deref().unwrap() > old);
        assert!(privileged(&backend, &live(&db).await));
        assert_eq!(
            key_row(&db, &identity).await.version,
            version + 1,
            "the use is recorded"
        );
    }

    #[tokio::test]
    async fn a_passkey_refresh_spends_the_passkey_budget_of_the_identity() {
        let (db, backend) = setup().await;
        let identity = passwordless(&db, "budget-pk@x.test", true).await;
        let mut token = plant_passkey(&backend, &identity).await;
        let browser = passkey_sign_in(&backend, &mut token).await;
        let id = start(&backend, &browser, refresh_params()).await;
        for _ in 1..SECOND_FACTOR_LIMIT {
            let done =
                use_passkey_from(&backend, &browser, &id, &mut token, "http://evil.test").await;
            passkey_refused(
                &backend,
                &id,
                &done,
                4_000_006,
                "invalid_credentials",
                Some(&identity),
            )
            .await;
        }
        let done = use_passkey(&backend, &browser, &id, &mut token).await;
        passkey_refused(
            &backend,
            &id,
            &done,
            9_000_001,
            "throttled",
            Some(&identity),
        )
        .await;
        assert_eq!(
            failures::count_of(&db, &identity, Factor::Webauthn).await,
            i32::try_from(SECOND_FACTOR_LIMIT - 1).unwrap()
        );
        assert!(
            backend
                .limiters
                .password
                .admit(&store::address_key("budget-pk@x.test")),
            "the address's password budget is untouched"
        );
    }

    #[tokio::test]
    async fn refresh_shows_the_password_form_unless_a_passkey_stands_in_for_it() {
        let (db, backend) = setup().await;
        let password_only = identity_with_password(&db, "pw@x.test", true).await;
        let both = identity_with_password(&db, "both@x.test", true).await;
        plant_passkey(&backend, &both).await;
        let passkey_only = passwordless(&db, "pk-only@x.test", true).await;
        plant_passkey(&backend, &passkey_only).await;
        let neither = passwordless(&db, "none@x.test", true).await;
        let unreadable = passwordless(&db, "bad@x.test", true).await;
        keys::plant(&db, &unreadable, KeyKind::Passkey).await;

        let mut cfg = AppConfig::test_fixture();
        cfg.self_.url = "http://127.0.0.1:3000".into();
        let no_rp = NativeBackend::new(&cfg, &db, &crate::secrets::Secrets::single(&[0x42; 32]));
        assert!(no_rp.webauthn.is_none());

        for (backend, identity, password, passkey) in [
            (&backend, &password_only, true, false),
            (&backend, &both, true, true),
            (&backend, &passkey_only, false, true),
            (&backend, &neither, true, false),
            (&backend, &unreadable, true, false),
            (&no_rp, &passkey_only, true, false),
        ] {
            let issued = backend
                .issue_session(identity, "password", None, Aal::Aal1, DEVICE)
                .await
                .unwrap();
            let browser = Browser {
                csrf: uuid::Uuid::new_v4().to_string(),
                session: Some(issued.token),
            };
            let id = start(backend, &browser, refresh_params()).await;
            let flow = render(backend, &browser, &id).await;
            let names = input_names(&flow);
            let shows = |name: &str| names.iter().any(|n| n == name);
            assert_eq!(shows("password"), password, "{identity}: {names:?}");
            assert_eq!(shows("passkey_challenge"), passkey, "{identity}: {names:?}");
            assert!(shows("identifier"), "{identity}: {names:?}");
        }
    }

    #[tokio::test]
    async fn hashing_at_capacity_asks_to_try_again() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "full@x.test", true).await;
        let all = u32::try_from(backend.hash_permits.available_permits()).unwrap();
        let _held = backend.hash_permits.clone().acquire_many_owned(all).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let done = password(&backend, &browser, &id, "full@x.test", PASSWORD).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(done.audit.is_empty());
        assert_eq!(messages(&backend, &id).await.0, [9_000_001]);
    }

    #[derive(Debug, Clone, Copy)]
    enum Change {
        Password,
        Recovery,
        Removal,
    }

    /// A password sign-in that has read the credential and waits for a hashing permit while
    /// `change` commits, then finishes with [`PASSWORD`].
    async fn login_across(db: DbPool, change: Change) {
        const NEW_PASSWORD: &str = "violet staircase 42";
        let backend = NativeBackend::new(
            &AppConfig::test_fixture(),
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let email = format!("{}@x.test", uuid::Uuid::new_v4());
        let identity = identity_with_password(&db, &email, true).await;
        let config = serde_json::to_string(&PasswordConfig {
            hashed_password: password::hash(&backend.hash_permits, NEW_PASSWORD.to_string())
                .await
                .unwrap(),
        })
        .unwrap();
        let acting = backend
            .issue_session(&identity, "password", None, Aal::Aal1, DEVICE)
            .await
            .unwrap();

        let all = u32::try_from(backend.hash_permits.available_permits()).unwrap();
        let held = backend
            .hash_permits
            .clone()
            .acquire_many_owned(all)
            .await
            .unwrap();
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let login = {
            let (backend, browser, id, email) =
                (backend.clone(), browser.clone(), id.clone(), email.clone());
            tokio::spawn(async move { password(&backend, &browser, &id, &email, PASSWORD).await })
        };
        // The attempt is charged after the credential read and before the hash.
        while failures::count_of(&db, &identity, Factor::Password).await == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let kept = match change {
            Change::Password => {
                let writer = store::Writer {
                    identity_id: &identity,
                    session_id: &acting.id,
                    verified_only: false,
                };
                let written = store::write_credential(&db, writer, "password", &config, true);
                assert_eq!(written.await.unwrap(), Ok(true));
                vec![acting.id.clone()]
            }
            Change::Recovery => {
                store::verify_recovered(&db, &identity, &email, true)
                    .await
                    .unwrap()
                    .unwrap();
                Vec::new()
            }
            Change::Removal => {
                assert!(store::remove_password(&db, &identity).await.unwrap());
                Vec::new()
            }
        };
        drop(held);
        let done = login.await.unwrap();

        assert_eq!(done.outcome, SubmitOutcome::Page, "{change:?}");
        assert!(session_cookie(&done).is_none());
        assert_eq!(messages(&backend, &id).await.0, [4_000_006]);
        let audit = actions(&done);
        assert!(audit[0].contains("auth.login_failed"), "{}", audit[0]);
        assert!(audit[0].contains("stale"), "{}", audit[0]);
        let live: Vec<String> = session::live_for_identity(&db, &identity, None)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect();
        assert_eq!(live, kept, "{change:?}");
        assert_eq!(
            failures::count_of(&db, &identity, Factor::Password).await,
            0,
            "not counted as a failure"
        );

        // The flow stays usable, like after a wrong password.
        let current = match change {
            Change::Password => Some(NEW_PASSWORD),
            Change::Recovery => Some(PASSWORD),
            Change::Removal => None,
        };
        let done = password(&backend, &browser, &id, &email, current.unwrap_or(PASSWORD)).await;
        assert_eq!(
            session_cookie(&done).is_some(),
            current.is_some(),
            "{change:?}"
        );
        store::delete(&db, &identity).await.unwrap();
    }

    #[tokio::test]
    async fn a_login_that_read_the_old_hash_gets_no_session_after_a_password_change() {
        login_across(crate::db::test_pool().await, Change::Password).await;
    }

    #[tokio::test]
    async fn a_login_that_read_the_old_hash_gets_no_session_after_recovery() {
        login_across(crate::db::test_pool().await, Change::Recovery).await;
    }

    #[tokio::test]
    async fn a_login_that_read_the_hash_gets_no_session_after_an_admin_removed_it() {
        login_across(crate::db::test_pool().await, Change::Removal).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn a_login_that_read_the_old_hash_gets_no_session_on_postgres() {
        for change in [Change::Password, Change::Recovery, Change::Removal] {
            login_across(crate::db::test_postgres_pool().await, change).await;
        }
    }

    fn code_sign_in() -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.code_passwordless_enabled = true;
        cfg
    }

    async fn ask_code(backend: &NativeBackend, browser: &Browser, id: &str, email: &str) {
        let done = submit(
            backend,
            browser,
            id,
            &[("method", "code"), ("identifier", email)],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert!(done.audit.is_empty());
    }

    async fn enter_code(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        code: &str,
    ) -> Submitted {
        submit(backend, browser, id, &[("method", "code"), ("code", code)]).await
    }

    /// Admits `quota` still has for `key`; spends them.
    fn remaining(quota: &crate::rate_limit::KeyedQuota, key: &str) -> usize {
        std::iter::from_fn(|| quota.admit(key).then_some(())).count()
    }

    #[tokio::test]
    async fn a_mailed_code_signs_in_at_aal1_with_method_code() {
        let (db, backend) = setup_with(code_sign_in()).await;
        let identity = identity_with_password(&db, "ann@x.test", true).await;
        let browser = Browser::new();
        let id = start(
            &backend,
            &browser,
            InitParams {
                return_to: Some("/apps"),
                ..InitParams::default()
            },
        )
        .await;
        ask_code(&backend, &browser, &id, " Ann@X.test ").await;
        assert_eq!(
            backend.load_flow(&id).await.unwrap().unwrap().row.state,
            "sent_email"
        );
        let mail = backend.mailed("ann@x.test").await;
        assert_eq!(mail.len(), 1);
        assert!(!mail[0].body.contains("http"), "the mail carries no link");

        let done = enter_code(&backend, &browser, &id, &mail[0].code).await;
        assert_eq!(location(&done), "/apps");
        let token = session_cookie(&done).expect("a session cookie");
        let WhoamiOutcome::Ok(session) = whoami(&backend, &token).await else {
            panic!("the new session is live");
        };
        assert_eq!(session.identity.unwrap().id, identity);
        assert_eq!(session.authenticator_assurance_level, Some(Aal::Aal1));
        let methods = session.authentication_methods.unwrap();
        assert_eq!(methods.len(), 1);
        assert_eq!(methods[0].method.as_deref(), Some("code"));
        assert_eq!(methods[0].aal, Some(Aal::Aal1));
        let audit = actions(&done);
        assert_eq!(audit.len(), 1);
        assert!(audit[0].contains("action: \"auth.login\""), "{}", audit[0]);
        assert!(audit[0].contains("code"), "{}", audit[0]);

        let again = send(
            &backend,
            &browser,
            &id,
            &[("method", "code"), ("code", &mail[0].code)],
        )
        .await;
        assert!(
            matches!(again, Dispatch::Expired),
            "a spent flow: {again:?}"
        );
    }

    #[tokio::test]
    async fn five_wrong_codes_burn_the_sign_in_code_and_count_no_failure() {
        use crate::identity_native::codes::CODE_ATTEMPTS;
        use crate::identity_native::test_support::{sql, wrong_code};
        use crate::schema::identity_auth_failures;

        let (db, backend) = setup_with(code_sign_in()).await;
        let identity = identity_with_password(&db, "bo@x.test", true).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        ask_code(&backend, &browser, &id, "bo@x.test").await;
        let code = backend.mailed("bo@x.test").await.remove(0).code;
        for _ in 0..CODE_ATTEMPTS {
            let done = enter_code(&backend, &browser, &id, &wrong_code(&code)).await;
            assert!(session_cookie(&done).is_none());
            assert_eq!(messages(&backend, &id).await.0, [4_010_008]);
        }
        let done = enter_code(&backend, &browser, &id, &code).await;
        assert!(session_cookie(&done).is_none(), "the code is burnt");
        assert_eq!(messages(&backend, &id).await.0, [4_010_008]);

        let owner = identity.clone();
        let failures: i64 = sql(&db, move |c| {
            identity_auth_failures::table
                .filter(identity_auth_failures::identity_id.eq(&owner))
                .count()
                .get_result(c)
        })
        .await;
        assert_eq!(failures, 0, "no lockout count");
        assert_eq!(
            remaining(&backend.limiters.second_factor, &identity),
            crate::identity_native::SECOND_FACTOR_ATTEMPTS
        );
        assert_eq!(
            remaining(
                &backend.limiters.code_guesses,
                &store::address_key("bo@x.test")
            ),
            crate::identity_native::CODE_GUESSES - CODE_ATTEMPTS as usize
        );
    }

    #[tokio::test]
    async fn unverified_inactive_and_unknown_addresses_get_no_sign_in_code() {
        let (db, backend) = setup_with(code_sign_in()).await;
        identity_with_password(&db, "new@x.test", false).await;
        let off = identity_with_password(&db, "off@x.test", true).await;
        store::set_state(&db, &off, IdentityState::Inactive)
            .await
            .unwrap();
        for email in ["new@x.test", "off@x.test", "nobody@x.test"] {
            let browser = Browser::new();
            let id = start(&backend, &browser, InitParams::default()).await;
            ask_code(&backend, &browser, &id, email).await;
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            assert_eq!(rec.row.state, "sent_email", "{email}");
            assert!(backend.mailed(email).await.is_empty(), "{email}");
        }
    }

    #[tokio::test]
    async fn without_the_switch_code_sign_in_is_neither_offered_nor_accepted() {
        let (db, backend) = setup().await;
        identity_with_password(&db, "ann@x.test", true).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        let FlowFetch::Ok(flow) = backend
            .get_flow(FlowKind::Login, &id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("the flow is readable");
        };
        assert_eq!(flow.inputs("code").count(), 0);

        let done = submit(
            &backend,
            &browser,
            &id,
            &[("method", "code"), ("identifier", "ann@x.test")],
        )
        .await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(messages(&backend, &id).await.0, [4_010_002]);
        assert!(backend.mailed("ann@x.test").await.is_empty());
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.row.state, "choose_method");

        let (_, on) = setup_with(code_sign_in()).await;
        let id = start(&on, &browser, InitParams::default()).await;
        let FlowFetch::Ok(flow) = on
            .get_flow(FlowKind::Login, &id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("the flow is readable");
        };
        let offered: Vec<_> = flow
            .inputs("code")
            .map(|i| (i.name.as_str(), i.input_type.as_str()))
            .collect();
        assert_eq!(offered, [("method", "submit")]);
    }

    #[tokio::test]
    async fn a_code_request_without_a_valid_address_stays_on_the_password_form() {
        let (_, backend) = setup_with(code_sign_in()).await;
        let browser = Browser::new();
        let id = start(&backend, &browser, InitParams::default()).await;
        for typed in ["", "not an address"] {
            let done = submit(
                &backend,
                &browser,
                &id,
                &[("method", "code"), ("identifier", typed)],
            )
            .await;
            assert_eq!(done.outcome, SubmitOutcome::Page);
            let rec = backend.load_flow(&id).await.unwrap().unwrap();
            assert_eq!(rec.row.state, "choose_method", "{typed:?}");
            let (_, nodes) = messages(&backend, &id).await;
            assert_eq!(nodes.len(), 1, "{typed:?}");
            assert_eq!(nodes[0].0, "identifier");
        }
    }

    fn code_mfa(passwordless: bool) -> AppConfig {
        let mut cfg = AppConfig::test_fixture();
        cfg.identity.code_mfa_enabled = true;
        cfg.identity.code_passwordless_enabled = passwordless;
        cfg
    }

    /// The `code` group of the flow as (name, type, value).
    async fn code_group(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
    ) -> Vec<(String, String, String)> {
        let FlowFetch::Ok(flow) = backend
            .get_flow(FlowKind::Login, id, &browser.cookie())
            .await
            .unwrap()
        else {
            panic!("the flow is readable");
        };
        flow.inputs("code")
            .map(|i| (i.name.clone(), i.input_type.clone(), i.value.clone()))
            .collect()
    }

    /// (method, aal) of the session behind `token`.
    async fn methods_of(backend: &NativeBackend, token: &str) -> Vec<(String, Aal)> {
        let WhoamiOutcome::Ok(session) = whoami(backend, token).await else {
            panic!("the session is live at AAL2");
        };
        session
            .authentication_methods
            .unwrap()
            .into_iter()
            .map(|m| (m.method.unwrap(), m.aal.unwrap()))
            .collect()
    }

    /// Step `browser` up through `id` by the code mailed to `email`; the new session token.
    async fn step_up_by_code(
        backend: &NativeBackend,
        browser: &Browser,
        id: &str,
        email: &str,
    ) -> String {
        let done = submit(backend, browser, id, &[("address", email)]).await;
        assert_eq!(done.outcome, SubmitOutcome::Page);
        assert_eq!(code_group(backend, browser, id).await[0].0, "method");
        let code = backend
            .mailed(email)
            .await
            .pop()
            .expect("a mailed code")
            .code;
        let done = enter_code(backend, browser, id, &code).await;
        assert!(done.audit.is_empty(), "the step-up writes no login row");
        session_cookie(&done).expect("a new cookie")
    }

    #[tokio::test]
    async fn a_password_session_steps_up_by_a_code_to_its_own_address() {
        let (db, backend) = setup_with(code_mfa(false)).await;
        identity_with_password(&db, "ann@x.test", true).await;
        let mut browser = sign_in(&backend, "ann@x.test").await;
        let aal1 = browser.session.clone().unwrap();
        assert!(matches!(
            whoami(&backend, &aal1).await,
            WhoamiOutcome::InsufficientAal
        ));
        let id = start(&backend, &browser, aal2()).await;
        assert_eq!(
            code_group(&backend, &browser, &id).await,
            [(
                "address".to_string(),
                "submit".to_string(),
                "ann@x.test".to_string()
            )]
        );
        assert!(
            backend.mailed("ann@x.test").await.is_empty(),
            "a page load mails nothing"
        );

        let token = step_up_by_code(&backend, &browser, &id, "ann@x.test").await;
        assert!(matches!(whoami(&backend, &aal1).await, WhoamiOutcome::None));
        assert_eq!(
            methods_of(&backend, &token).await,
            [
                ("password".to_string(), Aal::Aal1),
                ("code".to_string(), Aal::Aal2)
            ]
        );
        browser.session = Some(token);
        assert!(
            matches!(
                send(
                    &backend,
                    &browser,
                    &id,
                    &[("method", "code"), ("code", "x")]
                )
                .await,
                Dispatch::Expired
            ),
            "the flow is spent"
        );
    }

    #[tokio::test]
    async fn a_sign_in_code_never_stands_in_for_the_step_up_code() {
        let (db, backend) = setup_with(code_mfa(true)).await;
        identity_with_password(&db, "duo@x.test", true).await;
        let mut browser = Browser::new();
        let first = start(&backend, &browser, InitParams::default()).await;
        ask_code(&backend, &browser, &first, "duo@x.test").await;
        let sign_in_code = backend.mailed("duo@x.test").await.remove(0).code;
        let done = enter_code(&backend, &browser, &first, &sign_in_code).await;
        browser.session = Some(session_cookie(&done).expect("signed in by code"));
        let aal1 = browser.session.clone().unwrap();
        assert!(matches!(
            whoami(&backend, &aal1).await,
            WhoamiOutcome::InsufficientAal
        ));

        let id = start(&backend, &browser, aal2()).await;
        let done = enter_code(&backend, &browser, &id, &sign_in_code).await;
        assert!(session_cookie(&done).is_none(), "the first factor's code");
        assert_eq!(messages(&backend, &id).await.0, [4_010_008]);

        let token = step_up_by_code(&backend, &browser, &id, "duo@x.test").await;
        let mailed = backend.mailed("duo@x.test").await;
        assert_eq!(mailed.len(), 2);
        assert_ne!(mailed[1].code, sign_in_code);
        assert_eq!(
            methods_of(&backend, &token).await,
            [
                ("code".to_string(), Aal::Aal1),
                ("code".to_string(), Aal::Aal2)
            ]
        );
    }

    #[tokio::test]
    async fn the_step_up_code_goes_to_the_session_identity_whatever_the_form_names() {
        let (db, backend) = setup_with(code_mfa(false)).await;
        identity_with_password(&db, "ann@x.test", true).await;
        identity_with_password(&db, "eve@x.test", true).await;
        let browser = sign_in(&backend, "ann@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        submit(&backend, &browser, &id, &[("address", "eve@x.test")]).await;
        submit(
            &backend,
            &browser,
            &id,
            &[
                ("method", "code"),
                ("identifier", "eve@x.test"),
                ("resend", "code"),
            ],
        )
        .await;
        assert_eq!(backend.mailed("ann@x.test").await.len(), 2);
        assert!(backend.mailed("eve@x.test").await.is_empty());
        let rec = backend.load_flow(&id).await.unwrap().unwrap();
        assert_eq!(rec.ctx.email.as_deref(), Some("ann@x.test"));
    }

    #[tokio::test]
    async fn without_code_mfa_the_step_up_neither_offers_nor_takes_a_code() {
        let (db, backend) = setup_with(code_sign_in()).await;
        let identity = identity_with_password(&db, "t@x.test", true).await;
        plant_totp(&backend, &identity).await;
        let browser = sign_in(&backend, "t@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        assert!(code_group(&backend, &browser, &id).await.is_empty());
        for fields in [
            &[("method", "code")][..],
            &[("address", "t@x.test")],
            &[("method", "code"), ("code", "ABCDEFGH")],
        ] {
            let done = submit(&backend, &browser, &id, fields).await;
            assert_eq!(done.outcome, SubmitOutcome::Page, "{fields:?}");
            assert_eq!(messages(&backend, &id).await.0, [4_010_002], "{fields:?}");
        }
        assert!(backend.mailed("t@x.test").await.is_empty());
    }

    #[tokio::test]
    async fn step_up_code_requests_stop_at_the_per_address_mail_limit() {
        let (db, backend) = setup_with(code_mfa(false)).await;
        identity_with_password(&db, "ann@x.test", true).await;
        let browser = sign_in(&backend, "ann@x.test").await;
        let id = start(&backend, &browser, aal2()).await;
        for _ in 0..crate::identity_native::RECIPIENT_MAILS + 2 {
            let done = submit(
                &backend,
                &browser,
                &id,
                &[("method", "code"), ("resend", "code")],
            )
            .await;
            assert_eq!(done.outcome, SubmitOutcome::Page);
        }
        assert_eq!(
            backend.mailed("ann@x.test").await.len(),
            crate::identity_native::RECIPIENT_MAILS
        );
    }

    #[tokio::test]
    async fn a_recovery_session_steps_up_by_code() {
        let (db, backend) = setup_with(code_mfa(false)).await;
        let identity = identity_with_password(&db, "rec@x.test", true).await;
        let issued = backend
            .issue_session(&identity, "code_recovery", None, Aal::Aal1, DEVICE)
            .await
            .unwrap();
        let mut browser = Browser::new();
        browser.session = Some(issued.token);
        let id = start(&backend, &browser, aal2()).await;
        let token = step_up_by_code(&backend, &browser, &id, "rec@x.test").await;
        assert_eq!(
            methods_of(&backend, &token).await,
            [
                ("code_recovery".to_string(), Aal::Aal1),
                ("code".to_string(), Aal::Aal2)
            ]
        );
    }

    #[tokio::test]
    async fn an_identity_without_a_verified_address_has_no_code_factor() {
        let (db, backend) = setup_with(code_mfa(false)).await;
        let identity = identity_with_password(&db, "new@x.test", false).await;
        let issued = backend
            .issue_session(&identity, "password", None, Aal::Aal1, DEVICE)
            .await
            .unwrap();
        let mut browser = Browser::new();
        browser.session = Some(issued.token);
        let id = start(&backend, &browser, aal2()).await;
        assert!(code_group(&backend, &browser, &id).await.is_empty());
        submit(&backend, &browser, &id, &[("address", "new@x.test")]).await;
        assert_eq!(messages(&backend, &id).await.0, [4_010_002]);
        assert!(backend.mailed("new@x.test").await.is_empty());
    }
}
