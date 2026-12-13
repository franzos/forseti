//! Verification and recovery mail: outbox rows queued with their code, and the worker that sends
//! them through [`crate::mailer::send_text`].

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::NativeBackend;
use super::codes::Purpose;
use super::store::IdentityRow;
use crate::config::{AppConfig, EmailConfig, SelfConfig};
use crate::db::DbPool;
use crate::db_interact;
use crate::schema::identity_mail_outbox;
use crate::seal::{SealKey, Tally};

/// Seconds between drains when nothing wakes the worker.
pub(crate) const TICK_SECS: u64 = 5;

const BATCH: usize = 32;
const CONCURRENCY: usize = 4;
/// How long a claimed row stays invisible to other workers while its send runs.
const LEASE_SECS: i64 = 120;
/// A send still running after this counts as failed, well inside [`LEASE_SECS`].
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ATTEMPTS: i32 = 10;
const BACKOFF_FIRST_SECS: i64 = 10;
const BACKOFF_CAP_SECS: i64 = 300;
/// `last_error` is shown to operators; transport errors can be long.
const ERROR_MAX_CHARS: usize = 500;

const SEAL_PAYLOAD: &str = "mail-payload";

pub(super) mod state {
    pub(crate) const QUEUED: &str = "queued";
    pub(crate) const SENT: &str = "sent";
    pub(crate) const ABANDONED: &str = "abandoned";
}

/// What a mail carries, sealed in `identity_mail_outbox.payload` until it is sent.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Payload {
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link: Option<String>,
}

/// `identity_mail_outbox.kind` of a notice.
const NOTICE: &str = "notice";

/// A change to an account that its owner is told about by mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Notice {
    PasswordChanged,
    SecondFactorAdded,
    SecondFactorRemoved,
    PasskeyAdded,
    PasskeyRemoved,
    RecoveryCompleted,
    AddressChanged,
    ProviderLinked,
    ProviderUnlinked,
}

/// The sealed payload of a notice.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct NoticePayload {
    notice: Notice,
}

#[derive(Queryable, Selectable, Insertable, Debug, Clone)]
#[diesel(table_name = identity_mail_outbox)]
pub(super) struct OutboxRow {
    pub(super) id: String,
    pub(super) identity_id: Option<String>,
    pub(super) recipient: String,
    pub(super) kind: String,
    pub(super) payload: String,
    pub(super) state: String,
    pub(super) attempts: i32,
    pub(super) next_attempt_at: String,
    pub(super) last_error: Option<String>,
    pub(super) created_at: String,
    pub(super) sent_at: Option<String>,
}

/// Reseal the payload of every queued mail under the first entry of `key`.
pub(super) async fn reseal_queued(db: &DbPool, key: &SealKey) -> Result<Tally> {
    let rows: Vec<(String, String)> = db_interact!(db, |c| {
        identity_mail_outbox::table
            .filter(identity_mail_outbox::state.eq(state::QUEUED))
            .select((identity_mail_outbox::id, identity_mail_outbox::payload))
            .load(c)
    })?;
    let mut tally = Tally::default();
    for (id, old) in rows {
        let Some(new) = tally.needs_write(key.reseal(SEAL_PAYLOAD, &id, &old)) else {
            continue;
        };
        let updated = db_interact!(db, |c| {
            diesel::update(
                identity_mail_outbox::table
                    .find(&id)
                    .filter(identity_mail_outbox::payload.eq(&old)),
            )
            .set(identity_mail_outbox::payload.eq(&new))
            .execute(c)
        })?;
        tally.written(updated > 0);
    }
    Ok(tally)
}

fn subject(purpose: Purpose, code: &str) -> String {
    match purpose {
        Purpose::Verification => format!("Use code {code} to verify your account"),
        Purpose::Recovery => format!("Use code {code} to recover access to your account"),
    }
}

/// The code on its own line, then the link when there is one.
fn body(payload: &Payload) -> String {
    match &payload.link {
        Some(link) => format!("{}\n\n{link}\n", payload.code),
        None => format!("{}\n", payload.code),
    }
}

/// Subject and body of `notice` for a change at `created_at`. `support` is `[brand].support_email`.
fn notice_mail(
    notice: Notice,
    site: &str,
    self_url: &str,
    support: Option<&str>,
    created_at: &str,
) -> (String, String) {
    let (subject, what) = match notice {
        Notice::PasswordChanged => (
            "Your password was changed",
            format!("The password of your {site} account was changed"),
        ),
        Notice::SecondFactorAdded => (
            "A second factor was added to your account",
            format!("A second factor was added to your {site} account"),
        ),
        Notice::SecondFactorRemoved => (
            "A second factor was removed from your account",
            format!("A second factor was removed from your {site} account"),
        ),
        Notice::PasskeyAdded => (
            "A passkey was added to your account",
            format!("A passkey was added to your {site} account"),
        ),
        Notice::PasskeyRemoved => (
            "A passkey was removed from your account",
            format!("A passkey was removed from your {site} account"),
        ),
        Notice::RecoveryCompleted => (
            "Your account was recovered",
            format!("Your {site} account was recovered with a recovery code"),
        ),
        Notice::AddressChanged => (
            "Your email address was changed",
            format!("The email address of your {site} account was changed from this address"),
        ),
        Notice::ProviderLinked => (
            "A sign-in provider was linked to your account",
            format!("A sign-in provider was linked to your {site} account"),
        ),
        Notice::ProviderUnlinked => (
            "A sign-in provider was unlinked from your account",
            format!("A sign-in provider was unlinked from your {site} account"),
        ),
    };
    let at = DateTime::parse_from_rfc3339(created_at).map_or_else(
        |_| created_at.to_string(),
        |t| t.with_timezone(&Utc).format("%Y-%m-%d %H:%M").to_string(),
    );
    // The address-change notice goes to the old address; recovery would mail the new one.
    let closing = match (notice, support) {
        (Notice::AddressChanged, Some(support)) => format!("contact {support}."),
        (Notice::AddressChanged, None) => format!("contact the administrator of {site}."),
        (_, Some(support)) => {
            format!("recover your account at {self_url}/recovery, or contact {support}.")
        }
        (_, None) => format!("recover your account at {self_url}/recovery"),
    };
    let body = format!("{what} at {at} UTC.\n\nIf this was not you, {closing}\n");
    (subject.to_string(), body)
}

impl NativeBackend {
    /// The queued mail for `code`. Verification mail links to the flow with the code; recovery
    /// mail carries the code only.
    pub(super) fn outbox_row(
        &self,
        purpose: Purpose,
        identity_id: Option<&str>,
        recipient: &str,
        flow_id: &str,
        code: &str,
    ) -> OutboxRow {
        let id = uuid::Uuid::new_v4().to_string();
        let link = (purpose == Purpose::Verification).then(|| {
            format!(
                "{}/self-service/verification?flow={}&code={code}",
                self.self_url,
                crate::web::urlencode(flow_id)
            )
        });
        let payload = Payload {
            code: code.to_string(),
            link,
        };
        let plain = serde_json::to_vec(&payload).expect("mail payload serialises");
        let now = crate::db::now_rfc3339();
        OutboxRow {
            payload: self.keys.seal.seal(SEAL_PAYLOAD, &id, &plain),
            id,
            identity_id: identity_id.map(str::to_string),
            recipient: recipient.to_string(),
            kind: purpose.as_str().to_string(),
            state: state::QUEUED.to_string(),
            attempts: 0,
            next_attempt_at: now.clone(),
            last_error: None,
            created_at: now,
            sent_at: None,
        }
    }

    /// Queue `notice` to the address `row` holds, when that address is verified. Runs after the
    /// change is stored; a failure is logged and not returned.
    pub(super) async fn queue_notice(&self, row: &IdentityRow, notice: Notice) {
        if row.email_verified_at.is_none() {
            return;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let plain = serde_json::to_vec(&NoticePayload { notice }).expect("notice serialises");
        let now = crate::db::now_rfc3339();
        let mail = OutboxRow {
            payload: self.keys.seal.seal(SEAL_PAYLOAD, &id, &plain),
            id,
            identity_id: Some(row.id.clone()),
            recipient: row.email.clone(),
            kind: NOTICE.to_string(),
            state: state::QUEUED.to_string(),
            attempts: 0,
            next_attempt_at: now.clone(),
            last_error: None,
            created_at: now,
            sent_at: None,
        };
        let inserted = async {
            Ok::<_, anyhow::Error>(db_interact!(self.db, |c| {
                diesel::insert_into(identity_mail_outbox::table)
                    .values(&mail)
                    .execute(c)
            })?)
        };
        match inserted.await {
            Ok(_) => self.wake_mail(),
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), identity_id = %row.id, ?notice, "notice mail not queued");
            }
        }
    }

    fn open_payload(&self, row: &OutboxRow) -> Option<Payload> {
        let plain = self.keys.seal.open(SEAL_PAYLOAD, &row.id, &row.payload)?;
        serde_json::from_slice(&plain).ok()
    }

    fn open_notice(&self, row: &OutboxRow) -> Option<Notice> {
        let plain = self.keys.seal.open(SEAL_PAYLOAD, &row.id, &row.payload)?;
        serde_json::from_slice::<NoticePayload>(&plain)
            .ok()
            .map(|p| p.notice)
    }

    /// Outbox rows in `state`, at most `cap`.
    pub(super) async fn count_mail(&self, state: &'static str, cap: i64) -> Result<u64> {
        let n: i64 = db_interact!(self.db, |c| {
            identity_mail_outbox::table
                .filter(identity_mail_outbox::state.eq(state))
                .count()
                .get_result(c)
        })?;
        Ok(u64::try_from(n.min(cap).max(0)).unwrap_or_default())
    }
}

/// Delivers one mail; the worker's only way out of the process.
pub(crate) trait Sender: Send + Sync + 'static {
    fn send(
        &self,
        recipient: &str,
        subject: &str,
        body: &str,
    ) -> impl Future<Output = Result<()>> + Send;
}

/// [`Sender`] over the `[email]` transport.
pub(crate) struct Smtp {
    email: Option<EmailConfig>,
    self_cfg: SelfConfig,
}

impl Smtp {
    pub(crate) fn new(cfg: &AppConfig) -> Self {
        Self {
            email: cfg.email.clone(),
            self_cfg: cfg.self_.clone(),
        }
    }
}

impl Sender for Smtp {
    async fn send(&self, recipient: &str, subject: &str, body: &str) -> Result<()> {
        // `send_text` logs the subject, which holds the code, when mail is off.
        if !self.email.as_ref().is_some_and(|e| e.enabled) {
            anyhow::bail!("[email] is disabled");
        }
        crate::mailer::send_text(
            self.email.as_ref(),
            &self.self_cfg,
            recipient,
            subject,
            body,
        )
        .await
    }
}

/// Drain the outbox until `shutdown`: every [`TICK_SECS`], right after a row is queued, and again
/// at once after a drain that claimed a row. A drain in flight finishes its bookkeeping before the task exits.
pub(crate) fn spawn_worker<S: Sender>(
    backend: Arc<NativeBackend>,
    sender: S,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let claimed_any = match drain_once(&backend, &sender).await {
                Ok(claimed) => claimed > 0,
                Err(e) => {
                    tracing::warn!(error = %e, "identity mail worker tick failed");
                    false
                }
            };
            backend.mail_worker.beat();
            if claimed_any {
                continue;
            }
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = backend.mail_wake.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(TICK_SECS)) => {}
            }
        }
        tracing::info!("identity mail worker: shutdown received, exiting");
    })
}

/// One batch of due rows; returns how many this drain claimed.
async fn drain_once<S: Sender>(backend: &NativeBackend, sender: &S) -> Result<usize> {
    let claimed = AtomicUsize::new(0);
    let now = crate::db::now_rfc3339();
    let due: Vec<OutboxRow> = db_interact!(backend.db, |c| {
        identity_mail_outbox::table
            .filter(identity_mail_outbox::state.eq(state::QUEUED))
            .filter(identity_mail_outbox::next_attempt_at.le(&now))
            .order(identity_mail_outbox::next_attempt_at.asc())
            .limit(BATCH as i64)
            .select(OutboxRow::as_select())
            .load(c)
    })?;
    futures_util::stream::iter(due)
        .for_each_concurrent(CONCURRENCY, |row| async {
            match claim(&backend.db, &row).await {
                Ok(Some(lease)) => {
                    claimed.fetch_add(1, Ordering::Relaxed);
                    deliver(backend, sender, row, &lease, SEND_TIMEOUT).await;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, row_id = %row.id, "identity mail claim failed")
                }
            }
        })
        .await;
    Ok(claimed.into_inner())
}

/// Lease the row by moving `next_attempt_at` from the value read to the returned lease value;
/// `None` when another worker got there first.
async fn claim(db: &DbPool, row: &OutboxRow) -> Result<Option<String>> {
    let lease = crate::db::rfc3339(Utc::now() + chrono::Duration::seconds(LEASE_SECS));
    let (id, seen, held) = (row.id.clone(), row.next_attempt_at.clone(), lease.clone());
    let n = db_interact!(db, |c| {
        diesel::update(
            identity_mail_outbox::table
                .find(&id)
                .filter(identity_mail_outbox::state.eq(state::QUEUED))
                .filter(identity_mail_outbox::next_attempt_at.eq(&seen)),
        )
        .set(identity_mail_outbox::next_attempt_at.eq(&held))
        .execute(c)
    })?;
    Ok((n > 0).then_some(lease))
}

enum Outcome {
    Sent,
    Failed(String),
    /// The payload no longer opens (key change); retrying cannot help.
    Unreadable,
    /// The code in it no longer works.
    Expired,
}

async fn deliver<S: Sender>(
    backend: &NativeBackend,
    sender: &S,
    row: OutboxRow,
    lease: &str,
    send_timeout: Duration,
) {
    let outcome = match compose(backend, &row) {
        Ok((subject, body)) => {
            let send = sender.send(&row.recipient, &subject, &body);
            match tokio::time::timeout(send_timeout, send).await {
                Ok(Ok(())) => Outcome::Sent,
                Ok(Err(e)) => Outcome::Failed(format!("{e:#}")),
                Err(_) => Outcome::Failed(format!("no answer within {send_timeout:?}")),
            }
        }
        Err(outcome) => outcome,
    };
    if let Err(e) = record(&backend.db, &row, lease, outcome).await {
        // The lease runs out and the row is tried again.
        tracing::error!(error = %e, row_id = %row.id, "identity mail bookkeeping failed");
    }
}

/// Subject and body of `row`, or why it cannot go out. A notice carries no code, so it does not
/// expire.
fn compose(backend: &NativeBackend, row: &OutboxRow) -> Result<(String, String), Outcome> {
    if row.kind == NOTICE {
        let notice = backend.open_notice(row).ok_or(Outcome::Unreadable)?;
        return Ok(notice_mail(
            notice,
            &backend.site_name,
            &backend.self_url,
            backend.support_email.as_deref(),
            &row.created_at,
        ));
    }
    if aged_out(&row.created_at, Utc::now()) {
        return Err(Outcome::Expired);
    }
    match (Purpose::parse(&row.kind), backend.open_payload(row)) {
        (Some(purpose), Some(payload)) => Ok((subject(purpose, &payload.code), body(&payload))),
        _ => Err(Outcome::Unreadable),
    }
}

/// Write the outcome of a send under `lease`. Nothing is written when the row is no longer
/// queued under that lease: it ran out and another worker holds the row now.
async fn record(db: &DbPool, row: &OutboxRow, lease: &str, outcome: Outcome) -> Result<()> {
    let (id, attempts, now) = (row.id.clone(), row.attempts + 1, Utc::now());
    let held = lease.to_string();
    let target = move || {
        identity_mail_outbox::table
            .find(id.clone())
            .filter(identity_mail_outbox::state.eq(state::QUEUED))
            .filter(identity_mail_outbox::next_attempt_at.eq(held.clone()))
    };
    let (error, give_up) = match outcome {
        Outcome::Sent => {
            let stamp = crate::db::rfc3339(now);
            let n = db_interact!(db, |c| {
                diesel::update(target())
                    .set((
                        identity_mail_outbox::state.eq(state::SENT),
                        identity_mail_outbox::payload.eq(""),
                        identity_mail_outbox::attempts.eq(attempts),
                        identity_mail_outbox::sent_at.eq(&stamp),
                        identity_mail_outbox::last_error.eq(None::<String>),
                    ))
                    .execute(c)
            })?;
            if !lease_lost(row, n) {
                tracing::info!(row_id = %row.id, kind = %row.kind, attempts, "identity mail sent");
            }
            return Ok(());
        }
        Outcome::Failed(e) => (e, attempts >= MAX_ATTEMPTS),
        Outcome::Unreadable => ("payload does not open".to_string(), true),
        Outcome::Expired => (
            "the code expired before the mail was sent".to_string(),
            true,
        ),
    };
    let error: String = error.chars().take(ERROR_MAX_CHARS).collect();
    let stored = error.clone();
    if give_up {
        let n = db_interact!(db, |c| {
            diesel::update(target())
                .set((
                    identity_mail_outbox::state.eq(state::ABANDONED),
                    identity_mail_outbox::payload.eq(""),
                    identity_mail_outbox::attempts.eq(attempts),
                    identity_mail_outbox::last_error.eq(Some(stored)),
                ))
                .execute(c)
        })?;
        if !lease_lost(row, n) {
            tracing::warn!(row_id = %row.id, kind = %row.kind, attempts, error = %error, "identity mail abandoned");
        }
    } else {
        let next = crate::db::rfc3339(now + chrono::Duration::seconds(backoff_secs(attempts)));
        let n = db_interact!(db, |c| {
            diesel::update(target())
                .set((
                    identity_mail_outbox::attempts.eq(attempts),
                    identity_mail_outbox::next_attempt_at.eq(&next),
                    identity_mail_outbox::last_error.eq(Some(stored)),
                ))
                .execute(c)
        })?;
        if !lease_lost(row, n) {
            tracing::info!(row_id = %row.id, kind = %row.kind, attempts, error = %error, "identity mail retry scheduled");
        }
    }
    Ok(())
}

fn lease_lost(row: &OutboxRow, updated: usize) -> bool {
    if updated == 0 {
        tracing::warn!(row_id = %row.id, "identity mail lease ran out before the result was written");
    }
    updated == 0
}

/// Older than a code lives. An unparseable `created_at` counts as aged out, so a poison row
/// cannot retry forever.
fn aged_out(created_at: &str, now: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(created_at).map_or(true, |t| {
        now - t.with_timezone(&Utc) >= super::codes::code_lifespan()
    })
}

/// 10 s after the first failure, doubling, at most 5 minutes.
fn backoff_secs(attempts: i32) -> i64 {
    let doublings = u32::try_from(attempts.saturating_sub(1).clamp(0, 16)).unwrap_or(0);
    BACKOFF_FIRST_SECS
        .saturating_mul(1_i64 << doublings)
        .min(BACKOFF_CAP_SECS)
}

/// A queued mail as the worker would send it.
#[cfg(test)]
#[derive(Debug)]
pub(super) struct Mailed {
    pub(super) subject: String,
    pub(super) body: String,
    pub(super) code: String,
}

#[cfg(test)]
impl NativeBackend {
    /// Mail to `recipient` whose payload still opens, oldest first.
    pub(super) async fn mailed(&self, recipient: &str) -> Vec<Mailed> {
        self.outbox_for(recipient)
            .await
            .expect("outbox readable")
            .iter()
            .filter_map(|row| {
                let purpose = Purpose::parse(&row.kind)?;
                let payload = self.open_payload(row)?;
                Some(Mailed {
                    subject: subject(purpose, &payload.code),
                    body: body(&payload),
                    code: payload.code,
                })
            })
            .collect()
    }

    /// Notices queued to `recipient` whose payload still opens, oldest first.
    pub(super) async fn notices(&self, recipient: &str) -> Vec<Notice> {
        self.outbox_for(recipient)
            .await
            .expect("outbox readable")
            .iter()
            .filter(|row| row.kind == NOTICE)
            .filter_map(|row| self.open_notice(row))
            .collect()
    }

    /// Every outbox row for `recipient`, oldest first.
    pub(super) async fn outbox_for(&self, recipient: &str) -> Result<Vec<OutboxRow>> {
        let recipient = recipient.to_string();
        Ok(db_interact!(self.db, |c| {
            identity_mail_outbox::table
                .filter(identity_mail_outbox::recipient.eq(&recipient))
                .order(identity_mail_outbox::created_at.asc())
                .select(OutboxRow::as_select())
                .load(c)
        })?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;
    use crate::backend::IdentityBackend;
    use crate::backend::identity::CourierStatus;
    use crate::identity_native::test_support::identity_with_password;
    use crate::secrets::Secrets;

    /// Records every send; fails while `fail` is set.
    #[derive(Default)]
    struct Recorder {
        sent: Mutex<Vec<(String, String, String)>>,
        fail: AtomicBool,
    }

    impl Sender for Arc<Recorder> {
        async fn send(&self, recipient: &str, subject: &str, body: &str) -> Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("smtp: 451 try again later");
            }
            self.sent.lock().unwrap().push((
                recipient.to_string(),
                subject.to_string(),
                body.to_string(),
            ));
            Ok(())
        }
    }

    impl Recorder {
        fn count(&self) -> usize {
            self.sent.lock().unwrap().len()
        }
    }

    async fn setup() -> (DbPool, Arc<NativeBackend>, Arc<Recorder>) {
        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        (db, backend, Arc::default())
    }

    /// An identity with one queued verification mail; returns its address and flow id.
    async fn queued(backend: &NativeBackend, email: &str) -> (String, String) {
        let id = identity_with_password(&backend.db, email, false).await;
        let flow = backend
            .create_verification_flow(email, None, None)
            .await
            .unwrap();
        backend
            .send_code(&flow.row.id, Purpose::Verification, &id, email)
            .await
            .unwrap();
        (email.to_string(), flow.row.id)
    }

    async fn only_row(backend: &NativeBackend, email: &str) -> OutboxRow {
        let mut rows = backend.outbox_for(email).await.unwrap();
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    }

    async fn set(db: &DbPool, id: &str, attempts: i32, next: &str, created: &str) {
        let (id, next, created) = (id.to_string(), next.to_string(), created.to_string());
        let run = async {
            Ok::<_, anyhow::Error>(db_interact!(db, |c| {
                diesel::update(identity_mail_outbox::table.find(&id))
                    .set((
                        identity_mail_outbox::attempts.eq(attempts),
                        identity_mail_outbox::next_attempt_at.eq(&next),
                        identity_mail_outbox::created_at.eq(&created),
                    ))
                    .execute(c)
            })?)
        };
        run.await.unwrap();
    }

    fn ago(minutes: i64) -> String {
        crate::db::rfc3339(Utc::now() - chrono::Duration::minutes(minutes))
    }

    /// The first standalone six digits or 8 Crockford characters, as the test suites read a code
    /// from a mail body.
    fn first_code(body: &str) -> Option<&str> {
        body.split(|c: char| !c.is_ascii_alphanumeric()).find(|w| {
            (w.len() == 6 && w.bytes().all(|b| b.is_ascii_digit()))
                || (w.len() == 8 && w.bytes().all(|b| crate::short_code::ALPHABET.contains(&b)))
        })
    }

    #[tokio::test]
    async fn verification_and_recovery_mail_have_the_agreed_shape() {
        let (_, backend, _) = setup().await;
        let row = backend.outbox_row(
            Purpose::Verification,
            Some("i-1"),
            "a@x.test",
            "flow 1",
            "7K3M9QXA",
        );
        assert!(!row.payload.contains("7K3M9QXA"), "the payload is sealed");
        assert_eq!((row.state.as_str(), row.attempts), ("queued", 0));
        let payload = backend.open_payload(&row).unwrap();
        assert_eq!(
            subject(Purpose::Verification, &payload.code),
            "Use code 7K3M9QXA to verify your account"
        );
        let text = body(&payload);
        assert_eq!(
            text,
            "7K3M9QXA\n\nhttp://localhost:3000/self-service/verification?flow=flow+1&code=7K3M9QXA\n"
        );
        assert_eq!(text.lines().next(), Some("7K3M9QXA"));
        assert_eq!(first_code(&text), Some("7K3M9QXA"));

        let row = backend.outbox_row(
            Purpose::Recovery,
            Some("i-1"),
            "a@x.test",
            "flow-2",
            "R4ND0MZ9",
        );
        let payload = backend.open_payload(&row).unwrap();
        assert_eq!(
            subject(Purpose::Recovery, &payload.code),
            "Use code R4ND0MZ9 to recover access to your account"
        );
        assert_eq!(
            body(&payload),
            "R4ND0MZ9\n",
            "recovery mail carries no link"
        );

        let mut moved = row.clone();
        moved.id = "another-row".into();
        assert!(backend.open_payload(&moved).is_none(), "bound to its row");
    }

    #[tokio::test]
    async fn a_sent_mail_is_marked_sent_and_its_payload_blanked() {
        let (_, backend, sender) = setup().await;
        let (email, _) = queued(&backend, "sent@x.test").await;
        let code = backend.mailed(&email).await[0].code.clone();
        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 1);
        let sent = sender.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, email);
        assert_eq!(sent[0].1, format!("Use code {code} to verify your account"));
        assert!(sent[0].2.starts_with(&format!("{code}\n\n")));

        let row = only_row(&backend, &email).await;
        assert_eq!((row.state.as_str(), row.attempts), ("sent", 1));
        assert_eq!(row.payload, "");
        assert!(row.sent_at.is_some() && row.last_error.is_none());
        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_failed_send_backs_off_then_retries() {
        let (db, backend, sender) = setup().await;
        let (email, _) = queued(&backend, "retry@x.test").await;
        sender.fail.store(true, Ordering::SeqCst);
        let before = Utc::now();
        drain_once(&backend, &sender).await.unwrap();
        let row = only_row(&backend, &email).await;
        assert_eq!((row.state.as_str(), row.attempts), ("queued", 1));
        assert!(row.last_error.as_deref().unwrap().contains("451"));
        let next = DateTime::parse_from_rfc3339(&row.next_attempt_at).unwrap();
        let wait = next.with_timezone(&Utc) - before;
        assert!((9..=11).contains(&wait.num_seconds()), "{wait}");
        assert_eq!(
            drain_once(&backend, &sender).await.unwrap(),
            0,
            "not due yet"
        );

        set(&db, &row.id, 1, &ago(1), &row.created_at).await;
        sender.fail.store(false, Ordering::SeqCst);
        drain_once(&backend, &sender).await.unwrap();
        let row = only_row(&backend, &email).await;
        assert_eq!((row.state.as_str(), row.attempts), ("sent", 2));
        assert_eq!(sender.count(), 1);
    }

    #[tokio::test]
    async fn a_mail_is_abandoned_after_ten_attempts() {
        let (db, backend, sender) = setup().await;
        sender.fail.store(true, Ordering::SeqCst);
        let (many, _) = queued(&backend, "many@x.test").await;
        let row = only_row(&backend, &many).await;
        set(&db, &row.id, 9, &ago(1), &ago(5)).await;

        drain_once(&backend, &sender).await.unwrap();
        let row = only_row(&backend, &many).await;
        assert_eq!((row.state.as_str(), row.attempts), ("abandoned", 10));
        assert_eq!(row.payload, "", "an abandoned code is not kept");
        assert!(row.last_error.is_some());
        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_mail_older_than_its_code_is_abandoned_unsent() {
        let (db, backend, sender) = setup().await;
        let (late, _) = queued(&backend, "late@x.test").await;
        let row = only_row(&backend, &late).await;
        set(&db, &row.id, 2, &ago(1), &ago(16)).await;
        let (fresh, _) = queued(&backend, "fresh@x.test").await;
        let row = only_row(&backend, &fresh).await;
        set(&db, &row.id, 2, &ago(1), &ago(14)).await;

        drain_once(&backend, &sender).await.unwrap();
        let row = only_row(&backend, &late).await;
        assert_eq!((row.state.as_str(), row.attempts), ("abandoned", 3));
        assert_eq!(row.payload, "");
        assert!(row.last_error.as_deref().unwrap().contains("expired"));
        assert_eq!(only_row(&backend, &fresh).await.state, "sent");
        let sent = sender.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, fresh, "the expired code never went out");
    }

    /// Never answers.
    struct Hung;

    impl Sender for Hung {
        async fn send(&self, _: &str, _: &str, _: &str) -> Result<()> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_send_that_hangs_times_out_and_is_retried() {
        let (_, backend, _) = setup().await;
        let (email, _) = queued(&backend, "hang@x.test").await;
        let row = only_row(&backend, &email).await;
        let lease = claim(&backend.db, &row).await.unwrap().unwrap();
        deliver(&backend, &Hung, row, &lease, Duration::from_millis(50)).await;
        let row = only_row(&backend, &email).await;
        assert_eq!((row.state.as_str(), row.attempts), ("queued", 1));
        assert!(
            row.last_error.as_deref().unwrap().contains("no answer"),
            "{:?}",
            row.last_error
        );
    }

    #[tokio::test]
    async fn a_result_is_written_only_under_the_workers_own_lease() {
        let (db, backend, _) = setup().await;
        let (email, _) = queued(&backend, "lapse@x.test").await;
        let row = only_row(&backend, &email).await;
        let first = claim(&db, &row).await.unwrap().expect("claimed");
        // The first lease runs out and a second worker claims the row.
        set(&db, &row.id, 0, &ago(1), &row.created_at).await;
        let again = only_row(&backend, &email).await;
        let second = claim(&db, &again).await.unwrap().expect("claimed again");
        assert_ne!(first, second);

        record(&db, &row, &first, Outcome::Failed("late".into()))
            .await
            .unwrap();
        record(&db, &row, &first, Outcome::Sent).await.unwrap();
        let stored = only_row(&backend, &email).await;
        assert_eq!(
            (stored.state.as_str(), stored.attempts, stored.last_error),
            ("queued", 0, None),
            "the lapsed worker wrote nothing"
        );
        assert_eq!(stored.next_attempt_at, second);
        assert!(!stored.payload.is_empty());

        record(&db, &again, &second, Outcome::Sent).await.unwrap();
        assert_eq!(only_row(&backend, &email).await.state, "sent");
    }

    #[tokio::test]
    async fn the_smtp_sender_refuses_when_mail_is_disabled() {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = None;
        let err = Smtp::new(&cfg)
            .send(
                "a@x.test",
                "Use code H8CV2PW5 to verify your account",
                "H8CV2PW5\n",
            )
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("H8CV2PW5"));
        cfg.email = Some(
            serde_json::from_str(r#"{"enabled":false,"provider":"sendgrid","api_key":""}"#)
                .unwrap(),
        );
        assert!(Smtp::new(&cfg).send("a@x.test", "s", "b").await.is_err());
    }

    #[tokio::test]
    async fn a_leased_row_is_sent_once() {
        let (_, backend, sender) = setup().await;
        let (email, _) = queued(&backend, "lease@x.test").await;
        let row = only_row(&backend, &email).await;
        assert!(claim(&backend.db, &row).await.unwrap().is_some());
        assert!(
            claim(&backend.db, &row).await.unwrap().is_none(),
            "a second worker holding the same snapshot loses"
        );
        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 0, "leased");

        let (email, _) = queued(&backend, "race@x.test").await;
        let (a, b) = tokio::join!(drain_once(&backend, &sender), drain_once(&backend, &sender));
        assert_eq!(a.unwrap() + b.unwrap(), 1, "a lost claim does not count");
        assert_eq!(sender.count(), 1);
        assert_eq!(only_row(&backend, &email).await.state, "sent");
    }

    #[tokio::test]
    async fn the_courier_backlog_counts_queued_and_abandoned_mail() {
        let (db, backend, sender) = setup().await;
        for i in 0..3 {
            queued(&backend, &format!("q{i}@x.test")).await;
        }
        assert_eq!(
            backend
                .courier_backlog(CourierStatus::Queued, 100)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            backend
                .courier_backlog(CourierStatus::Queued, 2)
                .await
                .unwrap(),
            2,
            "capped like Kratos's first page"
        );
        assert_eq!(
            backend
                .courier_backlog(CourierStatus::Abandoned, 100)
                .await
                .unwrap(),
            0
        );
        let row = only_row(&backend, "q0@x.test").await;
        set(&db, &row.id, 9, &ago(1), &row.created_at).await;
        sender.fail.store(true, Ordering::SeqCst);
        drain_once(&backend, &sender).await.unwrap();
        assert_eq!(
            backend
                .courier_backlog(CourierStatus::Abandoned, 100)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            backend
                .courier_backlog(CourierStatus::Queued, 100)
                .await
                .unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn the_worker_sends_as_soon_as_a_code_is_queued_and_stops_on_shutdown() {
        let (_, backend, sender) = setup().await;
        let shutdown = CancellationToken::new();
        backend.mail_worker.last_beat_ago(600);
        let task = spawn_worker(backend.clone(), sender.clone(), shutdown.clone());
        tokio::time::timeout(Duration::from_secs(2), async {
            while backend.mail_worker.seconds_since_last_tick() > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first drain beats the heartbeat");
        queued(&backend, "wake@x.test").await;
        tokio::time::timeout(Duration::from_secs(TICK_SECS / 2), async {
            while sender.count() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("sent before the next tick");
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the worker exits on shutdown")
            .unwrap();
    }

    #[tokio::test]
    async fn readyz_reports_a_stale_mail_worker() {
        use axum::extract::State;
        let (db, backend, _) = setup().await;
        let state = crate::state::AppState::for_test(
            AppConfig::test_fixture(),
            db,
            backend.clone(),
            &[0x42; 32],
        );
        let body = |resp: axum::response::Response| async move {
            let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        };
        assert_eq!(
            body(crate::app::readyz(State(state.clone())).await).await,
            "ready"
        );
        backend.mail_worker.last_beat_ago(60);
        let degraded = body(crate::app::readyz(State(state)).await).await;
        assert!(
            degraded.starts_with("ready (degraded: mail worker stale, 6"),
            "{degraded}"
        );
    }

    const EVERY_NOTICE: [Notice; 9] = [
        Notice::PasswordChanged,
        Notice::SecondFactorAdded,
        Notice::SecondFactorRemoved,
        Notice::PasskeyAdded,
        Notice::PasskeyRemoved,
        Notice::RecoveryCompleted,
        Notice::AddressChanged,
        Notice::ProviderLinked,
        Notice::ProviderUnlinked,
    ];

    async fn verified_row(backend: &NativeBackend, email: &str) -> IdentityRow {
        let id = identity_with_password(&backend.db, email, true).await;
        super::super::store::row_by_id(&backend.db, &id)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn notice_carries_no_code() {
        let (_, backend, sender) = setup().await;
        let row = verified_row(&backend, "note@x.test").await;
        for notice in EVERY_NOTICE {
            backend.queue_notice(&row, notice).await;
        }
        let rows = backend.outbox_for("note@x.test").await.unwrap();
        assert_eq!(rows.len(), EVERY_NOTICE.len());
        for row in &rows {
            assert_eq!(
                (row.kind.as_str(), row.state.as_str()),
                ("notice", "queued")
            );
            assert!(!row.payload.contains("notice"), "the payload is sealed");
        }
        assert_eq!(backend.notices("note@x.test").await, EVERY_NOTICE);
        assert!(
            backend.mailed("note@x.test").await.is_empty(),
            "no code mail"
        );

        drain_once(&backend, &sender).await.unwrap();
        let sent = sender.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), EVERY_NOTICE.len());
        let mut subjects = Vec::new();
        for (to, subject, body) in &sent {
            assert_eq!(to, "note@x.test");
            assert_eq!(first_code(subject), None, "{subject}");
            assert_eq!(first_code(body), None, "{body}");
            for taken in [
                "verify your account",
                "recover access",
                "Confirm your email",
            ] {
                assert!(!subject.contains(taken), "{subject}");
            }
            assert!(
                body.contains("Test account") && body.contains(" UTC."),
                "{body}"
            );
            let closing = if subject == "Your email address was changed" {
                "If this was not you, contact the administrator of Test.\n"
            } else {
                "If this was not you, recover your account at http://localhost:3000/recovery\n"
            };
            assert!(body.ends_with(closing), "{body}");
            assert!(!body.contains('?') && !body.contains('!'), "{body}");
            subjects.push(subject.clone());
        }
        subjects.sort();
        subjects.dedup();
        assert_eq!(subjects.len(), EVERY_NOTICE.len(), "one subject per event");

        let (subject, body) = notice_mail(
            Notice::PasswordChanged,
            "Test",
            "http://localhost:3000",
            None,
            "2026-12-09T14:03:27.123456+00:00",
        );
        assert_eq!(subject, "Your password was changed");
        assert_eq!(
            body,
            "The password of your Test account was changed at 2026-12-09 14:03 UTC.\n\nIf this was not you, recover your account at http://localhost:3000/recovery\n"
        );
        let (subject, body) = notice_mail(
            Notice::ProviderLinked,
            "Test",
            "http://localhost:3000",
            None,
            "2026-12-09T14:03:27.123456+00:00",
        );
        assert_eq!(subject, "A sign-in provider was linked to your account");
        assert_eq!(
            body,
            "A sign-in provider was linked to your Test account at 2026-12-09 14:03 UTC.\n\nIf this was not you, recover your account at http://localhost:3000/recovery\n"
        );
    }

    #[tokio::test]
    async fn the_address_change_notice_names_the_support_address_when_set() {
        let db = crate::db::test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.brand.support_email = Some("help@x.test".to_string());
        let backend = NativeBackend::new(&cfg, &db, &Secrets::single(&[0x42; 32]));
        let sender: Arc<Recorder> = Arc::default();
        let row = verified_row(&backend, "moved@x.test").await;
        backend.queue_notice(&row, Notice::AddressChanged).await;
        backend.queue_notice(&row, Notice::PasswordChanged).await;
        drain_once(&backend, &sender).await.unwrap();
        let sent = sender.sent.lock().unwrap().clone();
        for (_, subject, body) in &sent {
            let closing = if subject == "Your email address was changed" {
                "If this was not you, contact help@x.test.\n"
            } else {
                "If this was not you, recover your account at http://localhost:3000/recovery, or contact help@x.test.\n"
            };
            assert!(body.ends_with(closing), "{body}");
        }
        assert_eq!(sent.len(), 2);

        let (_, body) = notice_mail(
            Notice::PasswordChanged,
            "Test",
            "http://localhost:3000",
            Some("help@x.test"),
            "2026-12-09T14:03:27.123456+00:00",
        );
        assert_eq!(
            body,
            "The password of your Test account was changed at 2026-12-09 14:03 UTC.\n\nIf this was not you, recover your account at http://localhost:3000/recovery, or contact help@x.test.\n"
        );
        let (_, body) = notice_mail(
            Notice::PasskeyRemoved,
            "Test",
            "http://localhost:3000",
            Some("help@x.test"),
            "2026-12-09T14:03:27.123456+00:00",
        );
        assert_eq!(
            body,
            "A passkey was removed from your Test account at 2026-12-09 14:03 UTC.\n\nIf this was not you, recover your account at http://localhost:3000/recovery, or contact help@x.test.\n"
        );
    }

    #[tokio::test]
    async fn notice_is_not_expired_after_15_minutes() {
        let (db, backend, sender) = setup().await;
        let row = verified_row(&backend, "slow@x.test").await;
        backend.queue_notice(&row, Notice::PasswordChanged).await;
        let queued = only_row(&backend, "slow@x.test").await;
        set(&db, &queued.id, 0, &ago(1), &ago(60)).await;

        sender.fail.store(true, Ordering::SeqCst);
        drain_once(&backend, &sender).await.unwrap();
        let retried = only_row(&backend, "slow@x.test").await;
        assert_eq!((retried.state.as_str(), retried.attempts), ("queued", 1));
        assert!(retried.last_error.as_deref().unwrap().contains("451"));

        set(&db, &queued.id, 1, &ago(1), &ago(60)).await;
        sender.fail.store(false, Ordering::SeqCst);
        drain_once(&backend, &sender).await.unwrap();
        let sent = only_row(&backend, "slow@x.test").await;
        assert_eq!((sent.state.as_str(), sent.attempts), ("sent", 2));
        assert_eq!(sent.payload, "");
        assert_eq!(sender.count(), 1);
    }

    #[tokio::test]
    async fn no_notice_goes_to_an_unverified_address() {
        let (_, backend, _) = setup().await;
        let id = identity_with_password(&backend.db, "unproven@x.test", false).await;
        let row = super::super::store::row_by_id(&backend.db, &id)
            .await
            .unwrap()
            .unwrap();
        backend.queue_notice(&row, Notice::PasswordChanged).await;
        assert!(
            backend
                .outbox_for("unproven@x.test")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_queued_notice_is_resealed() {
        let db = crate::db::test_pool().await;
        let (old, new) = ([0x42; 32], [0x24; 32]);
        let cfg = AppConfig::test_fixture();
        let before = NativeBackend::new(&cfg, &db, &Secrets::single(&old));
        let row = verified_row(&before, "reseal@x.test").await;
        before.queue_notice(&row, Notice::PasskeyAdded).await;

        let both = Secrets::new(vec![new.as_slice().into(), old.as_slice().into()]);
        let tally = super::super::reseal_mail(&db, &both).await.unwrap();
        assert_eq!((tally.resealed, tally.unreadable), (1, 0));
        let after = NativeBackend::new(&cfg, &db, &Secrets::single(&new));
        assert_eq!(after.notices("reseal@x.test").await, [Notice::PasskeyAdded]);
        assert!(before.notices("reseal@x.test").await.is_empty());
    }

    #[test]
    fn backoff_starts_at_ten_seconds_and_doubles_to_five_minutes() {
        let steps: Vec<i64> = (1..=8).map(backoff_secs).collect();
        assert_eq!(steps, [10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(backoff_secs(0), 10);
        assert_eq!(backoff_secs(i32::MAX), 300);
    }
}
