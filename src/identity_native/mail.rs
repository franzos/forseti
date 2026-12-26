//! Verification, recovery and notice mail: outbox rows queued with their code and locale, and the
//! worker that renders them through [`MailTemplates`](super::mail_templates::MailTemplates) and
//! sends them through [`crate::mailer`].

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use futures_util::StreamExt;
use polymail::SendError;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::codes::Purpose;
use super::mail_templates::{Mail, Rendered};
use super::store::IdentityRow;
use super::{NativeBackend, RequestMeta};
use crate::db::DbPool;
use crate::db_interact;
use crate::locale::{LanguageIdentifier, SUPPORTED};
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
/// Attempts of a mail with a code; a notice has [`NOTICE_RETRY_HOURS`] instead.
const MAX_ATTEMPTS: i32 = 10;
/// A notice is retried this long after it was queued.
const NOTICE_RETRY_HOURS: i64 = 24;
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
    /// `None` renders in `en`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
}

/// `identity_mail_outbox.kind` of a notice.
const NOTICE: &str = "notice";

/// A change to an account that its owner is told about by mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    PasswordDisabled,
}

impl Notice {
    pub(super) const ALL: [Notice; 10] = [
        Notice::PasswordChanged,
        Notice::SecondFactorAdded,
        Notice::SecondFactorRemoved,
        Notice::PasskeyAdded,
        Notice::PasskeyRemoved,
        Notice::RecoveryCompleted,
        Notice::AddressChanged,
        Notice::ProviderLinked,
        Notice::ProviderUnlinked,
        Notice::PasswordDisabled,
    ];

    /// The serde name, which is also the mail template directory.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Notice::PasswordChanged => "password_changed",
            Notice::SecondFactorAdded => "second_factor_added",
            Notice::SecondFactorRemoved => "second_factor_removed",
            Notice::PasskeyAdded => "passkey_added",
            Notice::PasskeyRemoved => "passkey_removed",
            Notice::RecoveryCompleted => "recovery_completed",
            Notice::AddressChanged => "address_changed",
            Notice::ProviderLinked => "provider_linked",
            Notice::ProviderUnlinked => "provider_unlinked",
            Notice::PasswordDisabled => "password_disabled",
        }
    }
}

/// `created_at` as `YYYY-MM-DD HH:MM` in UTC, or unchanged when it does not parse.
pub(super) fn changed_at(created_at: &str) -> String {
    DateTime::parse_from_rfc3339(created_at).map_or_else(
        |_| created_at.to_string(),
        |t| t.with_timezone(&Utc).format("%Y-%m-%d %H:%M").to_string(),
    )
}

/// The sealed payload of a notice.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct NoticePayload {
    notice: Notice,
    /// `None` renders in `en`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
}

/// One mail as it goes out; without `html` it is text only.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Message {
    pub(crate) to: String,
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: Option<String>,
}

/// The locale of a mail: the identity's `preferred_language`, else the locale of the request that
/// queues it, else `en`.
pub(super) fn mail_locale(
    identity: Option<&IdentityRow>,
    req: Option<&RequestMeta>,
) -> LanguageIdentifier {
    identity
        .and_then(|row| row.preferred_language.as_deref())
        .and_then(|tag| tag.parse::<LanguageIdentifier>().ok())
        .filter(|tag| SUPPORTED.contains(&tag.language.as_str()))
        .or_else(|| req.map(|r| r.locale.clone()))
        .unwrap_or_else(crate::locale::default_locale)
}

/// The locale sealed with a mail.
fn sealed_locale(tag: Option<&str>) -> LanguageIdentifier {
    tag.and_then(|t| t.parse().ok())
        .unwrap_or_else(crate::locale::default_locale)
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

impl NativeBackend {
    /// The queued mail for `code`. Verification mail links to the flow with the code; recovery
    /// and sign-in mail carry the code only.
    pub(super) fn outbox_row(
        &self,
        purpose: Purpose,
        identity_id: Option<&str>,
        recipient: &str,
        flow_id: &str,
        code: &str,
        locale: &LanguageIdentifier,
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
            locale: Some(locale.to_string()),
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

    /// Queue `notice` to the address `row` holds, when that address is verified, in the
    /// [`mail_locale`] of `row` and `req`. Runs after the change is stored; a failure is logged and
    /// not returned.
    pub(super) async fn queue_notice(
        &self,
        row: &IdentityRow,
        notice: Notice,
        req: Option<&RequestMeta>,
    ) {
        if row.email_verified_at.is_none() {
            return;
        }
        let id = uuid::Uuid::new_v4().to_string();
        let payload = NoticePayload {
            notice,
            locale: Some(mail_locale(Some(row), req).to_string()),
        };
        let plain = serde_json::to_vec(&payload).expect("notice serialises");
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

    fn open_notice(&self, row: &OutboxRow) -> Option<NoticePayload> {
        let plain = self.keys.seal.open(SEAL_PAYLOAD, &row.id, &row.payload)?;
        serde_json::from_slice(&plain).ok()
    }

    /// `row` rendered in the locale sealed with it, or why it cannot be.
    fn render(&self, row: &OutboxRow) -> Result<Rendered, Outcome> {
        let rendered = if row.kind == NOTICE {
            let payload = self.open_notice(row).ok_or(Outcome::Unreadable)?;
            let recovery_url = format!("{}/recovery", self.self_url);
            let mail = Mail::Notice {
                notice: payload.notice,
                created_at: &row.created_at,
                recovery_url: &recovery_url,
            };
            let locale = sealed_locale(payload.locale.as_deref());
            self.mail_templates.render(&mail, &locale)
        } else {
            let purpose = Purpose::parse(&row.kind).ok_or(Outcome::Unreadable)?;
            let payload = self.open_payload(row).ok_or(Outcome::Unreadable)?;
            let code = payload.code.as_str();
            let mail = match (purpose, payload.link.as_deref()) {
                (Purpose::Verification, Some(link)) => Mail::VerificationCode { code, link },
                (Purpose::Verification, None) => return Err(Outcome::Unreadable),
                (Purpose::Recovery, _) => Mail::RecoveryCode { code },
                (Purpose::Login, _) => Mail::LoginCode { code },
            };
            let locale = sealed_locale(payload.locale.as_deref());
            self.mail_templates.render(&mail, &locale)
        };
        rendered.map_err(|e| Outcome::Failed(format!("mail template: {e}")))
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
    fn send(&self, message: &Message) -> impl Future<Output = Result<()>> + Send;
}

/// [`Sender`] over the shared `[email]` transport.
pub(crate) struct EmailSender {
    transport: Arc<crate::mailer::Transport>,
}

impl EmailSender {
    pub(crate) fn new(transport: Arc<crate::mailer::Transport>) -> Self {
        Self { transport }
    }
}

impl Sender for EmailSender {
    async fn send(&self, message: &Message) -> Result<()> {
        // The mailer logs the subject, which can hold the code, when mail is off.
        if !self.transport.is_enabled() {
            anyhow::bail!("[email] is disabled");
        }
        let (to, subject) = (&message.to, &message.subject);
        match &message.html {
            Some(html) => {
                self.transport
                    .send_multipart(to, subject, &message.text, html)
                    .await
            }
            None => self.transport.send_text(to, subject, &message.text).await,
        }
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

#[derive(Debug)]
enum Outcome {
    Sent,
    Failed(String),
    /// The recipient's mailbox was refused for good (RFC 5321 section 4.2.1).
    Refused(String),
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
        Ok(message) => {
            let send = sender.send(&message);
            match tokio::time::timeout(send_timeout, send).await {
                Ok(Ok(())) => Outcome::Sent,
                Ok(Err(e)) if row.kind == NOTICE && mailbox_refused(&e) => {
                    Outcome::Refused(format!("{e:#}"))
                }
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

/// Whether `e` is a hard bounce whose enhanced status (RFC 3463) names a dead mailbox. The reply
/// code alone may also mean a refused relay, sender or quota.
fn mailbox_refused(e: &anyhow::Error) -> bool {
    let Some(SendError::HardBounce(reply)) = e.downcast_ref() else {
        return false;
    };
    reply.split_whitespace().any(|word| {
        matches!(
            word,
            "5.1.1" | "5.1.2" | "5.1.3" | "5.1.6" | "5.1.10" | "5.2.1"
        )
    })
}

/// The mail `row` sends, or why it cannot go out. A notice carries no code, so it does not expire.
fn compose(backend: &NativeBackend, row: &OutboxRow) -> Result<Message, Outcome> {
    if row.kind != NOTICE && aged_out(&row.created_at, Utc::now(), super::codes::code_lifespan()) {
        return Err(Outcome::Expired);
    }
    let rendered = backend.render(row)?;
    Ok(Message {
        to: row.recipient.clone(),
        subject: rendered.subject,
        text: rendered.text,
        html: rendered.html,
    })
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
        Outcome::Failed(e) if row.kind == NOTICE => {
            let limit = chrono::Duration::hours(NOTICE_RETRY_HOURS);
            (e, aged_out(&row.created_at, now, limit))
        }
        Outcome::Failed(e) => (e, attempts >= MAX_ATTEMPTS),
        Outcome::Refused(e) => (e, true),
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

/// `limit` or more after `created_at`. An unparseable `created_at` counts as aged out, so a poison
/// row cannot retry forever.
fn aged_out(created_at: &str, now: DateTime<Utc>, limit: chrono::Duration) -> bool {
    DateTime::parse_from_rfc3339(created_at).map_or(true, |t| now - t.with_timezone(&Utc) >= limit)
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
                Purpose::parse(&row.kind)?;
                let code = self.open_payload(row)?.code;
                let rendered = self.render(row).ok()?;
                Some(Mailed {
                    subject: rendered.subject,
                    body: rendered.text,
                    code,
                })
            })
            .collect()
    }

    /// The HTML part of each mail to `recipient` whose payload still opens, oldest first; text-only
    /// mail is left out.
    pub(super) async fn html_of(&self, recipient: &str) -> Vec<String> {
        self.outbox_for(recipient)
            .await
            .expect("outbox readable")
            .iter()
            .filter_map(|row| self.render(row).ok()?.html)
            .collect()
    }

    /// Notices queued to `recipient` whose payload still opens, oldest first.
    pub(super) async fn notices(&self, recipient: &str) -> Vec<Notice> {
        self.outbox_for(recipient)
            .await
            .expect("outbox readable")
            .iter()
            .filter(|row| row.kind == NOTICE)
            .filter_map(|row| self.open_notice(row).map(|p| p.notice))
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
    use crate::config::AppConfig;
    use crate::identity_native::test_support::identity_with_password;
    use crate::secrets::Secrets;

    /// Records every send; fails while `fail` is set.
    #[derive(Default)]
    struct Recorder {
        sent: Mutex<Vec<Message>>,
        fail: AtomicBool,
    }

    impl Sender for Arc<Recorder> {
        async fn send(&self, message: &Message) -> Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                anyhow::bail!("smtp: 451 try again later");
            }
            self.sent.lock().unwrap().push(message.clone());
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
        let en = crate::locale::default_locale();
        backend
            .send_code(&flow.row.id, Purpose::Verification, &id, email, &en)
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
        let en = crate::locale::default_locale();
        let row = backend.outbox_row(
            Purpose::Verification,
            Some("i-1"),
            "a@x.test",
            "flow 1",
            "7K3M9QXA",
            &en,
        );
        assert!(!row.payload.contains("7K3M9QXA"), "the payload is sealed");
        assert_eq!((row.state.as_str(), row.attempts), ("queued", 0));
        assert_eq!(
            backend.open_payload(&row).unwrap().locale.as_deref(),
            Some("en")
        );
        let mail = compose(&backend, &row).unwrap();
        assert_eq!(mail.to, "a@x.test");
        assert_eq!(mail.subject, "Use code 7K3M9QXA to verify your account");
        assert_eq!(
            mail.text,
            "7K3M9QXA\n\nhttp://localhost:3000/self-service/verification?flow=flow+1&code=7K3M9QXA\n"
        );
        assert_eq!(first_code(&mail.text), Some("7K3M9QXA"));
        assert!(mail.html.unwrap().contains("<bdi>7K3M9QXA</bdi>"));

        let row = backend.outbox_row(
            Purpose::Recovery,
            Some("i-1"),
            "a@x.test",
            "flow-2",
            "R4ND0MZ9",
            &"de".parse().unwrap(),
        );
        let mail = compose(&backend, &row).unwrap();
        assert_eq!(mail.text.lines().next(), Some("R4ND0MZ9"));
        assert!(!mail.text.contains("http"), "recovery mail carries no link");
        assert!(mail.html.unwrap().contains("lang=\"de\""));

        let mut moved = row.clone();
        moved.id = "another-row".into();
        assert!(backend.open_payload(&moved).is_none(), "bound to its row");
    }

    #[tokio::test]
    async fn a_sent_mail_is_marked_sent_and_its_payload_blanked() {
        let (_, backend, sender) = setup().await;
        let (email, _) = queued(&backend, "sent@x.test").await;
        let code = backend.mailed(&email).await[0].code.clone();
        let html = backend.html_of(&email).await;
        assert_eq!(html.len(), 1);
        assert!(html[0].contains(&format!("<bdi>{code}</bdi>")));
        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 1);
        let sent = sender.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to, email);
        assert_eq!(
            sent[0].subject,
            format!("Use code {code} to verify your account")
        );
        assert!(sent[0].text.starts_with(&format!("{code}\n\n")));
        assert_eq!(sent[0].html.as_ref(), Some(&html[0]), "multipart");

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
        assert_eq!(sent[0].to, fresh, "the expired code never went out");
    }

    /// Never answers.
    struct Hung;

    impl Sender for Hung {
        async fn send(&self, _: &Message) -> Result<()> {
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
    async fn the_email_sender_refuses_when_mail_is_disabled() {
        let mut cfg = AppConfig::test_fixture();
        cfg.email = None;
        let sender = |cfg: &AppConfig| {
            EmailSender::new(Arc::new(crate::mailer::Transport::new(cfg).unwrap()))
        };
        let mut message = Message {
            to: "a@x.test".into(),
            subject: "Use code H8CV2PW5 to verify your account".into(),
            text: "H8CV2PW5\n".into(),
            html: Some("<bdi>H8CV2PW5</bdi>".into()),
        };
        let err = sender(&cfg).send(&message).await.unwrap_err();
        assert!(!format!("{err:#}").contains("H8CV2PW5"));
        cfg.email = Some(
            serde_json::from_str(r#"{"enabled":false,"provider":"sendgrid","api_key":""}"#)
                .unwrap(),
        );
        let disabled = sender(&cfg);
        assert!(disabled.send(&message).await.is_err());
        message.html = None;
        assert!(disabled.send(&message).await.is_err());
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

    const EVERY_NOTICE: [Notice; 10] = Notice::ALL;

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
            backend.queue_notice(&row, notice, None).await;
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
        for Message {
            to,
            subject,
            text: body,
            ..
        } in &sent
        {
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
    }

    #[tokio::test]
    async fn the_address_change_notice_names_the_support_address_when_set() {
        let db = crate::db::test_pool().await;
        let mut cfg = crate::config::AppConfig::test_fixture();
        cfg.brand.support_email = Some("help@x.test".to_string());
        let backend = NativeBackend::new(&cfg, &db, &Secrets::single(&[0x42; 32]));
        let sender: Arc<Recorder> = Arc::default();
        let row = verified_row(&backend, "moved@x.test").await;
        backend
            .queue_notice(&row, Notice::AddressChanged, None)
            .await;
        backend
            .queue_notice(&row, Notice::PasswordChanged, None)
            .await;
        drain_once(&backend, &sender).await.unwrap();
        let sent = sender.sent.lock().unwrap().clone();
        for Message {
            subject,
            text: body,
            ..
        } in &sent
        {
            let closing = if subject == "Your email address was changed" {
                "If this was not you, contact help@x.test.\n"
            } else {
                "If this was not you, recover your account at http://localhost:3000/recovery, or contact help@x.test.\n"
            };
            assert!(body.ends_with(closing), "{body}");
        }
        assert_eq!(sent.len(), 2);
    }

    #[tokio::test]
    async fn notice_is_not_expired_after_15_minutes() {
        let (db, backend, sender) = setup().await;
        let row = verified_row(&backend, "slow@x.test").await;
        backend
            .queue_notice(&row, Notice::PasswordChanged, None)
            .await;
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
    async fn a_notice_is_retried_for_a_day_whatever_its_attempts() {
        let (db, backend, sender) = setup().await;
        let row = verified_row(&backend, "day@x.test").await;
        backend
            .queue_notice(&row, Notice::PasswordChanged, None)
            .await;
        let id = only_row(&backend, "day@x.test").await.id;
        sender.fail.store(true, Ordering::SeqCst);

        set(&db, &id, 200, &ago(1), &ago(23 * 60 + 59)).await;
        drain_once(&backend, &sender).await.unwrap();
        let young = only_row(&backend, "day@x.test").await;
        assert_eq!((young.state.as_str(), young.attempts), ("queued", 201));

        set(&db, &id, 3, &ago(1), &ago(24 * 60)).await;
        drain_once(&backend, &sender).await.unwrap();
        let old = only_row(&backend, "day@x.test").await;
        assert_eq!((old.state.as_str(), old.attempts), ("abandoned", 4));
        assert_eq!(old.payload, "");
    }

    /// An SMTP server that answers `command` with `reply` and accepts everything else.
    async fn smtp_answering(command: &'static str, reply: &'static str) -> EmailSender {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (read, mut write) = stream.split();
                    let mut lines = BufReader::new(read).lines();
                    let mut answer = "220 stub";
                    loop {
                        let line = format!("{answer}\r\n");
                        if write.write_all(line.as_bytes()).await.is_err() {
                            return;
                        }
                        let Ok(Some(line)) = lines.next_line().await else {
                            return;
                        };
                        answer = if line.starts_with(command) {
                            reply
                        } else {
                            "250 stub"
                        };
                    }
                });
            }
        });
        let mut cfg = AppConfig::test_fixture();
        let email = serde_json::json!({
            "from_address": "noreply@forseti.test",
            "provider": "smtp",
            "host": "127.0.0.1",
            "port": port,
            "tls": "none",
        });
        cfg.email = Some(serde_json::from_value(email).unwrap());
        EmailSender::new(Arc::new(crate::mailer::Transport::new(&cfg).unwrap()))
    }

    #[tokio::test]
    async fn a_notice_to_a_refused_mailbox_is_abandoned_after_one_try() {
        for (command, reply, state) in [
            ("RCPT", "550 5.1.1 <gone@x.test>: User unknown", "abandoned"),
            ("RCPT", "550 5.2.1 Mailbox disabled", "abandoned"),
            ("RCPT", "550 No such user here", "queued"),
            ("RCPT", "550 relay not permitted", "queued"),
            ("RCPT", "550 #5.7.1 Relaying denied", "queued"),
            ("RCPT", "451 4.3.0 Try again later", "queued"),
            ("RCPT", "552 5.2.2 Mailbox full", "queued"),
            ("RCPT", "550 5.2.2 Mailbox full", "queued"),
            ("MAIL", "553 5.7.1 Sender address rejected", "queued"),
            ("MAIL", "550 5.4.5 Daily sending quota exceeded", "queued"),
            ("MAIL", "530 5.7.0 Authentication required", "queued"),
        ] {
            let (_, backend, _) = setup().await;
            let sender = smtp_answering(command, reply).await;
            let row = verified_row(&backend, "gone@x.test").await;
            backend
                .queue_notice(&row, Notice::PasswordChanged, None)
                .await;
            queued(&backend, "code@x.test").await;
            assert_eq!(drain_once(&backend, &sender).await.unwrap(), 2, "{reply}");

            let notice = only_row(&backend, "gone@x.test").await;
            assert_eq!(
                (notice.state.as_str(), notice.attempts),
                (state, 1),
                "{reply}"
            );
            assert_eq!(notice.payload.is_empty(), state == "abandoned", "{reply}");
            let error = notice.last_error.unwrap();
            assert!(error.starts_with("email send failed: "), "{error}");
            assert!(error.ends_with(&reply[4..]), "{error}");
            assert_eq!(error.matches(&reply[4..]).count(), 1, "{error}");
            let code = only_row(&backend, "code@x.test").await;
            assert_eq!(
                (code.state.as_str(), code.attempts),
                ("queued", 1),
                "{reply}"
            );
        }
    }

    #[tokio::test]
    async fn no_notice_goes_to_an_unverified_address() {
        let (_, backend, _) = setup().await;
        let id = identity_with_password(&backend.db, "unproven@x.test", false).await;
        let row = super::super::store::row_by_id(&backend.db, &id)
            .await
            .unwrap()
            .unwrap();
        backend
            .queue_notice(&row, Notice::PasswordChanged, None)
            .await;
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
        before.queue_notice(&row, Notice::PasskeyAdded, None).await;

        let both = Secrets::new(vec![new.as_slice().into(), old.as_slice().into()]);
        let tally = super::super::reseal_mail(&db, &both).await.unwrap();
        assert_eq!((tally.resealed, tally.unreadable), (1, 0));
        let after = NativeBackend::new(&cfg, &db, &Secrets::single(&new));
        assert_eq!(after.notices("reseal@x.test").await, [Notice::PasskeyAdded]);
        assert!(before.notices("reseal@x.test").await.is_empty());
    }

    /// Replace the sealed payload of `id` with `plain`.
    async fn reseal_as(backend: &NativeBackend, id: &str, plain: &serde_json::Value) {
        let sealed = backend
            .keys
            .seal
            .seal(SEAL_PAYLOAD, id, &serde_json::to_vec(plain).unwrap());
        let id = id.to_string();
        let run = async {
            Ok::<_, anyhow::Error>(db_interact!(backend.db, |c| {
                diesel::update(identity_mail_outbox::table.find(&id))
                    .set(identity_mail_outbox::payload.eq(&sealed))
                    .execute(c)
            })?)
        };
        run.await.unwrap();
    }

    #[tokio::test]
    async fn a_payload_sealed_without_a_locale_goes_out_in_english() {
        let (_, backend, sender) = setup().await;
        let (email, _) = queued(&backend, "old@x.test").await;
        let code = only_row(&backend, &email).await;
        reseal_as(
            &backend,
            &code.id,
            &serde_json::json!({
                "code": "7K3M9QXA",
                "link": "http://localhost:3000/self-service/verification?flow=f&code=7K3M9QXA",
            }),
        )
        .await;
        let mut row = verified_row(&backend, "oldnote@x.test").await;
        row.preferred_language = Some("de".into());
        backend
            .queue_notice(&row, Notice::PasswordChanged, None)
            .await;
        let notice = only_row(&backend, "oldnote@x.test").await;
        reseal_as(
            &backend,
            &notice.id,
            &serde_json::json!({ "notice": "password_changed" }),
        )
        .await;

        assert_eq!(drain_once(&backend, &sender).await.unwrap(), 2);
        let mut subjects: Vec<String> = sender
            .sent
            .lock()
            .unwrap()
            .iter()
            .map(|m| m.subject.clone())
            .collect();
        subjects.sort();
        assert_eq!(
            subjects,
            [
                "Use code 7K3M9QXA to verify your account",
                "Your password was changed"
            ]
        );
    }

    #[tokio::test]
    async fn the_mail_locale_is_the_identitys_then_the_requests_then_english() {
        let (_, backend, _) = setup().await;
        let mut row = verified_row(&backend, "lang@x.test").await;
        let fr = RequestMeta::with_locale("fr");
        let locale = |row: Option<&IdentityRow>, req| mail_locale(row, req).to_string();
        row.preferred_language = Some("de".into());
        assert_eq!(locale(Some(&row), Some(&fr)), "de");
        row.preferred_language = Some("ja".into());
        assert_eq!(locale(Some(&row), Some(&fr)), "fr", "unsupported");
        row.preferred_language = None;
        assert_eq!(locale(Some(&row), Some(&fr)), "fr");
        assert_eq!(locale(None, Some(&fr)), "fr");
        assert_eq!(locale(Some(&row), None), "en");
        assert_eq!(locale(None, None), "en");
    }

    #[test]
    fn backoff_starts_at_ten_seconds_and_doubles_to_five_minutes() {
        let steps: Vec<i64> = (1..=8).map(backoff_secs).collect();
        assert_eq!(steps, [10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(backoff_secs(0), 10);
        assert_eq!(backoff_secs(i32::MAX), 300);
    }
}
