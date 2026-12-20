//! Consecutive failed sign-in attempts per identity and authenticator. From the 10th each further
//! attempt waits a doubling delay, at the 100th the authenticator is disabled.

use anyhow::Result;
use chrono::{Duration, Utc};
use diesel::prelude::*;
use diesel::result::Error as DieselError;

use super::store::identity_lock;
use crate::db::{DbPool, rfc3339};
use crate::schema::{identity_auth_failures, identity_credentials, identity_webauthn_keys};
use crate::{db_interact, serialized_txn};

/// Failures after which the next attempt waits.
const WAIT_FROM: i32 = 10;
/// Failures that disable the authenticator.
const DISABLE_AT: i32 = 100;
const FIRST_WAIT_SECS: i64 = 60;
const LONGEST_WAIT_SECS: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Factor {
    Password,
    Totp,
    Webauthn,
    Lookup,
}

impl Factor {
    pub(super) const ALL: [Self; 4] = [Self::Password, Self::Totp, Self::Webauthn, Self::Lookup];

    fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Webauthn => "webauthn",
            Self::Lookup => "lookup",
        }
    }

    /// The `identity_credentials` kind behind a factor; WebAuthn keys live in their own table.
    fn credential_kind(self) -> Option<&'static str> {
        match self {
            Self::Password => Some("password"),
            Self::Totp => Some("totp"),
            Self::Lookup => Some("lookup_secret"),
            Self::Webauthn => None,
        }
    }

    /// The factor whose count a write of credential `kind` starts afresh.
    pub(super) fn of_credential(kind: &str) -> Option<Self> {
        [Self::Password, Self::Totp, Self::Lookup]
            .into_iter()
            .find(|f| f.credential_kind() == Some(kind))
    }
}

/// An attempt [`charge`] admitted and counted as a failure in advance.
#[derive(Debug)]
pub(super) struct Charge {
    identity_id: String,
    factor: Factor,
    /// `None` when nothing was counted: the identity is gone or has no such authenticator.
    counted: Option<Counted>,
}

impl Charge {
    pub(super) fn identity_id(&self) -> &str {
        &self.identity_id
    }

    /// Whether this charge disabled the password, its own or with a second factor; only the
    /// charge that reaches the limit does.
    pub(super) fn disables_password(&self) -> bool {
        self.counted.as_ref().is_some_and(|c| {
            (self.factor == Factor::Password && c.disabled.is_some())
                || c.password_disabled.is_some()
        })
    }
}

#[derive(Debug)]
struct Counted {
    before: Option<Snapshot>,
    failures: i32,
    /// The `disabled_at` this charge gave its own row by reaching the limit.
    disabled: Option<String>,
    /// The `disabled_at` this charge gave the password.
    password_disabled: Option<String>,
}

#[derive(Debug, Clone)]
struct Snapshot {
    failures: i32,
    retry_after: Option<String>,
    disabled_at: Option<String>,
}

/// The wait after `failures` consecutive failures.
fn delay(failures: i32) -> Option<Duration> {
    let doublings = u32::try_from(failures - WAIT_FROM).ok()?;
    let secs = FIRST_WAIT_SECS.saturating_mul(1 << doublings.min(6));
    Some(Duration::seconds(secs.min(LONGEST_WAIT_SECS)))
}

/// The `auth.login_failed` reason an attempt is refused with now; `None` when it may go ahead.
fn refusal(row: Option<&Snapshot>, now: &str) -> Option<&'static str> {
    let row = row?;
    if row.disabled_at.is_some() {
        Some("disabled")
    } else if row.retry_after.as_deref().is_some_and(|t| t > now) {
        Some("throttled")
    } else {
        None
    }
}

/// Admit an attempt with `factor` and count it as a failed one before it is verified, in one
/// step under the identity row lock, so concurrent attempts each see the count the one before
/// left. A refused attempt changes nothing; `Err` carries its reason. Settle the charge with
/// [`record_success`] or [`refund`]; a wrong credential leaves it as it is.
pub(super) async fn charge(
    db: &DbPool,
    identity_id: &str,
    factor: Factor,
) -> Result<Result<Charge, &'static str>> {
    count(db, identity_id, factor, false, false).await
}

/// [`charge`] for a second factor. With `password_first`, set when the session's password was
/// proven, the charge that disables `factor` disables an enabled password too, with the same
/// stamp (NIST SP 800-63B-4 3.2.2).
pub(super) async fn charge_second_factor(
    db: &DbPool,
    identity_id: &str,
    factor: Factor,
    password_first: bool,
) -> Result<Result<Charge, &'static str>> {
    count(db, identity_id, factor, false, password_first).await
}

/// `force` counts whatever the state and whether or not the authenticator is enrolled.
async fn count(
    db: &DbPool,
    identity_id: &str,
    factor: Factor,
    force: bool,
    password_first: bool,
) -> Result<Result<Charge, &'static str>> {
    let id = identity_id.to_string();
    let now = Utc::now();
    let stamp = rfc3339(now);
    let counted = serialized_txn!(
        db,
        Result<Option<Counted>, &'static str>,
        DieselError,
        |c| {
            if identity_lock(id.clone()).execute(c)? == 0 {
                return Ok(Ok(None));
            }
            let enrolled = match factor.credential_kind() {
                Some(kind) => diesel::select(diesel::dsl::exists(
                    identity_credentials::table
                        .filter(identity_credentials::identity_id.eq(&id))
                        .filter(identity_credentials::kind.eq(kind)),
                ))
                .get_result::<bool>(c)?,
                None => diesel::select(diesel::dsl::exists(
                    identity_webauthn_keys::table
                        .filter(identity_webauthn_keys::identity_id.eq(&id)),
                ))
                .get_result::<bool>(c)?,
            };
            if !enrolled && !force {
                return Ok(Ok(None));
            }
            let key = identity_auth_failures::table.find((&id, factor.as_str()));
            let before = key
                .select((
                    identity_auth_failures::failures,
                    identity_auth_failures::retry_after,
                    identity_auth_failures::disabled_at,
                ))
                .first::<(i32, Option<String>, Option<String>)>(c)
                .optional()?
                .map(|(failures, retry_after, disabled_at)| Snapshot {
                    failures,
                    retry_after,
                    disabled_at,
                });
            if let Some(reason) = refusal(before.as_ref(), &stamp).filter(|_| !force) {
                return Ok(Err(reason));
            }
            let failures = before.as_ref().map_or(0, |b| b.failures).saturating_add(1);
            let retry_after = delay(failures).map(|d| rfc3339(now + d));
            let disabled_at = before
                .as_ref()
                .and_then(|b| b.disabled_at.clone())
                .or_else(|| (failures >= DISABLE_AT).then(|| stamp.clone()));
            let disables_now = disabled_at.as_ref() == Some(&stamp);
            let mut password_disabled = None;
            if password_first && disables_now && factor != Factor::Password {
                let password = identity_auth_failures::table.find((&id, Factor::Password.as_str()));
                let disabled = password
                    .select(identity_auth_failures::disabled_at)
                    .first::<Option<String>>(c)
                    .optional()?;
                let stamped = match disabled {
                    Some(Some(_)) => 0,
                    Some(None) => diesel::update(password)
                        .set((
                            identity_auth_failures::disabled_at.eq(&stamp),
                            identity_auth_failures::updated_at.eq(&stamp),
                        ))
                        .execute(c)?,
                    None => diesel::insert_into(identity_auth_failures::table)
                        .values((
                            identity_auth_failures::identity_id.eq(&id),
                            identity_auth_failures::authenticator.eq(Factor::Password.as_str()),
                            identity_auth_failures::failures.eq(0),
                            identity_auth_failures::disabled_at.eq(&stamp),
                            identity_auth_failures::updated_at.eq(&stamp),
                        ))
                        .execute(c)?,
                };
                password_disabled = (stamped > 0).then(|| stamp.clone());
            }
            let values = (
                identity_auth_failures::failures.eq(failures),
                identity_auth_failures::retry_after.eq(retry_after),
                identity_auth_failures::disabled_at.eq(disabled_at),
                identity_auth_failures::updated_at.eq(&stamp),
            );
            if before.is_some() {
                diesel::update(key).set(values).execute(c)?;
            } else {
                diesel::insert_into(identity_auth_failures::table)
                    .values((
                        identity_auth_failures::identity_id.eq(&id),
                        identity_auth_failures::authenticator.eq(factor.as_str()),
                        values,
                    ))
                    .execute(c)?;
            }
            Ok(Ok(Some(Counted {
                before,
                failures,
                disabled: disables_now.then(|| stamp.clone()),
                password_disabled,
            })))
        }
    )?;
    Ok(counted.map(|counted| Charge {
        identity_id: identity_id.to_string(),
        factor,
        counted,
    }))
}

/// The password `disabled_at` a charge set, cleared only while it still holds that stamp.
#[diesel::dsl::auto_type]
fn password_disabled_by(identity_id: String, stamp: String) -> _ {
    let password: &'static str = Factor::Password.as_str();
    identity_auth_failures::table
        .filter(identity_auth_failures::identity_id.eq(identity_id))
        .filter(identity_auth_failures::authenticator.eq(password))
        .filter(identity_auth_failures::disabled_at.eq(stamp))
}

/// A `disabled_at` the charge that set `own` must leave in place: one set by another charge.
fn foreign(current: Option<String>, own: Option<&String>) -> Option<String> {
    current.filter(|d| Some(d) != own)
}

/// The charged attempt verified: its authenticator's count starts afresh, and a password the
/// charge disabled is enabled again. A disable another charge set in the meantime stays.
pub(super) async fn record_success(db: &DbPool, charge: &Charge) -> Result<()> {
    let counted = charge.counted.as_ref();
    let own = counted.and_then(|c| c.disabled.clone());
    let password = counted.and_then(|c| c.password_disabled.clone());
    let (id, factor) = (charge.identity_id.clone(), charge.factor);
    serialized_txn!(db, (), DieselError, |c| {
        identity_lock(id.clone()).execute(c)?;
        let key = identity_auth_failures::table.find((&id, factor.as_str()));
        let current = key
            .select(identity_auth_failures::disabled_at)
            .first::<Option<String>>(c)
            .optional()?
            .flatten();
        if foreign(current, own.as_ref()).is_some() {
            diesel::update(key)
                .set((
                    identity_auth_failures::failures.eq(0),
                    identity_auth_failures::retry_after.eq(None::<String>),
                ))
                .execute(c)?;
        } else {
            diesel::delete(key).execute(c)?;
        }
        if let Some(stamp) = &password {
            diesel::update(password_disabled_by(id.clone(), stamp.clone()))
                .set(identity_auth_failures::disabled_at.eq(None::<String>))
                .execute(c)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// The charged attempt never reached a verdict: take its count back. When no other attempt was
/// counted since, the row returns to its state before; otherwise only the count drops by one. A
/// password the charge disabled is enabled again. A disable another charge set in the meantime
/// stays.
pub(super) async fn refund(db: &DbPool, charge: Charge) -> Result<()> {
    let Some(counted) = charge.counted else {
        return Ok(());
    };
    let (id, factor) = (charge.identity_id, charge.factor);
    serialized_txn!(db, (), DieselError, |c| {
        identity_lock(id.clone()).execute(c)?;
        if let Some(stamp) = &counted.password_disabled {
            diesel::update(password_disabled_by(id.clone(), stamp.clone()))
                .set(identity_auth_failures::disabled_at.eq(None::<String>))
                .execute(c)?;
        }
        let key = identity_auth_failures::table.find((&id, factor.as_str()));
        let Some((now, current)) = key
            .select((
                identity_auth_failures::failures,
                identity_auth_failures::disabled_at,
            ))
            .first::<(i32, Option<String>)>(c)
            .optional()?
        else {
            return Ok(());
        };
        let kept = foreign(current, counted.disabled.as_ref());
        match &counted.before {
            _ if now != counted.failures => {
                diesel::update(key)
                    .set(identity_auth_failures::failures.eq(now.saturating_sub(1).max(0)))
                    .execute(c)?;
            }
            None if kept.is_none() => {
                diesel::delete(key).execute(c)?;
            }
            before => {
                let before = before.clone().unwrap_or(Snapshot {
                    failures: 0,
                    retry_after: None,
                    disabled_at: None,
                });
                diesel::update(key)
                    .set((
                        identity_auth_failures::failures.eq(before.failures),
                        identity_auth_failures::retry_after.eq(&before.retry_after),
                        identity_auth_failures::disabled_at.eq(kept.or(before.disabled_at)),
                    ))
                    .execute(c)?;
            }
        }
        Ok(())
    })?;
    Ok(())
}

/// Forget the counts of `factors`.
pub(super) async fn clear(db: &DbPool, identity_id: &str, factors: &[Factor]) -> Result<()> {
    let (id, factors) = (identity_id.to_string(), factors.to_vec());
    db_interact!(db, |c| { clear_in(c, &id, &factors) })?;
    Ok(())
}

#[diesel::dsl::auto_type]
fn counts_of(identity_id: String, factors: Vec<&'static str>) -> _ {
    diesel::dsl::delete(
        identity_auth_failures::table
            .filter(identity_auth_failures::identity_id.eq(identity_id))
            .filter(identity_auth_failures::authenticator.eq_any(factors)),
    )
}

/// [`clear`] on the caller's connection, inside its transaction.
pub(super) fn clear_in<C>(conn: &mut C, identity_id: &str, factors: &[Factor]) -> QueryResult<usize>
where
    C: Connection,
    counts_of: diesel::query_dsl::methods::ExecuteDsl<C>,
{
    let names = factors.iter().copied().map(Factor::as_str).collect();
    counts_of(identity_id.to_string(), names).execute(conn)
}

/// Count `times` failures of `factor`, whatever the state and the enrolment.
#[cfg(test)]
pub(super) async fn plant(db: &DbPool, identity_id: &str, factor: Factor, times: usize) {
    for _ in 0..times {
        count(db, identity_id, factor, true, false)
            .await
            .unwrap()
            .unwrap();
    }
}

/// The consecutive failures of `factor` counted so far.
#[cfg(test)]
pub(super) async fn count_of(db: &DbPool, identity_id: &str, factor: Factor) -> i32 {
    tests::row(db, identity_id, factor).await.map_or(0, |r| r.0)
}

/// Move the end of the current wait of `factor` into the past.
#[cfg(test)]
pub(super) async fn expire_wait(db: &DbPool, identity_id: &str, factor: Factor) {
    let id = identity_id.to_string();
    let past = rfc3339(Utc::now() - Duration::seconds(1));
    let updated: Result<usize> = async {
        Ok(db_interact!(db, |c| {
            diesel::update(identity_auth_failures::table.find((&id, factor.as_str())))
                .set(identity_auth_failures::retry_after.eq(&past))
                .execute(c)
        })?)
    }
    .await;
    assert_eq!(updated.unwrap(), 1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::test_pool;
    use crate::identity_native::test_support::identity_with_password;

    type Row = (i32, Option<String>, Option<String>, String);

    pub(super) async fn row(db: &DbPool, identity_id: &str, factor: Factor) -> Option<Row> {
        read(db, identity_id, factor).await.unwrap()
    }

    async fn read(db: &DbPool, identity_id: &str, factor: Factor) -> Result<Option<Row>> {
        let id = identity_id.to_string();
        Ok(db_interact!(db, |c| {
            identity_auth_failures::table
                .find((&id, factor.as_str()))
                .select((
                    identity_auth_failures::failures,
                    identity_auth_failures::retry_after,
                    identity_auth_failures::disabled_at,
                    identity_auth_failures::updated_at,
                ))
                .first(c)
                .optional()
        })?)
    }

    fn at(s: &str) -> chrono::DateTime<Utc> {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .with_timezone(&Utc)
    }

    /// The reason an attempt with `factor` would be refused now, without charging one.
    async fn refused(db: &DbPool, identity_id: &str, factor: Factor) -> Option<&'static str> {
        let snapshot =
            row(db, identity_id, factor)
                .await
                .map(|(failures, retry_after, disabled_at, _)| Snapshot {
                    failures,
                    retry_after,
                    disabled_at,
                });
        refusal(snapshot.as_ref(), &crate::db::now_rfc3339())
    }

    fn wait_of(row: &Row) -> i64 {
        (at(row.1.as_deref().unwrap()) - at(&row.3)).num_seconds()
    }

    #[tokio::test]
    async fn tenth_failure_waits_a_minute_and_doubles_to_an_hour() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "w@x.test", true).await;
        plant(&db, &id, Factor::Password, 9).await;
        let (failures, retry_after, ..) = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!((failures, retry_after), (9, None));
        assert_eq!(refused(&db, &id, Factor::Password).await, None);

        let mut waits = Vec::new();
        for _ in 10..=17 {
            plant(&db, &id, Factor::Password, 1).await;
            let row = row(&db, &id, Factor::Password).await.unwrap();
            assert!(row.2.is_none());
            waits.push(wait_of(&row));
        }
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("throttled"));
        assert_eq!(
            refused(&db, &id, Factor::Totp).await,
            None,
            "each authenticator counts on its own"
        );
    }

    #[tokio::test]
    async fn hundredth_failure_disables() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "d@x.test", true).await;
        plant(&db, &id, Factor::Password, 99).await;
        assert!(row(&db, &id, Factor::Password).await.unwrap().2.is_none());
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("throttled"));
        plant(&db, &id, Factor::Password, 1).await;
        let (failures, _, disabled_at, _) = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!(failures, 100);
        assert!(disabled_at.is_some());
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("disabled"));
        assert_eq!(
            charge(&db, &id, Factor::Password)
                .await
                .unwrap()
                .unwrap_err(),
            "disabled"
        );
        assert_eq!(count_of(&db, &id, Factor::Password).await, 100);
    }

    #[tokio::test]
    async fn success_resets() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "s@x.test", true).await;
        plant(&db, &id, Factor::Password, 5).await;
        plant(&db, &id, Factor::Webauthn, 3).await;
        let charged = charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        assert_eq!(count_of(&db, &id, Factor::Password).await, 6);
        record_success(&db, &charged).await.unwrap();
        assert!(row(&db, &id, Factor::Password).await.is_none());
        assert_eq!(count_of(&db, &id, Factor::Webauthn).await, 3);
        charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        assert_eq!(count_of(&db, &id, Factor::Password).await, 1);
    }

    #[tokio::test]
    async fn an_expired_wait_admits_and_the_next_failure_continues_the_count() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "e@x.test", true).await;
        plant(&db, &id, Factor::Password, 10).await;
        assert_eq!(
            charge(&db, &id, Factor::Password)
                .await
                .unwrap()
                .unwrap_err(),
            "throttled"
        );
        assert_eq!(count_of(&db, &id, Factor::Password).await, 10);
        expire_wait(&db, &id, Factor::Password).await;
        assert_eq!(refused(&db, &id, Factor::Password).await, None);
        charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        let row = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!((row.0, wait_of(&row)), (11, 120));
        assert_eq!(
            charge(&db, &id, Factor::Password)
                .await
                .unwrap()
                .unwrap_err(),
            "throttled"
        );
    }

    #[tokio::test]
    async fn a_refund_restores_the_count_before() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "r@x.test", true).await;
        plant(&db, &id, Factor::Password, 9).await;
        let charged = charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("throttled"));
        refund(&db, charged).await.unwrap();
        let (failures, retry_after, ..) = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!((failures, retry_after), (9, None));

        let first = charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        expire_wait(&db, &id, Factor::Password).await;
        charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        refund(&db, first).await.unwrap();
        assert_eq!(
            count_of(&db, &id, Factor::Password).await,
            10,
            "a later charge stays"
        );
    }

    #[tokio::test]
    async fn an_unenrolled_authenticator_is_not_charged() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "u@x.test", true).await;
        for factor in [Factor::Totp, Factor::Lookup, Factor::Webauthn] {
            charge(&db, &id, factor).await.unwrap().unwrap();
            assert!(row(&db, &id, factor).await.is_none(), "{factor:?}");
        }
    }

    /// An identity with a password and TOTP, TOTP one failure short of the limit and not waiting.
    async fn totp_at_the_brink(db: &DbPool, email: &str) -> String {
        let id = identity_with_password(db, email, true).await;
        let enrolled = crate::identity_native::store::insert_credential(db, &id, "totp", "{}");
        assert!(enrolled.await.unwrap());
        plant(db, &id, Factor::Totp, 99).await;
        expire_wait(db, &id, Factor::Totp).await;
        id
    }

    async fn charge_totp(db: &DbPool, id: &str, password_first: bool) -> Charge {
        charge_second_factor(db, id, Factor::Totp, password_first)
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn the_hundredth_second_factor_failure_after_a_password_disables_both() {
        let db = test_pool().await;
        let id = totp_at_the_brink(&db, "b@x.test").await;
        assert!(row(&db, &id, Factor::Password).await.is_none());
        assert!(charge_totp(&db, &id, true).await.disables_password());
        let totp = row(&db, &id, Factor::Totp).await.unwrap();
        let password = row(&db, &id, Factor::Password).await.unwrap();
        assert!(totp.2.is_some());
        assert_eq!(password.2, totp.2, "one stamp, one transaction");
        assert_eq!((password.0, password.1), (0, None));
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("disabled"));
        assert_eq!(
            charge(&db, &id, Factor::Password)
                .await
                .unwrap()
                .unwrap_err(),
            "disabled"
        );
    }

    #[tokio::test]
    async fn without_a_password_first_the_password_is_left_alone() {
        let db = test_pool().await;
        let id = totp_at_the_brink(&db, "n@x.test").await;
        assert!(!charge_totp(&db, &id, false).await.disables_password());
        assert!(row(&db, &id, Factor::Totp).await.unwrap().2.is_some());
        assert!(row(&db, &id, Factor::Password).await.is_none());
    }

    #[tokio::test]
    async fn a_correct_hundredth_attempt_re_enables_the_password() {
        let db = test_pool().await;
        let id = totp_at_the_brink(&db, "c@x.test").await;
        plant(&db, &id, Factor::Password, 3).await;
        let before = row(&db, &id, Factor::Password).await.unwrap();
        let charged = charge_totp(&db, &id, true).await;
        assert!(row(&db, &id, Factor::Password).await.unwrap().2.is_some());
        record_success(&db, &charged).await.unwrap();
        assert!(row(&db, &id, Factor::Totp).await.is_none());
        let after = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!(after.2, None);
        assert_eq!(
            (after.0, after.1),
            (before.0, before.1),
            "its own count stays"
        );
    }

    #[tokio::test]
    async fn a_refunded_hundredth_attempt_re_enables_the_password() {
        let db = test_pool().await;
        let id = totp_at_the_brink(&db, "f@x.test").await;
        let charged = charge_totp(&db, &id, true).await;
        refund(&db, charged).await.unwrap();
        let totp = row(&db, &id, Factor::Totp).await.unwrap();
        assert_eq!((totp.0, totp.2), (99, None));
        assert_eq!(refused(&db, &id, Factor::Password).await, None);
    }

    #[tokio::test]
    async fn a_password_disabled_on_its_own_stays_disabled() {
        let db = test_pool().await;
        let id = totp_at_the_brink(&db, "o@x.test").await;
        plant(&db, &id, Factor::Password, 100).await;
        let before = row(&db, &id, Factor::Password).await.unwrap();
        let charged = charge_totp(&db, &id, true).await;
        assert!(!charged.disables_password());
        assert_eq!(row(&db, &id, Factor::Password).await.unwrap(), before);
        record_success(&db, &charged).await.unwrap();
        assert_eq!(row(&db, &id, Factor::Password).await.unwrap(), before);
    }

    /// A password charge still verifying while the 100th TOTP charge disables the password.
    async fn password_charge_overtaken(
        db: &DbPool,
        email: &str,
        planted: usize,
    ) -> (String, Charge) {
        let id = totp_at_the_brink(db, email).await;
        plant(db, &id, Factor::Password, planted).await;
        let password = charge(db, &id, Factor::Password).await.unwrap().unwrap();
        charge_totp(db, &id, true).await;
        assert_eq!(refused(db, &id, Factor::Password).await, Some("disabled"));
        (id, password)
    }

    #[tokio::test]
    async fn an_overtaken_password_success_keeps_the_disable() {
        let db = test_pool().await;
        for (n, planted) in [0, 3].into_iter().enumerate() {
            let (id, password) =
                password_charge_overtaken(&db, &format!("os{n}@x.test"), planted).await;
            let stamp = row(&db, &id, Factor::Totp).await.unwrap().2;
            record_success(&db, &password).await.unwrap();
            let after = row(&db, &id, Factor::Password).await.unwrap();
            assert_eq!((after.0, after.2), (0, stamp), "planted {planted}");
        }
    }

    #[tokio::test]
    async fn an_overtaken_password_refund_keeps_the_disable() {
        let db = test_pool().await;
        for (n, planted) in [0, 3].into_iter().enumerate() {
            let (id, password) =
                password_charge_overtaken(&db, &format!("or{n}@x.test"), planted).await;
            let stamp = row(&db, &id, Factor::Totp).await.unwrap().2;
            refund(&db, password).await.unwrap();
            let after = row(&db, &id, Factor::Password).await.unwrap();
            assert_eq!(after.2, stamp, "planted {planted}");
            assert_eq!(
                after.0,
                i32::try_from(planted).unwrap(),
                "planted {planted}"
            );
        }
    }

    #[tokio::test]
    async fn a_passwords_own_hundredth_attempt_settled_re_enables_it() {
        let db = test_pool().await;
        let id = identity_with_password(&db, "own@x.test", true).await;
        plant(&db, &id, Factor::Password, 99).await;
        expire_wait(&db, &id, Factor::Password).await;
        let charged = charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        assert!(charged.disables_password());
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("disabled"));
        refund(&db, charged).await.unwrap();
        let (failures, _, disabled_at, _) = row(&db, &id, Factor::Password).await.unwrap();
        assert_eq!((failures, disabled_at), (99, None));

        let charged = charge(&db, &id, Factor::Password).await.unwrap().unwrap();
        assert_eq!(refused(&db, &id, Factor::Password).await, Some("disabled"));
        record_success(&db, &charged).await.unwrap();
        assert!(row(&db, &id, Factor::Password).await.is_none());
    }

    #[test]
    fn delays_start_at_the_tenth_failure() {
        assert_eq!(delay(9), None);
        assert_eq!(delay(10), Some(Duration::seconds(60)));
        assert_eq!(delay(99), Some(Duration::seconds(3600)));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_failures_all_count_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let email = format!("{}@x.test", uuid::Uuid::new_v4());
        let id = crate::identity_native::store::create(&db, &email, None, None, true)
            .await
            .unwrap()
            .unwrap()
            .id;
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let pool = crate::db::test_postgres_pool().await;
            let id = id.clone();
            tasks.push(tokio::spawn(async move {
                plant(&pool, &id, Factor::Password, 5).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let (failures, retry_after, ..) = row(&db, &id, Factor::Password).await.unwrap();
        crate::identity_native::store::delete(&db, &id)
            .await
            .unwrap();
        assert_eq!(failures, 20);
        assert!(retry_after.is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_attempts_cannot_outrun_the_schedule_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let email = format!("{}@x.test", uuid::Uuid::new_v4());
        let id = identity_with_password(&db, &email, true).await;
        plant(&db, &id, Factor::Password, 9).await;
        let mut admitted = Vec::new();
        for step in 0..2 {
            if step == 1 {
                expire_wait(&db, &id, Factor::Password).await;
            }
            let mut tasks = Vec::new();
            for _ in 0..6 {
                let pool = crate::db::test_postgres_pool().await;
                let id = id.clone();
                tasks.push(tokio::spawn(async move {
                    charge(&pool, &id, Factor::Password).await.unwrap().is_ok()
                }));
            }
            let mut ok = 0;
            for task in tasks {
                ok += usize::from(task.await.unwrap());
            }
            admitted.push(ok);
        }
        let failures = count_of(&db, &id, Factor::Password).await;
        crate::identity_native::store::delete(&db, &id)
            .await
            .unwrap();
        assert_eq!(admitted, [1, 1]);
        assert_eq!(failures, 11);
    }
}
