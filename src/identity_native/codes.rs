//! Keyed MACs, one-time codes for verification and recovery, and session tokens.

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use diesel::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::{Choice, ConstantTimeEq};

use super::{NativeBackend, random_bytes};
use crate::locale::LanguageIdentifier;
use crate::schema::{identity_codes, identity_mail_outbox};
use crate::secrets::Secrets;
use crate::signed_cookie::derive_subkey;
use crate::{db_interact, short_code};

/// Guesses one code allows; the submit after the last one fails even with the right code.
pub(super) const CODE_ATTEMPTS: i32 = 5;

/// How long a verification, recovery or sign-in code works.
pub(super) fn code_lifespan() -> chrono::Duration {
    chrono::Duration::minutes(15)
}

/// What a one-time code proves; also the kind of the mail that carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Purpose {
    Verification,
    Recovery,
    /// Sign-in by a code mailed to a verified address, bound to the login flow.
    Login,
}

impl Purpose {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Verification => "verification",
            Self::Recovery => "recovery",
            Self::Login => "login",
        }
    }

    pub(super) fn parse(s: &str) -> Option<Self> {
        [Self::Verification, Self::Recovery, Self::Login]
            .into_iter()
            .find(|p| p.as_str() == s)
    }
}

#[derive(Queryable, Selectable, Insertable, Debug, Clone)]
#[diesel(table_name = identity_codes)]
pub(super) struct CodeRow {
    id: String,
    flow_id: String,
    purpose: String,
    /// `None` on a provider sign-up's code, mailed before the identity exists.
    identity_id: Option<String>,
    /// Normalised address the code was mailed to; a verification code verifies exactly this one.
    address: String,
    code_mac: String,
    attempts: i32,
    expires_at: String,
    used_at: Option<String>,
    created_at: String,
}

/// A code row and the outbox row that mails it, built by [`NativeBackend::mailed_code`].
#[derive(Debug)]
pub(super) struct MailedCode {
    pub(super) code: CodeRow,
    pub(super) mail: super::mail::OutboxRow,
}

/// A code that matched and is now used up.
#[derive(Debug, PartialEq)]
pub(super) struct UsedCode {
    /// `None` for a provider sign-up's code; every other code names its identity.
    pub(super) identity_id: Option<String>,
    /// Normalised address the code was mailed to.
    pub(super) address: String,
}

#[diesel::dsl::auto_type]
fn sign_in_codes_delete(identity_id: String) -> _ {
    let recovery: &'static str = Purpose::Recovery.as_str();
    let login: &'static str = Purpose::Login.as_str();
    diesel::dsl::delete(
        identity_codes::table
            .filter(identity_codes::identity_id.eq(identity_id))
            .filter(
                identity_codes::purpose
                    .eq(recovery)
                    .or(identity_codes::purpose.eq(login)),
            ),
    )
}

/// Delete the identity's recovery and sign-in codes on the caller's connection, inside its
/// transaction.
pub(super) fn retire_sign_in_codes<C>(conn: &mut C, identity_id: &str) -> QueryResult<usize>
where
    C: Connection,
    sign_in_codes_delete: diesel::query_dsl::methods::ExecuteDsl<C>,
{
    sign_in_codes_delete(identity_id.to_string()).execute(conn)
}

impl NativeBackend {
    /// A fresh code for `purpose` on the flow, replacing the flow's earlier one, and the mail that
    /// carries it to `recipient` in `locale`, written in one transaction. Wakes the mail worker.
    pub(super) async fn send_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        identity_id: &str,
        recipient: &str,
        locale: &LanguageIdentifier,
    ) -> Result<()> {
        self.store_code(flow_id, purpose, Some(identity_id), recipient, Some(locale))
            .await?;
        self.wake_mail();
        Ok(())
    }

    /// [`send_code`](Self::send_code) for a provider sign-up: a verification code to `recipient`
    /// with no identity behind it yet.
    pub(super) async fn send_signup_code(
        &self,
        flow_id: &str,
        recipient: &str,
        locale: &LanguageIdentifier,
    ) -> Result<()> {
        self.store_code(
            flow_id,
            Purpose::Verification,
            None,
            recipient,
            Some(locale),
        )
        .await?;
        self.wake_mail();
        Ok(())
    }

    /// [`send_code`](Self::send_code) without the mail: the code is returned to hand over another
    /// way. `address` is the identity's address, which the code is bound to like a mailed one.
    pub(super) async fn issue_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        identity_id: &str,
        address: &str,
    ) -> Result<String> {
        self.store_code(flow_id, purpose, Some(identity_id), address, None)
            .await
    }

    /// A fresh code for `purpose` on the flow and the mail carrying it to `recipient`, for the
    /// caller to store in its own transaction; then [`wake_mail`](Self::wake_mail).
    pub(super) fn mailed_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        identity_id: &str,
        recipient: &str,
        locale: &LanguageIdentifier,
    ) -> MailedCode {
        let (code, row) = self.code_row(flow_id, purpose, Some(identity_id), recipient);
        MailedCode {
            mail: self.outbox_row(
                purpose,
                Some(identity_id),
                recipient,
                flow_id,
                &code,
                locale,
            ),
            code: row,
        }
    }

    pub(super) fn wake_mail(&self) {
        self.mail_wake.notify_one();
    }

    fn code_row(
        &self,
        flow_id: &str,
        purpose: Purpose,
        identity_id: Option<&str>,
        recipient: &str,
    ) -> (String, CodeRow) {
        let code = short_code::generate();
        let now = chrono::Utc::now();
        let row = CodeRow {
            id: uuid::Uuid::new_v4().to_string(),
            flow_id: flow_id.to_string(),
            purpose: purpose.as_str().to_string(),
            identity_id: identity_id.map(str::to_string),
            address: super::store::email_norm(recipient),
            code_mac: code_mac(&self.keys.code_mac, flow_id, purpose.as_str(), &code),
            attempts: 0,
            expires_at: crate::db::rfc3339(now + code_lifespan()),
            used_at: None,
            created_at: crate::db::rfc3339(now),
        };
        (code, row)
    }

    /// A fresh code on the flow, and with `mail` its mail in that locale. An upsert, so two
    /// overlapping resends don't both insert.
    async fn store_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        identity_id: Option<&str>,
        recipient: &str,
        mail: Option<&LanguageIdentifier>,
    ) -> Result<String> {
        let (code, row) = self.code_row(flow_id, purpose, identity_id, recipient);
        let mail = mail
            .map(|locale| self.outbox_row(purpose, identity_id, recipient, flow_id, &code, locale));
        db_interact!(self.db, |c| {
            c.transaction::<_, diesel::result::Error, _>(|c| {
                diesel::insert_into(identity_codes::table)
                    .values(&row)
                    .on_conflict((identity_codes::flow_id, identity_codes::purpose))
                    .do_update()
                    .set((
                        identity_codes::id.eq(&row.id),
                        identity_codes::identity_id.eq(&row.identity_id),
                        identity_codes::address.eq(&row.address),
                        identity_codes::code_mac.eq(&row.code_mac),
                        identity_codes::attempts.eq(0),
                        identity_codes::expires_at.eq(&row.expires_at),
                        identity_codes::used_at.eq(None::<String>),
                        identity_codes::created_at.eq(&row.created_at),
                    ))
                    .execute(c)?;
                if let Some(mail) = &mail {
                    diesel::insert_into(identity_mail_outbox::table)
                        .values(mail)
                        .execute(c)?;
                }
                Ok(())
            })
        })?;
        Ok(code)
    }

    /// Drop the flow's code for `purpose`, if it has one.
    pub(super) async fn retire_code(&self, flow_id: &str, purpose: Purpose) -> Result<()> {
        let (flow, kind) = (flow_id.to_string(), purpose.as_str());
        db_interact!(self.db, |c| {
            diesel::delete(
                identity_codes::table
                    .filter(identity_codes::flow_id.eq(&flow))
                    .filter(identity_codes::purpose.eq(kind)),
            )
            .execute(c)
        })?;
        Ok(())
    }

    /// Drop every code of the identity for `purpose`.
    pub(super) async fn retire_identity_codes(
        &self,
        identity_id: &str,
        purpose: Purpose,
    ) -> Result<()> {
        let (identity, kind) = (identity_id.to_string(), purpose.as_str());
        db_interact!(self.db, |c| {
            diesel::delete(
                identity_codes::table
                    .filter(identity_codes::identity_id.eq(&identity))
                    .filter(identity_codes::purpose.eq(kind)),
            )
            .execute(c)
        })?;
        Ok(())
    }

    /// Spend one guess on the flow's code for `purpose`. The identity and address the code was
    /// sent for when `code` is it, the code is unused, unexpired and within [`CODE_ATTEMPTS`], and
    /// its address has guesses left in the `code_guesses` limiter; a match uses the code up.
    pub(super) async fn use_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        code: &str,
    ) -> Result<Option<UsedCode>> {
        self.spend_code(flow_id, purpose, code, true).await
    }

    /// [`Self::use_code`] for a code an admin minted: it is not mailed and cannot be re-requested,
    /// so [`CODE_ATTEMPTS`] alone bounds it and guesses on mailed codes cannot lock it out.
    pub(super) async fn use_admin_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        code: &str,
    ) -> Result<Option<UsedCode>> {
        self.spend_code(flow_id, purpose, code, false).await
    }

    async fn spend_code(
        &self,
        flow_id: &str,
        purpose: Purpose,
        code: &str,
        charge_address: bool,
    ) -> Result<Option<UsedCode>> {
        let (flow, kind) = (flow_id.to_string(), purpose.as_str());
        let mut admitted = !charge_address;
        // Each lost round means another guess was counted, so the code runs out within these.
        for _ in 0..CODE_ATTEMPTS {
            let (flow, now) = (flow.clone(), crate::db::now_rfc3339());
            let found: Option<CodeRow> = db_interact!(self.db, |c| {
                identity_codes::table
                    .filter(identity_codes::flow_id.eq(&flow))
                    .filter(identity_codes::purpose.eq(kind))
                    .filter(identity_codes::used_at.is_null())
                    .select(CodeRow::as_select())
                    .first(c)
                    .optional()
            })?;
            let Some(row) = found else {
                return Ok(None);
            };
            if row.attempts >= CODE_ATTEMPTS || row.expires_at <= now {
                return Ok(None);
            }
            // Charged once per call; a lost round below retries without charging again.
            if !admitted
                && !self
                    .limiters
                    .code_guesses
                    .admit(&super::store::address_key(&row.address))
            {
                return Ok(None);
            }
            admitted = true;
            let (id, seen) = (row.id.clone(), row.attempts);
            let counted = db_interact!(self.db, |c| {
                diesel::update(
                    identity_codes::table
                        .find(&id)
                        .filter(identity_codes::attempts.eq(seen))
                        .filter(identity_codes::used_at.is_null()),
                )
                .set(identity_codes::attempts.eq(seen + 1))
                .execute(c)
            })?;
            if counted == 0 {
                continue;
            }
            if !code_matches(&self.keys.code_mac, flow_id, kind, code, &row.code_mac) {
                return Ok(None);
            }
            let id = row.id.clone();
            let used = db_interact!(self.db, |c| {
                diesel::update(
                    identity_codes::table
                        .find(&id)
                        .filter(identity_codes::used_at.is_null()),
                )
                .set(identity_codes::used_at.eq(&now))
                .execute(c)
            })?;
            return Ok((used > 0).then_some(UsedCode {
                identity_id: row.identity_id,
                address: row.address,
            }));
        }
        Ok(None)
    }
}

/// HMAC-SHA256 keys over `|`-joined parts, one per operator secret: the first MACs, any matches.
pub(super) struct MacKey(Vec<[u8; 32]>);

impl std::fmt::Debug for MacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MacKey(..)")
    }
}

fn tag(key: &[u8; 32], parts: &[&str]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            mac.update(b"|");
        }
        mac.update(part.as_bytes());
    }
    mac.finalize().into_bytes().into()
}

impl MacKey {
    /// The `label` subkey of each of `secrets`.
    pub(super) fn from_secrets(secrets: &Secrets, label: &[u8]) -> Self {
        Self(
            secrets
                .all()
                .map(|secret| derive_subkey(secret, label))
                .collect(),
        )
    }

    #[cfg(test)]
    pub(super) fn new(key: [u8; 32]) -> Self {
        Self(vec![key])
    }

    /// Lowercase hex MAC for storage, under the first key.
    pub(super) fn hex(&self, parts: &[&str]) -> String {
        hex::encode(tag(&self.0[0], parts))
    }

    /// [`MacKey::hex`] under every key, first key first.
    pub(super) fn all_hex(&self, parts: &[&str]) -> Vec<String> {
        self.0
            .iter()
            .map(|key| hex::encode(tag(key, parts)))
            .collect()
    }

    /// Constant-time check of `parts` against a stored [`MacKey::hex`] value made under any key.
    pub(super) fn matches_hex(&self, parts: &[&str], stored: &str) -> bool {
        let Ok(stored) = hex::decode(stored) else {
            return false;
        };
        let mut matched = Choice::from(0);
        for key in &self.0 {
            matched |= tag(key, parts).as_slice().ct_eq(&stored);
        }
        bool::from(matched)
    }
}

/// Stored MAC of a verification or recovery code, bound to its flow and purpose.
pub(super) fn code_mac(key: &MacKey, flow_id: &str, purpose: &str, code: &str) -> String {
    key.hex(&[flow_id, purpose, &short_code::normalise(code)])
}

pub(super) fn code_matches(
    key: &MacKey,
    flow_id: &str,
    purpose: &str,
    code: &str,
    stored: &str,
) -> bool {
    key.matches_hex(&[flow_id, purpose, &short_code::normalise(code)], stored)
}

/// A fresh session token: 32 random bytes, URL-safe base64 for the cookie.
pub(super) fn new_session_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// Lowercase hex SHA-256 of the cookie value, the form stored in `identity_sessions.token_hash`.
pub(super) fn session_token_hash(token: &str) -> String {
    crate::seal::sha256_hex(token.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MacKey {
        MacKey::new([7; 32])
    }

    #[test]
    fn code_mac_binds_flow_purpose_and_code() {
        let k = key();
        let stored = code_mac(&k, "flow-1", "verification", "123456");
        assert!(code_matches(
            &k,
            "flow-1",
            "verification",
            " 123456 ",
            &stored
        ));
        assert!(!code_matches(
            &k,
            "flow-2",
            "verification",
            "123456",
            &stored
        ));
        assert!(!code_matches(&k, "flow-1", "recovery", "123456", &stored));
        assert!(!code_matches(
            &k,
            "flow-1",
            "verification",
            "123457",
            &stored
        ));
        assert!(!code_matches(
            &MacKey::new([8; 32]),
            "flow-1",
            "verification",
            "123456",
            &stored
        ));
        assert!(!code_matches(
            &k,
            "flow-1",
            "verification",
            "123456",
            "not hex"
        ));
        assert!(!code_matches(
            &k,
            "flow-1",
            "verification",
            "123456",
            &stored[..62]
        ));
    }

    #[test]
    fn code_mac_ignores_case_and_hyphens() {
        let k = key();
        let stored = code_mac(&k, "flow-1", "verification", "7K3M9QXA");
        for typed in ["7k3m9qxa", "7K3M-9QXA", " 7k3m-9qxa ", "7k3m 9qxa"] {
            assert!(
                code_matches(&k, "flow-1", "verification", typed, &stored),
                "{typed}"
            );
        }
        assert_eq!(code_mac(&k, "flow-1", "verification", "7k3m-9qxa"), stored);
        let stored = code_mac(&k, "flow-1", "verification", "1001ABCD");
        assert!(code_matches(
            &k,
            "flow-1",
            "verification",
            "lOoi-abcd",
            &stored
        ));
        assert!(!code_matches(
            &k,
            "flow-1",
            "verification",
            "7K3M9QXB",
            &code_mac(&k, "flow-1", "verification", "7K3M9QXA")
        ));
    }

    #[tokio::test]
    async fn an_in_flight_six_digit_code_still_verifies() {
        use crate::backend::identity::FlowKind;
        use crate::identity_native::flows::InitParams;
        use crate::identity_native::test_support::{Browser, start};

        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let flow = start(
            &backend,
            &Browser::new(),
            FlowKind::Verification,
            InitParams::default(),
        )
        .await;
        let purpose = Purpose::Verification;
        backend
            .store_code(&flow, purpose, None, "dee@x.test", None)
            .await
            .unwrap();
        let stored = code_mac(&backend.keys.code_mac, &flow, purpose.as_str(), "012345");
        let id = flow.clone();
        crate::identity_native::test_support::sql(&db, move |c| {
            diesel::update(identity_codes::table.filter(identity_codes::flow_id.eq(&id)))
                .set(identity_codes::code_mac.eq(&stored))
                .execute(c)
        })
        .await;

        assert_eq!(
            backend.use_code(&flow, purpose, " 012345 ").await.unwrap(),
            Some(UsedCode {
                identity_id: None,
                address: "dee@x.test".into(),
            })
        );
    }

    #[test]
    fn a_code_matches_under_any_listed_key_and_is_minted_under_the_first() {
        let label = b"forseti::identity::code-mac::v1";
        let (old, new) = ([0x61; 32], [0x62; 32]);
        let under_old = MacKey::from_secrets(&Secrets::single(&old), label);
        let under_new = MacKey::from_secrets(&Secrets::single(&new), label);
        let list = MacKey::from_secrets(&Secrets::new(vec![new.into(), old.into()]), label);
        let stored = code_mac(&under_old, "flow-1", "verification", "123456");
        assert!(code_matches(
            &list,
            "flow-1",
            "verification",
            "123456",
            &stored
        ));
        assert!(!code_matches(
            &list,
            "flow-1",
            "verification",
            "123457",
            &stored
        ));
        assert!(!code_matches(
            &under_new,
            "flow-1",
            "verification",
            "123456",
            &stored
        ));
        assert_eq!(
            code_mac(&list, "flow-1", "verification", "123456"),
            code_mac(&under_new, "flow-1", "verification", "123456")
        );
        assert_eq!(
            MacKey::new(derive_subkey(&old, label)).hex(&["a"]),
            under_old.hex(&["a"])
        );
    }

    #[test]
    fn mac_matches_hmac_sha256_reference() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let reference = hex::encode(mac.finalize().into_bytes());
        assert_eq!(
            reference,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // A zero-padded 32-byte key is the same HMAC key as the 4-byte one.
        assert_eq!(
            MacKey::new(key).hex(&["what do ya want for nothing?"]),
            reference
        );
    }

    #[test]
    fn session_token_is_32_bytes_and_hash_is_sha256() {
        let token = new_session_token();
        assert_eq!(URL_SAFE_NO_PAD.decode(&token).unwrap().len(), 32);
        assert_ne!(token, new_session_token());
        assert_eq!(
            session_token_hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn resends_do_not_reset_the_address_guess_budget() {
        use crate::backend::identity::FlowKind;
        use crate::identity_native::flows::InitParams;
        use crate::identity_native::test_support::{Browser, sql, start, wrong_code};

        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let flow = start(
            &backend,
            &Browser::new(),
            FlowKind::Verification,
            InitParams::default(),
        )
        .await;
        let purpose = Purpose::Verification;

        for _ in 0..3 {
            let code = backend
                .store_code(&flow, purpose, None, "Ann@x.test", None)
                .await
                .unwrap();
            for _ in 0..CODE_ATTEMPTS {
                let guess = wrong_code(&code);
                assert_eq!(
                    backend.use_code(&flow, purpose, &guess).await.unwrap(),
                    None
                );
            }
        }

        let code = backend
            .store_code(&flow, purpose, None, "ann@x.test", None)
            .await
            .unwrap();
        assert_eq!(backend.use_code(&flow, purpose, &code).await.unwrap(), None);
        let id = flow.clone();
        let attempts: i32 = sql(&db, move |c| {
            identity_codes::table
                .filter(identity_codes::flow_id.eq(&id))
                .select(identity_codes::attempts)
                .first(c)
        })
        .await;
        assert_eq!(attempts, 0, "a refused guess does not touch the code");

        let other = start(
            &backend,
            &Browser::new(),
            FlowKind::Verification,
            InitParams::default(),
        )
        .await;
        let code = backend
            .store_code(&other, purpose, None, "bob@x.test", None)
            .await
            .unwrap();
        assert_eq!(
            backend.use_code(&other, purpose, &code).await.unwrap(),
            Some(UsedCode {
                identity_id: None,
                address: "bob@x.test".into(),
            })
        );
    }

    #[tokio::test]
    async fn a_resent_code_works_after_the_first_was_used() {
        use crate::backend::identity::FlowKind;
        use crate::identity_native::flows::InitParams;
        use crate::identity_native::test_support::{Browser, start, wrong_code};

        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let kind = FlowKind::Verification;
        let flow = start(&backend, &Browser::new(), kind, InitParams::default()).await;
        let purpose = Purpose::Verification;
        let first = backend
            .store_code(&flow, purpose, None, "eve@x.test", None)
            .await
            .unwrap();
        for _ in 0..CODE_ATTEMPTS - 1 {
            let guess = backend.use_code(&flow, purpose, &wrong_code(&first)).await;
            assert_eq!(guess.unwrap(), None);
        }
        let used = backend.use_code(&flow, purpose, &first).await.unwrap();
        assert!(used.is_some());

        let second = backend
            .store_code(&flow, purpose, None, "eva@x.test", None)
            .await
            .unwrap();
        let guess = backend.use_code(&flow, purpose, &wrong_code(&second)).await;
        assert_eq!(guess.unwrap(), None);
        let used = backend.use_code(&flow, purpose, &second).await.unwrap();
        assert_eq!(used.map(|u| u.address).as_deref(), Some("eva@x.test"));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn two_overlapping_resends_both_succeed_on_postgres() {
        use crate::backend::identity::FlowKind;
        use crate::db::{PostgresGate, test_postgres_pool};
        use crate::identity_native::flows::InitParams;
        use crate::identity_native::test_support::{Browser, start};

        let first = NativeBackend::for_test(&test_postgres_pool().await);
        let second = NativeBackend::for_test(&test_postgres_pool().await);
        let kind = FlowKind::Verification;
        let flow = start(&first, &Browser::new(), kind, InitParams::default()).await;
        let address = format!("{flow}@x.test");
        let purpose = Purpose::Verification;
        first
            .store_code(&flow, purpose, None, &address, None)
            .await
            .unwrap();

        let mut gate = PostgresGate::hold(&format!(
            "SELECT id FROM identity_codes WHERE flow_id = '{flow}' FOR UPDATE"
        ));
        let resends = [first.clone(), second].map(|backend| {
            let (flow, address) = (flow.clone(), address.clone());
            tokio::spawn(async move {
                backend
                    .store_code(&flow, purpose, None, &address, None)
                    .await
            })
        });
        gate.until_blocked(2, || false).await;
        gate.release();
        let mut codes = Vec::new();
        for resend in resends {
            codes.push(resend.await.unwrap().expect("a resend"));
        }
        let mut accepted = 0;
        for code in &codes {
            let used = first.use_code(&flow, purpose, code).await.unwrap();
            accepted += usize::from(used.is_some());
        }
        assert_eq!(accepted, 1, "the later code replaced the earlier one");
    }

    #[tokio::test]
    async fn guesses_on_a_dead_code_spend_no_address_budget() {
        use crate::backend::identity::FlowKind;
        use crate::identity_native::flows::InitParams;
        use crate::identity_native::test_support::{Browser, start, wrong_code};

        let db = crate::db::test_pool().await;
        let backend = NativeBackend::for_test(&db);
        let flow = start(
            &backend,
            &Browser::new(),
            FlowKind::Verification,
            InitParams::default(),
        )
        .await;
        let purpose = Purpose::Verification;

        let code = backend
            .store_code(&flow, purpose, None, "cy@x.test", None)
            .await
            .unwrap();
        let wrong = wrong_code(&code);
        for _ in 0..CODE_ATTEMPTS + 20 {
            assert_eq!(
                backend.use_code(&flow, purpose, &wrong).await.unwrap(),
                None
            );
        }

        let code = backend
            .store_code(&flow, purpose, None, "cy@x.test", None)
            .await
            .unwrap();
        assert!(
            backend
                .use_code(&flow, purpose, &code)
                .await
                .unwrap()
                .is_some()
        );
    }
}
