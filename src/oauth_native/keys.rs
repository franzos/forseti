//! Signing keys, one active per algorithm: RS256 (RSA-3072) and ES256 (P-256), generated on
//! first boot and stored sealed in `oauth_signing_keys`.

use anyhow::{Context as _, Result, anyhow, bail};
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use jsonwebtoken::{DecodingKey, EncodingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::{JWKS_MAX_AGE_SECS, KEY_RELOAD_INTERVAL, parse_time};
use crate::backend::oauth::JwkSummary;
use crate::db::{DbPool, now_rfc3339, rfc3339};
use crate::db_interact;
use crate::schema::oauth_signing_keys;
use crate::seal::{SealKey, Tally};

const SEAL_PURPOSE: &str = "oauth-signing-key";
const ACTIVE: &str = "active";
const PENDING: &str = "pending";
pub(crate) const RETIRED: &str = "retired";
const NO_ACTIVE_KEY: &str = "oauth_signing_keys lacks an active RS256 or ES256 key";
/// Bounds the clock skew between instances.
const CLOCK_SKEW_SECS: u64 = 60;
/// From a rotation until its key signs: an instance's JWKS body can lag the stored keys by two
/// [`KEY_RELOAD_INTERVAL`]s (a throttled reload), and a verifier may cache it for
/// [`JWKS_MAX_AGE_SECS`] more.
pub(crate) const ACTIVATION_DELAY_SECS: u64 =
    JWKS_MAX_AGE_SECS + 2 * KEY_RELOAD_INTERVAL.as_secs() + CLOCK_SKEW_SECS;
/// The client field that picks the algorithm of every token issued to the client.
pub(crate) const CLIENT_ALG_FIELD: &str = "id_token_signed_response_alg";

/// A signing algorithm. Each has one active key; the discriminant indexes [`KeySet`]'s keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Alg {
    Rs256 = 0,
    Es256 = 1,
}

impl Alg {
    pub(crate) const ALL: [Self; 2] = [Self::Rs256, Self::Es256];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    pub(crate) fn jwt(self) -> jsonwebtoken::Algorithm {
        match self {
            Self::Rs256 => jsonwebtoken::Algorithm::RS256,
            Self::Es256 => jsonwebtoken::Algorithm::ES256,
        }
    }

    fn kty(self) -> &'static str {
        match self {
            Self::Rs256 => "RSA",
            Self::Es256 => "EC",
        }
    }

    /// The algorithm of a client with these extra fields: its [`CLIENT_ALG_FIELD`], RS256 when
    /// unset.
    pub(crate) fn of_client(extra: &Map<String, Value>) -> Self {
        extra
            .get(CLIENT_ALG_FIELD)
            .and_then(Value::as_str)
            .and_then(Self::from_name)
            .unwrap_or(Self::Rs256)
    }
}

#[derive(Queryable, Insertable)]
#[diesel(table_name = oauth_signing_keys)]
struct Row {
    kid: String,
    alg: String,
    public_jwk: String,
    private_sealed: String,
    status: String,
    created_at: String,
    retired_at: Option<String>,
    activate_at: Option<String>,
}

/// The key new tokens of one algorithm are signed with.
pub(crate) struct SigningKey {
    pub(crate) kid: String,
    pub(crate) key: EncodingKey,
}

struct VerifyingKey {
    kid: String,
    alg: Alg,
    jwk: Value,
    key: DecodingKey,
}

/// Every stored key, public halves only, plus the private half of each active and pending one.
pub(crate) struct KeySet {
    signing: [SigningKey; 2],
    /// A rotated key per algorithm and when it starts signing.
    pending: [Option<(SigningKey, DateTime<Utc>)>; 2],
    verifying: Vec<VerifyingKey>,
}

impl std::fmt::Debug for KeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySet")
            .field(
                "signing_kids",
                &self.signing.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            )
            .field(
                "pending",
                &self
                    .pending
                    .iter()
                    .flatten()
                    .map(|(k, at)| (&k.kid, at))
                    .collect::<Vec<_>>(),
            )
            .field(
                "kids",
                &self.verifying.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl KeySet {
    /// The active RS256 key.
    #[cfg(test)]
    pub(crate) fn signing(&self) -> &SigningKey {
        self.signing_for(Alg::Rs256)
    }

    /// The pending key of `alg` once its activation time has passed, else the active one.
    pub(crate) fn signing_for(&self, alg: Alg) -> &SigningKey {
        self.signing_at(alg, Utc::now())
    }

    fn signing_at(&self, alg: Alg, now: DateTime<Utc>) -> &SigningKey {
        match &self.pending[alg as usize] {
            Some((key, at)) if now >= *at => key,
            _ => &self.signing[alg as usize],
        }
    }

    /// The stored key `kid` names, with its algorithm.
    pub(crate) fn verifying(&self, kid: &str) -> Option<(Alg, &DecodingKey)> {
        self.verifying
            .iter()
            .find(|k| k.kid == kid)
            .map(|k| (k.alg, &k.key))
    }

    /// The public JWK of every stored key: active, pending and retired.
    pub(crate) fn public_jwks(&self) -> Vec<Value> {
        self.verifying.iter().map(|k| k.jwk.clone()).collect()
    }

    /// Every `kid`, sorted.
    pub(crate) fn kids(&self) -> Vec<&str> {
        let mut kids: Vec<&str> = self.verifying.iter().map(|k| k.kid.as_str()).collect();
        kids.sort_unstable();
        kids
    }

    /// The same keys as [`Self::public_jwks`], as `/admin/configuration` lists them.
    pub(crate) fn summaries(&self) -> Vec<JwkSummary> {
        self.verifying
            .iter()
            .map(|k| JwkSummary {
                kid: k.kid.clone(),
                alg: k.alg.name().to_string(),
                kty: k.alg.kty().to_string(),
                use_: "sig".to_string(),
            })
            .collect()
    }
}

/// The stored keys; an algorithm without an active key gets one generated and inserted first.
/// Every row must open under `seal` and match its `kid`, retired ones included.
pub(crate) async fn load_or_bootstrap(db: &DbPool, seal: &SealKey) -> Result<KeySet> {
    let rows = load_rows(db).await?;
    if let Some(keys) = key_set(&rows, seal)? {
        return Ok(keys);
    }
    for alg in Alg::ALL {
        if rows
            .iter()
            .any(|r| r.status == ACTIVE && r.alg == alg.name())
        {
            continue;
        }
        let row = new_row(alg, &generate(alg).await?, seal)?;
        // A concurrent boot that inserted first trips the partial unique index; its key is the one to use.
        db_interact!(db, |c| {
            diesel::insert_into(oauth_signing_keys::table)
                .values(&row)
                .on_conflict_do_nothing()
                .execute(c)
        })?;
    }
    load(db, seal).await
}

/// The stored keys, under the same checks as [`load_or_bootstrap`]; generates nothing.
pub(crate) async fn load(db: &DbPool, seal: &SealKey) -> Result<KeySet> {
    key_set(&load_rows(db).await?, seal)?.context(NO_ACTIVE_KEY)
}

/// Every stored `kid`, without opening any key.
pub(crate) async fn stored_kids(db: &DbPool) -> Result<Vec<String>> {
    Ok(db_interact!(db, |c| {
        oauth_signing_keys::table
            .select(oauth_signing_keys::kid)
            .load::<String>(c)
    })?)
}

/// Reseal every stored private key, retired ones included, under the first entry of `seal`.
pub(crate) async fn reseal(db: &DbPool, seal: &SealKey) -> Result<Tally> {
    let rows: Vec<(String, String)> = db_interact!(db, |c| {
        oauth_signing_keys::table
            .select((oauth_signing_keys::kid, oauth_signing_keys::private_sealed))
            .load(c)
    })?;
    let mut tally = Tally::default();
    for (kid, old) in rows {
        let Some(new) = tally.needs_write(seal.reseal(SEAL_PURPOSE, &kid, &old)) else {
            continue;
        };
        let updated = db_interact!(db, |c| {
            diesel::update(
                oauth_signing_keys::table
                    .find(&kid)
                    .filter(oauth_signing_keys::private_sealed.eq(&old)),
            )
            .set(oauth_signing_keys::private_sealed.eq(&new))
            .execute(c)
        })?;
        tally.written(updated > 0);
    }
    Ok(tally)
}

/// What a [`rotate`] stored.
#[derive(Debug)]
pub(crate) struct Rotated {
    pub(crate) alg: Alg,
    /// The key that signs until `activate_at`; maintenance retires it after that.
    pub(crate) current: String,
    pub(crate) pending: String,
    pub(crate) activate_at: DateTime<Utc>,
}

/// Stores a new key of `alg` as pending: published at once, signing from
/// [`ACTIVATION_DELAY_SECS`] on. Refuses when a stored key does not open under `seal`, when a key
/// of `alg` is already pending, or when the active key changed since it was read.
pub(crate) async fn rotate(db: &DbPool, seal: &SealKey, alg: Alg) -> Result<Rotated> {
    let loaded = key_set(&load_rows(db).await?, seal)
        .context("refusing to rotate")?
        .context(NO_ACTIVE_KEY)?;
    if let Some((key, at)) = &loaded.pending[alg as usize] {
        bail!(pending_refusal(alg, &key.kid, &rfc3339(*at)));
    }
    let current = loaded.signing[alg as usize].kid.clone();
    let mut row = new_row(alg, &generate(alg).await?, seal)?;
    let activate_at = Utc::now() + chrono::Duration::seconds(ACTIVATION_DELAY_SECS.cast_signed());
    row.status = PENDING.to_string();
    row.activate_at = Some(rfc3339(activate_at));
    let pending = row.kid.clone();
    insert_pending(db, alg, current.clone(), row).await?;
    Ok(Rotated {
        alg,
        current,
        pending,
        activate_at,
    })
}

fn pending_refusal(alg: Alg, kid: &str, activate_at: &str) -> String {
    format!(
        "the {} OAuth signing key {kid:?} is pending and starts signing at {activate_at}; \
         rotate again once maintenance has made it active, nothing changed",
        alg.name()
    )
}

/// Deletes the retired key `kid` in one transaction. Refuses an unknown `kid` and an active or
/// pending key.
pub(crate) async fn remove(db: &DbPool, kid: &str) -> Result<()> {
    let owned = kid.to_string();
    let status = crate::serialized_txn!(db, Option<String>, diesel::result::Error, |c| {
        let status = oauth_signing_keys::table
            .find(&owned)
            .select(oauth_signing_keys::status)
            .first::<String>(c)
            .optional()?;
        if status.as_deref() == Some(RETIRED) {
            diesel::delete(
                oauth_signing_keys::table
                    .find(&owned)
                    .filter(oauth_signing_keys::status.eq(RETIRED)),
            )
            .execute(c)?;
        }
        Ok(status)
    })
    .context("remove the OAuth signing key")?;
    match status.as_deref() {
        Some(RETIRED) => Ok(()),
        Some(PENDING) => {
            bail!("OAuth signing key {kid:?} is pending, not retired; nothing changed")
        }
        Some(_) => bail!("OAuth signing key {kid:?} is active; rotate it first, nothing changed"),
        None => bail!("no OAuth signing key {kid:?}; nothing changed"),
    }
}

enum Insert {
    Done,
    Stale,
    Pending(String, Option<String>),
}

/// Inserts `row` as the pending key of `alg` while `current` is still its active key and no other
/// key of `alg` is pending.
async fn insert_pending(db: &DbPool, alg: Alg, current: String, row: Row) -> Result<()> {
    let inserted = crate::serialized_txn!(db, Insert, diesel::result::Error, |c| {
        let active = oauth_signing_keys::table
            .find(&current)
            .filter(oauth_signing_keys::alg.eq(alg.name()))
            .filter(oauth_signing_keys::status.eq(ACTIVE))
            .count()
            .get_result::<i64>(c)?;
        if active == 0 {
            return Ok(Insert::Stale);
        }
        let pending = oauth_signing_keys::table
            .filter(oauth_signing_keys::alg.eq(alg.name()))
            .filter(oauth_signing_keys::status.eq(PENDING))
            .select((oauth_signing_keys::kid, oauth_signing_keys::activate_at))
            .first::<(String, Option<String>)>(c)
            .optional()?;
        if let Some((kid, at)) = pending {
            return Ok(Insert::Pending(kid, at));
        }
        diesel::insert_into(oauth_signing_keys::table)
            .values(&row)
            .execute(c)?;
        Ok(Insert::Done)
    });
    match inserted {
        Ok(Insert::Done) => Ok(()),
        Ok(Insert::Pending(kid, at)) => {
            bail!(pending_refusal(
                alg,
                &kid,
                at.as_deref().unwrap_or("an unknown time")
            ))
        }
        Ok(Insert::Stale)
        | Err(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        )) => bail!("another rotation changed the OAuth signing keys first; nothing changed"),
        Err(e) => Err(e).context("store the rotated OAuth signing key"),
    }
}

/// Makes every pending key whose activation time is at or before `now` active and retires the
/// active key of its algorithm at `now`. Returns how many were promoted.
pub(crate) async fn promote(db: &DbPool, now: DateTime<Utc>) -> Result<usize> {
    let now = rfc3339(now);
    let due: Vec<(String, String)> = {
        let now = now.clone();
        db_interact!(db, |c| {
            oauth_signing_keys::table
                .filter(oauth_signing_keys::status.eq(PENDING))
                .filter(oauth_signing_keys::activate_at.le(&now))
                .select((oauth_signing_keys::kid, oauth_signing_keys::alg))
                .load(c)
        })?
    };
    let mut promoted = 0;
    for (kid, alg) in due {
        if swap_active(db, alg, kid, now.clone()).await? {
            promoted += 1;
        }
    }
    Ok(promoted)
}

/// `false` when `pending` is no longer a due pending key, as after another instance promoted it.
async fn swap_active(db: &DbPool, alg: String, pending: String, now: String) -> Result<bool> {
    let swapped = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        let due = oauth_signing_keys::table
            .find(&pending)
            .filter(oauth_signing_keys::alg.eq(&alg))
            .filter(oauth_signing_keys::status.eq(PENDING))
            .filter(oauth_signing_keys::activate_at.le(&now))
            .count()
            .get_result::<i64>(c)?;
        if due == 0 {
            return Ok(false);
        }
        // Retire first: the unique index on active rows is checked per statement, not at commit.
        diesel::update(
            oauth_signing_keys::table
                .filter(oauth_signing_keys::alg.eq(&alg))
                .filter(oauth_signing_keys::status.eq(ACTIVE))
                .filter(oauth_signing_keys::kid.ne(&pending)),
        )
        .set((
            oauth_signing_keys::status.eq(RETIRED),
            oauth_signing_keys::retired_at.eq(Some(&now)),
        ))
        .execute(c)?;
        let activated = diesel::update(
            oauth_signing_keys::table
                .find(&pending)
                .filter(oauth_signing_keys::status.eq(PENDING)),
        )
        .set(oauth_signing_keys::status.eq(ACTIVE))
        .execute(c)?;
        if activated == 0 {
            return Err(diesel::result::Error::RollbackTransaction);
        }
        Ok(true)
    });
    match swapped {
        Ok(promoted) => Ok(promoted),
        Err(
            diesel::result::Error::RollbackTransaction
            | diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            ),
        ) => Ok(false),
        Err(e) => Err(e).context("promote the pending OAuth signing key"),
    }
}

/// Moves the activation time of every pending key to now.
#[cfg(test)]
pub(crate) async fn activate_pending_now(db: &DbPool) {
    async fn run(db: &DbPool) -> Result<usize> {
        let now = now_rfc3339();
        Ok(db_interact!(db, |c| {
            diesel::update(oauth_signing_keys::table.filter(oauth_signing_keys::status.eq(PENDING)))
                .set(oauth_signing_keys::activate_at.eq(Some(&now)))
                .execute(c)
        })?)
    }
    run(db).await.unwrap();
}

/// A new private key of `alg`, PKCS#8 DER.
async fn generate(alg: Alg) -> Result<Vec<u8>> {
    tokio::task::spawn_blocking(move || match alg {
        Alg::Rs256 => KeyPair::generate(KeySize::Rsa3072)
            .and_then(|pair| pair.as_der())
            .map(|der| der.as_ref().to_vec()),
        Alg::Es256 => EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .and_then(|pair| pair.to_pkcs8v1())
            .map(|der| der.as_ref().to_vec()),
    })
    .await
    .context("signing key generation task")?
    .map_err(|_| anyhow!("generate an {} signing key", alg.name()))
}

async fn load_rows(db: &DbPool) -> Result<Vec<Row>> {
    Ok(db_interact!(db, |c| {
        oauth_signing_keys::table
            .order((
                oauth_signing_keys::created_at.desc(),
                oauth_signing_keys::kid,
            ))
            .load::<Row>(c)
    })?)
}

/// `n` and `e` of a key pair, base64url as in a JWK.
fn components(pair: &KeyPair) -> (String, String) {
    let public = pair.public_key();
    (
        URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    )
}

/// The public half of a private key, derived from the key itself.
struct Public {
    kid: String,
    jwk: Value,
    key: DecodingKey,
}

fn public_key(alg: Alg, pkcs8: &[u8]) -> Result<Public> {
    let unusable = |_| anyhow!("unusable public key");
    let public = match alg {
        Alg::Rs256 => {
            let pair = KeyPair::from_pkcs8(pkcs8).map_err(|_| anyhow!("not an RSA PKCS#8 key"))?;
            let (n, e) = components(&pair);
            let kid = rsa_thumbprint(&n, &e);
            Public {
                key: DecodingKey::from_rsa_components(&n, &e).map_err(unusable)?,
                jwk: json!({ "kty": "RSA", "n": n, "e": e, "kid": kid, "alg": "RS256", "use": "sig" }),
                kid,
            }
        }
        Alg::Es256 => {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
                .map_err(|_| anyhow!("not a P-256 PKCS#8 key"))?;
            let [0x04, coords @ ..] = pair.public_key().as_ref() else {
                bail!("no uncompressed P-256 public point");
            };
            if coords.len() != 64 {
                bail!("no uncompressed P-256 public point");
            }
            let (x, y) = (
                URL_SAFE_NO_PAD.encode(&coords[..32]),
                URL_SAFE_NO_PAD.encode(&coords[32..]),
            );
            let kid = ec_thumbprint(&x, &y);
            Public {
                key: DecodingKey::from_ec_components(&x, &y).map_err(unusable)?,
                jwk: json!({
                    "kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256", "use": "sig",
                }),
                kid,
            }
        }
    };
    Ok(public)
}

fn new_row(alg: Alg, pkcs8: &[u8], seal: &SealKey) -> Result<Row> {
    let public = public_key(alg, pkcs8)?;
    Ok(Row {
        private_sealed: seal.seal(SEAL_PURPOSE, &public.kid, pkcs8),
        public_jwk: public.jwk.to_string(),
        kid: public.kid,
        alg: alg.name().to_string(),
        status: ACTIVE.to_string(),
        created_at: now_rfc3339(),
        retired_at: None,
        activate_at: None,
    })
}

/// `None` when every row opens but an algorithm has no active key.
fn key_set(rows: &[Row], seal: &SealKey) -> Result<Option<KeySet>> {
    let mut signing: [Option<SigningKey>; 2] = [None, None];
    let mut pending: [Option<(SigningKey, DateTime<Utc>)>; 2] = [None, None];
    let mut verifying = Vec::with_capacity(rows.len());
    for row in rows {
        let (key, encoding) = open_row(row, seal)?;
        if let Some(encoding) = encoding {
            let slot = key.alg as usize;
            let signer = SigningKey {
                kid: row.kid.clone(),
                key: encoding,
            };
            if row.status == PENDING {
                let at = row
                    .activate_at
                    .as_deref()
                    .context("no activate_at")
                    .and_then(parse_time)
                    .with_context(|| format!("pending OAuth signing key {:?}", row.kid))?;
                pending[slot] = Some((signer, at));
            } else {
                signing[slot] = Some(signer);
            }
        }
        verifying.push(key);
    }
    let [Some(rs256), Some(es256)] = signing else {
        return Ok(None);
    };
    Ok(Some(KeySet {
        signing: [rs256, es256],
        pending,
        verifying,
    }))
}

/// The public half derived from the unsealed private key, and the private half for an active or
/// pending row.
fn open_row(row: &Row, seal: &SealKey) -> Result<(VerifyingKey, Option<EncodingKey>)> {
    let Some(alg) = Alg::from_name(&row.alg) else {
        bail!(
            "OAuth signing key {:?} has unsupported alg {:?}",
            row.kid,
            row.alg
        );
    };
    let pkcs8 = seal
        .open(SEAL_PURPOSE, &row.kid, &row.private_sealed)
        .ok_or_else(|| {
            anyhow!(
                "the sealed OAuth signing key {:?} does not open under the current \
                 [security].cookie_secret; restore the cookie secret it was sealed with",
                row.kid
            )
        })?;
    let public =
        public_key(alg, &pkcs8).with_context(|| format!("OAuth signing key {:?}", row.kid))?;
    if public.kid != row.kid {
        bail!("OAuth signing key {:?} does not match its kid", row.kid);
    }
    let encoding = if row.status == ACTIVE || row.status == PENDING {
        Some(encoding_key(alg, &pkcs8)?)
    } else {
        None
    };
    Ok((
        VerifyingKey {
            kid: public.kid,
            alg,
            jwk: public.jwk,
            key: public.key,
        },
        encoding,
    ))
}

/// RFC 7638 section 3.2: the required RSA members in lexicographic order, no whitespace.
fn rsa_thumbprint(n: &str, e: &str) -> String {
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// RFC 7638 section 3.2: the required EC members in lexicographic order, no whitespace.
fn ec_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

fn encoding_key(alg: Alg, pkcs8: &[u8]) -> Result<EncodingKey> {
    match alg {
        Alg::Rs256 => rsa_encoding_key(pkcs8),
        Alg::Es256 => Ok(EncodingKey::from_ec_der(pkcs8)),
    }
}

// jsonwebtoken signs RSA from PKCS#1 DER only; its PEM reader unwraps a PKCS#8 `PRIVATE KEY` to that.
fn rsa_encoding_key(pkcs8: &[u8]) -> Result<EncodingKey> {
    let body = STANDARD.encode(pkcs8);
    let mut pem = String::with_capacity(body.len() + body.len() / 64 + 64);
    pem.push_str("-----BEGIN PRIVATE KEY-----\n");
    for line in body.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    EncodingKey::from_rsa_pem(pem.as_bytes())
        .map_err(|_| anyhow!("the OAuth signing key is not an RSA PKCS#8 key"))
}

#[cfg(test)]
mod tests {
    use jsonwebtoken::{Algorithm, Header, Validation};

    use super::*;
    use crate::db::test_pool;

    /// The Postgres tests share one `oauth_signing_keys` table and clear it.
    static POSTGRES_KEYS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn seal_key(byte: u8) -> SealKey {
        SealKey::new(&[byte; 32])
    }

    /// Rows in the table, and how many of them are active.
    async fn counts(db: &DbPool) -> (i64, i64) {
        async fn run(db: &DbPool) -> Result<(i64, i64)> {
            let all = db_interact!(db, |c| {
                oauth_signing_keys::table.count().get_result::<i64>(c)
            })?;
            let active = db_interact!(db, |c| {
                oauth_signing_keys::table
                    .filter(oauth_signing_keys::status.eq(ACTIVE))
                    .count()
                    .get_result::<i64>(c)
            })?;
            Ok((all, active))
        }
        run(db).await.unwrap()
    }

    async fn clear(db: &DbPool) {
        async fn run(db: &DbPool) -> Result<usize> {
            Ok(db_interact!(db, |c| {
                diesel::delete(oauth_signing_keys::table).execute(c)
            })?)
        }
        run(db).await.unwrap();
    }

    async fn retire(db: &DbPool, kid: &str) {
        async fn run(db: &DbPool, kid: String) -> Result<usize> {
            Ok(db_interact!(db, |c| {
                diesel::update(oauth_signing_keys::table.find(kid))
                    .set((
                        oauth_signing_keys::status.eq("retired"),
                        oauth_signing_keys::retired_at.eq(Some(now_rfc3339())),
                    ))
                    .execute(c)
            })?)
        }
        assert_eq!(run(db, kid.to_string()).await.unwrap(), 1);
    }

    async fn insert(db: &DbPool, row: Row) {
        async fn run(db: &DbPool, row: Row) -> Result<usize> {
            Ok(db_interact!(db, |c| {
                diesel::insert_into(oauth_signing_keys::table)
                    .values(&row)
                    .execute(c)
            })?)
        }
        assert_eq!(run(db, row).await.unwrap(), 1);
    }

    async fn set_public_jwk(db: &DbPool, kid: &str, jwk: String) {
        async fn run(db: &DbPool, kid: String, jwk: String) -> Result<usize> {
            Ok(db_interact!(db, |c| {
                diesel::update(oauth_signing_keys::table.find(kid))
                    .set(oauth_signing_keys::public_jwk.eq(jwk))
                    .execute(c)
            })?)
        }
        assert_eq!(run(db, kid.to_string(), jwk).await.unwrap(), 1);
    }

    fn retired_row(seal: &SealKey) -> Row {
        let pkcs8 = KeyPair::generate(KeySize::Rsa2048)
            .unwrap()
            .as_der()
            .unwrap();
        let mut row = new_row(Alg::Rs256, pkcs8.as_ref(), seal).unwrap();
        row.status = "retired".to_string();
        row.retired_at = Some(now_rfc3339());
        row
    }

    /// The RS256 and ES256 signing `kid` each boot ended with.
    async fn bootstrap_concurrently(pools: Vec<DbPool>) -> Vec<(String, String)> {
        let tasks: Vec<_> = pools
            .into_iter()
            .map(|db| {
                tokio::spawn(async move {
                    let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
                    (
                        keys.signing().kid.clone(),
                        keys.signing_for(Alg::Es256).kid.clone(),
                    )
                })
            })
            .collect();
        let mut kids = Vec::new();
        for task in tasks {
            kids.push(task.await.unwrap());
        }
        kids
    }

    #[test]
    fn rsa_pkcs8_signs_rs256_and_verifies_from_public_components() {
        let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = pair.as_der().unwrap();
        let header = Header::new(Algorithm::RS256);
        let claims = json!({ "sub": "s", "exp": 4_000_000_000_u64 });

        let from_der = EncodingKey::from_rsa_der(pkcs8.as_ref());
        assert!(jsonwebtoken::encode(&header, &claims, &from_der).is_err());

        let token =
            jsonwebtoken::encode(&header, &claims, &rsa_encoding_key(pkcs8.as_ref()).unwrap())
                .unwrap();
        let public = pair.public_key();
        let n = URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero());
        let e = URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero());
        let key = DecodingKey::from_rsa_components(&n, &e).unwrap();
        let data = jsonwebtoken::decode::<Value>(&token, &key, &Validation::new(Algorithm::RS256))
            .unwrap();
        assert_eq!(data.claims, claims);
    }

    fn modulus_bits(jwk: &Value) -> usize {
        URL_SAFE_NO_PAD
            .decode(jwk["n"].as_str().unwrap())
            .unwrap()
            .len()
            * 8
    }

    #[tokio::test]
    async fn bootstrap_and_rotate_generate_rsa_3072_keys() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let jwk = keys
            .public_jwks()
            .into_iter()
            .find(|k| k["kid"] == keys.signing().kid.as_str())
            .unwrap();
        assert_eq!(modulus_bits(&jwk), 3072);
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let keys = load(&db, &seal_key(1)).await.unwrap();
        let pending = keys
            .public_jwks()
            .into_iter()
            .find(|k| k["kid"] == rotated.pending.as_str())
            .unwrap();
        assert_eq!(modulus_bits(&pending), 3072);
    }

    #[tokio::test]
    async fn a_stored_rsa_2048_key_keeps_signing_until_rotated() {
        let db = test_pool().await;
        let mut row = retired_row(&seal_key(1));
        row.status = ACTIVE.to_string();
        row.retired_at = None;
        let old_kid = row.kid.clone();
        insert(&db, row).await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_eq!(keys.signing().kid, old_kid);
        let claims = json!({ "sub": "s", "exp": 4_000_000_000_u64 });
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(old_kid.clone());
        let token = jsonwebtoken::encode(&header, &claims, &keys.signing().key).unwrap();

        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        assert_eq!(rotated.current, old_kid);
        promote(&db, rotated.activate_at).await.unwrap();
        let keys = load(&db, &seal_key(1)).await.unwrap();
        let decoded = jsonwebtoken::decode::<Value>(
            &token,
            keys.verifying(&old_kid).unwrap().1,
            &Validation::new(Algorithm::RS256),
        )
        .unwrap();
        assert_eq!(decoded.claims, claims);
    }

    fn members(jwk: &Value) -> Vec<String> {
        let mut members: Vec<_> = jwk.as_object().unwrap().keys().cloned().collect();
        members.sort();
        members
    }

    #[tokio::test]
    async fn bootstrap_creates_one_active_key_per_alg() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_eq!(counts(&db).await, (2, 2));
        let (rs, es) = (keys.signing_for(Alg::Rs256), keys.signing_for(Alg::Es256));
        assert_eq!(keys.signing().kid, rs.kid);
        assert_ne!(rs.kid, es.kid);
        assert_eq!(keys.verifying(&rs.kid).unwrap().0, Alg::Rs256);
        assert_eq!(keys.verifying(&es.kid).unwrap().0, Alg::Es256);
        let jwks = keys.public_jwks();
        let ec = jwks.iter().find(|k| k["kid"] == es.kid.as_str()).unwrap();
        assert_eq!(members(ec), ["alg", "crv", "kid", "kty", "use", "x", "y"]);
        assert_eq!(
            (&ec["kty"], &ec["crv"], &ec["alg"], &ec["use"]),
            (
                &json!("EC"),
                &json!("P-256"),
                &json!("ES256"),
                &json!("sig")
            )
        );
        let mut summaries: Vec<_> = keys
            .summaries()
            .into_iter()
            .map(|s| (s.alg, s.kty))
            .collect();
        summaries.sort();
        assert_eq!(
            summaries,
            [
                ("ES256".to_string(), "EC".to_string()),
                ("RS256".to_string(), "RSA".to_string())
            ]
        );
        let again = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_eq!(again.kids(), keys.kids());
        assert_eq!(counts(&db).await, (2, 2));

        // An install that has only its RSA key gains an ES256 key and keeps the RSA one.
        let db = test_pool().await;
        let mut row = retired_row(&seal_key(1));
        row.status = ACTIVE.to_string();
        row.retired_at = None;
        let rsa = row.kid.clone();
        insert(&db, row).await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_eq!(keys.signing().kid, rsa);
        assert_eq!(counts(&db).await, (2, 2));
    }

    #[tokio::test]
    async fn rotate_takes_an_alg_and_leaves_the_other_untouched() {
        let db = test_pool().await;
        let before = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let es = rotate(&db, &seal_key(1), Alg::Es256).await.unwrap();
        assert_eq!(es.alg, Alg::Es256);
        assert_eq!(es.current, before.signing_for(Alg::Es256).kid);
        let after = load(&db, &seal_key(1)).await.unwrap();
        assert_eq!(after.signing_at(Alg::Es256, es.activate_at).kid, es.pending);
        assert_eq!(
            after.signing_at(Alg::Rs256, es.activate_at).kid,
            before.signing().kid
        );
        assert_eq!(counts(&db).await, (3, 2));

        let rs = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        assert_eq!(rs.current, before.signing().kid);
        let last = load(&db, &seal_key(1)).await.unwrap();
        assert_eq!(last.signing_at(Alg::Rs256, rs.activate_at).kid, rs.pending);
        assert_eq!(last.signing_at(Alg::Es256, rs.activate_at).kid, es.pending);
        assert_eq!(counts(&db).await, (4, 2));
    }

    #[tokio::test]
    async fn es256_thumbprint_is_rfc7638() {
        // The P-256 key of RFC 7517 appendix A.1; the digest was computed with openssl.
        assert_eq!(
            ec_thumbprint(
                "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
                "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
            ),
            "cn-I_WNMClehiVp51i_0VpOENW1upEerA8sEam5hn-s"
        );
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let kid = &keys.signing_for(Alg::Es256).kid;
        let jwk = keys
            .public_jwks()
            .into_iter()
            .find(|k| k["kid"] == kid.as_str())
            .unwrap();
        let parsed: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk).unwrap();
        assert_eq!(
            &parsed
                .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
                .unwrap(),
            kid
        );
    }

    #[tokio::test]
    async fn kid_is_the_rfc7638_thumbprint() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let jwk = keys
            .public_jwks()
            .into_iter()
            .find(|k| k["kid"] == keys.signing().kid.as_str())
            .unwrap();
        let parsed: jsonwebtoken::jwk::Jwk = serde_json::from_value(jwk).unwrap();
        assert_eq!(
            parsed
                .thumbprint(jsonwebtoken::jwk::ThumbprintHash::SHA256)
                .unwrap(),
            keys.signing().kid
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_bootstrap_ends_with_one_key_per_alg() {
        let db = test_pool().await;
        let mut kids = bootstrap_concurrently(vec![db.clone(); 4]).await;
        kids.sort();
        kids.dedup();
        assert_eq!(kids.len(), 1);
        assert_eq!(counts(&db).await, (2, 2));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_bootstrap_ends_with_one_key_per_alg_on_postgres() {
        let _serial = POSTGRES_KEYS.lock().await;
        let db = crate::db::test_postgres_pool().await;
        clear(&db).await;
        let mut pools = Vec::new();
        for _ in 0..4 {
            pools.push(crate::db::test_postgres_pool().await);
        }
        let mut kids = bootstrap_concurrently(pools).await;
        let after = counts(&db).await;
        clear(&db).await;
        kids.sort();
        kids.dedup();
        assert_eq!(kids.len(), 1);
        assert_eq!(after, (2, 2));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_upgrade_boots_add_one_es256_key_on_postgres() {
        let _serial = POSTGRES_KEYS.lock().await;
        let db = crate::db::test_postgres_pool().await;
        clear(&db).await;
        let mut row = retired_row(&seal_key(1));
        row.status = ACTIVE.to_string();
        row.retired_at = None;
        let rsa = row.kid.clone();
        insert(&db, row).await;
        let mut pools = Vec::new();
        for _ in 0..4 {
            pools.push(crate::db::test_postgres_pool().await);
        }
        let mut kids = bootstrap_concurrently(pools).await;
        let after = counts(&db).await;
        clear(&db).await;
        kids.sort();
        kids.dedup();
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0].0, rsa);
        assert_eq!(after, (2, 2));
    }

    #[tokio::test]
    async fn wrong_secret_is_an_error_and_regenerates_nothing() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let err = load_or_bootstrap(&db, &seal_key(2)).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("does not open under the current [security].cookie_secret"));
        assert!(
            msg.contains(&keys.signing().kid) || msg.contains(&keys.signing_for(Alg::Es256).kid)
        );
        assert_eq!(counts(&db).await, (2, 2));
    }

    #[tokio::test]
    async fn oauth_boot_opens_a_signing_key_sealed_under_the_second_entry() {
        use crate::secrets::Secrets;
        let db = test_pool().await;
        let cfg = crate::config::AppConfig::test_fixture();
        let (old, new) = ([0x51; 32], [0x52; 32]);
        let before = super::super::NativeOAuth::new(&cfg, &db, &Secrets::single(&old));
        before.init().await.unwrap();
        let kid = before.keys().unwrap().signing().kid.clone();

        let rotated = Secrets::new(vec![new.into(), old.into()]);
        let after = super::super::NativeOAuth::new(&cfg, &db, &rotated);
        after.init().await.unwrap();
        assert_eq!(after.keys().unwrap().signing().kid, kid);
        assert_eq!(counts(&db).await, (2, 2));

        let dropped = super::super::NativeOAuth::new(&cfg, &db, &Secrets::single(&new));
        let err = format!("{:#}", dropped.init().await.unwrap_err());
        let es = after.keys().unwrap().signing_for(Alg::Es256).kid.clone();
        assert!(err.contains(&kid) || err.contains(&es), "{err}");
    }

    #[tokio::test]
    async fn jwks_has_public_members_only() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let mut ktys = Vec::new();
        for jwk in keys.public_jwks() {
            let (want, alg): (&[&str], _) = match jwk["kty"].as_str().unwrap() {
                "RSA" => (&["alg", "e", "kid", "kty", "n", "use"], "RS256"),
                "EC" => (&["alg", "crv", "kid", "kty", "use", "x", "y"], "ES256"),
                other => panic!("kty {other}"),
            };
            assert_eq!(members(&jwk), want);
            assert_eq!(jwk["alg"], alg);
            assert_eq!(jwk["use"], "sig");
            ktys.push(jwk["kty"].as_str().unwrap().to_string());
        }
        ktys.sort();
        assert_eq!(ktys, ["EC", "RSA"]);
    }

    #[tokio::test]
    async fn retired_keys_stay_published() {
        let db = test_pool().await;
        let old = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let old_kid = old.signing().kid.clone();
        retire(&db, &old_kid).await;
        let new = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_ne!(new.signing().kid, old_kid);
        assert!(new.verifying(&old_kid).is_some());
        assert_eq!(new.public_jwks().len(), 3);
        assert_eq!(counts(&db).await, (3, 2));
    }

    #[tokio::test]
    async fn a_retired_row_with_a_foreign_public_key_and_no_private_key_fails_the_load() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let mut row = retired_row(&seal_key(1));
        row.public_jwk = retired_row(&seal_key(1)).public_jwk;
        row.private_sealed = "garbage".to_string();
        insert(&db, row).await;
        let err = load_or_bootstrap(&db, &seal_key(1)).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not open"));
        assert_eq!(counts(&db).await, (3, 2));
    }

    #[tokio::test]
    async fn an_all_retired_table_with_a_foreign_sealed_row_errors_and_generates_nothing() {
        let db = test_pool().await;
        insert(&db, retired_row(&seal_key(2))).await;
        let err = load_or_bootstrap(&db, &seal_key(1)).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not open under the current"));
        assert_eq!(counts(&db).await, (1, 0));
    }

    #[tokio::test]
    async fn a_row_whose_kid_is_not_its_key_fails_the_load() {
        let db = test_pool().await;
        let mut row = retired_row(&seal_key(1));
        let pkcs8 = seal_key(1)
            .open(SEAL_PURPOSE, &row.kid, &row.private_sealed)
            .unwrap();
        row.kid = retired_row(&seal_key(1)).kid;
        // Resealed under the new kid, so only the thumbprint check can refuse it.
        row.private_sealed = seal_key(1).seal(SEAL_PURPOSE, &row.kid, &pkcs8);
        insert(&db, row).await;
        let err = load_or_bootstrap(&db, &seal_key(1)).await.unwrap_err();
        assert!(format!("{err:#}").contains("does not match its kid"));
        assert_eq!(counts(&db).await, (1, 0));
    }

    #[test]
    fn the_activation_delay_is_the_one_the_cli_help_names() {
        assert_eq!(ACTIVATION_DELAY_SECS, 364);
    }

    #[tokio::test]
    async fn rotate_publishes_a_pending_key_that_signs_from_its_activation_time() {
        let db = test_pool().await;
        let old = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let before = Utc::now();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        assert_eq!(rotated.current, old.signing().kid);
        assert_ne!(rotated.pending, rotated.current);
        let delay = chrono::Duration::seconds(ACTIVATION_DELAY_SECS.cast_signed());
        assert!(rotated.activate_at >= before + delay);
        assert!(rotated.activate_at <= Utc::now() + delay);
        assert_eq!(counts(&db).await, (3, 2));

        let keys = load(&db, &seal_key(1)).await.unwrap();
        let es = keys.signing_for(Alg::Es256).kid.as_str();
        let mut want = vec![rotated.pending.as_str(), rotated.current.as_str(), es];
        want.sort_unstable();
        assert_eq!(keys.kids(), want);
        assert!(keys.verifying(&rotated.pending).is_some());
        assert_eq!(keys.signing().kid, rotated.current);
        let just_before = rotated.activate_at - chrono::Duration::milliseconds(1);
        assert_eq!(
            keys.signing_at(Alg::Rs256, just_before).kid,
            rotated.current
        );
        assert_eq!(
            keys.signing_at(Alg::Rs256, rotated.activate_at).kid,
            rotated.pending
        );
        assert_eq!(keys.signing_at(Alg::Es256, rotated.activate_at).kid, es);
    }

    #[tokio::test]
    async fn a_pending_key_past_its_activation_time_signs_tokens() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        activate_pending_now(&db).await;
        let keys = load(&db, &seal_key(1)).await.unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(keys.signing().kid.clone());
        let claims = json!({ "sub": "s", "exp": 4_000_000_000_u64 });
        let token = jsonwebtoken::encode(&header, &claims, &keys.signing().key).unwrap();
        assert_eq!(keys.signing().kid, rotated.pending);
        let (alg, key) = keys.verifying(&rotated.pending).unwrap();
        assert_eq!(alg, Alg::Rs256);
        jsonwebtoken::decode::<Value>(&token, key, &Validation::new(Algorithm::RS256)).unwrap();
    }

    #[tokio::test]
    async fn a_second_rotation_while_a_key_is_pending_is_refused() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let msg = format!(
            "{:#}",
            rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap_err()
        );
        assert!(msg.contains("is pending"), "{msg}");
        assert!(msg.contains(&format!("{:?}", rotated.pending)), "{msg}");
        assert!(msg.contains(&rfc3339(rotated.activate_at)), "{msg}");
        assert_eq!(counts(&db).await, (3, 2));
        // The race past the loaded-rows check is refused inside the transaction.
        let row = new_row(
            Alg::Rs256,
            &generate(Alg::Rs256).await.unwrap(),
            &seal_key(1),
        )
        .unwrap();
        let msg = format!(
            "{:#}",
            insert_pending(&db, Alg::Rs256, rotated.current.clone(), row)
                .await
                .unwrap_err()
        );
        assert!(msg.contains("is pending"), "{msg}");
        assert_eq!(counts(&db).await, (3, 2));
        // The other algorithm still rotates.
        rotate(&db, &seal_key(1), Alg::Es256).await.unwrap();
        assert_eq!(counts(&db).await, (4, 2));
    }

    /// `(status, retired_at)` of `kid`.
    async fn state(db: &DbPool, kid: &str) -> (String, Option<String>) {
        async fn run(db: &DbPool, kid: String) -> Result<(String, Option<String>)> {
            Ok(db_interact!(db, |c| {
                oauth_signing_keys::table
                    .find(kid)
                    .select((oauth_signing_keys::status, oauth_signing_keys::retired_at))
                    .first(c)
            })?)
        }
        run(db, kid.to_string()).await.unwrap()
    }

    #[tokio::test]
    async fn promotion_activates_a_due_key_and_retires_the_old_one_at_that_time() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let before = load(&db, &seal_key(1)).await.unwrap();
        let early = rotated.activate_at - chrono::Duration::seconds(1);
        assert_eq!(promote(&db, early).await.unwrap(), 0);
        assert_eq!(state(&db, &rotated.pending).await.0, PENDING);

        let at = rotated.activate_at + chrono::Duration::minutes(30);
        assert_eq!(promote(&db, at).await.unwrap(), 1);
        assert_eq!(
            state(&db, &rotated.pending).await,
            (ACTIVE.to_string(), None)
        );
        assert_eq!(
            state(&db, &rotated.current).await,
            (RETIRED.to_string(), Some(rfc3339(at)))
        );
        assert_eq!(counts(&db).await, (3, 2));
        assert_eq!(promote(&db, at).await.unwrap(), 0);
        assert_eq!(counts(&db).await, (3, 2));

        // A set loaded before and one loaded after the promotion pick the same signer.
        let after = load(&db, &seal_key(1)).await.unwrap();
        for t in [rotated.activate_at, at] {
            assert_eq!(before.signing_at(Alg::Rs256, t).kid, rotated.pending);
            assert_eq!(after.signing_at(Alg::Rs256, t).kid, rotated.pending);
        }
        assert!(after.verifying(&rotated.current).is_some());
        rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
    }

    async fn promote_concurrently(pools: Vec<DbPool>, at: DateTime<Utc>) -> usize {
        let tasks: Vec<_> = pools
            .into_iter()
            .map(|db| tokio::spawn(async move { promote(&db, at).await.unwrap() }))
            .collect();
        let mut promoted = 0;
        for task in tasks {
            promoted += task.await.unwrap();
        }
        promoted
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_promotions_promote_once() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let promoted = promote_concurrently(vec![db.clone(); 4], rotated.activate_at).await;
        assert_eq!(promoted, 1);
        assert_eq!(counts(&db).await, (3, 2));
        assert_eq!(state(&db, &rotated.current).await.0, RETIRED);
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_promotions_promote_once_on_postgres() {
        let _serial = POSTGRES_KEYS.lock().await;
        let db = crate::db::test_postgres_pool().await;
        clear(&db).await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rs = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let es = rotate(&db, &seal_key(1), Alg::Es256).await.unwrap();
        let mut pools = Vec::new();
        for _ in 0..4 {
            pools.push(crate::db::test_postgres_pool().await);
        }
        let promoted = promote_concurrently(pools, es.activate_at).await;
        let after = counts(&db).await;
        let states = (
            state(&db, &rs.current).await.0,
            state(&db, &es.current).await.0,
        );
        let loaded = load(&db, &seal_key(1)).await;
        clear(&db).await;
        assert_eq!(promoted, 2);
        assert_eq!(after, (4, 2));
        assert_eq!(states, (RETIRED.to_string(), RETIRED.to_string()));
        let loaded = loaded.unwrap();
        assert_eq!(loaded.signing_for(Alg::Rs256).kid, rs.pending);
        assert_eq!(loaded.signing_for(Alg::Es256).kid, es.pending);
    }

    #[tokio::test]
    async fn a_foreign_sealed_row_refuses_rotation() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        insert(&db, retired_row(&seal_key(2))).await;
        let err = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.starts_with("refusing to rotate: "), "{msg}");
        assert!(msg.contains("does not open under the current"), "{msg}");
        assert_eq!(counts(&db).await, (3, 2));
        let rows = load_rows(&db).await.unwrap();
        let active = rows
            .iter()
            .find(|r| r.status == ACTIVE && r.alg == "RS256")
            .unwrap();
        assert_eq!(active.kid, keys.signing().kid);
    }

    #[tokio::test]
    async fn a_planted_kid_is_escaped_in_the_rotate_refusal() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let mut row = retired_row(&seal_key(1));
        row.kid = "evil\n\u{1b}[31mkid".to_string();
        insert(&db, row).await;
        let msg = format!(
            "{:#}",
            rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap_err()
        );
        assert!(!msg.contains('\n') && !msg.contains('\u{1b}'), "{msg:?}");
        assert!(msg.contains(r#""evil\n\u{1b}[31mkid""#), "{msg}");
    }

    #[tokio::test]
    async fn rotate_without_an_active_key_generates_nothing() {
        let db = test_pool().await;
        let err = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap_err();
        assert!(format!("{err:#}").contains(NO_ACTIVE_KEY));
        assert_eq!(counts(&db).await, (0, 0));
    }

    #[tokio::test]
    async fn a_rotation_that_lost_the_race_changes_nothing() {
        let db = test_pool().await;
        let stale = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let winner = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        promote(&db, winner.activate_at).await.unwrap();
        let row = new_row(
            Alg::Rs256,
            &generate(Alg::Rs256).await.unwrap(),
            &seal_key(1),
        )
        .unwrap();
        let err = insert_pending(&db, Alg::Rs256, stale.signing().kid.clone(), row)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("another rotation"), "{err:#}");
        assert_eq!(counts(&db).await, (3, 2));
        let keys = load(&db, &seal_key(1)).await.unwrap();
        assert_eq!(keys.signing().kid, winner.pending);
    }

    #[tokio::test]
    async fn remove_refuses_an_active_key() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        for alg in Alg::ALL {
            let kid = keys.signing_for(alg).kid.clone();
            let msg = format!("{:#}", remove(&db, &kid).await.unwrap_err());
            assert!(msg.contains("is active"), "{msg}");
            assert!(msg.contains(&kid), "{msg}");
        }
        assert_eq!(counts(&db).await, (2, 2));
    }

    #[tokio::test]
    async fn remove_refuses_a_pending_key() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        let msg = format!("{:#}", remove(&db, &rotated.pending).await.unwrap_err());
        assert!(msg.contains("is pending"), "{msg}");
        let msg = format!("{:#}", remove(&db, &rotated.current).await.unwrap_err());
        assert!(msg.contains("is active"), "{msg}");
        assert_eq!(counts(&db).await, (3, 2));
    }

    #[tokio::test]
    async fn remove_refuses_an_unknown_kid() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let msg = format!("{:#}", remove(&db, "evil\n\u{1b}kid").await.unwrap_err());
        assert!(msg.contains("no OAuth signing key"), "{msg}");
        assert!(!msg.contains('\n') && !msg.contains('\u{1b}'), "{msg:?}");
        assert_eq!(counts(&db).await, (2, 2));
    }

    #[tokio::test]
    async fn remove_deletes_a_retired_key_only() {
        let db = test_pool().await;
        load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let rotated = rotate(&db, &seal_key(1), Alg::Rs256).await.unwrap();
        promote(&db, rotated.activate_at).await.unwrap();
        assert_eq!(counts(&db).await, (3, 2));
        remove(&db, &rotated.current).await.unwrap();
        assert_eq!(counts(&db).await, (2, 2));
        let keys = load(&db, &seal_key(1)).await.unwrap();
        assert!(keys.verifying(&rotated.current).is_none());
        assert_eq!(keys.signing().kid, rotated.pending);
        let again = format!("{:#}", remove(&db, &rotated.current).await.unwrap_err());
        assert!(again.contains("no OAuth signing key"), "{again}");
    }

    #[tokio::test]
    async fn load_does_not_bootstrap() {
        let db = test_pool().await;
        let err = load(&db, &seal_key(1)).await.unwrap_err();
        assert!(format!("{err:#}").contains(NO_ACTIVE_KEY));
        assert_eq!(counts(&db).await, (0, 0));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn concurrent_rotations_and_bootstraps_keep_one_active_key_on_postgres() {
        let _serial = POSTGRES_KEYS.lock().await;
        let db = crate::db::test_postgres_pool().await;
        clear(&db).await;
        let mut boots = Vec::new();
        let mut rotations = Vec::new();
        for _ in 0..3 {
            let pool = crate::db::test_postgres_pool().await;
            boots.push(tokio::spawn(async move {
                load_or_bootstrap(&pool, &seal_key(1))
                    .await
                    .map(|k| k.signing().kid.clone())
            }));
            let pool = crate::db::test_postgres_pool().await;
            rotations.push(tokio::spawn(async move {
                rotate(&pool, &seal_key(1), Alg::Rs256).await
            }));
        }
        let mut booted = Vec::new();
        for task in boots {
            booted.push(task.await.unwrap());
        }
        let mut rotated = Vec::new();
        let mut refused = Vec::new();
        for task in rotations {
            match task.await.unwrap() {
                Ok(r) => rotated.push(r),
                Err(e) => refused.push(format!("{e:#}")),
            }
        }
        // A second round on a table that certainly has an active key.
        let mut racers = Vec::new();
        for _ in 0..4 {
            let pool = crate::db::test_postgres_pool().await;
            racers.push(tokio::spawn(async move {
                rotate(&pool, &seal_key(1), Alg::Rs256).await
            }));
        }
        for task in racers {
            match task.await.unwrap() {
                Ok(r) => rotated.push(r),
                Err(e) => refused.push(format!("{e:#}")),
            }
        }
        let after = counts(&db).await;
        let stored = stored_kids(&db).await.unwrap();
        let loaded = load(&db, &seal_key(1)).await;
        clear(&db).await;

        let booted: Vec<String> = booted.into_iter().map(Result::unwrap).collect();
        // The first stored pending key refuses every later rotation.
        assert_eq!(rotated.len(), 1, "{refused:?}");
        for msg in &refused {
            assert!(
                msg.contains("another rotation")
                    || msg.contains(NO_ACTIVE_KEY)
                    || msg.contains("is pending"),
                "{msg}"
            );
        }
        assert_eq!(after, (3, 2));
        for kid in booted.iter().chain(rotated.iter().map(|r| &r.pending)) {
            assert!(stored.contains(kid), "{kid}");
        }
        let loaded = loaded.unwrap();
        assert_eq!(loaded.kids().len(), stored.len());
        assert_eq!(loaded.signing().kid, rotated[0].current);
    }

    mod instances {
        use std::sync::Arc;
        use std::time::Instant;

        use super::*;
        use crate::config::AppConfig;
        use crate::oauth_native::jwt::{self, Typ};
        use crate::oauth_native::{JwksDoc, KEY_RELOAD_INTERVAL, NativeOAuth};

        async fn instance(db: &DbPool) -> Arc<NativeOAuth> {
            let oauth = NativeOAuth::new(
                &AppConfig::test_fixture(),
                db,
                &crate::secrets::Secrets::single(&[0x42; 32]),
            );
            oauth.init().await.unwrap();
            oauth
        }

        /// An access token from whatever key is active in the database now.
        async fn token_from_stored_key(oauth: &NativeOAuth) -> String {
            let keys = load(&oauth.db, &oauth.seal).await.unwrap();
            let claims = json!({ "iss": oauth.issuer, "sub": "s-1", "exp": 4_000_000_000_u64 });
            jwt::sign(&keys, Alg::Rs256, Typ::AccessToken, &claims).unwrap()
        }

        /// The `kid`s of the served JWKS body.
        async fn published(oauth: &NativeOAuth) -> Vec<String> {
            let doc = oauth.published_jwks().await.unwrap();
            let body: Value = serde_json::from_str(&doc.body).unwrap();
            body["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k["kid"].as_str().unwrap().to_string())
                .collect()
        }

        /// Lets the next [`NativeOAuth::reload_keys`] and JWKS recheck run.
        async fn age_last_reload(oauth: &NativeOAuth) {
            *oauth.last_reload.lock().await = Instant::now().checked_sub(KEY_RELOAD_INTERVAL);
            if let Some(doc) = oauth.jwks.load_full() {
                oauth.jwks.store(Some(Arc::new(JwksDoc {
                    keys: doc.keys.clone(),
                    body: doc.body.clone(),
                    checked: Instant::now().checked_sub(KEY_RELOAD_INTERVAL).unwrap(),
                })));
            }
        }

        fn listings(oauth: &NativeOAuth) -> usize {
            oauth.kid_listings.load(std::sync::atomic::Ordering::SeqCst)
        }

        #[tokio::test]
        async fn the_jwks_lists_the_stored_kids_once_per_interval() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let first = oauth.published_jwks().await.unwrap();
            let second = oauth.published_jwks().await.unwrap();
            assert_eq!(listings(&oauth), 1);
            assert!(Arc::ptr_eq(&first.body, &second.body));

            age_last_reload(&oauth).await;
            let racers: Vec<_> = (0..8)
                .map(|_| {
                    let oauth = oauth.clone();
                    tokio::spawn(async move { oauth.published_jwks().await.unwrap() })
                })
                .collect();
            for racer in racers {
                let doc = racer.await.unwrap();
                assert!(Arc::ptr_eq(&doc.body, &first.body));
            }
            assert_eq!(listings(&oauth), 2);
        }

        #[tokio::test]
        async fn a_failed_listing_serves_the_last_body_until_the_next_recheck() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let first = oauth.published_jwks().await.unwrap();
            exec(&db, "DROP TABLE oauth_signing_keys").await;
            age_last_reload(&oauth).await;
            let second = oauth.published_jwks().await.unwrap();
            assert!(Arc::ptr_eq(&first.body, &second.body));
            assert_eq!(listings(&oauth), 2);
            oauth.published_jwks().await.unwrap();
            assert_eq!(listings(&oauth), 2);
        }

        async fn exec(db: &DbPool, sql: &'static str) {
            async fn run(db: &DbPool, sql: &'static str) -> Result<usize> {
                Ok(db_interact!(db, |c| { diesel::sql_query(sql).execute(c) })?)
            }
            run(db, sql).await.unwrap();
        }

        #[tokio::test]
        async fn a_rotated_key_is_published_at_once_and_signs_from_its_activation_time() {
            let db = test_pool().await;
            let serving = instance(&db).await;
            published(&serving).await;
            let rotated = instance(&db).await.rotate_key(Alg::Rs256).await.unwrap();
            age_last_reload(&serving).await;
            let jwks = published(&serving).await;
            assert!(jwks.contains(&rotated.pending), "{jwks:?}");
            assert!(jwks.contains(&rotated.current), "{jwks:?}");
            let keys = serving.keys().unwrap();
            let claims = json!({ "iss": serving.issuer, "sub": "s-1" });
            let token = jwt::sign(&keys, Alg::Rs256, Typ::AccessToken, &claims).unwrap();
            let kid = jsonwebtoken::decode_header(&token).unwrap().kid.unwrap();
            assert_eq!(kid, rotated.current);

            // An instance that loaded the pending key switches on the clock alone.
            let loaded_once = instance(&db).await;
            let keys = loaded_once.keys().unwrap();
            assert_eq!(keys.signing().kid, rotated.current);
            assert_eq!(
                keys.signing_at(Alg::Rs256, rotated.activate_at).kid,
                rotated.pending
            );
            assert_eq!(loads(&loaded_once), 0);
        }

        #[tokio::test]
        async fn a_retired_key_stays_in_the_served_jwks() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let rotated = oauth.rotate_key(Alg::Rs256).await.unwrap();
            promote(&db, rotated.activate_at).await.unwrap();
            age_last_reload(&oauth).await;
            let jwks = published(&oauth).await;
            assert!(jwks.contains(&rotated.current), "{jwks:?}");
            assert!(jwks.contains(&rotated.pending), "{jwks:?}");
            assert_eq!(oauth.keys().unwrap().signing().kid, rotated.pending);
        }

        #[tokio::test]
        async fn a_second_instance_serves_and_verifies_a_key_rotated_elsewhere() {
            let db = test_pool().await;
            let rotating = instance(&db).await;
            let serving = instance(&db).await;
            let verifying = instance(&db).await;
            let rotated = rotating.rotate_key(Alg::Rs256).await.unwrap();
            assert_eq!(rotating.keys().unwrap().signing().kid, rotated.current);

            let mut jwks = published(&serving).await;
            jwks.sort_unstable();
            let es = rotating.keys().unwrap().signing_for(Alg::Es256).kid.clone();
            let mut want = vec![rotated.pending.clone(), rotated.current.clone(), es];
            want.sort_unstable();
            assert_eq!(jwks, want);
            let served = serving.keys().unwrap();
            assert_eq!(served.signing().kid, rotated.current);
            assert_eq!(
                served.signing_at(Alg::Rs256, rotated.activate_at).kid,
                rotated.pending
            );

            activate_pending_now(&db).await;
            let token = token_from_stored_key(&verifying).await;
            assert!(
                !verifying
                    .keys()
                    .unwrap()
                    .kids()
                    .contains(&rotated.pending.as_str())
            );
            let claims = verifying
                .verify_jwt(&token, Typ::AccessToken, None)
                .await
                .unwrap();
            assert_eq!(claims["sub"], "s-1");
            assert_eq!(verifying.keys().unwrap().signing().kid, rotated.pending);
            assert_eq!(published(&verifying).await.len(), 3);
        }

        #[tokio::test]
        async fn a_pruned_retired_key_leaves_the_jwks() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let rs = oauth.rotate_key(Alg::Rs256).await.unwrap();
            let es = oauth.rotate_key(Alg::Es256).await.unwrap();
            promote(&db, es.activate_at).await.unwrap();
            age_last_reload(&oauth).await;
            assert_eq!(published(&oauth).await.len(), 4);

            let grace = oauth.lifetimes.retired_key_grace();
            let prune = |at| crate::oauth_native::maintenance::prune(&db, at, grace);
            let soon = chrono::Utc::now() + grace - chrono::Duration::minutes(10);
            assert_eq!(prune(soon).await.unwrap().signing_keys, 0);
            let later = chrono::Utc::now() + grace + chrono::Duration::minutes(10);
            let pruned = prune(later).await;
            assert_eq!(pruned.unwrap().signing_keys, 2);
            age_last_reload(&oauth).await;
            let mut left = published(&oauth).await;
            left.sort_unstable();
            let mut want = vec![rs.pending.clone(), es.pending.clone()];
            want.sort_unstable();
            assert_eq!(left, want);
            let keys = oauth.keys().unwrap();
            assert!(keys.verifying(&rs.current).is_none());
            assert!(keys.verifying(&es.current).is_none());
        }

        #[tokio::test]
        async fn a_removed_retired_key_leaves_the_jwks_and_stops_verifying_after_a_reload() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let token = token_from_stored_key(&oauth).await;
            let rotated = oauth.rotate_key(Alg::Rs256).await.unwrap();
            promote(&db, rotated.activate_at).await.unwrap();
            age_last_reload(&oauth).await;
            assert!(published(&oauth).await.contains(&rotated.current));

            oauth.remove_key(&rotated.current).await.unwrap();
            age_last_reload(&oauth).await;
            assert!(!published(&oauth).await.contains(&rotated.current));
            assert!(oauth.keys().unwrap().verifying(&rotated.current).is_none());
            assert!(
                oauth
                    .verify_jwt(&token, Typ::AccessToken, None)
                    .await
                    .is_err()
            );
        }

        #[tokio::test]
        async fn reloads_are_throttled_for_unknown_kids_and_the_jwks() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let first = oauth.rotate_key(Alg::Rs256).await.unwrap();
            activate_pending_now(&db).await;
            promote(&db, chrono::Utc::now()).await.unwrap();
            oauth.reload_keys().await.unwrap();
            assert_eq!(oauth.keys().unwrap().signing().kid, first.pending);

            let second = oauth.rotate_key(Alg::Rs256).await.unwrap();
            activate_pending_now(&db).await;
            let token = token_from_stored_key(&oauth).await;
            // RSA generation on a loaded machine can outlast the reload interval.
            *oauth.last_reload.lock().await = Some(Instant::now());
            assert!(
                oauth
                    .verify_jwt(&token, Typ::AccessToken, None)
                    .await
                    .is_err()
            );
            assert!(!published(&oauth).await.contains(&second.pending));
            oauth.reload_keys().await.unwrap();
            assert_eq!(oauth.keys().unwrap().signing().kid, first.pending);

            age_last_reload(&oauth).await;
            assert!(
                oauth
                    .verify_jwt(&token, Typ::AccessToken, None)
                    .await
                    .is_ok()
            );
            assert_eq!(oauth.keys().unwrap().signing().kid, second.pending);
            assert!(published(&oauth).await.contains(&second.pending));
        }

        fn loads(oauth: &NativeOAuth) -> usize {
            oauth.key_loads.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Takes the test pool's only connection, so a key load waits until it is dropped.
        async fn hold_connection(db: &DbPool) -> impl Drop {
            let DbPool::Sqlite(pool) = db else {
                panic!("the test pool is sqlite")
            };
            pool.get().await.unwrap()
        }

        #[tokio::test]
        async fn a_caller_queued_behind_a_slow_reload_does_not_load_again() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let held = hold_connection(&db).await;
            let first = tokio::spawn({
                let oauth = oauth.clone();
                async move { oauth.reload_keys().await }
            });
            while loads(&oauth) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let second = tokio::spawn({
                let oauth = oauth.clone();
                async move { oauth.reload_keys().await }
            });
            tokio::time::sleep(KEY_RELOAD_INTERVAL + std::time::Duration::from_millis(200)).await;
            drop(held);
            first.await.unwrap().unwrap();
            second.await.unwrap().unwrap();
            assert_eq!(loads(&oauth), 1);
        }

        #[tokio::test]
        async fn a_reload_whose_caller_is_dropped_still_stores_the_new_keys() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let rotated = instance(&db).await.rotate_key(Alg::Rs256).await.unwrap();
            activate_pending_now(&db).await;
            let held = hold_connection(&db).await;
            let dropped =
                tokio::time::timeout(std::time::Duration::from_millis(100), oauth.reload_keys())
                    .await;
            assert!(dropped.is_err());
            assert_eq!(oauth.keys().unwrap().signing().kid, rotated.current);
            drop(held);
            let deadline = Instant::now() + std::time::Duration::from_secs(5);
            while oauth.keys().unwrap().signing().kid != rotated.pending {
                assert!(Instant::now() < deadline, "the reload never stored");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_eq!(loads(&oauth), 1);
        }

        #[tokio::test]
        async fn a_token_with_a_known_kid_never_reloads() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let keys = oauth.keys().unwrap();
            let token = jwt::sign(
                &keys,
                Alg::Rs256,
                Typ::IdToken,
                &json!({ "iss": oauth.issuer }),
            )
            .unwrap();
            assert!(oauth.verify_jwt(&token, Typ::IdToken, None).await.is_err());
            assert!(oauth.last_reload.lock().await.is_none());
            assert!(
                oauth
                    .verify_jwt("not-a-jwt", Typ::IdToken, None)
                    .await
                    .is_err()
            );
            assert!(oauth.last_reload.lock().await.is_none());
        }

        #[tokio::test]
        async fn a_failed_reload_keeps_the_loaded_keys() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let before = oauth.keys().unwrap();
            let token = token_from_stored_key(&oauth).await;
            insert(&db, retired_row(&seal_key(2))).await;

            let err = oauth.reload_keys().await.unwrap_err();
            assert!(format!("{err:#}").contains("does not open"));
            assert!(Arc::ptr_eq(&oauth.keys().unwrap(), &before));
            age_last_reload(&oauth).await;
            let mut served = published(&oauth).await;
            served.sort_unstable();
            assert_eq!(served, before.kids());
            assert!(Arc::ptr_eq(&oauth.keys().unwrap(), &before));
            assert!(
                oauth
                    .verify_jwt(&token, Typ::AccessToken, None)
                    .await
                    .is_ok()
            );
        }

        #[tokio::test]
        async fn a_planted_public_jwk_row_is_never_served() {
            let db = test_pool().await;
            let oauth = instance(&db).await;
            let real = oauth.keys().unwrap().public_jwks();
            let mut planted = retired_row(&seal_key(1));
            planted.private_sealed = "garbage".to_string();
            let (kid, jwk) = (planted.kid.clone(), planted.public_jwk.clone());
            insert(&db, planted).await;

            let served = oauth.published_jwks().await.unwrap().keys.public_jwks();
            assert_eq!(served, real);
            assert!(!served.iter().any(|k| k["kid"] == kid.as_str()));
            let planted_n = serde_json::from_str::<Value>(&jwk).unwrap()["n"].clone();
            assert!(!served.iter().any(|k| k["n"] == planted_n));
            // A fresh instance refuses to boot on it rather than serve it.
            let fresh = NativeOAuth::new(
                &AppConfig::test_fixture(),
                &db,
                &crate::secrets::Secrets::single(&[0x42; 32]),
            );
            assert!(fresh.init().await.is_err());
            assert!(fresh.published_jwks().await.is_err());
        }
    }

    #[tokio::test]
    async fn an_altered_public_jwk_column_is_ignored() {
        let db = test_pool().await;
        let keys = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        let real = keys.public_jwks();
        let foreign = retired_row(&seal_key(1)).public_jwk;
        set_public_jwk(&db, &keys.signing().kid, foreign).await;
        let reloaded = load_or_bootstrap(&db, &seal_key(1)).await.unwrap();
        assert_eq!(reloaded.public_jwks(), real);
        assert_eq!(reloaded.signing().kid, keys.signing().kid);
    }
}
