//! The `reseal` verb: every durable sealed value rewritten under the first cookie secret entry.

use anyhow::Result;

use crate::db::DbPool;
use crate::seal::Tally;
use crate::secrets::Secrets;

#[cfg(feature = "identity-native")]
const TOTP: &str = "totp credentials";
#[cfg(feature = "identity-native")]
const MAIL: &str = "queued mail";
#[cfg(feature = "oauth-native")]
const SIGNING_KEYS: &str = "oauth signing keys";

type Stores = Vec<(&'static str, Tally)>;

/// Walks every sealed store of this build in turn; `stores` keeps the tallies gathered before an error.
async fn walk(db: &DbPool, secrets: &Secrets, stores: &mut Stores) -> Result<()> {
    #[cfg(feature = "identity-native")]
    {
        stores.push((
            TOTP,
            crate::identity_native::reseal_totp(db, secrets).await?,
        ));
        stores.push((
            MAIL,
            crate::identity_native::reseal_mail(db, secrets).await?,
        ));
    }
    #[cfg(feature = "oauth-native")]
    stores.push((
        SIGNING_KEYS,
        crate::oauth_native::reseal_keys(db, secrets).await?,
    ));
    Ok(())
}

#[cfg(test)]
async fn run(db: &DbPool, secrets: &Secrets) -> Result<Stores> {
    let mut stores = Vec::new();
    walk(db, secrets, &mut stores).await?;
    Ok(stores)
}

/// [`walk`] with its counts printed; returns the process exit code, 1 on an error or any row
/// still not sealed under the first entry.
pub(crate) async fn cli(db: &DbPool, secrets: &Secrets) -> i32 {
    let mut stores = Vec::new();
    let walked = walk(db, secrets, &mut stores).await;
    for (store, t) in &stores {
        println!(
            "reseal: {store}: {} resealed, {} unchanged, {} unreadable, {} changed concurrently",
            t.resealed, t.unchanged, t.unreadable, t.changed_concurrently
        );
    }
    if let Err(e) = walked {
        eprintln!("reseal: {e:#}");
        return 1;
    }
    let unreadable: u64 = stores.iter().map(|(_, t)| t.unreadable).sum();
    let changed: u64 = stores.iter().map(|(_, t)| t.changed_concurrently).sum();
    if unreadable > 0 {
        eprintln!(
            "reseal: {unreadable} row(s) open under no [security].cookie_secret entry and were left as they are"
        );
    }
    if changed > 0 {
        eprintln!("reseal: {changed} row(s) changed during the run; run reseal again");
    }
    i32::from(unreadable > 0 || changed > 0)
}

#[cfg(test)]
mod tests {
    use diesel::prelude::*;

    use super::*;
    use crate::db::{now_rfc3339, test_pool};
    use crate::db_interact;
    use crate::seal::SealKey;

    const OLD: [u8; 32] = [0x41; 32];
    const NEW: [u8; 32] = [0x42; 32];
    const STRAY: [u8; 32] = [0x43; 32];

    fn rotated() -> Secrets {
        Secrets::new(vec![NEW.into(), OLD.into()])
    }

    /// One sealed value in one store.
    struct Planted {
        store: &'static str,
        id: String,
        purpose: &'static str,
        binding: String,
        plain: Vec<u8>,
    }

    // Labels and purposes are spelled out: they are part of the stored format.
    fn label(store: &str) -> &'static [u8] {
        if store == "oauth signing keys" {
            b"forseti::oauth::seal::v1"
        } else {
            b"forseti::identity::seal::v1"
        }
    }

    fn key_of(store: &str, secret: &[u8; 32]) -> SealKey {
        SealKey::from_secrets(&Secrets::single(secret), label(store))
    }

    /// One row per store of this build, sealed under `secret`; `tag` keeps ids apart.
    async fn plant(db: &DbPool, secret: &[u8; 32], tag: &str) -> Vec<Planted> {
        let mut out = Vec::new();
        #[cfg(feature = "identity-native")]
        {
            let identity = format!("identity-{tag}");
            let plain = format!("totp-{tag}").into_bytes();
            let sealed = key_of(TOTP, secret).seal("credential-totp", &identity, &plain);
            let config = serde_json::json!({ "secret": sealed, "last_used_step": 7 }).to_string();
            insert_totp(db, &identity, &config).await.unwrap();
            out.push(Planted {
                store: TOTP,
                id: format!("cred-{identity}"),
                purpose: "credential-totp",
                binding: identity,
                plain,
            });

            let id = format!("mail-{tag}");
            let plain = format!("payload-{tag}").into_bytes();
            let sealed = key_of(MAIL, secret).seal("mail-payload", &id, &plain);
            insert_mail(db, &id, &sealed).await.unwrap();
            out.push(Planted {
                store: MAIL,
                binding: id.clone(),
                id,
                purpose: "mail-payload",
                plain,
            });
        }
        #[cfg(feature = "oauth-native")]
        {
            let kid = format!("kid-{tag}");
            let plain = format!("pkcs8-{tag}").into_bytes();
            let sealed = key_of(SIGNING_KEYS, secret).seal("oauth-signing-key", &kid, &plain);
            insert_signing_key(db, &kid, &sealed).await.unwrap();
            out.push(Planted {
                store: SIGNING_KEYS,
                binding: kid.clone(),
                id: kid,
                purpose: "oauth-signing-key",
                plain,
            });
        }
        out
    }

    #[cfg(feature = "identity-native")]
    async fn insert_totp(db: &DbPool, identity: &str, config: &str) -> Result<()> {
        use crate::schema::{identities, identity_credentials};
        let (identity, config, now) = (identity.to_string(), config.to_string(), now_rfc3339());
        db_interact!(db, |c| {
            diesel::insert_into(identities::table)
                .values((
                    identities::id.eq(&identity),
                    identities::email.eq(format!("{identity}@example.com")),
                    identities::email_norm.eq(format!("{identity}@example.com")),
                    identities::state.eq("active"),
                    identities::state_changed_at.eq(&now),
                    identities::created_at.eq(&now),
                    identities::updated_at.eq(&now),
                ))
                .execute(c)?;
            diesel::insert_into(identity_credentials::table)
                .values((
                    identity_credentials::id.eq(format!("cred-{identity}")),
                    identity_credentials::identity_id.eq(&identity),
                    identity_credentials::kind.eq("totp"),
                    identity_credentials::config.eq(&config),
                    identity_credentials::version.eq(0),
                    identity_credentials::created_at.eq(&now),
                    identity_credentials::updated_at.eq(&now),
                ))
                .execute(c)
        })?;
        Ok(())
    }

    #[cfg(feature = "identity-native")]
    async fn insert_mail(db: &DbPool, id: &str, payload: &str) -> Result<()> {
        use crate::schema::identity_mail_outbox as m;
        let (id, payload, now) = (id.to_string(), payload.to_string(), now_rfc3339());
        db_interact!(db, |c| {
            diesel::insert_into(m::table)
                .values((
                    m::id.eq(&id),
                    m::recipient.eq("ann@example.com"),
                    m::kind.eq("verification"),
                    m::payload.eq(&payload),
                    m::state.eq("queued"),
                    m::next_attempt_at.eq(&now),
                    m::created_at.eq(&now),
                ))
                .execute(c)
        })?;
        Ok(())
    }

    #[cfg(feature = "oauth-native")]
    async fn insert_signing_key(db: &DbPool, kid: &str, sealed: &str) -> Result<()> {
        use crate::schema::oauth_signing_keys as k;
        let (kid, sealed, now) = (kid.to_string(), sealed.to_string(), now_rfc3339());
        db_interact!(db, |c| {
            diesel::insert_into(k::table)
                .values((
                    k::kid.eq(&kid),
                    k::alg.eq("RS256"),
                    k::public_jwk.eq("{}"),
                    k::private_sealed.eq(&sealed),
                    k::status.eq("retired"),
                    k::created_at.eq(&now),
                    k::retired_at.eq(Some(&now)),
                ))
                .execute(c)
        })?;
        Ok(())
    }

    /// The stored column of `p`'s row, as it is in the table.
    async fn stored(db: &DbPool, p: &Planted) -> String {
        async fn read(db: &DbPool, store: &'static str, id: String) -> Result<String> {
            Ok(match store {
                #[cfg(feature = "identity-native")]
                TOTP => {
                    use crate::schema::identity_credentials as t;
                    db_interact!(db, |c| { t::table.find(&id).select(t::config).first(c) })?
                }
                #[cfg(feature = "identity-native")]
                MAIL => {
                    use crate::schema::identity_mail_outbox as t;
                    db_interact!(db, |c| { t::table.find(&id).select(t::payload).first(c) })?
                }
                #[cfg(feature = "oauth-native")]
                SIGNING_KEYS => {
                    use crate::schema::oauth_signing_keys as t;
                    db_interact!(db, |c| {
                        t::table.find(&id).select(t::private_sealed).first(c)
                    })?
                }
                _ => unreachable!("no store {store}"),
            })
        }
        read(db, p.store, p.id.clone()).await.unwrap()
    }

    /// The sealed value inside `stored`: TOTP keeps it in the config JSON.
    fn sealed_of(p: &Planted, stored: &str) -> String {
        if p.store == "totp credentials" {
            let config: serde_json::Value = serde_json::from_str(stored).unwrap();
            assert_eq!(config["last_used_step"], 7);
            config["secret"].as_str().unwrap().to_string()
        } else {
            stored.to_string()
        }
    }

    fn opens(p: &Planted, secret: &[u8; 32], stored: &str) -> bool {
        key_of(p.store, secret)
            .open(p.purpose, &p.binding, &sealed_of(p, stored))
            .is_some_and(|plain| plain == p.plain)
    }

    fn tally_of(stores: &[(&'static str, Tally)], store: &str) -> Tally {
        stores.iter().find(|(s, _)| *s == store).unwrap().1
    }

    fn tally(resealed: u64, unchanged: u64, unreadable: u64) -> Tally {
        Tally {
            resealed,
            unchanged,
            unreadable,
            changed_concurrently: 0,
        }
    }

    #[cfg(feature = "identity-native")]
    async fn totp_version(db: &DbPool, id: &str) -> i32 {
        async fn read(db: &DbPool, id: String) -> Result<i32> {
            use crate::schema::identity_credentials as t;
            Ok(db_interact!(db, |c| {
                t::table.find(&id).select(t::version).first(c)
            })?)
        }
        read(db, id.to_string()).await.unwrap()
    }

    #[tokio::test]
    async fn reseal_rewrites_totp_mail_and_signing_keys_idempotently() {
        let db = test_pool().await;
        let planted = plant(&db, &OLD, "a").await;

        let first = run(&db, &rotated()).await.unwrap();
        assert_eq!(first.len(), planted.len());
        let mut after = Vec::new();
        for p in &planted {
            assert_eq!(tally_of(&first, p.store), tally(1, 0, 0), "{}", p.store);
            let now = stored(&db, p).await;
            assert!(
                opens(p, &NEW, &now),
                "{} opens under the new entry",
                p.store
            );
            assert!(!opens(p, &OLD, &now), "{} no longer under the old", p.store);
            after.push(now);
        }
        #[cfg(feature = "identity-native")]
        assert_eq!(totp_version(&db, "cred-identity-a").await, 1);

        let second = run(&db, &rotated()).await.unwrap();
        for (p, before) in planted.iter().zip(&after) {
            assert_eq!(tally_of(&second, p.store), tally(0, 1, 0), "{}", p.store);
            assert_eq!(&stored(&db, p).await, before, "{}", p.store);
        }
        assert_eq!(cli(&db, &rotated()).await, 0);
    }

    #[tokio::test]
    async fn reseal_reports_an_unreadable_row_and_exits_nonzero() {
        let db = test_pool().await;
        let readable = plant(&db, &OLD, "a").await;
        let stray = plant(&db, &STRAY, "b").await;
        let mut before = Vec::new();
        for p in &stray {
            before.push(stored(&db, p).await);
        }

        let stores = run(&db, &rotated()).await.unwrap();
        for p in &readable {
            assert_eq!(tally_of(&stores, p.store), tally(1, 0, 1), "{}", p.store);
            assert!(opens(p, &NEW, &stored(&db, p).await), "{}", p.store);
        }
        for (p, before) in stray.iter().zip(&before) {
            assert_eq!(&stored(&db, p).await, before, "{} left as it was", p.store);
        }
        assert_eq!(cli(&db, &rotated()).await, 1);
    }

    #[tokio::test]
    async fn reseal_skips_rows_the_first_entry_already_opens() {
        let db = test_pool().await;
        let planted = plant(&db, &NEW, "a").await;
        let mut before = Vec::new();
        for p in &planted {
            before.push(stored(&db, p).await);
        }

        let stores = run(&db, &rotated()).await.unwrap();
        for (p, before) in planted.iter().zip(&before) {
            assert_eq!(tally_of(&stores, p.store), tally(0, 1, 0), "{}", p.store);
            assert_eq!(&stored(&db, p).await, before, "{}", p.store);
        }
        #[cfg(feature = "identity-native")]
        assert_eq!(totp_version(&db, "cred-identity-a").await, 0);
    }
}
