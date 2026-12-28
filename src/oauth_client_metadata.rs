//! Forseti-owned trust-boundary state for Hydra OAuth2 clients.
//!
//! Why this lives Forseti-side, not on the Hydra client's
//! `metadata.forseti.*`: a DCR client's `registration_access_token` (RAT)
//! can PUT the full client representation via RFC 7592 (Hydra-handled),
//! including `metadata`. So trust state on the Hydra client would be
//! self-forgeable: a client could flip its own `verification` to
//! `"verified"`. This table is unreachable by the RAT (no Forseti route
//! mutates it from a Hydra-issued credential).
//!
//! A missing row reads as unverified and not operator-written. Verify/unverify
//! lazily insert one, stamped with the acting admin scope's `source`.

use chrono::Utc;
use diesel::prelude::*;

use crate::db::DbPool;
use crate::db_interact;
use crate::schema::oauth_client_metadata as ocm;

/// Source provenance values. Keep in sync with the column default in
/// the migration.
pub mod source {
    /// Created through the admin UI by a Forseti operator. Implicitly
    /// verified at create time, and the only source whose registered
    /// `audience` counts as operator policy at consent time.
    pub const ADMIN: &str = "admin";
    /// Created through the admin UI by an org owner. Vouched for within
    /// that org, but the owner isn't an operator, so the audience it
    /// carries is not policy - see `consent::read_client_audience`.
    pub const ORG: &str = "org";
    /// Self-registered via the retired RFC 7591 DCR proxy. Nothing creates
    /// new rows; existing ones stay (history + still-live refresh tokens).
    pub const DCR: &str = "dcr";
    /// Auto-registered by the CIMD authorization shim. Always starts `unverified`.
    pub const CIMD: &str = "cimd";
}

/// Verification state values.
pub mod verification {
    pub const VERIFIED: &str = "verified";
    pub const UNVERIFIED: &str = "unverified";
}

/// The [`Row::claim_org`] value for all orgs.
pub const CLAIM_ALL_ORGS: &str = "*";

/// Full row projection for the read paths. `verification` stays a string to
/// match the column; bool-only callers use [`Row::is_verified`].
// Selects every column to stay in lockstep with the table; several columns
// aren't field-accessed in Rust yet.
#[allow(dead_code)]
#[derive(Queryable, Selectable, Debug, Clone)]
#[diesel(table_name = ocm)]
pub struct Row {
    pub client_id: String,
    pub verification: String,
    pub verified_by: Option<String>,
    pub verified_at: Option<String>,
    pub verification_revoked_by: Option<String>,
    pub verification_revoked_at: Option<String>,
    pub source: String,
    pub dcr_iat_id: Option<String>,
    pub dcr_registered_at: Option<String>,
    pub created_at: String,
    /// DCR caller-declared audience (space-separated). Captured at
    /// registration time when the body carried `audience: [...]`. NULL
    /// for clients that didn't declare one — `resource_url` may still
    /// be set lazily on first consent for those.
    pub audience: Option<String>,
    /// First observed `resource=` URL (or first audience entry). Captured
    /// lazily on first consent, first-writer-wins via `WHERE resource_url IS
    /// NULL`.
    pub resource_url: Option<String>,
    /// Owning organization id; defaults to `'default'` for pre-orgs clients.
    pub org_id: String,
    /// Curated app-template slug stamped at admin-create time; drives the
    /// app logo on the client list. Cosmetic only.
    pub template_slug: Option<String>,
    /// SHA-256 (hex) of the CIMD document as of the last Hydra client upsert;
    /// the shim's warm path skips the admin write while it still matches.
    /// `None` on a CIMD row means no registration is known to have finished.
    pub cimd_doc_hash: Option<String>,
    /// The org the `org` and `groups` claims of an operator client come from: an org id or
    /// [`CLAIM_ALL_ORGS`]. `None` is not confirmed and acts as Default.
    pub claim_org: Option<String>,
    /// Set while grants issued under an earlier `claim_org` may be left; unique to the save.
    pub grants_outdated: Option<String>,
}

impl Row {
    pub fn is_verified(&self) -> bool {
        self.verification == verification::VERIFIED
    }

    /// True when this row records a DCR-registered client. Drives the
    /// "Self-registered" badge.
    pub fn is_self_registered(&self) -> bool {
        self.source == source::DCR || self.source == source::CIMD
    }

    /// True only when a Forseti OPERATOR vouched for this client and the
    /// verification is still on. This — not [`Self::is_verified`] — is what
    /// the "Reviewed by your administrator" badge, the auto-grant gate and the
    /// handoff banner key on.
    ///
    /// An org owner (`source = org`) is not an operator: they can create a
    /// client in their own org, so treating their word as an operator review
    /// would let any org owner mint a client wearing the admin checkmark.
    pub fn is_admin_vouched(&self) -> bool {
        self.source == source::ADMIN && self.is_verified()
    }

    /// True when the owning org vouched for the client. Never the admin
    /// checkmark; an auto-grant only on a consent the user remembered.
    pub fn is_org_vouched(&self) -> bool {
        self.source == source::ORG && self.is_verified()
    }

    /// True when an operator reviewed this self-registered CIMD client.
    /// Display only: the consent badge, never auto-grant, remember or handoff.
    pub fn is_reviewed_cimd(&self) -> bool {
        self.source == source::CIMD && self.is_verified()
    }
}

#[derive(Insertable)]
#[diesel(table_name = ocm)]
struct InsertRow<'a> {
    client_id: &'a str,
    verification: &'a str,
    verified_by: Option<&'a str>,
    verified_at: Option<String>,
    source: &'a str,
    dcr_iat_id: Option<&'a str>,
    dcr_registered_at: Option<String>,
    created_at: String,
    audience: Option<&'a str>,
    resource_url: Option<&'a str>,
    org_id: &'a str,
    template_slug: Option<&'a str>,
}

/// Fetch the row for `client_id`. `Ok(None)` when none exists; the caller
/// treats a missing row as untrusted.
pub async fn get(db: &DbPool, client_id: &str) -> anyhow::Result<Option<Row>> {
    let id = client_id.to_string();
    let row: Option<Row> = db_interact!(db, |conn| {
        ocm::table
            .filter(ocm::client_id.eq(&id))
            .select(Row::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

/// Delete the row for `client_id`. A missing row is Ok.
pub async fn delete(db: &DbPool, client_id: &str) -> anyhow::Result<()> {
    let id = client_id.to_string();
    db_interact!(db, |conn| {
        diesel::delete(ocm::table.filter(ocm::client_id.eq(&id)))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Fetch rows for a batch of client ids (unordered). The admin list merges
/// these with Hydra's clients in Rust, since the two tables can't be JOINed.
pub async fn get_many(db: &DbPool, client_ids: &[String]) -> anyhow::Result<Vec<Row>> {
    if client_ids.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = client_ids.to_vec();
    let rows: Vec<Row> = db_interact!(db, |conn| {
        ocm::table
            .filter(ocm::client_id.eq_any(&ids))
            .select(Row::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// INSERT an `unverified` `source='cimd'` row unless one already exists.
/// Idempotent via ON CONFLICT DO NOTHING; the shim rejects non-`cimd` sources
/// before calling, so an existing row here is always a prior CIMD visit.
pub async fn insert_or_get_cimd(
    db: &DbPool,
    client_id: &str,
    now: chrono::DateTime<Utc>,
) -> anyhow::Result<()> {
    let now_str = crate::db::rfc3339(now);
    let id = client_id.to_string();
    db_interact!(db, |conn| {
        diesel::insert_into(ocm::table)
            .values(InsertRow {
                client_id: &id,
                verification: verification::UNVERIFIED,
                verified_by: None,
                verified_at: None,
                source: source::CIMD,
                dcr_iat_id: None,
                dcr_registered_at: None,
                created_at: now_str.clone(),
                audience: None,
                resource_url: None,
                org_id: crate::orgs::DEFAULT_ORG_ID,
                template_slug: None,
            })
            .on_conflict_do_nothing()
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Record the hash of the CIMD document behind the latest Hydra upsert.
/// Zero-row match (no metadata row yet) returns Ok; the shim inserts the
/// row before calling this.
pub async fn set_cimd_doc_hash(db: &DbPool, client_id: &str, hash: &str) -> anyhow::Result<()> {
    let id = client_id.to_string();
    let h = hash.to_string();
    db_interact!(db, |conn| {
        diesel::update(ocm::table.filter(ocm::client_id.eq(&id)))
            .set(ocm::cimd_doc_hash.eq(Some(h.clone())))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Set the claim org of an operator client, marking its grants outdated if it `has_grants`: the
/// value it had before. Fails for any other client.
pub async fn set_claim_org(
    db: &DbPool,
    client_id: &str,
    claim_org: &str,
    has_grants: bool,
) -> anyhow::Result<Option<String>> {
    let id = client_id.to_string();
    let value = claim_org.to_string();
    let mark = has_grants.then(|| uuid::Uuid::new_v4().to_string());
    let prior = crate::serialized_txn!(db, Option<String>, diesel::result::Error, |c| {
        let prior: Option<String> = ocm::table
            .filter(ocm::client_id.eq(&id))
            .filter(ocm::source.eq(source::ADMIN))
            .select(ocm::claim_org)
            .first(c)?;
        diesel::update(ocm::table.filter(ocm::client_id.eq(&id)))
            .set((
                ocm::claim_org.eq(Some(value.clone())),
                ocm::grants_outdated.eq(mark.clone()),
            ))
            .execute(c)?;
        Ok(prior)
    })?;
    Ok(prior)
}

/// Clear `mark`, a [`Row::grants_outdated`] value; one set since stays.
pub async fn clear_grants_outdated(db: &DbPool, client_id: &str, mark: &str) -> anyhow::Result<()> {
    let (id, mark) = (client_id.to_string(), mark.to_string());
    db_interact!(db, |conn| {
        diesel::update(
            ocm::table
                .filter(ocm::client_id.eq(&id))
                .filter(ocm::grants_outdated.eq(&mark)),
        )
        .set(ocm::grants_outdated.eq(None::<String>))
        .execute(conn)
    })?;
    Ok(())
}

/// INSERT a fresh row for a client created through the admin form.
/// Implicitly verified - the act of creating the client through the form is
/// the vouching. `source` says who did the vouching: [`source::ADMIN`] for a
/// Forseti operator, [`source::ORG`] for an org owner.
pub async fn insert_form_created(
    db: &DbPool,
    client_id: &str,
    admin_email: &str,
    org_id: &str,
    template_slug: Option<&str>,
    source: &str,
    now: chrono::DateTime<Utc>,
) -> anyhow::Result<()> {
    let now_str = crate::db::rfc3339(now);
    let id = client_id.to_string();
    let admin = admin_email.to_string();
    let org = org_id.to_string();
    let template = template_slug.map(str::to_string);
    let src = source.to_string();
    db_interact!(db, |conn| {
        diesel::insert_into(ocm::table)
            .values(InsertRow {
                client_id: &id,
                verification: verification::VERIFIED,
                verified_by: Some(&admin),
                verified_at: Some(now_str.clone()),
                source: &src,
                dcr_iat_id: None,
                dcr_registered_at: None,
                created_at: now_str.clone(),
                audience: None,
                resource_url: None,
                org_id: &org,
                template_slug: template.as_deref(),
            })
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// One-shot backfill for a client Hydra knows but Forseti has no row for:
/// insert `source = admin, verification = verified`. Returns `true` when a row
/// was written, `false` when one already existed.
///
/// A client without a row is untrusted: the consent badge, the auto-grant gate
/// and the handoff banner treat it as unverified. `forseti
/// reconcile-client-metadata` calls this for every client it finds, which is
/// the operator vouching for all of them. Forseti's database and Hydra's are
/// separate servers, so this cannot be a SQL migration.
pub async fn backfill_legacy_admin(db: &DbPool, client_id: &str) -> anyhow::Result<bool> {
    let now_str = crate::db::now_rfc3339();
    let id = client_id.to_string();
    let wrote: bool = db_interact!(db, |conn| {
        let existing: Option<Row> = ocm::table
            .filter(ocm::client_id.eq(&id))
            .select(Row::as_select())
            .first(conn)
            .optional()?;
        if existing.is_some() {
            return Ok(false);
        }
        diesel::insert_into(ocm::table)
            .values(InsertRow {
                client_id: &id,
                verification: verification::VERIFIED,
                verified_by: Some("reconcile-client-metadata"),
                verified_at: Some(now_str.clone()),
                source: source::ADMIN,
                dcr_iat_id: None,
                dcr_registered_at: None,
                created_at: now_str.clone(),
                audience: None,
                resource_url: None,
                org_id: crate::orgs::DEFAULT_ORG_ID,
                template_slug: None,
            })
            .execute(conn)
            .map(|_| true)
    })?;
    Ok(wrote)
}

/// Inside an open transaction (`$c`): return the prior verification state for
/// `$id` ("verified"/"unverified"/"missing"), lazy-inserting a baseline
/// `unverified` row stamped with `$source` when absent so the caller's UPDATE
/// always lands.
///
/// A macro, not a function: `db_interact!` monomorphizes the body for both
/// connection types, and a shared helper would need full dual-backend bounds.
macro_rules! ensure_row_and_prior {
    ($c:expr, $id:expr, $now:expr, $source:expr) => {{
        let existing: Option<Row> = ocm::table
            .filter(ocm::client_id.eq($id))
            .select(Row::as_select())
            .first($c)
            .optional()?;
        match existing {
            Some(r) => r.verification,
            None => {
                diesel::insert_into(ocm::table)
                    .values(InsertRow {
                        client_id: $id,
                        verification: verification::UNVERIFIED,
                        verified_by: None,
                        verified_at: None,
                        source: $source,
                        dcr_iat_id: None,
                        dcr_registered_at: None,
                        created_at: $now.clone(),
                        audience: None,
                        resource_url: None,
                        org_id: crate::orgs::DEFAULT_ORG_ID,
                        template_slug: None,
                    })
                    .execute($c)?;
                "missing".to_string()
            }
        }
    }};
}

/// Flip `verification` to `"verified"`, record the vouching admin +
/// timestamp, and clear any prior revocation markers. If no row exists
/// (legacy client created before this table shipped), one is lazily
/// inserted first, stamped `lazy_source` (see [`ensure_row_and_prior`]).
///
/// Returns the prior verification state ("verified" / "unverified" /
/// "missing") so the audit row can record what flipped.
pub async fn mark_verified(
    db: &DbPool,
    client_id: &str,
    admin_email: &str,
    lazy_source: &'static str,
) -> anyhow::Result<String> {
    let now = crate::db::now_rfc3339();
    let id = client_id.to_string();
    let admin = admin_email.to_string();
    // Reads the prior state before writing, so it needs the write lock up front.
    let prior: String = crate::serialized_txn!(db, String, diesel::result::Error, |c| {
        let prior = ensure_row_and_prior!(c, &id, now, lazy_source);
        diesel::update(ocm::table.filter(ocm::client_id.eq(&id)))
            .set((
                ocm::verification.eq(verification::VERIFIED),
                ocm::verified_by.eq(Some(admin.clone())),
                ocm::verified_at.eq(Some(now.clone())),
                ocm::verification_revoked_by.eq::<Option<String>>(None),
                ocm::verification_revoked_at.eq::<Option<String>>(None),
            ))
            .execute(c)?;
        Ok(prior)
    })?;
    Ok(prior)
}

/// Flip `verification` to `"unverified"`, record the revoking admin +
/// timestamp. `verified_by` / `verified_at` are left in place so the
/// trust history survives the revocation. Lazy-inserts when no row
/// exists (a legacy client being unverified for the first time; see
/// [`ensure_row_and_prior`]).
///
/// Returns the prior verification state ("verified" / "unverified" /
/// "missing").
pub async fn mark_unverified(
    db: &DbPool,
    client_id: &str,
    admin_email: &str,
    lazy_source: &'static str,
) -> anyhow::Result<String> {
    let now = crate::db::now_rfc3339();
    let id = client_id.to_string();
    let admin = admin_email.to_string();
    let prior: String = crate::serialized_txn!(db, String, diesel::result::Error, |c| {
        let prior = ensure_row_and_prior!(c, &id, now, lazy_source);
        diesel::update(ocm::table.filter(ocm::client_id.eq(&id)))
            .set((
                ocm::verification.eq(verification::UNVERIFIED),
                ocm::verification_revoked_by.eq(Some(admin.clone())),
                ocm::verification_revoked_at.eq(Some(now.clone())),
            ))
            .execute(c)?;
        Ok(prior)
    })?;
    Ok(prior)
}

/// How many CIMD clients exist, and how many of those came from `origin`
/// (a `scheme://host[:port]` prefix). One query, since the CIMD shim checks
/// both ceilings together before registering a new client.
///
/// The `LIKE` pattern is built from a parsed `url::Url` origin, so it can't
/// carry a `%` or `_` wildcard.
pub async fn count_cimd(db: &DbPool, origin: &str) -> anyhow::Result<(u32, u32)> {
    let prefix = format!("{origin}/%");
    let (total, for_origin): (i64, i64) = db_interact!(db, |conn| {
        let total: i64 = ocm::table
            .filter(ocm::source.eq(source::CIMD))
            .count()
            .get_result(conn)?;
        let for_origin: i64 = ocm::table
            .filter(ocm::source.eq(source::CIMD))
            .filter(ocm::client_id.like(&prefix))
            .count()
            .get_result(conn)?;
        Ok::<_, diesel::result::Error>((total, for_origin))
    })?;
    Ok((total.max(0) as u32, for_origin.max(0) as u32))
}

/// Count rows belonging to `org_id`. The org-delete precondition: refuses to
/// drop the org while any client references it, so Hydra clients aren't
/// orphaned.
pub async fn count_for_org(db: &DbPool, org_id: &str) -> anyhow::Result<u32> {
    let org = org_id.to_string();
    let n: i64 = db_interact!(db, |conn| {
        ocm::table
            .filter(ocm::org_id.eq(&org))
            .count()
            .get_result(conn)
    })?;
    Ok(n.max(0) as u32)
}

/// Stamp `resource_url` only when not yet recorded. First-writer-wins via
/// `WHERE resource_url IS NULL`; a zero-row match (already captured, or no
/// row) still returns Ok.
pub async fn upsert_resource_url_if_missing(
    db: &DbPool,
    client_id: &str,
    resource_url: &str,
) -> anyhow::Result<()> {
    let id = client_id.to_string();
    let url = resource_url.to_string();
    db_interact!(db, |conn| {
        diesel::update(
            ocm::table
                .filter(ocm::client_id.eq(&id))
                .filter(ocm::resource_url.is_null()),
        )
        .set(ocm::resource_url.eq(Some(url.clone())))
        .execute(conn)
        .map(|_| ())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn delete_removes_the_row_and_frees_the_org() {
        let db = crate::db::test_pool().await;
        let org = crate::orgs::DEFAULT_ORG_ID;
        insert_form_created(
            &db,
            "c1",
            "a@example.com",
            org,
            None,
            source::ADMIN,
            Utc::now(),
        )
        .await
        .expect("insert");
        assert_eq!(count_for_org(&db, org).await.expect("count"), 1);

        delete(&db, "c1").await.expect("delete");

        assert!(get(&db, "c1").await.expect("get").is_none());
        assert_eq!(count_for_org(&db, org).await.expect("count"), 0);
        delete(&db, "c1")
            .await
            .expect("deleting a missing row is Ok");
    }

    #[tokio::test]
    async fn the_claim_org_is_set_on_operator_clients_only() {
        let db = crate::db::test_pool().await;
        for (id, src) in [("op", source::ADMIN), ("own", source::ORG)] {
            insert_form_created(&db, id, "a@example.com", "acme", None, src, Utc::now())
                .await
                .unwrap();
        }
        let claim_org = async |id: &str| get(&db, id).await.unwrap().unwrap().claim_org;
        assert_eq!(claim_org("op").await, None);
        assert_eq!(set_claim_org(&db, "op", "acme", false).await.unwrap(), None);
        let prior = set_claim_org(&db, "op", CLAIM_ALL_ORGS, false)
            .await
            .unwrap();
        assert_eq!(prior.as_deref(), Some("acme"));
        assert_eq!(claim_org("op").await.as_deref(), Some("*"));

        assert!(set_claim_org(&db, "own", "acme", false).await.is_err());
        assert!(set_claim_org(&db, "missing", "acme", false).await.is_err());
        assert_eq!(claim_org("own").await, None);
    }

    #[tokio::test]
    async fn only_the_latest_save_clears_its_mark() {
        let db = crate::db::test_pool().await;
        insert_form_created(
            &db,
            "op",
            "a@x.test",
            "acme",
            None,
            source::ADMIN,
            Utc::now(),
        )
        .await
        .unwrap();
        let mark = async || get(&db, "op").await.unwrap().unwrap().grants_outdated;
        set_claim_org(&db, "op", "acme", false).await.unwrap();
        assert_eq!(mark().await, None);
        set_claim_org(&db, "op", "acme", true).await.unwrap();
        let first = mark().await.unwrap();
        set_claim_org(&db, "op", "acme", true).await.unwrap();
        clear_grants_outdated(&db, "op", &first).await.unwrap();
        let second = mark().await.unwrap();
        assert_ne!(first, second);
        clear_grants_outdated(&db, "op", &second).await.unwrap();
        assert_eq!(mark().await, None);
    }

    fn row(src: &str, verified: bool) -> Row {
        Row {
            client_id: "c".to_string(),
            verification: if verified {
                verification::VERIFIED
            } else {
                verification::UNVERIFIED
            }
            .to_string(),
            verified_by: None,
            verified_at: None,
            verification_revoked_by: None,
            verification_revoked_at: None,
            source: src.to_string(),
            dcr_iat_id: None,
            dcr_registered_at: None,
            created_at: String::new(),
            audience: None,
            resource_url: None,
            org_id: crate::orgs::DEFAULT_ORG_ID.to_string(),
            template_slug: None,
            cimd_doc_hash: None,
            claim_org: None,
            grants_outdated: None,
        }
    }

    #[test]
    fn each_predicate_holds_for_its_own_verified_source_only() {
        // (source, verified) -> (admin_vouched, org_vouched, reviewed_cimd)
        let cases = [
            (source::ADMIN, true, (true, false, false)),
            (source::ADMIN, false, (false, false, false)),
            (source::ORG, true, (false, true, false)),
            (source::ORG, false, (false, false, false)),
            (source::DCR, true, (false, false, false)),
            (source::DCR, false, (false, false, false)),
            (source::CIMD, true, (false, false, true)),
            (source::CIMD, false, (false, false, false)),
        ];
        for (src, verified, want) in cases {
            let r = row(src, verified);
            assert_eq!(
                (
                    r.is_admin_vouched(),
                    r.is_org_vouched(),
                    r.is_reviewed_cimd()
                ),
                want,
                "{src} verified={verified}"
            );
        }
    }
}
