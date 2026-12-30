//! Diesel queries for the organizations / organization_members /
//! organization_invites tables.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use diesel::prelude::*;
use serde::Serialize;

use crate::backend::{IdentityBackend, IdentityImpl};
use crate::db::{DbPool, lower};
use crate::db_interact;
use crate::schema::{
    host_allowed_groups, org_allowed_domains, org_logos, org_slug_tombstones, org_team_members,
    org_teams, organization_invites, organization_members, organizations, resource_registry,
    saml_connections, saml_links,
};

/// `support_email` + `logo_url` override the global `[brand]` config when set.
// `created_by` is selected by `as_select()` but not read at runtime.
#[allow(dead_code)]
#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = organizations)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub logo_url: Option<String>,
    pub support_email: Option<String>,
    pub created_at: String,
    pub created_by: Option<String>,
    pub member_visibility: String,
    pub theme_preset: Option<String>,
    pub brand_primary: Option<String>,
    pub brand_on_primary: Option<String>,
    pub brand_secondary: Option<String>,
    pub public_login_enabled: i32,
    pub has_logo: i32,
    pub access_mode: String,
    pub domain_join_policy: String,
}

// `added_by` is selected by `as_select()` but not read at runtime.
#[allow(dead_code)]
#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = organization_members)]
pub struct OrgMember {
    pub org_id: String,
    pub identity_id: String,
    pub role: String,
    pub added_at: String,
    pub added_by: Option<String>,
    pub hidden_from_directory: i32,
}

/// Org + role view-model for the nav dropdown; carries name + slug per row.
/// The brand columns ride along so authenticated chrome can theme by the
/// active org without a second query.
#[derive(Debug, Clone, Serialize)]
pub struct Membership {
    pub org_id: String,
    pub slug: String,
    pub name: String,
    pub role: String,
    pub theme_preset: Option<String>,
    pub brand_primary: Option<String>,
    pub brand_on_primary: Option<String>,
    pub brand_secondary: Option<String>,
    pub has_logo: i32,
}

// `invited_by` / `accepted_by` are selected by `as_select()` but not read.
#[allow(dead_code)]
#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = organization_invites)]
pub struct OrgInvite {
    pub token: String,
    pub org_id: String,
    pub email: String,
    pub role: String,
    pub invited_by: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub accepted_at: Option<String>,
    pub accepted_by: Option<String>,
}

impl OrgInvite {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|t| t < now)
            .unwrap_or(true)
    }

    pub fn is_accepted(&self) -> bool {
        self.accepted_at.is_some()
    }
}

/// Defence-in-depth cap on every unbounded list query in this module; pages
/// needing more rows must paginate explicitly.
pub const MAX_ROWS_PER_LIST: i64 = 500;

// --- reads ---------------------------------------------------------------

pub async fn count_orgs(db: &DbPool) -> anyhow::Result<u32> {
    let n: i64 = db_interact!(db, |conn| { organizations::table.count().get_result(conn) })?;
    Ok(n.max(0) as u32)
}

pub async fn org_by_slug(db: &DbPool, slug: &str) -> anyhow::Result<Option<Org>> {
    let s = slug.to_string();
    let row: Option<Org> = db_interact!(db, |conn| {
        organizations::table
            .filter(organizations::slug.eq(&s))
            .select(Org::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

pub async fn list_orgs(db: &DbPool) -> anyhow::Result<Vec<Org>> {
    let rows: Vec<Org> = db_interact!(db, |conn| {
        organizations::table
            .order(organizations::name.asc())
            .limit(MAX_ROWS_PER_LIST)
            .select(Org::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// Id, slug and name of every org, uncapped: Default, then by name. A select has to offer them all.
pub async fn list_org_choices(db: &DbPool) -> anyhow::Result<Vec<(String, String, String)>> {
    Ok(db_interact!(db, |conn| {
        organizations::table
            .order((
                organizations::id.eq(super::DEFAULT_ORG_ID).desc(),
                organizations::name.asc(),
            ))
            .select((organizations::id, organizations::slug, organizations::name))
            .load(conn)
    })?)
}

pub async fn org_by_id(db: &DbPool, id: &str) -> anyhow::Result<Option<Org>> {
    let s = id.to_string();
    let row: Option<Org> = db_interact!(db, |conn| {
        organizations::table
            .filter(organizations::id.eq(&s))
            .select(Org::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

/// Resolve an org reference that may be a canonical id or a slug: id first
/// (stable), then slug. Used by the OAuth `organization_id` pin.
pub async fn org_by_ref(db: &DbPool, raw: &str) -> anyhow::Result<Option<Org>> {
    if let Some(org) = org_by_id(db, raw).await? {
        return Ok(Some(org));
    }
    org_by_slug(db, raw).await
}

pub async fn list_memberships(db: &DbPool, identity_id: &str) -> anyhow::Result<Vec<Membership>> {
    list_memberships_limited(db, identity_id, MAX_ROWS_PER_LIST).await
}

/// [`list_memberships`] with a caller-supplied row cap, pushed into SQL so a
/// large membership set isn't loaded just to be truncated in-memory.
pub async fn list_memberships_limited(
    db: &DbPool,
    identity_id: &str,
    limit: i64,
) -> anyhow::Result<Vec<Membership>> {
    Ok(list_membership_rows(db, identity_id, limit)
        .await?
        .into_iter()
        .map(|(m, o)| Membership {
            org_id: m.org_id,
            slug: o.slug,
            name: o.name,
            role: m.role,
            theme_preset: o.theme_preset,
            brand_primary: o.brand_primary,
            brand_on_primary: o.brand_on_primary,
            brand_secondary: o.brand_secondary,
            has_logo: o.has_logo,
        })
        .collect())
}

/// The identity's member rows with their orgs, at most `limit`, ordered by
/// org name.
pub async fn list_membership_rows(
    db: &DbPool,
    identity_id: &str,
    limit: i64,
) -> anyhow::Result<Vec<(OrgMember, Org)>> {
    let id = identity_id.to_string();
    let mut rows: Vec<(OrgMember, Org)> = db_interact!(db, |conn| {
        organization_members::table
            .inner_join(organizations::table)
            .filter(organization_members::identity_id.eq(&id))
            .order(organization_members::added_at.asc())
            .limit(limit)
            .select((OrgMember::as_select(), Org::as_select()))
            .load(conn)
    })?;
    rows.sort_by_key(|(_, o)| o.name.to_lowercase());
    Ok(rows)
}

/// Both facts the Default floor decision needs, in a single query: the
/// identity's Default role (`None` without a Default row), and how many
/// non-default memberships it holds. Count is over `organization_members`
/// only, never team membership. Capped read + in-memory split (this runs on
/// every authenticated request for the whole Default-only population).
pub async fn floor_membership_facts(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<(Option<String>, usize)> {
    let i = identity_id.to_string();
    let rows: Vec<(String, String)> = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::identity_id.eq(&i))
            .limit(MAX_ROWS_PER_LIST)
            .select((organization_members::org_id, organization_members::role))
            .load::<(String, String)>(conn)
    })?;
    let mut default_role = None;
    let mut non_default_count = 0;
    for (org_id, role) in rows {
        if org_id == super::DEFAULT_ORG_ID {
            default_role = Some(role);
        } else {
            non_default_count += 1;
        }
    }
    Ok((default_role, non_default_count))
}

/// Promote an existing Default row to `owner`; no write when already owner.
pub async fn promote_default_owner(db: &DbPool, identity_id: &str) -> anyhow::Result<()> {
    let ident = identity_id.to_string();
    db_interact!(db, |conn| {
        diesel::update(
            organization_members::table
                .filter(organization_members::org_id.eq(super::DEFAULT_ORG_ID))
                .filter(organization_members::identity_id.eq(&ident))
                .filter(organization_members::role.ne(super::Role::Owner.as_str())),
        )
        .set(organization_members::role.eq(super::Role::Owner.as_str()))
        .execute(conn)
        .map(|_| ())
    })?;
    Ok(())
}

pub async fn find_member(
    db: &DbPool,
    identity_id: &str,
    org_id: &str,
) -> anyhow::Result<Option<OrgMember>> {
    let i = identity_id.to_string();
    let o = org_id.to_string();
    let row: Option<OrgMember> = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::identity_id.eq(&i))
            .filter(organization_members::org_id.eq(&o))
            .select(OrgMember::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

/// Which of `identity_ids` are members of `org_id`.
pub async fn members_among(
    db: &DbPool,
    org_id: &str,
    identity_ids: Vec<String>,
) -> anyhow::Result<std::collections::HashSet<String>> {
    let o = org_id.to_string();
    let found: Vec<String> = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::org_id.eq(&o))
            .filter(organization_members::identity_id.eq_any(&identity_ids))
            .select(organization_members::identity_id)
            .load(conn)
    })?;
    Ok(found.into_iter().collect())
}

pub async fn count_members(db: &DbPool, org_id: &str) -> anyhow::Result<i64> {
    let o = org_id.to_string();
    let n: i64 = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::org_id.eq(&o))
            .count()
            .get_result(conn)
    })?;
    Ok(n)
}

/// The org's owners, whatever the member count. Filtered in SQL rather than
/// out of a [`list_members_paged`] page, where the owners can sit outside the
/// page and a caller counting them there reads zero owners in a healthy org.
pub async fn list_owners(db: &DbPool, org_id: &str) -> anyhow::Result<Vec<OrgMember>> {
    let o = org_id.to_string();
    let rows: Vec<OrgMember> = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::org_id.eq(&o))
            .filter(organization_members::role.eq(super::Role::Owner.as_str()))
            .select(OrgMember::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// One page of the org's members. Orders by `added_at` then `identity_id` so
/// the page boundary is stable when `added_at` ties.
pub async fn list_members_paged(
    db: &DbPool,
    org_id: &str,
    limit: i64,
    offset: i64,
) -> anyhow::Result<Vec<OrgMember>> {
    let o = org_id.to_string();
    let rows: Vec<OrgMember> = db_interact!(db, |conn| {
        organization_members::table
            .filter(organization_members::org_id.eq(&o))
            .order((
                organization_members::added_at.asc(),
                organization_members::identity_id.asc(),
            ))
            .limit(limit)
            .offset(offset)
            .select(OrgMember::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// One [`list_members_paged`] page, each member paired with their Kratos email
/// trait via one bulk `ids` call, then an in-memory join.
pub async fn list_member_profiles(
    db: &DbPool,
    identity: &IdentityImpl,
    org_id: &str,
    limit: i64,
    offset: i64,
) -> anyhow::Result<Vec<(OrgMember, String, String)>> {
    let members = list_members_paged(db, org_id, limit, offset).await?;
    if members.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = members.iter().map(|m| m.identity_id.clone()).collect();
    let identities = identity
        .admin_list_identities_by_ids(ids)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = ?e, org_id, "list_member_profiles: identity lookup failed; emails omitted");
            Vec::new()
        });
    let by_id: std::collections::HashMap<&str, &serde_json::Value> = identities
        .iter()
        .filter_map(|id| id.traits.as_ref().map(|t| (id.id.as_str(), t)))
        .collect();
    Ok(members
        .into_iter()
        .map(|m| {
            let traits = by_id.get(m.identity_id.as_str());
            let email = traits
                .and_then(|t| t.get("email").and_then(|v| v.as_str()))
                .map(str::to_string)
                .unwrap_or_default();
            let first = traits
                .and_then(|t| t.get("name").and_then(|n| n.get("first")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let last = traits
                .and_then(|t| t.get("name").and_then(|n| n.get("last")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let display_name = match (first.is_empty(), last.is_empty()) {
                (true, true) => String::new(),
                (false, true) => first.to_string(),
                (true, false) => last.to_string(),
                (false, false) => format!("{first} {last}"),
            };
            (m, email, display_name)
        })
        .collect())
}

// --- writes --------------------------------------------------------------

#[derive(Insertable)]
#[diesel(table_name = organizations)]
struct NewOrg<'a> {
    id: &'a str,
    slug: &'a str,
    name: &'a str,
    created_at: String,
    created_by: Option<&'a str>,
}

/// Another org holds the slug or released it. Carried as its own error so
/// callers can offer a retry instead of a 500: `suggest_slug` samples slugs
/// rather than proving uniqueness, and two concurrent creates can pick the
/// same one regardless.
#[derive(Debug)]
pub struct SlugTaken;

impl std::fmt::Display for SlugTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("organization slug already in use")
    }
}

impl std::error::Error for SlugTaken {}

/// Zero rows mean the org is gone. Lock a tenant org before Default, and never with an identity lock.
#[diesel::dsl::auto_type]
fn org_lock(org_id: String) -> _ {
    diesel::dsl::update(organizations::table.filter(organizations::id.eq(org_id)))
        .set(organizations::created_at.eq(organizations::created_at))
}

/// Locks the org a person joins, then Default; evaluates to whether the org exists.
macro_rules! lock_for_join {
    ($c:expr, $org:expr) => {{
        let found = org_lock($org.to_string()).execute($c)? > 0;
        if found && $org != super::DEFAULT_ORG_ID {
            org_lock(super::DEFAULT_ORG_ID.to_string()).execute($c)?;
        }
        found
    }};
}

fn slug_taken_or(e: diesel::result::Error) -> anyhow::Error {
    match e {
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ) => SlugTaken.into(),
        e => e.into(),
    }
}

/// Refuses a slug another org released; the org's own tombstone goes. Call it after the write that
/// takes the slug: the unique index makes that write wait for a transaction still releasing it.
macro_rules! check_tombstone {
    ($c:expr, $slug:expr, $org:expr) => {{
        let released_by: Option<String> = org_slug_tombstones::table
            .find($slug)
            .select(org_slug_tombstones::org_id)
            .first($c)
            .optional()?;
        if let Some(released_by) = released_by {
            if released_by != *$org {
                return Err(SlugTaken.into());
            }
            diesel::delete(org_slug_tombstones::table.find($slug)).execute($c)?;
        }
    }};
}

macro_rules! release_slug {
    ($c:expr, $slug:expr, $org:expr) => {
        diesel::insert_into(org_slug_tombstones::table)
            .values((
                org_slug_tombstones::slug.eq($slug),
                org_slug_tombstones::org_id.eq($org),
                org_slug_tombstones::released_at.eq(crate::db::now_rfc3339()),
            ))
            .execute($c)?
    };
}

/// Creates an org together with its owner row, so none exists without an owner.
pub async fn create_org_with_owner(
    db: &DbPool,
    id: &str,
    slug: &str,
    name: &str,
    owner: &str,
    drop_default: bool,
) -> anyhow::Result<()> {
    let id = id.to_string();
    let slug = slug.to_string();
    let name = name.to_string();
    let owner = owner.to_string();
    let now = crate::db::now_rfc3339();
    crate::serialized_txn!(db, (), anyhow::Error, |c| {
        diesel::insert_into(organizations::table)
            .values(NewOrg {
                id: &id,
                slug: &slug,
                name: &name,
                created_at: now.clone(),
                created_by: Some(&owner),
            })
            .execute(c)
            .map_err(slug_taken_or)?;
        check_tombstone!(c, &slug, &id);
        lock_for_join!(c, id);
        diesel::insert_into(organization_members::table)
            .values(NewMember {
                org_id: &id,
                identity_id: &owner,
                role: super::Role::Owner.as_str(),
                added_at: now.clone(),
                added_by: None,
            })
            .execute(c)?;
        if drop_default {
            diesel::delete(
                organization_members::table
                    .filter(organization_members::identity_id.eq(&owner))
                    .filter(organization_members::org_id.eq(super::DEFAULT_ORG_ID)),
            )
            .execute(c)?;
        }
        Ok(())
    })
}

#[cfg(test)]
pub async fn create_org(
    db: &DbPool,
    id: &str,
    slug: &str,
    name: &str,
    created_by: Option<&str>,
) -> anyhow::Result<()> {
    let id = id.to_string();
    let slug = slug.to_string();
    let name = name.to_string();
    let created_by = created_by.map(str::to_string);
    let now = crate::db::now_rfc3339();
    crate::serialized_txn!(db, (), anyhow::Error, |c| {
        diesel::insert_into(organizations::table)
            .values(NewOrg {
                id: &id,
                slug: &slug,
                name: &name,
                created_at: now.clone(),
                created_by: created_by.as_deref(),
            })
            .execute(c)
            .map_err(slug_taken_or)?;
        check_tombstone!(c, &slug, &id);
        Ok(())
    })
}

/// `false` when the org is gone; fails with [`SlugTaken`] when another org holds or released `slug`.
pub async fn rename_org(db: &DbPool, org_id: &str, name: &str, slug: &str) -> anyhow::Result<bool> {
    let id = org_id.to_string();
    let name = name.to_string();
    let slug = slug.to_string();
    crate::serialized_txn!(db, bool, anyhow::Error, |c| {
        if org_lock(id.clone()).execute(c)? == 0 {
            return Ok(false);
        }
        let old_slug: String = organizations::table
            .find(&id)
            .select(organizations::slug)
            .first(c)?;
        diesel::update(organizations::table.find(&id))
            .set((organizations::name.eq(&name), organizations::slug.eq(&slug)))
            .execute(c)
            .map_err(slug_taken_or)?;
        if slug != old_slug {
            check_tombstone!(c, &slug, &id);
            release_slug!(c, &old_slug, &id);
        }
        Ok(true)
    })
}

pub async fn update_branding(
    db: &DbPool,
    org_id: &str,
    logo_url: Option<&str>,
    support_email: Option<&str>,
) -> anyhow::Result<()> {
    let id = org_id.to_string();
    let logo_url = logo_url.map(str::to_string);
    let support_email = support_email.map(str::to_string);
    db_interact!(db, |conn| {
        diesel::update(organizations::table.filter(organizations::id.eq(&id)))
            .set((
                organizations::logo_url.eq(logo_url.clone()),
                organizations::support_email.eq(support_email.clone()),
            ))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn update_theme(
    db: &DbPool,
    org_id: &str,
    preset: Option<&str>,
    primary: Option<&str>,
    on_primary: Option<&str>,
    secondary: Option<&str>,
    public_login_enabled: i32,
) -> anyhow::Result<()> {
    let id = org_id.to_string();
    let preset = preset.map(str::to_string);
    let primary = primary.map(str::to_string);
    let on_primary = on_primary.map(str::to_string);
    let secondary = secondary.map(str::to_string);
    db_interact!(db, |conn| {
        diesel::update(organizations::table.filter(organizations::id.eq(&id)))
            .set((
                organizations::theme_preset.eq(preset.clone()),
                organizations::brand_primary.eq(primary.clone()),
                organizations::brand_on_primary.eq(on_primary.clone()),
                organizations::brand_secondary.eq(secondary.clone()),
                organizations::public_login_enabled.eq(public_login_enabled),
            ))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Internal keeps `member_visibility`, so switching back never opens the directory.
pub async fn set_access_mode(
    db: &DbPool,
    org_id: &str,
    mode: crate::orgs::AccessMode,
) -> anyhow::Result<()> {
    let id = org_id.to_string();
    db_interact!(db, |conn| {
        let org = diesel::update(organizations::table.filter(organizations::id.eq(&id)));
        let access_mode = organizations::access_mode.eq(mode.as_str());
        match mode {
            crate::orgs::AccessMode::External => org
                .set((
                    access_mode,
                    organizations::member_visibility
                        .eq(crate::orgs::visibility::MemberVisibility::AdminsOnly.as_str()),
                    organizations::public_login_enabled.eq(1),
                ))
                .execute(conn),
            crate::orgs::AccessMode::Internal => org
                .set((access_mode, organizations::public_login_enabled.eq(0)))
                .execute(conn),
        }
    })?;
    Ok(())
}

/// Sets the internal org's domain-join policy (`invite_only` | `auto_join`).
/// Mirrors [`set_access_mode`]; the caller (settings page) gates it to
/// non-Default Internal orgs.
pub async fn set_domain_join_policy(
    db: &DbPool,
    org_id: &str,
    policy: crate::orgs::DomainJoinPolicy,
) -> anyhow::Result<()> {
    let id = org_id.to_string();
    let policy = policy.as_str().to_string();
    db_interact!(db, |conn| {
        diesel::update(organizations::table.filter(organizations::id.eq(&id)))
            .set(organizations::domain_join_policy.eq(&policy))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Test-only raw writer for an arbitrary `domain_join_policy` string, so the
/// fail-closed parse can be exercised with a value the typed writer can't emit.
#[cfg(test)]
pub(crate) async fn set_domain_join_policy_raw(
    db: &DbPool,
    org_id: &str,
    value: &str,
) -> anyhow::Result<()> {
    let id = org_id.to_string();
    let v = value.to_string();
    db_interact!(db, |conn| {
        diesel::update(organizations::table.filter(organizations::id.eq(&id)))
            .set(organizations::domain_join_policy.eq(&v))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Pre-auth-readable projection of an org's public branding. Excludes
/// `support_email` and members; readers only return a row when the org
/// has opted in (`public_login_enabled=1`). `slug` + `has_logo` let callers
/// point themed chrome at `/branding/{slug}/logo` without a second query.
#[derive(Queryable, Debug, Clone, Serialize)]
pub struct PublicBranding {
    pub name: String,
    pub slug: String,
    pub preset: Option<String>,
    pub primary: Option<String>,
    pub on_primary: Option<String>,
    pub secondary: Option<String>,
    pub has_logo: i32,
    pub access_mode: String,
}

/// [`public_branding_by_id`] of the org [`org_by_ref`] resolves `raw` to.
pub async fn public_branding_by_ref(
    db: &DbPool,
    raw: &str,
) -> anyhow::Result<Option<PublicBranding>> {
    match org_by_ref(db, raw).await? {
        Some(org) => public_branding_by_id(db, &org.id).await,
        None => Ok(None),
    }
}

pub async fn public_branding_by_id(
    db: &DbPool,
    id: &str,
) -> anyhow::Result<Option<PublicBranding>> {
    let i = id.to_string();
    let row: Option<PublicBranding> = db_interact!(db, |conn| {
        organizations::table
            .filter(organizations::id.eq(&i))
            .filter(organizations::public_login_enabled.eq(1))
            .select((
                organizations::name,
                organizations::slug,
                organizations::theme_preset,
                organizations::brand_primary,
                organizations::brand_on_primary,
                organizations::brand_secondary,
                organizations::has_logo,
                organizations::access_mode,
            ))
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

pub async fn public_branding_by_slug(
    db: &DbPool,
    slug: &str,
) -> anyhow::Result<Option<PublicBranding>> {
    let s = slug.to_string();
    let row: Option<PublicBranding> = db_interact!(db, |conn| {
        organizations::table
            .filter(organizations::slug.eq(&s))
            .filter(organizations::public_login_enabled.eq(1))
            .select((
                organizations::name,
                organizations::slug,
                organizations::theme_preset,
                organizations::brand_primary,
                organizations::brand_on_primary,
                organizations::brand_secondary,
                organizations::has_logo,
                organizations::access_mode,
            ))
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

/// Deletes an org with everything that belongs to it; `false` when it was already gone. Members
/// whose only non-default org was this one are re-homed to the Default floor lazily on their next
/// authenticated request (M1: this path relies on the lazy floor, not an inline re-add).
pub async fn delete_org(db: &DbPool, org_id: &str) -> anyhow::Result<bool> {
    let id = org_id.to_string();
    let deleted = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        if org_lock(id.clone()).execute(c)? == 0 {
            return Ok(false);
        }
        let slug: String = organizations::table
            .find(&id)
            .select(organizations::slug)
            .first(c)?;
        diesel::delete(organization_members::table.filter(organization_members::org_id.eq(&id)))
            .execute(c)?;
        diesel::delete(organization_invites::table.filter(organization_invites::org_id.eq(&id)))
            .execute(c)?;
        // App-level cascade (no FK): purge SAML email links + the
        // connection before the org row so neither is orphaned.
        diesel::delete(saml_links::table.filter(saml_links::org_id.eq(&id))).execute(c)?;
        diesel::delete(saml_connections::table.filter(saml_connections::org_id.eq(&id)))
            .execute(c)?;
        let team_ids: Vec<String> = org_teams::table
            .filter(org_teams::org_id.eq(&id))
            .select(org_teams::id)
            .load(c)?;
        if !team_ids.is_empty() {
            diesel::delete(
                org_team_members::table.filter(org_team_members::team_id.eq_any(&team_ids)),
            )
            .execute(c)?;
            diesel::delete(
                host_allowed_groups::table.filter(host_allowed_groups::team_id.eq_any(&team_ids)),
            )
            .execute(c)?;
            diesel::delete(org_teams::table.filter(org_teams::id.eq_any(&team_ids))).execute(c)?;
        }
        diesel::delete(org_logos::table.filter(org_logos::org_id.eq(&id))).execute(c)?;
        // A surviving verified row would permanently occupy the global
        // partial-unique index, blocking re-verification of that domain
        // by any org.
        diesel::delete(org_allowed_domains::table.filter(org_allowed_domains::org_id.eq(&id)))
            .execute(c)?;
        diesel::delete(resource_registry::table.filter(resource_registry::org_id.eq(&id)))
            .execute(c)?;
        diesel::delete(organizations::table.filter(organizations::id.eq(&id))).execute(c)?;
        release_slug!(c, &slug, &id);
        Ok(true)
    })?;
    Ok(deleted)
}

#[derive(Insertable)]
#[diesel(table_name = organization_members)]
struct NewMember<'a> {
    org_id: &'a str,
    identity_id: &'a str,
    role: &'a str,
    added_at: String,
    added_by: Option<&'a str>,
}

/// Atomically add the non-allowlisted Default floor row: insert Default as
/// `Member` iff the identity holds zero non-default memberships, checked under
/// the Default org's lock (H4 — the count and the insert must not interleave
/// with a concurrent tenant join). Idempotent on a duplicate Default insert, so
/// an allowlisted operator's existing Default `Owner` row survives unchanged.
/// Also serves the leave path's re-add: a genuine last-leave leaves zero
/// non-default rows, so the same "insert Default Member iff count==0" applies.
pub async fn add_default_floor_member_txn(db: &DbPool, identity_id: &str) -> anyhow::Result<()> {
    let ident = identity_id.to_string();
    let now = crate::db::now_rfc3339();
    crate::serialized_txn!(db, (), diesel::result::Error, |c| {
        org_lock(super::DEFAULT_ORG_ID.to_string()).execute(c)?;
        let non_default: i64 = organization_members::table
            .filter(organization_members::identity_id.eq(&ident))
            .filter(organization_members::org_id.ne(super::DEFAULT_ORG_ID))
            .count()
            .get_result(c)?;
        if non_default == 0 {
            diesel::insert_into(organization_members::table)
                .values(NewMember {
                    org_id: super::DEFAULT_ORG_ID,
                    identity_id: &ident,
                    role: super::Role::Member.as_str(),
                    added_at: now.clone(),
                    added_by: None,
                })
                .on_conflict((
                    organization_members::org_id,
                    organization_members::identity_id,
                ))
                .do_nothing()
                .execute(c)?;
        }
        Ok(())
    })?;
    Ok(())
}

/// Race-safe non-default join that maintains the Default floor: in one
/// serialized txn, insert the tenant membership then (for non-allowlisted
/// identities: `drop_default = true`) delete the Default row, in that order
/// (H4). Allowlisted operators pass `drop_default = false` and keep Default.
/// Idempotent on a duplicate tenant insert. The delete is a no-op for a Default
/// `org_id`, so this can never remove the very row it just inserted. `false`
/// when the org is gone; nothing is written then.
pub async fn join_org_race_safe(
    db: &DbPool,
    identity_id: &str,
    org_id: &str,
    role: super::Role,
    drop_default: bool,
) -> anyhow::Result<bool> {
    join_org(db, identity_id, org_id, role, drop_default, None).await
}

/// [`join_org_race_safe`] as a member, with the identity's SAML link in the same transaction.
pub async fn join_org_with_saml_link(
    db: &DbPool,
    identity_id: &str,
    org_id: &str,
    drop_default: bool,
    email: &str,
    idp_subject: Option<&str>,
) -> anyhow::Result<bool> {
    let link = (email.to_lowercase(), idp_subject.map(str::to_string));
    let role = super::Role::Member;
    join_org(db, identity_id, org_id, role, drop_default, Some(link)).await
}

async fn join_org(
    db: &DbPool,
    identity_id: &str,
    org_id: &str,
    role: super::Role,
    drop_default: bool,
    saml_link: Option<(String, Option<String>)>,
) -> anyhow::Result<bool> {
    let ident = identity_id.to_string();
    let org = org_id.to_string();
    let role_s = role.as_str();
    let now = crate::db::now_rfc3339();
    let joined = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        if !lock_for_join!(c, org) {
            return Ok(false);
        }
        if let Some((email, subject)) = &saml_link {
            crate::saml::db::upsert_link_row!(c, &org, email, subject.as_deref(), &ident)?;
        }
        diesel::insert_into(organization_members::table)
            .values(NewMember {
                org_id: &org,
                identity_id: &ident,
                role: role_s,
                added_at: now.clone(),
                added_by: None,
            })
            .on_conflict((
                organization_members::org_id,
                organization_members::identity_id,
            ))
            .do_nothing()
            .execute(c)?;
        if drop_default && org != super::DEFAULT_ORG_ID {
            diesel::delete(
                organization_members::table
                    .filter(organization_members::identity_id.eq(&ident))
                    .filter(organization_members::org_id.eq(super::DEFAULT_ORG_ID)),
            )
            .execute(c)?;
        }
        Ok(true)
    })?;
    Ok(joined)
}

/// Race-safe membership insert for any org (self-serve external join, and
/// eventually domain auto-join). No owner-promotion — that stays Default-only
/// (a first external joiner becoming owner would be a privilege bug) — so a
/// single INSERT with the unique constraint as the race guard is enough.
pub async fn add_member_race_safe(
    db: &DbPool,
    identity_id: &str,
    org_id: &str,
    role: super::Role,
) -> anyhow::Result<()> {
    let ident = identity_id.to_string();
    let org = org_id.to_string();
    let now = crate::db::now_rfc3339();
    db_interact!(db, |conn| {
        match diesel::insert_into(organization_members::table)
            .values(NewMember {
                org_id: &org,
                identity_id: &ident,
                role: role.as_str(),
                added_at: now.clone(),
                added_by: None,
            })
            .execute(conn)
        {
            Ok(_) => Ok(()),
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            )) => Ok(()),
            Err(e) => Err(e),
        }
    })?;
    Ok(())
}

/// Outcome of a membership write; everything but `Done` wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberWrite {
    Done,
    NotMember,
    LastOwner,
    OrgGone,
}

/// Locks the org, then evaluates to why `$ident` can't be changed; `None` admits the write.
macro_rules! member_write_refusal {
    ($c:expr, $org:expr, $ident:expr, $stays_owner:expr) => {{
        if org_lock($org.clone()).execute($c)? == 0 {
            Some(MemberWrite::OrgGone)
        } else {
            let owner = super::Role::Owner.as_str();
            let current: Option<String> = organization_members::table
                .filter(organization_members::org_id.eq(&$org))
                .filter(organization_members::identity_id.eq(&$ident))
                .select(organization_members::role)
                .first($c)
                .optional()?;
            let other_owners: i64 = organization_members::table
                .filter(organization_members::org_id.eq(&$org))
                .filter(organization_members::identity_id.ne(&$ident))
                .filter(organization_members::role.eq(owner))
                .count()
                .get_result($c)?;
            match current {
                None => Some(MemberWrite::NotMember),
                Some(role) if role == owner && !$stays_owner && other_owners == 0 => {
                    Some(MemberWrite::LastOwner)
                }
                Some(_) => None,
            }
        }
    }};
}

/// The org's pending invites to one of the lowercase `$emails`.
macro_rules! pending_invites_to {
    ($org:expr, $emails:expr) => {
        organization_invites::table
            .filter(organization_invites::org_id.eq($org))
            .filter(organization_invites::accepted_at.is_null())
            .filter(lower(organization_invites::email.nullable()).eq_any($emails))
    };
}

/// Removes the member with their SAML link, team rows, sent pending invites and the pending
/// invites to `emails`, their verified addresses, in this org only.
pub async fn remove_member(
    db: &DbPool,
    org_id: &str,
    identity_id: &str,
    emails: &[String],
) -> anyhow::Result<MemberWrite> {
    let org = org_id.to_string();
    let ident = identity_id.to_string();
    let emails: Vec<String> = emails.iter().map(|e| e.to_lowercase()).collect();
    let outcome = crate::serialized_txn!(db, MemberWrite, diesel::result::Error, |c| {
        if let Some(refusal) = member_write_refusal!(c, org, ident, false) {
            return Ok(refusal);
        }
        diesel::delete(
            organization_members::table
                .filter(organization_members::org_id.eq(&org))
                .filter(organization_members::identity_id.eq(&ident)),
        )
        .execute(c)?;
        // A surviving SAML link would let the next SSO silently re-join.
        diesel::delete(
            saml_links::table
                .filter(saml_links::org_id.eq(&org))
                .filter(saml_links::identity_id.eq(&ident)),
        )
        .execute(c)?;
        diesel::delete(
            org_team_members::table
                .filter(org_team_members::identity_id.eq(&ident))
                .filter(
                    org_team_members::team_id.eq_any(
                        org_teams::table
                            .filter(org_teams::org_id.eq(&org))
                            .select(org_teams::id),
                    ),
                ),
        )
        .execute(c)?;
        diesel::delete(
            organization_invites::table
                .filter(organization_invites::org_id.eq(&org))
                .filter(organization_invites::invited_by.eq(&ident))
                .filter(organization_invites::accepted_at.is_null()),
        )
        .execute(c)?;
        diesel::delete(pending_invites_to!(&org, &emails)).execute(c)?;
        Ok(MemberWrite::Done)
    })?;
    Ok(outcome)
}

/// Drop every membership row for `identity_id` across all orgs, so a deleted
/// identity leaves no dangling rows (which would trip the last-owner guard
/// with phantom owners). Returns the number of rows removed.
//
// Org-team membership lives in `org_team_members`, not `posix_group_members`,
// so this also purges team rows.
pub async fn remove_member_everywhere(db: &DbPool, identity_id: &str) -> anyhow::Result<usize> {
    let ident = identity_id.to_string();
    let affected = db_interact!(db, |conn| {
        conn.transaction::<_, diesel::result::Error, _>(|c| {
            let n = diesel::delete(
                organization_members::table.filter(organization_members::identity_id.eq(&ident)),
            )
            .execute(c)?;
            diesel::delete(saml_links::table.filter(saml_links::identity_id.eq(&ident)))
                .execute(c)?;
            diesel::delete(
                org_team_members::table.filter(org_team_members::identity_id.eq(&ident)),
            )
            .execute(c)?;
            Ok(n)
        })
    })?;
    Ok(affected)
}

/// An org would be left ungovernable by this identity's departure iff the
/// identity is the *sole* owner and at least one other member remains. A solo
/// org (only member) and a co-owned org are both fine to leave.
pub(crate) fn blocks_self_deletion(owners: i64, members: i64) -> bool {
    owners == 1 && members > 1
}

/// Orgs where `identity_id` is the sole owner AND another member exists,
/// returned as `(org_id, org_name)` to block account self-deletion. A solo
/// org (sole owner, no other members) is intentionally not returned.
///
/// Two grouped count queries instead of a `FILTER` keep this backend-agnostic
/// across sqlite/postgres.
pub async fn orgs_where_sole_owner_with_other_members(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    use diesel::dsl::count_star;

    let ident = identity_id.to_string();
    db_interact!(db, |conn| {
        let owned: Vec<String> = organization_members::table
            .filter(organization_members::identity_id.eq(&ident))
            .filter(organization_members::role.eq(super::Role::Owner.as_str()))
            .limit(MAX_ROWS_PER_LIST)
            .select(organization_members::org_id)
            .load::<String>(conn)?;
        if owned.is_empty() {
            return Ok(Vec::new());
        }

        let owner_counts: Vec<(String, i64)> = organization_members::table
            .filter(organization_members::org_id.eq_any(&owned))
            .filter(organization_members::role.eq(super::Role::Owner.as_str()))
            .group_by(organization_members::org_id)
            .select((organization_members::org_id, count_star()))
            .load::<(String, i64)>(conn)?;
        let member_counts: Vec<(String, i64)> = organization_members::table
            .filter(organization_members::org_id.eq_any(&owned))
            .group_by(organization_members::org_id)
            .select((organization_members::org_id, count_star()))
            .load::<(String, i64)>(conn)?;

        use std::collections::HashMap;
        let owners: HashMap<String, i64> = owner_counts.into_iter().collect();
        let members: HashMap<String, i64> = member_counts.into_iter().collect();

        let blocking: Vec<String> = owned
            .into_iter()
            .filter(|org_id| {
                blocks_self_deletion(
                    owners.get(org_id).copied().unwrap_or(0),
                    members.get(org_id).copied().unwrap_or(0),
                )
            })
            .collect();
        if blocking.is_empty() {
            return Ok(Vec::new());
        }

        organizations::table
            .filter(organizations::id.eq_any(&blocking))
            .select((organizations::id, organizations::name))
            .load::<(String, String)>(conn)
    })
    .map_err(Into::into)
}

/// A demotion also deletes the pending owner invites the person sent.
pub async fn update_role(
    db: &DbPool,
    org_id: &str,
    identity_id: &str,
    role: super::Role,
) -> anyhow::Result<MemberWrite> {
    let org = org_id.to_string();
    let ident = identity_id.to_string();
    let outcome = crate::serialized_txn!(db, MemberWrite, diesel::result::Error, |c| {
        let stays_owner = role == super::Role::Owner;
        if let Some(refusal) = member_write_refusal!(c, org, ident, stays_owner) {
            return Ok(refusal);
        }
        diesel::update(
            organization_members::table
                .filter(organization_members::org_id.eq(&org))
                .filter(organization_members::identity_id.eq(&ident)),
        )
        .set(organization_members::role.eq(role.as_str()))
        .execute(c)?;
        if !stays_owner {
            diesel::delete(
                organization_invites::table
                    .filter(organization_invites::org_id.eq(&org))
                    .filter(organization_invites::invited_by.eq(&ident))
                    .filter(organization_invites::role.eq(super::Role::Owner.as_str()))
                    .filter(organization_invites::accepted_at.is_null()),
            )
            .execute(c)?;
        }
        Ok(MemberWrite::Done)
    })?;
    Ok(outcome)
}

pub async fn set_member_visibility(
    db: &DbPool,
    org_id: &str,
    v: crate::orgs::visibility::MemberVisibility,
) -> anyhow::Result<()> {
    let (id, val) = (org_id.to_string(), v.as_str().to_string());
    db_interact!(db, |conn| {
        diesel::update(organizations::table.filter(organizations::id.eq(&id)))
            .set(organizations::member_visibility.eq(&val))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Whether the stored value changed.
pub async fn set_member_hidden(
    db: &DbPool,
    org_id: &str,
    identity_id: &str,
    hidden: bool,
) -> anyhow::Result<bool> {
    let (oid, iid) = (org_id.to_string(), identity_id.to_string());
    let flag = i32::from(hidden);
    let changed = db_interact!(db, |conn| {
        diesel::update(
            organization_members::table
                .filter(organization_members::org_id.eq(&oid))
                .filter(organization_members::identity_id.eq(&iid))
                .filter(organization_members::hidden_from_directory.ne(flag)),
        )
        .set(organization_members::hidden_from_directory.eq(flag))
        .execute(conn)
    })?;
    Ok(changed > 0)
}

// --- invites -------------------------------------------------------------

#[derive(Insertable)]
#[diesel(table_name = organization_invites)]
struct NewInvite<'a> {
    token: &'a str,
    org_id: &'a str,
    email: &'a str,
    role: &'a str,
    invited_by: Option<&'a str>,
    created_at: String,
    expires_at: String,
}

/// What goes in the `token` column. The raw token is the whole credential the
/// emailed accept-link carries, so it stays in the mail and never at rest.
/// Same shape as the claim-email and DCR token columns.
pub fn invite_token_hash(raw: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(raw.as_bytes()))
}

/// `false` writes nothing: the org is gone, or `invited_by` is no longer an owner of it.
pub async fn insert_invite(
    db: &DbPool,
    token: &str,
    org_id: &str,
    email: &str,
    role: super::Role,
    invited_by: Option<&str>,
    ttl_days: i64,
) -> anyhow::Result<bool> {
    let token = invite_token_hash(token);
    let org = org_id.to_string();
    let email = email.to_string();
    let role_s = role.as_str();
    let invited_by = invited_by.map(str::to_string);
    let now = Utc::now();
    let created_at = crate::db::rfc3339(now);
    let expires_at = crate::db::rfc3339(now + ChronoDuration::days(ttl_days));
    let inserted = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        if org_lock(org.clone()).execute(c)? == 0 {
            return Ok(false);
        }
        if let Some(sender) = &invited_by {
            let owns: i64 = organization_members::table
                .filter(organization_members::org_id.eq(&org))
                .filter(organization_members::identity_id.eq(sender))
                .filter(organization_members::role.eq(super::Role::Owner.as_str()))
                .count()
                .get_result(c)?;
            if owns == 0 {
                return Ok(false);
            }
        }
        diesel::insert_into(organization_invites::table)
            .values(NewInvite {
                token: &token,
                org_id: &org,
                email: &email,
                role: role_s,
                invited_by: invited_by.as_deref(),
                created_at: created_at.clone(),
                expires_at: expires_at.clone(),
            })
            .execute(c)?;
        Ok(true)
    })?;
    Ok(inserted)
}

pub async fn fetch_invite(db: &DbPool, token: &str) -> anyhow::Result<Option<OrgInvite>> {
    let t = invite_token_hash(token);
    let row: Option<OrgInvite> = db_interact!(db, |conn| {
        organization_invites::table
            .filter(organization_invites::token.eq(&t))
            .select(OrgInvite::as_select())
            .first(conn)
            .optional()
    })?;
    Ok(row)
}

pub async fn list_org_invites(db: &DbPool, org_id: &str) -> anyhow::Result<Vec<OrgInvite>> {
    let o = org_id.to_string();
    let rows: Vec<OrgInvite> = db_interact!(db, |conn| {
        organization_invites::table
            .filter(organization_invites::org_id.eq(&o))
            .filter(organization_invites::accepted_at.is_null())
            .order(organization_invites::created_at.desc())
            .limit(MAX_ROWS_PER_LIST)
            .select(OrgInvite::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// Delete the invite minted with `raw_token`.
pub async fn delete_invite(db: &DbPool, raw_token: &str) -> anyhow::Result<()> {
    let t = invite_token_hash(raw_token);
    db_interact!(db, |conn| {
        diesel::delete(organization_invites::table.filter(organization_invites::token.eq(&t)))
            .execute(conn)
            .map(|_| ())
    })?;
    Ok(())
}

/// Delete the pending invites to the same address and org that are older than
/// the one minted with `raw_token`. Returns the rows removed.
pub async fn delete_older_invites(db: &DbPool, raw_token: &str) -> anyhow::Result<usize> {
    let t = invite_token_hash(raw_token);
    let n = crate::serialized_txn!(db, usize, diesel::result::Error, |c| {
        let newest: Option<(String, String, String)> = organization_invites::table
            .filter(organization_invites::token.eq(&t))
            .select((
                organization_invites::org_id,
                organization_invites::email,
                organization_invites::created_at,
            ))
            .first(c)
            .optional()?;
        let Some((org, email, created_at)) = newest else {
            return Ok(0);
        };
        diesel::delete(
            pending_invites_to!(&org, [email.to_lowercase()])
                .filter(organization_invites::created_at.lt(&created_at)),
        )
        .execute(c)
    })?;
    Ok(n)
}

/// Delete `org_id`'s pending invite whose stored token is `stored_hash`.
/// Returns whether a row was removed.
pub async fn revoke_invite(db: &DbPool, org_id: &str, stored_hash: &str) -> anyhow::Result<bool> {
    let o = org_id.to_string();
    let t = stored_hash.to_string();
    let n: usize = db_interact!(db, |conn| {
        diesel::delete(
            organization_invites::table
                .filter(organization_invites::org_id.eq(&o))
                .filter(organization_invites::token.eq(&t))
                .filter(organization_invites::accepted_at.is_null()),
        )
        .execute(conn)
    })?;
    Ok(n > 0)
}

/// An invite addressed to an email, without the token column.
#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = organization_invites)]
pub struct InviteSummary {
    pub org_id: String,
    pub email: String,
    pub role: String,
    pub invited_by: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub accepted_at: Option<String>,
}

/// Every invite addressed to one of `emails`, matched lowercased on both
/// sides. Uncapped: the account export reads it.
pub async fn invites_for_emails(
    db: &DbPool,
    emails: &[String],
) -> anyhow::Result<Vec<InviteSummary>> {
    let emails: Vec<String> = emails.iter().map(|e| e.to_lowercase()).collect();
    let rows: Vec<InviteSummary> = db_interact!(db, |conn| {
        organization_invites::table
            .filter(lower(organization_invites::email.nullable()).eq_any(&emails))
            .order(organization_invites::created_at.asc())
            .select(InviteSummary::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// Delete every invite addressed to one of `emails`, matched lowercased on
/// both sides. Returns the rows removed; idempotent.
pub async fn delete_invites_for_emails(db: &DbPool, emails: &[String]) -> anyhow::Result<usize> {
    let emails: Vec<String> = emails.iter().map(|e| e.to_lowercase()).collect();
    let n: usize = db_interact!(db, |conn| {
        diesel::delete(
            organization_invites::table
                .filter(lower(organization_invites::email.nullable()).eq_any(&emails)),
        )
        .execute(conn)
    })?;
    Ok(n)
}

/// Outcome of [`finalize_invite_txn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteFinalizeOutcome {
    /// Invite stamped accepted; carries what happened to the membership row.
    Accepted(MembershipChange),
    /// Invite already accepted before this txn ran; no write happened.
    AlreadyAccepted,
    /// The org was deleted; no write happened.
    OrgGone,
}

/// Membership effect of an accepted invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipChange {
    /// No row existed; one was inserted with the invited role.
    Added,
    /// An existing member was raised to owner by an owner invite.
    Upgraded,
    /// An existing row already held the invited role or higher.
    Unchanged,
}

/// Atomically stamp the invite accepted, write the membership row and delete
/// the org's other pending invites to the same address.
/// Returns [`InviteFinalizeOutcome::AlreadyAccepted`] (no state change) when
/// the invite was already used.
///
/// After the org locks, the `UPDATE ... WHERE accepted_at IS NULL` is the
/// concurrency guard: zero rows affected means a concurrent caller already
/// accepted, and nothing else is written. An existing membership is never
/// downgraded; an owner invite raises an existing member to owner.
///
/// `stored_token` is the value already in the row (a hash, see
/// [`invite_token_hash`]), not the raw token from the accept link - callers
/// reach this after `fetch_invite` has resolved the row.
pub async fn finalize_invite_txn(
    db: &DbPool,
    stored_token: &str,
    org_id: &str,
    identity_id: &str,
    role: super::Role,
    drop_default: bool,
) -> anyhow::Result<InviteFinalizeOutcome> {
    let token = stored_token.to_string();
    let org = org_id.to_string();
    let ident = identity_id.to_string();
    let role_s = role.as_str();
    let now = crate::db::now_rfc3339();
    let outcome = crate::serialized_txn!(db, InviteFinalizeOutcome, diesel::result::Error, |c| {
        if !lock_for_join!(c, org) {
            return Ok(InviteFinalizeOutcome::OrgGone);
        }
        let affected = diesel::update(
            organization_invites::table
                .filter(organization_invites::token.eq(&token))
                .filter(organization_invites::accepted_at.is_null()),
        )
        .set((
            organization_invites::accepted_at.eq(Some(now.clone())),
            organization_invites::accepted_by.eq(Some(ident.clone())),
        ))
        .execute(c)?;
        if affected == 0 {
            return Ok(InviteFinalizeOutcome::AlreadyAccepted);
        }
        let email: String = organization_invites::table
            .filter(organization_invites::token.eq(&token))
            .select(organization_invites::email)
            .first(c)?;
        diesel::delete(pending_invites_to!(&org, [email.to_lowercase()])).execute(c)?;

        let inserted = diesel::insert_into(organization_members::table)
            .values(NewMember {
                org_id: &org,
                identity_id: &ident,
                role: role_s,
                added_at: now.clone(),
                added_by: None,
            })
            .on_conflict((
                organization_members::org_id,
                organization_members::identity_id,
            ))
            .do_nothing()
            .execute(c)?;
        let mut change = if inserted > 0 {
            MembershipChange::Added
        } else {
            MembershipChange::Unchanged
        };
        if change == MembershipChange::Unchanged && role == super::Role::Owner {
            let upgraded = diesel::update(
                organization_members::table
                    .filter(organization_members::org_id.eq(&org))
                    .filter(organization_members::identity_id.eq(&ident))
                    .filter(organization_members::role.ne(role_s)),
            )
            .set(organization_members::role.eq(role_s))
            .execute(c)?;
            if upgraded > 0 {
                change = MembershipChange::Upgraded;
            }
        }

        // Maintain the Default floor: a non-allowlisted invitee joining a
        // tenant org drops Default in the same txn (insert-then-delete).
        if drop_default && org != super::DEFAULT_ORG_ID {
            diesel::delete(
                organization_members::table
                    .filter(organization_members::identity_id.eq(&ident))
                    .filter(organization_members::org_id.eq(super::DEFAULT_ORG_ID)),
            )
            .execute(c)?;
        }
        Ok(InviteFinalizeOutcome::Accepted(change))
    })?;
    Ok(outcome)
}

// --- slug helpers --------------------------------------------------------

/// Slugs that would shadow a top-level route (`/o`, `/admin`, ...) if an org
/// claimed them, and the Default org's seeded slug, which only that org may
/// take. Checked on create and rename; never enforced retroactively.
pub const RESERVED_SLUGS: &[&str] = &[
    "default",
    "o",
    "admin",
    "login",
    "logout",
    "register",
    "registration",
    "oauth",
    "oauth2",
    "static",
    "settings",
    "consent",
    "error",
    "api",
    "well-known",
];

pub fn is_reserved_slug(slug: &str) -> bool {
    RESERVED_SLUGS.contains(&slug)
}

/// Auto-generate a URL-safe slug from a human-readable name. Drops anything
/// that isn't `[a-z0-9-]`; collapses runs of dashes; trims leading/trailing
/// dashes. Empty result falls back to `"org"`.
pub fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        let push = if lower.is_ascii_alphanumeric() {
            prev_dash = false;
            lower
        } else if !prev_dash {
            prev_dash = true;
            '-'
        } else {
            continue;
        };
        out.push(push);
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "org".to_string()
    } else {
        trimmed
    }
}

/// Suggest a unique slug from `name`, appending `-2`, `-3`, ... when it is held, released or
/// reserved.
/// The `LIKE` prefix is safe: `base` comes from `slugify`, so `[a-z0-9-]+`.
///
/// Only the first `MAX_ROWS_PER_LIST` held and released slugs are sampled, so
/// this is a suggestion, not a guarantee: creating the org is the real guard,
/// surfaced to the caller as [`SlugTaken`].
pub async fn suggest_slug(db: &DbPool, name: &str) -> anyhow::Result<String> {
    let base = slugify(name);
    let prefix = format!("{base}%");
    let taken: std::collections::HashSet<String> = db_interact!(db, |conn| {
        let held: Vec<String> = organizations::table
            .filter(organizations::slug.like(&prefix))
            .order(organizations::slug.asc())
            .limit(MAX_ROWS_PER_LIST)
            .select(organizations::slug)
            .load(conn)?;
        let released: Vec<String> = org_slug_tombstones::table
            .filter(org_slug_tombstones::slug.like(&prefix))
            .order(org_slug_tombstones::slug.asc())
            .limit(MAX_ROWS_PER_LIST)
            .select(org_slug_tombstones::slug)
            .load(conn)?;
        diesel::QueryResult::Ok(held.into_iter().chain(released).collect())
    })?;
    if !taken.contains(&base) && !is_reserved_slug(&base) {
        return Ok(base);
    }
    for n in 2..=1000 {
        let candidate = format!("{base}-{n}");
        if !taken.contains(&candidate) && !is_reserved_slug(&candidate) {
            return Ok(candidate);
        }
    }
    anyhow::bail!("could not find a free slug after 1000 attempts")
}

#[cfg(test)]
pub(crate) use crate::db::test_pool;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orgs::{DEFAULT_ORG_ID, Role};
    use chrono::TimeZone;

    #[tokio::test]
    async fn org_by_ref_resolves_id_then_slug() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        assert_eq!(
            org_by_ref(&db, "o1").await.unwrap().map(|o| o.id),
            Some("o1".to_string())
        );
        assert_eq!(
            org_by_ref(&db, "acme").await.unwrap().map(|o| o.id),
            Some("o1".to_string())
        );
        assert!(org_by_ref(&db, "nope").await.unwrap().is_none());
    }

    /// C1 (round-3 review): a surviving `saml_links` row let the next SSO
    /// silently re-join a removed member.
    #[tokio::test]
    async fn removing_a_member_drops_their_saml_link_for_that_org_only() {
        use crate::saml::db::{link_for, upsert_link};
        let db = test_pool().await;
        create_org(&db, "oa", "orga", "A", None).await.unwrap();
        create_org(&db, "ob", "orgb", "B", None).await.unwrap();
        for org in ["oa", "ob"] {
            add_member_race_safe(&db, "id1", org, Role::Member)
                .await
                .unwrap();
            upsert_link(&db, org, "u@x.test", Some("sub"), "id1")
                .await
                .unwrap();
        }

        remove_member(&db, "oa", "id1", &[]).await.unwrap();
        assert_eq!(link_for(&db, "oa", "u@x.test").await.unwrap(), None);
        assert_eq!(
            link_for(&db, "ob", "u@x.test").await.unwrap(),
            Some(("id1".to_string(), Some("sub".to_string())))
        );

        remove_member_everywhere(&db, "id1").await.unwrap();
        assert_eq!(link_for(&db, "ob", "u@x.test").await.unwrap(), None);
    }

    #[tokio::test]
    async fn external_mode_comes_with_admins_only_and_public_login() {
        let db = test_pool().await;
        create_org(&db, "o4", "acme4", "Acme4", None).await.unwrap();
        set_access_mode(&db, "o4", crate::orgs::AccessMode::External)
            .await
            .unwrap();
        let row = org_by_id(&db, "o4").await.unwrap().unwrap();
        assert_eq!(row.access_mode, "external");
        assert_eq!(row.member_visibility, "admins_only");
        assert_eq!(row.public_login_enabled, 1);
    }

    #[tokio::test]
    async fn external_to_internal_leaves_member_visibility_alone() {
        let db = test_pool().await;
        create_org(&db, "o5", "acme5", "Acme5", None).await.unwrap();
        set_access_mode(&db, "o5", crate::orgs::AccessMode::External)
            .await
            .unwrap();
        set_access_mode(&db, "o5", crate::orgs::AccessMode::Internal)
            .await
            .unwrap();
        let row = org_by_id(&db, "o5").await.unwrap().unwrap();
        assert_eq!(row.access_mode, "internal");
        assert_eq!(row.public_login_enabled, 0);
        assert_eq!(
            row.member_visibility, "admins_only",
            "External->Internal must not loosen visibility"
        );
    }

    #[tokio::test]
    async fn public_branding_hidden_until_enabled() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None)
            .await
            .expect("create_org");

        // Not yet enabled: hidden.
        update_theme(&db, "o1", Some("classic"), Some("#111827"), None, None, 0)
            .await
            .expect("update_theme");
        let hidden = public_branding_by_slug(&db, "acme")
            .await
            .expect("query by_slug");
        assert!(hidden.is_none());

        update_theme(&db, "o1", Some("classic"), Some("#111827"), None, None, 1)
            .await
            .expect("update_theme");
        let visible = public_branding_by_slug(&db, "acme")
            .await
            .expect("query by_slug")
            .expect("branding should be visible once enabled");
        assert_eq!(visible.name, "Acme");
        assert_eq!(visible.slug, "acme");
        assert_eq!(visible.preset.as_deref(), Some("classic"));
        assert_eq!(visible.primary.as_deref(), Some("#111827"));
        assert_eq!(visible.has_logo, 0);
        assert_eq!(visible.access_mode, "internal");

        let by_id = public_branding_by_id(&db, "o1")
            .await
            .expect("query by_id")
            .expect("branding should be visible by id too");
        assert_eq!(by_id.name, "Acme");
        assert_eq!(by_id.access_mode, "internal");
    }

    fn invite_with_expiry(expires_at: &str) -> OrgInvite {
        OrgInvite {
            token: "t".to_string(),
            org_id: "o".to_string(),
            email: "a@b.c".to_string(),
            role: "member".to_string(),
            invited_by: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: expires_at.to_string(),
            accepted_at: None,
            accepted_by: None,
        }
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 5, 19, 12, 0, 0).unwrap()
    }

    #[test]
    fn invite_is_expired_past() {
        let inv = invite_with_expiry("2026-01-01T00:00:00Z");
        assert!(inv.is_expired(now()));
    }

    #[test]
    fn sole_owner_with_other_members_blocks() {
        assert!(blocks_self_deletion(1, 2));
    }

    #[test]
    fn solo_org_does_not_block() {
        assert!(!blocks_self_deletion(1, 1));
    }

    #[test]
    fn co_owned_org_does_not_block() {
        assert!(!blocks_self_deletion(2, 3));
    }

    #[test]
    fn invite_is_expired_future() {
        let inv = invite_with_expiry("2026-12-31T00:00:00Z");
        assert!(!inv.is_expired(now()));
    }

    #[test]
    fn invite_is_expired_malformed_treated_as_expired() {
        let inv = invite_with_expiry("not-a-date");
        // Bad timestamps fail closed to "expired".
        assert!(inv.is_expired(now()));
    }

    #[test]
    fn slugify_basic() {
        assert_eq!(slugify("Acme Co"), "acme-co");
        assert_eq!(slugify("Already-Lower"), "already-lower");
    }

    #[test]
    fn slugify_collapses_separators() {
        assert_eq!(slugify("Hello,   World!!!"), "hello-world");
        assert_eq!(slugify("a---b"), "a-b");
    }

    #[test]
    fn slugify_handles_unicode_by_dropping() {
        let s = slugify("Café Münchën");
        assert!(s.starts_with("caf"));
        assert!(s.contains('-'));
        assert!(!s.starts_with('-') && !s.ends_with('-'));
    }

    #[test]
    fn slugify_edge_cases() {
        assert_eq!(slugify(""), "org");
        assert_eq!(slugify("!!!"), "org");
        assert_eq!(slugify("---hi---"), "hi");
    }

    #[tokio::test]
    async fn delete_org_purges_the_logo_blob() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None)
            .await
            .expect("create_org");
        let bytes = b"fake-png-bytes".to_vec();
        let etag = crate::orgs::logo::etag_of(&bytes);
        crate::orgs::logo::upsert(&db, "o1", bytes, "image/png", &etag)
            .await
            .expect("upsert logo");

        delete_org(&db, "o1").await.expect("delete_org");

        assert!(
            crate::orgs::logo::get(&db, "o1")
                .await
                .expect("get")
                .is_none(),
            "logo blob should be deleted alongside the org"
        );
    }

    #[tokio::test]
    async fn delete_org_purges_allowed_domains() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        crate::orgs::domains::add_pending_domain(&db, "o1", "acme.com", "dns_txt", "tok", None)
            .await
            .unwrap();
        crate::orgs::domains::mark_domain_verified(&db, "o1", "acme.com")
            .await
            .unwrap();

        delete_org(&db, "o1").await.expect("delete_org");

        // The verified row must not survive: it would otherwise hold the global
        // partial-unique index and block any org from re-verifying acme.com.
        create_org(&db, "o2", "acme-inc", "Acme Inc", None)
            .await
            .unwrap();
        crate::orgs::domains::add_pending_domain(&db, "o2", "acme.com", "dns_txt", "tok2", None)
            .await
            .unwrap();
        assert_eq!(
            crate::orgs::domains::mark_domain_verified(&db, "o2", "acme.com")
                .await
                .unwrap(),
            crate::orgs::domains::DomainVerifyOutcome::Verified
        );
    }

    #[tokio::test]
    async fn add_member_race_safe_inserts_member_role() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        add_member_race_safe(&db, "ident-1", "o1", crate::orgs::Role::Member)
            .await
            .unwrap();
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "o1").await,
            Some(crate::orgs::Role::Member)
        );
    }

    #[tokio::test]
    async fn add_member_race_safe_swallows_duplicate_insert() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        add_member_race_safe(&db, "ident-1", "o1", crate::orgs::Role::Member)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "o1", crate::orgs::Role::Member)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn suggest_slug_skips_reserved_words() {
        let db = test_pool().await;
        let slug = suggest_slug(&db, "Admin").await.expect("suggest_slug");
        assert!(
            !is_reserved_slug(&slug),
            "suggested a reserved slug: {slug}"
        );
        assert_eq!(slug, "admin-2");
    }

    #[tokio::test]
    async fn create_org_reports_slug_conflict() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        let err = create_org(&db, "o2", "acme", "Acme Two", None)
            .await
            .expect_err("duplicate slug must fail");
        assert!(
            err.downcast_ref::<SlugTaken>().is_some(),
            "expected SlugTaken, got: {err}"
        );
    }

    /// Slugs released by `org`, sorted.
    async fn released(db: &DbPool, org: &str) -> Vec<String> {
        let org = org.to_string();
        let rows: anyhow::Result<Vec<String>> = async {
            Ok(db_interact!(db, |conn| {
                org_slug_tombstones::table
                    .filter(org_slug_tombstones::org_id.eq(&org))
                    .order(org_slug_tombstones::slug.asc())
                    .select(org_slug_tombstones::slug)
                    .load(conn)
            })?)
        }
        .await;
        rows.unwrap()
    }

    async fn assert_slug_refused(db: &DbPool, org: &str, slug: &str) {
        let stranger = uuid::Uuid::new_v4().to_string();
        let created = create_org_with_owner(db, &stranger, slug, "B", "ident-b", false).await;
        let renamed = rename_org(db, org, "B", slug).await.map(|_| ());
        for refused in [created, renamed] {
            let err = refused.expect_err(slug);
            assert!(err.downcast_ref::<SlugTaken>().is_some(), "{slug}: {err}");
        }
        assert!(org_by_id(db, &stranger).await.unwrap().is_none(), "{slug}");
    }

    async fn released_slugs_stay_with_their_org(db: DbPool) {
        let id = uuid::Uuid::new_v4();
        let [a, b] = ["a", "b"].map(|n| format!("org-{n}-{id}"));
        let [s1, s2, s3, sb] = ["s1", "s2", "s3", "sb"].map(|n| format!("{n}-{id}"));
        create_org(&db, &a, &s1, "A", None).await.unwrap();
        create_org(&db, &b, &sb, "B", None).await.unwrap();

        assert!(rename_org(&db, &a, "A", &s2).await.unwrap());
        assert_eq!(released(&db, &a).await, std::slice::from_ref(&s1));
        assert_slug_refused(&db, &b, &s1).await;

        assert!(rename_org(&db, &a, "A", &s1).await.unwrap());
        assert_eq!(released(&db, &a).await, std::slice::from_ref(&s2));
        assert_slug_refused(&db, &b, &s1).await;
        assert_slug_refused(&db, &b, &s2).await;

        assert!(rename_org(&db, &a, "A", &s3).await.unwrap());
        assert!(rename_org(&db, &a, "A2", &s3).await.unwrap());
        assert_eq!(released(&db, &a).await, [s1.clone(), s2.clone()]);

        assert!(delete_org(&db, &a).await.unwrap());
        assert_eq!(
            released(&db, &a).await,
            [s1.clone(), s2.clone(), s3.clone()]
        );
        for slug in [&s1, &s2, &s3] {
            assert_slug_refused(&db, &b, slug).await;
        }
        assert!(released(&db, &b).await.is_empty());
        assert_eq!(org_by_id(&db, &b).await.unwrap().unwrap().slug, sb);
        assert!(!rename_org(&db, &a, "A", &s1).await.unwrap());
        delete_org(&db, &b).await.unwrap();
    }

    #[tokio::test]
    async fn released_slugs_stay_with_their_org_on_sqlite() {
        released_slugs_stay_with_their_org(test_pool().await).await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn released_slugs_stay_with_their_org_on_postgres() {
        released_slugs_stay_with_their_org(crate::db::test_postgres_pool().await).await;
    }

    #[tokio::test]
    async fn suggest_slug_skips_released_slugs() {
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        rename_org(&db, "o1", "Acme", "acme-2").await.unwrap();
        assert_eq!(suggest_slug(&db, "Acme").await.unwrap(), "acme-3");
        delete_org(&db, "o1").await.unwrap();
        assert_eq!(suggest_slug(&db, "Acme").await.unwrap(), "acme-3");
        assert_eq!(suggest_slug(&db, "Default").await.unwrap(), "default-2");
    }

    // --- Default floor: single-query facts, atomic add, join+drop, leave ---

    async fn in_default(db: &DbPool, ident: &str) -> bool {
        crate::orgs::org_role(db, ident, DEFAULT_ORG_ID)
            .await
            .is_some()
    }

    #[tokio::test]
    async fn floor_membership_facts_splits_default_from_tenant() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "acme-id", Role::Member)
            .await
            .unwrap();
        let (default_role, non_default) = floor_membership_facts(&db, "ident-1").await.unwrap();
        assert_eq!(default_role.as_deref(), Some(Role::Member.as_str()));
        assert_eq!(non_default, 1);
    }

    #[tokio::test]
    async fn add_default_floor_member_txn_twice_leaves_one_row() {
        let db = test_pool().await;
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        let rows = list_members_paged(&db, DEFAULT_ORG_ID, MAX_ROWS_PER_LIST, 0)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].role, Role::Member.as_str());
    }

    #[tokio::test]
    async fn join_org_race_safe_rejoin_is_noop() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Owner, true)
            .await
            .unwrap();
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, true)
            .await
            .unwrap();
        let rows = list_members_paged(&db, "acme-id", MAX_ROWS_PER_LIST, 0)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].role, Role::Owner.as_str());
        assert!(!in_default(&db, "ident-1").await);
    }

    #[tokio::test]
    async fn count_members_matches_rows_past_500() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        crate::orgs::test_harness::insert_bulk_members(&db, "acme-id", 650).await;
        add_member_race_safe(&db, "ident-owner", "acme-id", Role::Owner)
            .await
            .unwrap();
        assert_eq!(count_members(&db, "acme-id").await.unwrap(), 651);
        assert_eq!(count_members(&db, "missing").await.unwrap(), 0);

        let first = list_members_paged(&db, "acme-id", MAX_ROWS_PER_LIST, 0)
            .await
            .unwrap();
        let rest = list_members_paged(&db, "acme-id", MAX_ROWS_PER_LIST, MAX_ROWS_PER_LIST)
            .await
            .unwrap();
        assert_eq!(first.len() + rest.len(), 651);
        assert_eq!(first.last().unwrap().identity_id, "bulk-0499");
        assert_eq!(rest[0].identity_id, "bulk-0500");
        assert_eq!(rest.last().unwrap().identity_id, "ident-owner");
    }

    #[tokio::test]
    async fn member_invite_never_downgrades_an_owner() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "acme-id", Role::Owner)
            .await
            .unwrap();
        insert_invite(&db, "tok", "acme-id", "u@acme.com", Role::Member, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash("tok");
        let outcome = finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Member, true)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InviteFinalizeOutcome::Accepted(MembershipChange::Unchanged)
        );
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Owner)
        );
        let invite = fetch_invite(&db, "tok").await.unwrap().unwrap();
        assert!(invite.is_accepted());
        assert_eq!(invite.accepted_by.as_deref(), Some("ident-1"));
    }

    #[tokio::test]
    async fn owner_invite_upgrades_an_existing_member() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "acme-id", Role::Member)
            .await
            .unwrap();
        insert_invite(&db, "tok", "acme-id", "u@acme.com", Role::Owner, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash("tok");
        let outcome = finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Owner, true)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InviteFinalizeOutcome::Accepted(MembershipChange::Upgraded)
        );
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Owner)
        );
    }

    #[tokio::test]
    async fn a_replayed_invite_changes_nothing() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        insert_invite(&db, "tok", "acme-id", "u@acme.com", Role::Owner, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash("tok");
        finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Owner, true)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-owner", "acme-id", Role::Owner)
            .await
            .unwrap();
        assert_eq!(
            update_role(&db, "acme-id", "ident-1", Role::Member)
                .await
                .unwrap(),
            MemberWrite::Done
        );
        add_member_race_safe(&db, "ident-2", "acme-id", Role::Member)
            .await
            .unwrap();
        remove_member(&db, "acme-id", "ident-2", &[]).await.unwrap();

        let demoted = finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Owner, true)
            .await
            .unwrap();
        let removed = finalize_invite_txn(&db, &stored, "acme-id", "ident-2", Role::Owner, true)
            .await
            .unwrap();
        assert_eq!(demoted, InviteFinalizeOutcome::AlreadyAccepted);
        assert_eq!(removed, InviteFinalizeOutcome::AlreadyAccepted);
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
        assert_eq!(crate::orgs::org_role(&db, "ident-2", "acme-id").await, None);
    }

    #[tokio::test]
    async fn finalize_adds_a_missing_member() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        insert_invite(&db, "tok", "acme-id", "u@acme.com", Role::Member, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash("tok");
        let outcome = finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Member, true)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InviteFinalizeOutcome::Accepted(MembershipChange::Added)
        );
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn duplicate_member_does_not_abort_the_transaction_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let org = format!("test-{}", uuid::Uuid::new_v4());
        let ident = format!("ident-{}", uuid::Uuid::new_v4());
        let token = format!("tok-{}", uuid::Uuid::new_v4());
        create_org(&db, &org, &org, "Acme", None).await.unwrap();
        add_member_race_safe(&db, &ident, &org, Role::Owner)
            .await
            .unwrap();
        insert_invite(&db, &token, &org, "u@acme.test", Role::Member, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash(&token);
        let rejoin = join_org_race_safe(&db, &ident, &org, Role::Member, true).await;
        let accept = finalize_invite_txn(&db, &stored, &org, &ident, Role::Member, true).await;
        let role = crate::orgs::org_role(&db, &ident, &org).await;
        delete_org(&db, &org).await.unwrap();
        rejoin.unwrap();
        assert_eq!(
            accept.unwrap(),
            InviteFinalizeOutcome::Accepted(MembershipChange::Unchanged)
        );
        assert_eq!(role, Some(Role::Owner));
    }

    #[tokio::test]
    async fn add_default_floor_member_txn_adds_when_member_less() {
        let db = test_pool().await;
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn add_default_floor_member_txn_skips_when_holding_tenant() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "acme-id", Role::Member)
            .await
            .unwrap();
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        assert!(!in_default(&db, "ident-1").await);
    }

    #[tokio::test]
    async fn join_org_race_safe_drops_default_when_flagged() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, true)
            .await
            .unwrap();
        assert!(!in_default(&db, "ident-1").await);
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn join_org_race_safe_keeps_default_for_allowlisted() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        // Allowlisted operators call with drop_default=false and keep Default.
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, false)
            .await
            .unwrap();
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Owner)
        );
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn org_creation_owner_not_left_in_default() {
        let db = test_pool().await;
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Owner, true)
            .await
            .unwrap();
        assert!(!in_default(&db, "ident-1").await);
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Owner)
        );
    }

    #[tokio::test]
    async fn leave_last_non_default_readds_default() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        // Joined a tenant org, Default already dropped.
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, true)
            .await
            .unwrap();
        assert!(!in_default(&db, "ident-1").await);
        remove_member(&db, "acme-id", "ident-1", &[]).await.unwrap();
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn leave_one_of_two_non_default_does_not_readd_default() {
        let db = test_pool().await;
        create_org(&db, "a-id", "a", "A", None).await.unwrap();
        create_org(&db, "b-id", "b", "B", None).await.unwrap();
        join_org_race_safe(&db, "ident-1", "a-id", Role::Member, true)
            .await
            .unwrap();
        join_org_race_safe(&db, "ident-1", "b-id", Role::Member, true)
            .await
            .unwrap();
        remove_member(&db, "a-id", "ident-1", &[]).await.unwrap();
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        assert!(!in_default(&db, "ident-1").await);
    }

    #[tokio::test]
    async fn remove_member_everywhere_leaves_no_default_row() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", "acme-id", Role::Member)
            .await
            .unwrap();
        let team = crate::orgs::teams::create_team(&db, "acme-id", "Platform", None)
            .await
            .unwrap();
        crate::orgs::teams::add_member(&db, "acme-id", &team.id, "ident-1")
            .await
            .unwrap();
        remove_member_everywhere(&db, "ident-1").await.unwrap();
        assert!(!in_default(&db, "ident-1").await);
        assert_eq!(crate::orgs::org_role(&db, "ident-1", "acme-id").await, None);
        assert!(
            crate::orgs::teams::teams_for_identity_any_org(&db, "ident-1")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn floor_add_and_join_never_leave_both_rows() {
        // SQLite serializes writers, so a genuine interleave can't occur; assert
        // both sequential orderings converge to "tenant only, no Default".
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        // Order 1: floor-add then join.
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        join_org_race_safe(&db, "ident-1", "acme-id", Role::Member, true)
            .await
            .unwrap();
        assert!(!in_default(&db, "ident-1").await);

        // Order 2: join then floor-add (floor sees a non-default org, no-ops).
        join_org_race_safe(&db, "ident-2", "acme-id", Role::Member, true)
            .await
            .unwrap();
        add_default_floor_member_txn(&db, "ident-2").await.unwrap();
        assert!(!in_default(&db, "ident-2").await);
    }

    #[tokio::test]
    async fn finalize_invite_txn_drops_default_for_non_allowlisted() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Member)
            .await
            .unwrap();
        insert_invite(&db, "tok", "acme-id", "u@acme.com", Role::Member, None, 7)
            .await
            .unwrap();
        let stored = invite_token_hash("tok");
        let outcome = finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Member, true)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InviteFinalizeOutcome::Accepted(MembershipChange::Added)
        );
        assert!(!in_default(&db, "ident-1").await);
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", "acme-id").await,
            Some(Role::Member)
        );
    }

    #[tokio::test]
    async fn finalize_invite_txn_keeps_default_for_allowlisted() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "ident-1", DEFAULT_ORG_ID, Role::Owner)
            .await
            .unwrap();
        insert_invite(
            &db,
            "tok",
            "acme-id",
            "boss@acme.com",
            Role::Member,
            None,
            7,
        )
        .await
        .unwrap();
        let stored = invite_token_hash("tok");
        finalize_invite_txn(&db, &stored, "acme-id", "ident-1", Role::Member, false)
            .await
            .unwrap();
        assert_eq!(
            crate::orgs::org_role(&db, "ident-1", DEFAULT_ORG_ID).await,
            Some(Role::Owner)
        );
    }

    #[tokio::test]
    async fn invites_by_email_match_lowercased_and_delete_only_those() {
        let db = test_pool().await;
        create_org(&db, "org-i", "org-i", "Org I", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "inviter", "org-i", Role::Owner)
            .await
            .unwrap();
        insert_invite(
            &db,
            "t1",
            "org-i",
            "Alice@Example.com",
            Role::Member,
            None,
            7,
        )
        .await
        .unwrap();
        insert_invite(
            &db,
            "t2",
            "org-i",
            "alice@example.com",
            Role::Owner,
            Some("inviter"),
            7,
        )
        .await
        .unwrap();
        insert_invite(&db, "t3", "org-i", "bob@example.com", Role::Member, None, 7)
            .await
            .unwrap();

        let emails = vec!["ALICE@example.com".to_string()];
        let found = invites_for_emails(&db, &emails).await.unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|i| i.org_id == "org-i"));
        assert!(
            found
                .iter()
                .any(|i| i.invited_by.as_deref() == Some("inviter"))
        );
        assert!(invites_for_emails(&db, &[]).await.unwrap().is_empty());

        assert_eq!(delete_invites_for_emails(&db, &emails).await.unwrap(), 2);
        assert!(invites_for_emails(&db, &emails).await.unwrap().is_empty());
        assert_eq!(list_org_invites(&db, "org-i").await.unwrap().len(), 1);
        assert_eq!(delete_invites_for_emails(&db, &emails).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn delete_invite_removes_by_raw_token() {
        let db = test_pool().await;
        create_org(&db, "org-d", "orgd", "D", None).await.unwrap();
        for t in ["raw-1", "raw-2"] {
            insert_invite(&db, t, "org-d", "u@d.test", Role::Member, None, 7)
                .await
                .unwrap();
        }
        delete_invite(&db, &invite_token_hash("raw-1"))
            .await
            .unwrap();
        assert!(fetch_invite(&db, "raw-1").await.unwrap().is_some());
        delete_invite(&db, "raw-1").await.unwrap();
        assert!(fetch_invite(&db, "raw-1").await.unwrap().is_none());
        assert!(fetch_invite(&db, "raw-2").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn revoke_invite_is_scoped_to_the_org() {
        let db = test_pool().await;
        create_org(&db, "org-a", "orga", "A", None).await.unwrap();
        create_org(&db, "org-b", "orgb", "B", None).await.unwrap();
        insert_invite(&db, "raw-a", "org-a", "u@a.test", Role::Owner, None, 7)
            .await
            .unwrap();
        let hash = invite_token_hash("raw-a");

        assert!(!revoke_invite(&db, "org-b", &hash).await.unwrap());
        assert!(!revoke_invite(&db, "org-a", "raw-a").await.unwrap());
        assert!(fetch_invite(&db, "raw-a").await.unwrap().is_some());

        assert!(revoke_invite(&db, "org-a", &hash).await.unwrap());
        assert!(fetch_invite(&db, "raw-a").await.unwrap().is_none());
        assert!(!revoke_invite(&db, "org-a", &hash).await.unwrap());
    }

    async fn acme_with(db: &DbPool, members: &[(&str, Role)]) {
        create_org(db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        for (ident, role) in members {
            add_member_race_safe(db, ident, "acme-id", *role)
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn the_last_owner_can_be_neither_demoted_nor_removed() {
        let db = test_pool().await;
        acme_with(&db, &[("a", Role::Owner), ("m", Role::Member)]).await;
        let role = async |who: &str, to: Role| update_role(&db, "acme-id", who, to).await.unwrap();
        let remove = async |who: &str| remove_member(&db, "acme-id", who, &[]).await.unwrap();

        assert_eq!(role("a", Role::Member).await, MemberWrite::LastOwner);
        assert_eq!(remove("a").await, MemberWrite::LastOwner);
        assert_eq!(role("a", Role::Owner).await, MemberWrite::Done);
        assert_eq!(
            crate::orgs::org_role(&db, "a", "acme-id").await,
            Some(Role::Owner)
        );

        assert_eq!(role("m", Role::Owner).await, MemberWrite::Done);
        assert_eq!(role("a", Role::Member).await, MemberWrite::Done);
        assert_eq!(remove("a").await, MemberWrite::Done);
        assert_eq!(remove("m").await, MemberWrite::LastOwner);
    }

    #[tokio::test]
    async fn a_membership_write_names_what_is_missing() {
        let db = test_pool().await;
        acme_with(&db, &[("a", Role::Owner)]).await;
        for (org, who, want) in [
            ("acme-id", "stranger", MemberWrite::NotMember),
            ("gone", "a", MemberWrite::OrgGone),
        ] {
            assert_eq!(update_role(&db, org, who, Role::Owner).await.unwrap(), want);
            assert_eq!(remove_member(&db, org, who, &[]).await.unwrap(), want);
        }
    }

    async fn pending(db: &DbPool, org: &str) -> Vec<String> {
        let mut emails: Vec<String> = list_org_invites(db, org)
            .await
            .unwrap()
            .into_iter()
            .map(|i| i.email)
            .collect();
        emails.sort();
        emails
    }

    #[tokio::test]
    async fn invites_go_with_the_role_that_sent_them() {
        let db = test_pool().await;
        acme_with(&db, &[("a", Role::Owner), ("b", Role::Owner)]).await;
        create_org(&db, "other-id", "other", "Other", None)
            .await
            .unwrap();
        add_member_race_safe(&db, "a", "other-id", Role::Owner)
            .await
            .unwrap();
        for (org, email, role, by) in [
            ("acme-id", "a-member", Role::Member, "a"),
            ("acme-id", "a-owner", Role::Owner, "a"),
            ("acme-id", "a-used", Role::Owner, "a"),
            ("acme-id", "b-owner", Role::Owner, "b"),
            ("other-id", "a-other", Role::Owner, "a"),
        ] {
            assert!(
                insert_invite(&db, email, org, email, role, Some(by), 7)
                    .await
                    .unwrap()
            );
        }
        let used = invite_token_hash("a-used");
        finalize_invite_txn(&db, &used, "acme-id", "c", Role::Owner, true)
            .await
            .unwrap();

        update_role(&db, "acme-id", "a", Role::Owner).await.unwrap();
        assert_eq!(
            pending(&db, "acme-id").await,
            ["a-member", "a-owner", "b-owner"]
        );
        update_role(&db, "acme-id", "a", Role::Member)
            .await
            .unwrap();
        assert_eq!(pending(&db, "acme-id").await, ["a-member", "b-owner"]);
        remove_member(&db, "acme-id", "a", &[]).await.unwrap();
        assert_eq!(pending(&db, "acme-id").await, ["b-owner"]);
        assert_eq!(pending(&db, "other-id").await, ["a-other"]);
        assert!(fetch_invite(&db, "a-used").await.unwrap().is_some());
    }

    async fn live(db: &DbPool, tokens: &[String]) -> Vec<bool> {
        let mut out = Vec::new();
        for token in tokens {
            let invite = fetch_invite(db, token).await.unwrap();
            out.push(invite.is_some_and(|i| !i.is_accepted()));
        }
        out
    }

    async fn stale_invites_die(db: DbPool) {
        let id = uuid::Uuid::new_v4();
        let [org, other_org, ident] = ["org", "other", "ident"].map(|n| format!("{n}-{id}"));
        for o in [&org, &other_org] {
            create_org(&db, o, o, "Acme", None).await.unwrap();
        }
        let tokens = ["old", "mid", "new", "bob", "elsewhere"].map(|n| format!("{n}-{id}"));
        let [old, mid, new, bob, elsewhere] = &tokens;
        let send = async |token: &str, org: &str, email: &str| {
            assert!(
                insert_invite(&db, token, org, email, Role::Member, None, 7)
                    .await
                    .unwrap()
            );
        };
        send(bob, &org, "bob@acme.test").await;
        send(elsewhere, &other_org, "u@acme.test").await;
        send(old, &org, "U@Acme.test").await;
        send(mid, &org, "u@acme.test").await;
        send(new, &org, "u@acme.test").await;

        assert_eq!(delete_older_invites(&db, "unknown").await.unwrap(), 0);
        assert_eq!(delete_older_invites(&db, mid).await.unwrap(), 1);
        assert_eq!(live(&db, &tokens).await, [false, true, true, true, true]);

        let accept = async |token: &str, role: Role| {
            finalize_invite_txn(&db, &invite_token_hash(token), &org, &ident, role, true)
                .await
                .unwrap()
        };
        assert_eq!(
            accept(mid, Role::Member).await,
            InviteFinalizeOutcome::Accepted(MembershipChange::Added)
        );
        assert_eq!(live(&db, &tokens).await, [false, false, false, true, true]);
        assert_eq!(
            accept(new, Role::Owner).await,
            InviteFinalizeOutcome::AlreadyAccepted
        );

        send(old, &org, "u@acme.test").await;
        send(new, &org, "second@acme.test").await;
        let emails = ["U@acme.test", "second@acme.test"].map(str::to_string);
        assert_eq!(
            remove_member(&db, &org, &ident, &emails).await.unwrap(),
            MemberWrite::Done
        );
        assert_eq!(live(&db, &tokens).await, [false, false, false, true, true]);
        assert!(fetch_invite(&db, mid).await.unwrap().is_some());

        for o in [&org, &other_org] {
            delete_org(&db, o).await.unwrap();
        }
    }

    #[tokio::test]
    async fn stale_invites_die_on_sqlite() {
        stale_invites_die(test_pool().await).await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn stale_invites_die_on_postgres() {
        stale_invites_die(crate::db::test_postgres_pool().await).await;
    }

    #[tokio::test]
    async fn an_invite_needs_its_org_and_a_sender_who_is_an_owner() {
        let db = test_pool().await;
        acme_with(&db, &[("a", Role::Owner), ("b", Role::Owner)]).await;
        let send = async |org: &str, by: Option<&str>| {
            let token = uuid::Uuid::new_v4().to_string();
            insert_invite(&db, &token, org, "u@x.test", Role::Owner, by, 7)
                .await
                .unwrap()
        };
        assert!(send("acme-id", Some("a")).await);
        update_role(&db, "acme-id", "a", Role::Member)
            .await
            .unwrap();
        for (org, by) in [
            ("acme-id", Some("a")),
            ("acme-id", Some("stranger")),
            ("gone", Some("b")),
            ("gone", None),
        ] {
            assert!(!send(org, by).await, "{org} {by:?}");
            assert!(pending(&db, org).await.is_empty(), "{org} {by:?}");
        }
        assert!(send("acme-id", None).await);
    }

    #[tokio::test]
    async fn removing_a_member_drops_their_teams_in_that_org_only() {
        use crate::orgs::teams;
        let db = test_pool().await;
        for org in ["oa", "ob"] {
            create_org(&db, org, org, org, None).await.unwrap();
            add_member_race_safe(&db, "m", org, Role::Member)
                .await
                .unwrap();
            let team = teams::create_team(&db, org, "Ops", None).await.unwrap();
            for who in ["m", "n"] {
                teams::add_member(&db, org, &team.id, who).await.unwrap();
            }
        }
        remove_member(&db, "oa", "m", &[]).await.unwrap();
        let orgs_of = async |who: &str| -> Vec<String> {
            let teams = teams::teams_for_identity_any_org(&db, who).await.unwrap();
            teams.into_iter().map(|t| t.org_id).collect()
        };
        assert_eq!(orgs_of("m").await, ["ob"]);
        assert_eq!(orgs_of("n").await.len(), 2);
    }

    #[tokio::test]
    async fn joining_a_deleted_org_writes_nothing() {
        let db = test_pool().await;
        add_default_floor_member_txn(&db, "ident-1").await.unwrap();
        create_org(&db, "gone", "gone", "Gone", None).await.unwrap();
        insert_invite(&db, "tok", "gone", "u@acme.com", Role::Owner, None, 7)
            .await
            .unwrap();
        // `delete_org` would take the invite along.
        let dropped: anyhow::Result<usize> = async {
            Ok(db_interact!(db, |conn| {
                diesel::delete(organizations::table.filter(organizations::id.eq("gone")))
                    .execute(conn)
            })?)
        }
        .await;
        assert_eq!(dropped.unwrap(), 1);

        assert!(
            !join_org_race_safe(&db, "ident-1", "gone", Role::Member, true)
                .await
                .unwrap()
        );
        let stored = invite_token_hash("tok");
        assert_eq!(
            finalize_invite_txn(&db, &stored, "gone", "ident-1", Role::Owner, true)
                .await
                .unwrap(),
            InviteFinalizeOutcome::OrgGone
        );

        assert_eq!(crate::orgs::org_role(&db, "ident-1", "gone").await, None);
        assert!(in_default(&db, "ident-1").await);
        let invite = fetch_invite(&db, "tok").await.unwrap().unwrap();
        assert!(!invite.is_accepted());
    }

    #[tokio::test]
    async fn a_saml_join_stores_link_and_membership_together_or_neither() {
        let db = test_pool().await;
        create_org(&db, "acme-id", "acme", "Acme", None)
            .await
            .unwrap();
        for (org, joins) in [("gone", false), ("acme-id", true)] {
            let ident = "ident-1";
            add_default_floor_member_txn(&db, ident).await.unwrap();
            let joined = join_org_with_saml_link(&db, ident, org, true, "U@x.test", Some("s1"))
                .await
                .unwrap();
            assert_eq!(joined, joins);
            let role = crate::orgs::org_role(&db, ident, org).await;
            assert_eq!(role, joins.then_some(Role::Member));
            assert_eq!(in_default(&db, ident).await, !joins);
            let link = crate::saml::db::link_for(&db, org, "u@x.test").await;
            let stored = joins.then(|| (ident.to_string(), Some("s1".to_string())));
            assert_eq!(link.unwrap(), stored);
        }
    }

    #[tokio::test]
    async fn delete_org_takes_its_registry_resources() {
        use crate::resource_registry::{NewResource, insert, list_all};
        let db = test_pool().await;
        create_org(&db, "o1", "acme", "Acme", None).await.unwrap();
        for org in ["o1", DEFAULT_ORG_ID] {
            insert(
                &db,
                NewResource {
                    resource: format!("https://{org}.example/mcp"),
                    display_name: org.to_string(),
                    org_id: org.to_string(),
                    created_by: "op".to_string(),
                },
            )
            .await
            .unwrap();
        }
        assert!(delete_org(&db, "o1").await.unwrap());
        let left: Vec<String> = list_all(&db)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.org_id)
            .collect();
        assert_eq!(left, [DEFAULT_ORG_ID]);
        assert!(!delete_org(&db, "o1").await.unwrap());
    }

    mod postgres_races {
        use super::*;
        use crate::db::PostgresGate as Gate;

        async fn two_pools_and_an_org() -> (DbPool, DbPool, String, String) {
            let (one, two) = (
                crate::db::test_postgres_pool().await,
                crate::db::test_postgres_pool().await,
            );
            let id = uuid::Uuid::new_v4();
            let (org, ident) = (format!("org-{id}"), format!("ident-{id}"));
            create_org(&one, &org, &org, "Acme", None).await.unwrap();
            (one, two, org, ident)
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn two_owners_demoting_each_other_leave_one() {
            let (one, two, org, ident) = two_pools_and_an_org().await;
            let (a, b) = (format!("{ident}-a"), format!("{ident}-b"));
            for who in [&a, &b] {
                add_member_race_safe(&one, who, &org, Role::Owner)
                    .await
                    .unwrap();
            }
            let mut gate = Gate::hold(&format!(
                "SELECT 1 FROM organization_members WHERE org_id = '{org}' FOR UPDATE"
            ));
            let demote = |db: &DbPool, who: &str| {
                let (db, org, who) = (db.clone(), org.clone(), who.to_string());
                tokio::spawn(async move { update_role(&db, &org, &who, Role::Member).await })
            };
            let first = demote(&one, &a);
            let second = demote(&two, &b);
            gate.until_blocked(2, || false).await;
            gate.release();
            let outcomes = [
                first.await.unwrap().unwrap(),
                second.await.unwrap().unwrap(),
            ];
            let owners = list_owners(&one, &org).await.unwrap().len();
            delete_org(&one, &org).await.unwrap();

            assert_eq!(owners, 1);
            assert!(outcomes.contains(&MemberWrite::Done), "{outcomes:?}");
            assert!(outcomes.contains(&MemberWrite::LastOwner), "{outcomes:?}");
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn an_invite_sent_during_the_senders_demotion_is_refused() {
            let (one, two, org, ident) = two_pools_and_an_org().await;
            for who in [ident.as_str(), "other-owner"] {
                add_member_race_safe(&one, who, &org, Role::Owner)
                    .await
                    .unwrap();
            }
            // The locked member row stops the demotion after it took the org row.
            let mut gate = Gate::hold(&format!(
                "SELECT 1 FROM organization_members WHERE org_id = '{org}' FOR UPDATE"
            ));
            let demote = {
                let (db, org, ident) = (one.clone(), org.clone(), ident.clone());
                tokio::spawn(async move { update_role(&db, &org, &ident, Role::Member).await })
            };
            gate.until_blocked(1, || false).await;
            let invite = {
                let (db, org, ident) = (two.clone(), org.clone(), ident.clone());
                tokio::spawn(async move {
                    let role = Role::Owner;
                    insert_invite(&db, &org, &org, "u@acme.test", role, Some(&ident), 7).await
                })
            };
            gate.until_blocked(2, || invite.is_finished()).await;
            gate.release();
            let demoted = demote.await.unwrap().unwrap();
            let sent = invite.await.unwrap().unwrap();
            let left = pending(&one, &org).await;
            delete_org(&one, &org).await.unwrap();

            assert_eq!(demoted, MemberWrite::Done);
            assert!(!sent);
            assert!(left.is_empty(), "{left:?}");
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn a_floor_insert_during_a_join_leaves_one_membership() {
            let (one, two, org, ident) = two_pools_and_an_org().await;
            // The uncommitted row stops the floor between its count and its insert.
            let mut gate = Gate::hold(&format!(
                "INSERT INTO organization_members (org_id, identity_id, role, added_at) \
                 VALUES ('{DEFAULT_ORG_ID}', '{ident}', 'member', '')"
            ));
            let floor = {
                let (db, ident) = (one.clone(), ident.clone());
                tokio::spawn(async move { add_default_floor_member_txn(&db, &ident).await })
            };
            gate.until_blocked(1, || false).await;
            let join = {
                let (db, org, ident) = (two.clone(), org.clone(), ident.clone());
                tokio::spawn(async move {
                    join_org_race_safe(&db, &ident, &org, Role::Member, true).await
                })
            };
            gate.until_blocked(2, || join.is_finished()).await;
            gate.release();
            floor.await.unwrap().unwrap();
            let joined = join.await.unwrap().unwrap();
            let rows: Vec<String> = list_memberships(&one, &ident)
                .await
                .unwrap()
                .into_iter()
                .map(|m| m.org_id)
                .collect();
            remove_member_everywhere(&one, &ident).await.unwrap();
            delete_org(&one, &org).await.unwrap();

            assert!(joined);
            assert_eq!(rows, [org]);
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn deleting_an_org_during_a_join_leaves_no_member() {
            let (one, two, org, ident) = two_pools_and_an_org().await;
            add_default_floor_member_txn(&one, &ident).await.unwrap();
            // The locked Default row stops the join after its insert.
            let mut gate = Gate::hold(&format!(
                "SELECT 1 FROM organization_members WHERE identity_id = '{ident}' FOR UPDATE"
            ));
            let join = {
                let (db, org, ident) = (one.clone(), org.clone(), ident.clone());
                tokio::spawn(async move {
                    join_org_race_safe(&db, &ident, &org, Role::Member, true).await
                })
            };
            gate.until_blocked(1, || false).await;
            let delete = {
                let (db, org) = (two.clone(), org.clone());
                tokio::spawn(async move { delete_org(&db, &org).await })
            };
            gate.until_blocked(2, || delete.is_finished()).await;
            gate.release();
            join.await.unwrap().unwrap();
            let deleted = delete.await.unwrap().unwrap();
            let members = count_members(&one, &org).await.unwrap();
            remove_member_everywhere(&one, &ident).await.unwrap();

            assert!(deleted);
            assert_eq!(members, 0);
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn joining_an_org_during_its_deletion_is_refused() {
            let (one, two, org, ident) = two_pools_and_an_org().await;
            insert_invite(&one, &org, &org, "u@acme.test", Role::Member, None, 7)
                .await
                .unwrap();
            // The locked invite stops the delete after it took the org row.
            let mut gate = Gate::hold(&format!(
                "SELECT 1 FROM organization_invites WHERE org_id = '{org}' FOR UPDATE"
            ));
            let delete = {
                let (db, org) = (one.clone(), org.clone());
                tokio::spawn(async move { delete_org(&db, &org).await })
            };
            gate.until_blocked(1, || false).await;
            let join = {
                let (db, org, ident) = (two.clone(), org.clone(), ident.clone());
                tokio::spawn(async move {
                    join_org_race_safe(&db, &ident, &org, Role::Member, true).await
                })
            };
            gate.until_blocked(2, || join.is_finished()).await;
            gate.release();
            delete.await.unwrap().unwrap();
            let joined = join.await.unwrap().unwrap();
            let members = count_members(&one, &org).await.unwrap();
            remove_member_everywhere(&one, &ident).await.unwrap();

            assert!(!joined);
            assert_eq!(members, 0);
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn a_slug_taken_during_its_release_is_refused() {
            for (deletes, creates) in [(false, false), (false, true), (true, false), (true, true)] {
                let (one, two, org, _) = two_pools_and_an_org().await;
                let other = format!("{org}-b");
                if !creates {
                    create_org(&one, &other, &other, "B", None).await.unwrap();
                }
                // The uncommitted tombstone stops the release after it gave up the slug.
                let mut gate = Gate::hold(&format!(
                    "INSERT INTO org_slug_tombstones (slug, org_id, released_at) \
                     VALUES ('{org}', '', '')"
                ));
                let release = {
                    let (db, org) = (one.clone(), org.clone());
                    tokio::spawn(async move {
                        if deletes {
                            delete_org(&db, &org).await
                        } else {
                            rename_org(&db, &org, "A", &format!("{org}-new")).await
                        }
                    })
                };
                gate.until_blocked(1, || false).await;
                let take = {
                    let (db, slug, other) = (two.clone(), org.clone(), other.clone());
                    tokio::spawn(async move {
                        if creates {
                            create_org_with_owner(&db, &other, &slug, "B", "ident-b", false).await
                        } else {
                            rename_org(&db, &other, "B", &slug).await.map(|_| ())
                        }
                    })
                };
                gate.until_blocked(2, || take.is_finished()).await;
                gate.release();
                let released = release.await.unwrap().unwrap();
                let taken = take.await.unwrap();
                let holder = org_by_slug(&one, &org).await.unwrap();
                for id in [&org, &other] {
                    delete_org(&one, id).await.unwrap();
                }

                let case = format!("deletes: {deletes}, creates: {creates}");
                assert!(released, "{case}");
                let err = taken.expect_err(&case);
                assert!(err.downcast_ref::<SlugTaken>().is_some(), "{case}: {err}");
                assert!(holder.is_none(), "{case}");
            }
        }

        #[tokio::test]
        #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
        async fn a_logo_change_during_a_deletion_does_not_deadlock() {
            use crate::orgs::logo;
            let (one, two, org, ident) = two_pools_and_an_org().await;
            add_member_race_safe(&one, &ident, &org, Role::Owner)
                .await
                .unwrap();
            logo::upsert(&one, &org, vec![1], "image/png", "a")
                .await
                .unwrap();
            // The locked member row stops the delete between the org row and the logo.
            let mut gate = Gate::hold(&format!(
                "SELECT 1 FROM organization_members WHERE org_id = '{org}' FOR UPDATE"
            ));
            let delete = {
                let (db, org) = (one.clone(), org.clone());
                tokio::spawn(async move { delete_org(&db, &org).await })
            };
            gate.until_blocked(1, || false).await;
            let upload = {
                let (db, org) = (two.clone(), org.clone());
                tokio::spawn(
                    async move { logo::upsert(&db, &org, vec![2], "image/png", "b").await },
                )
            };
            gate.until_blocked(2, || false).await;
            gate.release();
            let (deleted, uploaded) = (delete.await.unwrap(), upload.await.unwrap());
            logo::delete(&one, &org).await.unwrap();
            delete_org(&one, &org).await.unwrap();

            assert!(deleted.unwrap());
            uploaded.unwrap();
        }
    }
}
