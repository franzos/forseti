//! Org-domain teams: the canonical, single-copy team model. The POSIX resolver
//! reads `org_team_members` at request time; nothing is mirrored or synced.
//!
//! Every mutation takes the `org_id` the caller resolved and scopes itself to
//! it. `team_id` arrives from a URL path, so without that a caller could name
//! any tenant's team. `Ok(false)` means the team isn't in that org; callers
//! turn it into a 404.

use chrono::Utc;
use diesel::prelude::*;
use serde::Serialize;
use uuid::Uuid;

use crate::db::DbPool;
use crate::db_interact;
use crate::schema::{org_team_members, org_teams, organization_members, organizations};

pub const MAX_ROWS_PER_LIST: i64 = 500;

/// Inside an open transaction (`$c`): does `$team` belong to `$org`?
///
/// A macro, not a function: `db_interact!` monomorphizes the body for both
/// connection types, and a shared helper would need full dual-backend bounds.
macro_rules! team_in_org {
    ($c:expr, $team:expr, $org:expr) => {{
        let owner: Option<String> = org_teams::table
            .filter(org_teams::id.eq($team))
            .select(org_teams::org_id)
            .first($c)
            .optional()?;
        owner.as_deref() == Some($org)
    }};
}

/// Max team slugs emitted in the OIDC `groups` claim. A token-size safety
/// bound; real orgs stay well under it. Exceeding it sets `groups_truncated`.
pub const GROUPS_CLAIM_CAP: usize = 200;

#[derive(Queryable, Selectable, Debug, Clone, Serialize)]
#[diesel(table_name = org_teams)]
pub struct Team {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub slug: String,
    pub gid: Option<i32>,
    pub parent_id: Option<String>,
    pub created_at: String,
    pub created_by: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = org_teams)]
struct NewTeam<'a> {
    id: &'a str,
    org_id: &'a str,
    name: &'a str,
    slug: &'a str,
    gid: Option<i32>,
    parent_id: Option<&'a str>,
    created_at: String,
    created_by: Option<&'a str>,
}

/// url/identifier-safe slug: lowercase, `[a-z0-9-]`, runs of other chars collapse to '-'.
fn slugify(s: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in s.trim().to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_string()
}

pub async fn create_team(
    db: &DbPool,
    org_id: &str,
    name: &str,
    created_by: Option<&str>,
) -> anyhow::Result<Team> {
    let name = super::validate_org_name(name).map_err(anyhow::Error::msg)?;
    let id = Uuid::new_v4().to_string();
    let slug = slugify(name);
    anyhow::ensure!(
        !slug.is_empty(),
        "team name must contain at least one alphanumeric"
    );
    let (org, nm, sl, cb, now) = (
        org_id.to_string(),
        name.to_string(),
        slug,
        created_by.map(str::to_string),
        crate::db::rfc3339(Utc::now()),
    );
    let team: Team = db_interact!(db, |conn| {
        diesel::insert_into(org_teams::table)
            .values(NewTeam {
                id: &id,
                org_id: &org,
                name: &nm,
                slug: &sl,
                gid: None,
                parent_id: None,
                created_at: now,
                created_by: cb.as_deref(),
            })
            .execute(conn)?;
        org_teams::table
            .filter(org_teams::id.eq(&id))
            .select(Team::as_select())
            .first(conn)
    })?;
    Ok(team)
}

pub async fn rename_team(
    db: &DbPool,
    org_id: &str,
    team_id: &str,
    name: &str,
) -> anyhow::Result<bool> {
    let name = super::validate_org_name(name).map_err(anyhow::Error::msg)?;
    let (org, id, nm, sl) = (
        org_id.to_string(),
        team_id.to_string(),
        name.to_string(),
        slugify(name),
    );
    anyhow::ensure!(
        !sl.is_empty(),
        "team name must contain at least one alphanumeric"
    );
    // slug is immutable; DB UNIQUE no longer fires on rename, so guard the
    // collision here. The guard reads before it writes, so the write lock has
    // to be claimed up front or a concurrent write fails the whole rename.
    let renamed = crate::serialized_txn!(db, bool, anyhow::Error, |c| {
        if !team_in_org!(c, &id, org.as_str()) {
            return Ok(false);
        }
        let clash: i64 = org_teams::table
            .filter(org_teams::org_id.eq(&org))
            .filter(org_teams::slug.eq(&sl))
            .filter(org_teams::id.ne(&id))
            .count()
            .get_result(c)?;
        anyhow::ensure!(
            clash == 0,
            "another team in this org already uses slug `{sl}`"
        );
        diesel::update(org_teams::table.filter(org_teams::id.eq(&id)))
            .set(org_teams::name.eq(&nm))
            .execute(c)?;
        Ok(true)
    })?;
    Ok(renamed)
}

#[derive(Debug, PartialEq, Eq)]
pub enum DeleteTeam {
    NotFound,
    Deleted,
    /// Hostnames of the hosts scoped to the team, sorted.
    InUse(Vec<String>),
}

/// Delete a team and its members in one transaction. Refuses with `InUse`
/// while any host scope references the team, since dropping a host's last
/// scoped team would widen it to the whole org.
pub async fn delete_team(db: &DbPool, org_id: &str, team_id: &str) -> anyhow::Result<DeleteTeam> {
    use crate::schema::{host_allowed_groups, host_enrollments};
    let (org, id) = (org_id.to_string(), team_id.to_string());
    let outcome = crate::serialized_txn!(db, DeleteTeam, diesel::result::Error, |c| {
        if !team_in_org!(c, &id, org.as_str()) {
            return Ok(DeleteTeam::NotFound);
        }
        let host_ids: Vec<String> = host_allowed_groups::table
            .filter(host_allowed_groups::team_id.eq(&id))
            .select(host_allowed_groups::host_id)
            .load(c)?;
        let hosts: Vec<String> = host_enrollments::table
            .filter(host_enrollments::id.eq_any(&host_ids))
            .order(host_enrollments::hostname.asc())
            .select(host_enrollments::hostname)
            .load(c)?;
        if !hosts.is_empty() {
            return Ok(DeleteTeam::InUse(hosts));
        }
        diesel::delete(org_team_members::table.filter(org_team_members::team_id.eq(&id)))
            .execute(c)?;
        diesel::delete(org_teams::table.filter(org_teams::id.eq(&id))).execute(c)?;
        Ok(DeleteTeam::Deleted)
    })?;
    Ok(outcome)
}

pub async fn list_teams(db: &DbPool, org_id: &str) -> anyhow::Result<Vec<Team>> {
    let org = org_id.to_string();
    let rows = db_interact!(db, |conn| {
        org_teams::table
            .filter(org_teams::org_id.eq(&org))
            .order(org_teams::name.asc())
            .limit(MAX_ROWS_PER_LIST)
            .select(Team::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// (team, member_count) for an org, ordered by name.
pub async fn list_teams_with_counts(db: &DbPool, org_id: &str) -> anyhow::Result<Vec<(Team, i64)>> {
    let teams = list_teams(db, org_id).await?;
    let mut out = Vec::with_capacity(teams.len());
    for t in teams {
        let tid = t.id.clone();
        let n: i64 = db_interact!(db, |conn| {
            org_team_members::table
                .filter(org_team_members::team_id.eq(&tid))
                .count()
                .get_result(conn)
        })?;
        out.push((t, n));
    }
    Ok(out)
}

/// identity_ids that are members of `team_id`.
pub async fn team_member_ids(db: &DbPool, team_id: &str) -> anyhow::Result<Vec<String>> {
    let tid = team_id.to_string();
    Ok(db_interact!(db, |conn| {
        org_team_members::table
            .filter(org_team_members::team_id.eq(&tid))
            .select(org_team_members::identity_id)
            .load(conn)
    })?)
}

/// The identity's teams across all their orgs, ordered by name. Each `Team`
/// carries its `org_id` so the profile view can group without a second lookup.
pub async fn teams_for_identity_any_org(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<Vec<Team>> {
    let id = identity_id.to_string();
    let rows = db_interact!(db, |conn| {
        org_teams::table
            .inner_join(org_team_members::table.on(org_team_members::team_id.eq(org_teams::id)))
            .filter(org_team_members::identity_id.eq(&id))
            .order(org_teams::name.asc())
            .limit(MAX_ROWS_PER_LIST)
            .select(Team::as_select())
            .load(conn)
    })?;
    Ok(rows)
}

/// Every team of the identity with its membership row's `source` and
/// `added_at`, ordered by name. Uncapped: the account export reads it.
pub async fn team_memberships_for_identity(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<Vec<(Team, String, String)>> {
    let id = identity_id.to_string();
    let rows = db_interact!(db, |conn| {
        org_teams::table
            .inner_join(org_team_members::table.on(org_team_members::team_id.eq(org_teams::id)))
            .filter(org_team_members::identity_id.eq(&id))
            .order(org_teams::name.asc())
            .select((
                Team::as_select(),
                org_team_members::source,
                org_team_members::added_at,
            ))
            .load(conn)
    })?;
    Ok(rows)
}

/// Slugs of the subject's teams in one org, slug-sorted, for the OIDC `groups`
/// claim. Fetches up to `GROUPS_CLAIM_CAP + 1` rows so the caller can detect
/// overflow past the cap.
pub async fn group_slugs_for_identity(
    db: &DbPool,
    org_id: &str,
    identity_id: &str,
) -> anyhow::Result<Vec<String>> {
    let (org, id) = (org_id.to_string(), identity_id.to_string());
    let limit = (GROUPS_CLAIM_CAP + 1) as i64;
    Ok(db_interact!(db, |conn| {
        org_teams::table
            .inner_join(org_team_members::table.on(org_team_members::team_id.eq(org_teams::id)))
            .filter(org_teams::org_id.eq(&org))
            .filter(org_team_members::identity_id.eq(&id))
            .order(org_teams::slug.asc())
            .limit(limit)
            .select(org_teams::slug)
            .load(conn)
    })?)
}

/// `org-slug/team-slug` of the subject's teams in every org they are a member of, up to
/// `GROUPS_CLAIM_CAP + 1` rows. Default's teams come first, so a cap never drops them for another
/// org's.
pub async fn qualified_group_slugs_for_identity(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<Vec<String>> {
    let id = identity_id.to_string();
    let limit = (GROUPS_CLAIM_CAP + 1) as i64;
    let rows: Vec<(String, String)> = db_interact!(db, |conn| {
        org_teams::table
            .inner_join(org_team_members::table.on(org_team_members::team_id.eq(org_teams::id)))
            .inner_join(organizations::table.on(organizations::id.eq(org_teams::org_id)))
            .inner_join(
                organization_members::table.on(organization_members::org_id
                    .eq(org_teams::org_id)
                    .and(organization_members::identity_id.eq(org_team_members::identity_id))),
            )
            .filter(org_team_members::identity_id.eq(&id))
            .order((
                org_teams::org_id.eq(super::DEFAULT_ORG_ID).desc(),
                organizations::slug.asc(),
                org_teams::slug.asc(),
            ))
            .limit(limit)
            .select((organizations::slug, org_teams::slug))
            .load(conn)
    })?;
    Ok(rows
        .into_iter()
        .map(|(org, team)| format!("{org}/{team}"))
        .collect())
}

pub async fn add_member(
    db: &DbPool,
    org_id: &str,
    team_id: &str,
    identity_id: &str,
) -> anyhow::Result<bool> {
    let (org, tid, id, now) = (
        org_id.to_string(),
        team_id.to_string(),
        identity_id.to_string(),
        crate::db::rfc3339(Utc::now()),
    );
    let added = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        if !team_in_org!(c, &tid, org.as_str()) {
            return Ok(false);
        }
        diesel::insert_into(org_team_members::table)
            .values((
                org_team_members::team_id.eq(&tid),
                org_team_members::identity_id.eq(&id),
                org_team_members::source.eq("manual"),
                org_team_members::added_at.eq(&now),
            ))
            .on_conflict((org_team_members::team_id, org_team_members::identity_id))
            .do_nothing()
            .execute(c)?;
        Ok(true)
    })?;
    Ok(added)
}

pub async fn remove_member(
    db: &DbPool,
    org_id: &str,
    team_id: &str,
    identity_id: &str,
) -> anyhow::Result<bool> {
    let (org, tid, id) = (
        org_id.to_string(),
        team_id.to_string(),
        identity_id.to_string(),
    );
    let removed = crate::serialized_txn!(db, bool, diesel::result::Error, |c| {
        if !team_in_org!(c, &tid, org.as_str()) {
            return Ok(false);
        }
        diesel::delete(
            org_team_members::table
                .filter(org_team_members::team_id.eq(&tid))
                .filter(org_team_members::identity_id.eq(&id)),
        )
        .execute(c)?;
        Ok(true)
    })?;
    Ok(removed)
}

/// True iff `a` and `b` share at least one team in `org_id`.
///
/// Load-then-`eq_any` over a subquery: `org_team_members` would otherwise
/// appear in both the join and the inner select, which the codebase avoids.
pub async fn shared_team(db: &DbPool, org_id: &str, a: &str, b: &str) -> anyhow::Result<bool> {
    let (org, a, b) = (org_id.to_string(), a.to_string(), b.to_string());
    let n: i64 = db_interact!(db, |conn| {
        let b_ids: Vec<String> = org_team_members::table
            .filter(org_team_members::identity_id.eq(&b))
            .select(org_team_members::team_id)
            .load(conn)?;
        if b_ids.is_empty() {
            return Ok(0i64);
        }
        org_team_members::table
            .inner_join(org_teams::table.on(org_teams::id.eq(org_team_members::team_id)))
            .filter(org_teams::org_id.eq(&org))
            .filter(org_team_members::identity_id.eq(&a))
            .filter(org_team_members::team_id.eq_any(&b_ids))
            .count()
            .get_result(conn)
    })?;
    Ok(n > 0)
}

/// identity_ids in `org_id` sharing >= 1 team with `viewer_id` (same_group
/// filtering without N+1), excluding the viewer.
pub async fn co_team_member_ids(
    db: &DbPool,
    org_id: &str,
    viewer_id: &str,
) -> anyhow::Result<Vec<String>> {
    let (org, vid) = (org_id.to_string(), viewer_id.to_string());
    let team_ids: Vec<String> = db_interact!(db, |conn| {
        org_teams::table
            .inner_join(org_team_members::table.on(org_team_members::team_id.eq(org_teams::id)))
            .filter(org_teams::org_id.eq(&org))
            .filter(org_team_members::identity_id.eq(&vid))
            .select(org_team_members::team_id)
            .load(conn)
    })?;
    if team_ids.is_empty() {
        return Ok(vec![]);
    }
    let vid = viewer_id.to_string();
    let others: Vec<String> = db_interact!(db, |conn| {
        org_team_members::table
            .filter(org_team_members::team_id.eq_any(&team_ids))
            .filter(org_team_members::identity_id.ne(&vid))
            .select(org_team_members::identity_id)
            .distinct()
            .load(conn)
    })?;
    Ok(others)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DatabaseConfig;
    use uuid::Uuid;

    async fn temp_pool() -> DbPool {
        let path = std::env::temp_dir().join(format!("forseti-teams-{}.db", Uuid::new_v4()));
        let db = DbPool::init(&DatabaseConfig {
            url: format!("sqlite://{}", path.display()),
            skip_migrations: true,
            ..DatabaseConfig::default()
        })
        .expect("pool");
        db.run_migrations().await.expect("migrate");
        db
    }

    #[tokio::test]
    async fn create_add_share_roundtrip() {
        let db = temp_pool().await;
        let t = create_team(&db, "org1", "Platform", None).await.unwrap();
        add_member(&db, "org1", &t.id, "alice").await.unwrap();
        add_member(&db, "org1", &t.id, "bob").await.unwrap();
        assert!(shared_team(&db, "org1", "alice", "bob").await.unwrap());
        remove_member(&db, "org1", &t.id, "bob").await.unwrap();
        assert!(!shared_team(&db, "org1", "alice", "bob").await.unwrap());
        let mine = teams_for_identity_any_org(&db, "alice").await.unwrap();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].name, "Platform");
    }

    #[tokio::test]
    async fn counts_and_member_ids() {
        let db = temp_pool().await;
        let alpha = create_team(&db, "org1", "Alpha", None).await.unwrap();
        let _beta = create_team(&db, "org1", "Beta", None).await.unwrap();
        add_member(&db, "org1", &alpha.id, "alice").await.unwrap();
        add_member(&db, "org1", &alpha.id, "bob").await.unwrap();

        let counts = list_teams_with_counts(&db, "org1").await.unwrap();
        assert_eq!(counts.len(), 2);
        assert_eq!(counts[0].0.name, "Alpha");
        assert_eq!(counts[0].1, 2);
        assert_eq!(counts[1].0.name, "Beta");
        assert_eq!(counts[1].1, 0);

        let mut ids = team_member_ids(&db, &alpha.id).await.unwrap();
        ids.sort();
        assert_eq!(ids, vec!["alice".to_string(), "bob".to_string()]);
    }

    #[tokio::test]
    async fn mutations_refuse_a_team_from_another_org() {
        let db = temp_pool().await;
        let theirs = create_team(&db, "org2", "Theirs", None).await.unwrap();
        add_member(&db, "org2", &theirs.id, "victim").await.unwrap();

        assert!(!rename_team(&db, "org1", &theirs.id, "Mine").await.unwrap());
        assert!(
            !add_member(&db, "org1", &theirs.id, "attacker")
                .await
                .unwrap()
        );
        assert!(
            !remove_member(&db, "org1", &theirs.id, "victim")
                .await
                .unwrap()
        );
        assert_eq!(
            delete_team(&db, "org1", &theirs.id).await.unwrap(),
            DeleteTeam::NotFound
        );

        let still = list_teams(&db, "org2").await.unwrap();
        assert_eq!(still.len(), 1);
        assert_eq!(still[0].name, "Theirs");
        let members = team_member_ids(&db, &theirs.id).await.unwrap();
        assert_eq!(members, vec!["victim".to_string()]);
    }

    #[tokio::test]
    async fn duplicate_name_in_org_rejected() {
        let db = temp_pool().await;
        create_team(&db, "org1", "Platform", None).await.unwrap();
        assert!(create_team(&db, "org1", "Platform", None).await.is_err());
        assert!(create_team(&db, "org2", "Platform", None).await.is_ok());
    }

    #[tokio::test]
    async fn rename_changes_name_keeps_slug() {
        let db = temp_pool().await;
        let t = create_team(&db, "org1", "Platform", None).await.unwrap();
        assert_eq!(t.slug, "platform");
        rename_team(&db, "org1", &t.id, "Platform Team")
            .await
            .unwrap();
        let teams = list_teams(&db, "org1").await.unwrap();
        let renamed = teams.iter().find(|x| x.id == t.id).unwrap();
        assert_eq!(renamed.name, "Platform Team");
        assert_eq!(renamed.slug, "platform"); // slug is immutable after creation
    }

    #[tokio::test]
    async fn rename_rejects_slug_collision() {
        let db = temp_pool().await;
        let _a = create_team(&db, "org1", "Platform", None).await.unwrap(); // slug "platform"
        let b = create_team(&db, "org1", "SRE", None).await.unwrap(); // slug "sre"
        // Renaming B to a name that slugifies to "platform" must be rejected.
        assert!(rename_team(&db, "org1", &b.id, "platform").await.is_err());
    }

    #[tokio::test]
    async fn team_names_follow_the_org_name_rule() {
        let db = temp_pool().await;
        let max = "a".repeat(crate::orgs::MAX_ORG_NAME_LEN);
        let over = format!("{max}a");
        let t = create_team(&db, "org1", " Platform ", None).await.unwrap();
        assert_eq!(t.name, "Platform");
        for bad in ["", "  ", over.as_str(), "Plat\nform"] {
            assert!(
                create_team(&db, "org1", bad, None).await.is_err(),
                "{bad:?}"
            );
            assert!(
                rename_team(&db, "org1", &t.id, bad).await.is_err(),
                "{bad:?}"
            );
        }
        assert!(rename_team(&db, "org1", &t.id, &max).await.unwrap());
        assert_eq!(list_teams(&db, "org1").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn rename_still_rejects_empty_slug_name() {
        let db = temp_pool().await;
        let t = create_team(&db, "org1", "Platform", None).await.unwrap();
        assert!(rename_team(&db, "org1", &t.id, "!!!").await.is_err());
    }

    #[tokio::test]
    async fn group_slugs_scoped_to_org_and_member() {
        let db = temp_pool().await;
        let plat = create_team(&db, "org1", "Platform", None).await.unwrap();
        let sre = create_team(&db, "org1", "SRE", None).await.unwrap();
        let other = create_team(&db, "org2", "Other", None).await.unwrap();
        add_member(&db, "org1", &plat.id, "alice").await.unwrap();
        add_member(&db, "org1", &sre.id, "alice").await.unwrap();
        add_member(&db, "org2", &other.id, "alice").await.unwrap();

        let slugs = group_slugs_for_identity(&db, "org1", "alice")
            .await
            .unwrap();
        assert_eq!(slugs, vec!["platform".to_string(), "sre".to_string()]); // org1 only, slug-sorted

        let none = group_slugs_for_identity(&db, "org1", "bob").await.unwrap();
        assert!(none.is_empty());
    }

    async fn qualified_slugs_put_default_first_and_need_a_membership(db: &DbPool) {
        use crate::orgs::{DEFAULT_ORG_ID, Role, db as orgs_db};
        let tag = Uuid::new_v4().simple().to_string();
        let who = format!("alice-{tag}");
        // Sorts before `default`.
        let (joined, left) = (format!("aaa-{tag}"), format!("bbb-{tag}"));
        for org in [&joined, &left] {
            orgs_db::create_org(db, org, org, org, None).await.unwrap();
        }
        let ops = format!("Ops {tag}");
        for org in [DEFAULT_ORG_ID, &joined, &left] {
            let team = create_team(db, org, &ops, None).await.unwrap();
            add_member(db, org, &team.id, &who).await.unwrap();
        }
        for org in [DEFAULT_ORG_ID, &joined] {
            orgs_db::add_member_race_safe(db, &who, org, Role::Member)
                .await
                .unwrap();
        }
        assert_eq!(
            qualified_group_slugs_for_identity(db, &who).await.unwrap(),
            [format!("default/ops-{tag}"), format!("{joined}/ops-{tag}")]
        );
    }

    #[tokio::test]
    async fn qualified_slugs_put_default_first_and_need_a_membership_on_sqlite() {
        qualified_slugs_put_default_first_and_need_a_membership(&temp_pool().await).await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn qualified_slugs_put_default_first_and_need_a_membership_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        qualified_slugs_put_default_first_and_need_a_membership(&db).await;
    }

    #[tokio::test]
    async fn a_refused_delete_leaves_the_host_scoped() {
        use crate::orgs::{Role, db::add_member_race_safe};
        use crate::posix::{db as posix_db, host_auth::RequirePosixHost, scope};

        let db = temp_pool().await;
        for ident in ["alice", "bob"] {
            posix_db::provision_account(&db, ident, ident, 10_000, 20_000, "/bin/bash", "/home")
                .await
                .unwrap();
            add_member_race_safe(&db, ident, "org1", Role::Member)
                .await
                .unwrap();
        }
        let t = create_team(&db, "org1", "Ops", None).await.unwrap();
        add_member(&db, "org1", &t.id, "alice").await.unwrap();
        posix_db::insert_host(&db, "h-1", "ops.example", "x", "org1", false, None)
            .await
            .unwrap();
        posix_db::set_host_allowed_team_ids(&db, "h-1", std::slice::from_ref(&t.id))
            .await
            .unwrap();
        let host = RequirePosixHost {
            host_id: "h-1".into(),
            org_id: "org1".into(),
            force_mfa: false,
        };
        let visible = async |ident: &str| {
            let account = posix_db::account_by_identity(&db, ident)
                .await
                .unwrap()
                .unwrap();
            scope::account_visible_on_host(&db, &host, &account)
                .await
                .unwrap()
        };

        assert_eq!(
            delete_team(&db, "org1", &t.id).await.unwrap(),
            DeleteTeam::InUse(vec!["ops.example".into()])
        );

        assert!(visible("alice").await);
        assert!(!visible("bob").await, "bob is not in the host's team");
    }
}
