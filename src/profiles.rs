//! Forseti-owned member profiles. Opt-in data keyed by Kratos identity_id,
//! surfaced three ways: edit at `/settings/profile`, view at
//! `/users/{identity_id}` (shared-org gated), and OIDC `profile` /
//! `extended_profile` claims (see `src/oauth/consent.rs`). The handle
//! (`preferred_username`) is always available; everything else is gated by
//! `[profiles].enabled`.

use std::collections::HashMap;

use anyhow::Result;
use chrono::Utc;
use diesel::prelude::*;
use serde::{Deserialize, Serialize};

use crate::db::DbPool;
use crate::db_interact;
use crate::schema::{member_profiles, member_username_history};

pub mod identicon;
pub(crate) mod onboarding;
pub mod username;
pub(crate) mod view;

use axum::Router;
use axum::routing::get;

pub(crate) fn router() -> Router<crate::state::AppState> {
    Router::new()
        .route("/users/{identity_id}", get(view::show_profile))
        .route(
            "/onboarding/username",
            get(onboarding::username_step_get).post(onboarding::username_step_post),
        )
}

/// One `member_profiles` row; `links` is stored as JSON, exposed as a `Vec`.
#[derive(Debug, Clone, Default)]
pub struct Profile {
    pub bio: Option<String>,
    pub location: Option<String>,
    pub pronouns: Option<String>,
    pub website: Option<String>,
    pub avatar_url: Option<String>,
    pub links: Vec<ProfileLink>,
    pub updated_at: String,
    /// Handle in the casing the user typed; emitted as `preferred_username`.
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileLink {
    pub label: String,
    pub url: String,
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = member_profiles)]
struct ProfileRow {
    bio: Option<String>,
    location: Option<String>,
    pronouns: Option<String>,
    website: Option<String>,
    avatar_url: Option<String>,
    links_json: Option<String>,
    updated_at: String,
    username: Option<String>,
}

impl From<ProfileRow> for Profile {
    fn from(r: ProfileRow) -> Self {
        let links = r
            .links_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<ProfileLink>>(s).ok())
            .unwrap_or_default();
        Profile {
            bio: r.bio,
            location: r.location,
            pronouns: r.pronouns,
            website: r.website,
            avatar_url: r.avatar_url,
            links,
            updated_at: r.updated_at,
            username: r.username,
        }
    }
}

#[derive(Queryable, Selectable)]
#[diesel(table_name = member_profiles)]
struct KeyedProfileRow {
    identity_id: String,
    bio: Option<String>,
    location: Option<String>,
    pronouns: Option<String>,
    website: Option<String>,
    avatar_url: Option<String>,
    links_json: Option<String>,
    updated_at: String,
    username: Option<String>,
}

impl From<KeyedProfileRow> for Profile {
    fn from(r: KeyedProfileRow) -> Self {
        let links = r
            .links_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<Vec<ProfileLink>>(s).ok())
            .unwrap_or_default();
        Profile {
            bio: r.bio,
            location: r.location,
            pronouns: r.pronouns,
            website: r.website,
            avatar_url: r.avatar_url,
            links,
            updated_at: r.updated_at,
            username: r.username,
        }
    }
}

/// Bulk-fetch profiles; missing rows are absent from the map. Empty input
/// short-circuits without touching the DB.
pub async fn fetch_many(db: &DbPool, identity_ids: &[&str]) -> Result<HashMap<String, Profile>> {
    if identity_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<String> = identity_ids.iter().map(|s| (*s).to_string()).collect();
    let rows: Vec<KeyedProfileRow> = db_interact!(db, |conn| {
        member_profiles::table
            .filter(member_profiles::identity_id.eq_any(&ids))
            .select(KeyedProfileRow::as_select())
            .load::<KeyedProfileRow>(conn)
    })?;
    Ok(rows
        .into_iter()
        .map(|row| (row.identity_id.clone(), Profile::from(row)))
        .collect())
}

/// Fetch a single profile; a missing row returns an empty `Profile`.
pub async fn fetch(db: &DbPool, id: &str) -> Result<Profile> {
    let id_owned = id.to_string();
    let row: Option<ProfileRow> = db_interact!(db, |conn| {
        member_profiles::table
            .filter(member_profiles::identity_id.eq(&id_owned))
            .select(ProfileRow::as_select())
            .first::<ProfileRow>(conn)
            .optional()
    })?;
    Ok(row.map(Profile::from).unwrap_or_default())
}

#[derive(Insertable)]
#[diesel(table_name = member_profiles)]
struct ProfileUpsert {
    identity_id: String,
    bio: Option<String>,
    location: Option<String>,
    pronouns: Option<String>,
    website: Option<String>,
    avatar_url: Option<String>,
    links_json: Option<String>,
    updated_at: String,
    username: Option<String>,
    username_lc: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = member_username_history)]
struct UsernameTombstone {
    username_lc: String,
    /// Empty once the holder's account is deleted.
    identity_id: String,
    released_at: String,
}

/// Input bundle for [`upsert`]; blank fields collapse to NULL so callers can
/// clear a field by sending it empty. The handle is not part of it: see
/// [`set_username`].
pub struct ProfileInput<'a> {
    pub identity_id: &'a str,
    pub bio: &'a str,
    pub location: &'a str,
    pub pronouns: &'a str,
    pub website: &'a str,
    pub avatar_url: &'a str,
    pub links: &'a [ProfileLink],
}

/// Caps on the free-text profile fields, in characters. They land in id_tokens
/// and on every org-mate's view, so an unbounded value is someone else's cost.
pub const BIO_MAX: usize = 1000;
pub const SHORT_FIELD_MAX: usize = 100;
pub const URL_MAX: usize = 2048;
pub const LINKS_MAX: usize = 10;
pub const LINK_LABEL_MAX: usize = 64;

impl ProfileInput<'_> {
    pub fn within_limits(&self) -> bool {
        let len = |s: &str| s.chars().count();
        len(self.bio) <= BIO_MAX
            && len(self.location) <= SHORT_FIELD_MAX
            && len(self.pronouns) <= SHORT_FIELD_MAX
            && len(self.website) <= URL_MAX
            && len(self.avatar_url) <= URL_MAX
            && self.links.len() <= LINKS_MAX
            && self
                .links
                .iter()
                .all(|l| len(&l.label) <= LINK_LABEL_MAX && len(&l.url) <= URL_MAX)
    }
}

fn null_if_empty(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

impl Profile {
    /// The row reduced to what is served with `[profiles].enabled = false`:
    /// the handle and its change timestamp.
    pub fn handle_only(self) -> Profile {
        Profile {
            username: self.username,
            updated_at: self.updated_at,
            ..Default::default()
        }
    }
}

/// Minimum gap between two handle changes. Slows down an attacker cycling
/// handles to land on one an RP has already mapped to someone's account.
pub const USERNAME_CHANGE_COOLDOWN_DAYS: i64 = 30;

/// Why a profile save was rejected. `UsernameTaken` covers both a live holder
/// and a tombstoned handle — the two are deliberately indistinguishable, so
/// the form can't be used to enumerate handles anyone ever held.
#[derive(Debug)]
pub enum SaveError {
    UsernameTaken,
    UsernameCooldown,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for SaveError {
    fn from(e: anyhow::Error) -> Self {
        SaveError::Other(e)
    }
}

enum TxError {
    Taken,
    Cooldown,
    Db(diesel::result::Error),
}

impl From<diesel::result::Error> for TxError {
    fn from(e: diesel::result::Error) -> Self {
        TxError::Db(e)
    }
}

/// Insert-or-update the extended fields for `identity_id`. The handle is left
/// as it is; [`set_username`] owns it.
pub async fn upsert(db: &DbPool, input: ProfileInput<'_>) -> Result<()> {
    anyhow::ensure!(input.within_limits(), "profile field over its length cap");
    let links_json = if input.links.is_empty() {
        None
    } else {
        Some(serde_json::to_string(input.links)?)
    };
    let row = ProfileUpsert {
        identity_id: input.identity_id.to_string(),
        bio: null_if_empty(input.bio),
        location: null_if_empty(input.location),
        pronouns: null_if_empty(input.pronouns),
        website: null_if_empty(input.website),
        avatar_url: null_if_empty(input.avatar_url),
        links_json,
        updated_at: crate::db::now_rfc3339(),
        username: None,
        username_lc: None,
    };
    db_interact!(db, |conn| {
        use diesel::upsert::excluded;
        // ON CONFLICT DO UPDATE so two concurrent first-saves don't trip
        // the PK constraint. Supported by both backends (sqlite >= 3.24).
        diesel::insert_into(member_profiles::table)
            .values(&row)
            .on_conflict(member_profiles::identity_id)
            .do_update()
            .set((
                member_profiles::bio.eq(excluded(member_profiles::bio)),
                member_profiles::location.eq(excluded(member_profiles::location)),
                member_profiles::pronouns.eq(excluded(member_profiles::pronouns)),
                member_profiles::website.eq(excluded(member_profiles::website)),
                member_profiles::avatar_url.eq(excluded(member_profiles::avatar_url)),
                member_profiles::links_json.eq(excluded(member_profiles::links_json)),
                member_profiles::updated_at.eq(excluded(member_profiles::updated_at)),
            ))
            .execute(conn)
    })?;
    Ok(())
}

/// An empty id would match the handles kept from deleted accounts.
fn ensure_identity(identity_id: &str) -> Result<()> {
    anyhow::ensure!(!identity_id.is_empty(), "empty identity id");
    Ok(())
}

/// Set (or clear, with an empty string) the handle for `identity_id`; the
/// profile row is created if there is none. Availability, tombstone and
/// cooldown checks are settled in the same transaction as the write, so a
/// concurrent save can't slip between the check and the write. `username`
/// must already have passed [`username::validate`].
pub async fn set_username(db: &DbPool, identity_id: &str, username: &str) -> Result<(), SaveError> {
    ensure_identity(identity_id)?;
    let username = null_if_empty(username);
    let row = ProfileUpsert {
        identity_id: identity_id.to_string(),
        bio: None,
        location: None,
        pronouns: None,
        website: None,
        avatar_url: None,
        links_json: None,
        updated_at: crate::db::now_rfc3339(),
        username_lc: username.as_deref().map(username::fold),
        username,
    };
    // The username checks (current holder, history tombstone, cooldown) all read
    // before the upsert writes, so this has to claim the write lock up front.
    let outcome: Result<(), TxError> = crate::serialized_txn!(db, (), TxError, |conn| {
        use diesel::upsert::excluded;
        let old_lc: Option<String> = member_profiles::table
            .filter(member_profiles::identity_id.eq(&row.identity_id))
            .select(member_profiles::username_lc)
            .first::<Option<String>>(conn)
            .optional()?
            .flatten();

        if old_lc != row.username_lc {
            if let Some(new_lc) = row.username_lc.as_deref() {
                let holder: Option<String> = member_profiles::table
                    .filter(member_profiles::username_lc.eq(new_lc))
                    .select(member_profiles::identity_id)
                    .first::<String>(conn)
                    .optional()?;
                if holder.is_some_and(|h| h != row.identity_id) {
                    return Err(TxError::Taken);
                }
                let past: Option<String> = member_username_history::table
                    .filter(member_username_history::username_lc.eq(new_lc))
                    .select(member_username_history::identity_id)
                    .first::<String>(conn)
                    .optional()?;
                if past.is_some_and(|h| h != row.identity_id) {
                    return Err(TxError::Taken);
                }
            }
            if let Some(released) = old_lc {
                let last: Option<String> = member_username_history::table
                    .filter(member_username_history::identity_id.eq(&row.identity_id))
                    .select(member_username_history::released_at)
                    .order(member_username_history::released_at.desc())
                    .first::<String>(conn)
                    .optional()?;
                let too_soon = last
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .is_some_and(|t| {
                        Utc::now().signed_duration_since(t)
                            < chrono::Duration::days(USERNAME_CHANGE_COOLDOWN_DAYS)
                    });
                if too_soon {
                    return Err(TxError::Cooldown);
                }
                // Re-releasing a handle this identity previously held just
                // refreshes the tombstone; it's still theirs to reclaim.
                diesel::insert_into(member_username_history::table)
                    .values(&UsernameTombstone {
                        username_lc: released,
                        identity_id: row.identity_id.clone(),
                        released_at: row.updated_at.clone(),
                    })
                    .on_conflict(member_username_history::username_lc)
                    .do_update()
                    .set(
                        member_username_history::released_at
                            .eq(excluded(member_username_history::released_at)),
                    )
                    .execute(conn)?;
            }
        }

        diesel::insert_into(member_profiles::table)
            .values(&row)
            .on_conflict(member_profiles::identity_id)
            .do_update()
            .set((
                member_profiles::updated_at.eq(excluded(member_profiles::updated_at)),
                member_profiles::username.eq(excluded(member_profiles::username)),
                member_profiles::username_lc.eq(excluded(member_profiles::username_lc)),
            ))
            .execute(conn)?;
        Ok(())
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(TxError::Taken) => Err(SaveError::UsernameTaken),
        Err(TxError::Cooldown) => Err(SaveError::UsernameCooldown),
        // The unique index is the backstop for the check above losing a race.
        Err(TxError::Db(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ))) => Err(SaveError::UsernameTaken),
        Err(TxError::Db(e)) => Err(SaveError::Other(e.into())),
    }
}

/// Released handles of `identity_id` as `(username_lc, released_at)`, oldest
/// first.
pub async fn username_history(db: &DbPool, identity_id: &str) -> Result<Vec<(String, String)>> {
    ensure_identity(identity_id)?;
    let id = identity_id.to_string();
    let rows: Vec<(String, String)> = db_interact!(db, |conn| {
        member_username_history::table
            .filter(member_username_history::identity_id.eq(&id))
            .order(member_username_history::released_at.asc())
            .select((
                member_username_history::username_lc,
                member_username_history::released_at,
            ))
            .load(conn)
    })?;
    Ok(rows)
}

/// What a deletion does with the live and the released handles of the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Handles {
    /// Reserved for good, without a link to the identity.
    Keep,
    Free,
}

/// Remove the profile row of `identity_id` and keep or free its handles.
/// Returns whether a profile row existed and how many history rows went.
/// Idempotent.
pub async fn delete_for_identity(
    db: &DbPool,
    identity_id: &str,
    handles: Handles,
) -> Result<(bool, usize)> {
    ensure_identity(identity_id)?;
    let id = identity_id.to_string();
    let now = crate::db::now_rfc3339();
    let (profiles, history) =
        crate::serialized_txn!(db, (usize, usize), diesel::result::Error, |c| {
            let profile = member_profiles::table.filter(member_profiles::identity_id.eq(&id));
            let past =
                member_username_history::table.filter(member_username_history::identity_id.eq(&id));
            let freed = match handles {
                Handles::Free => diesel::delete(past).execute(c)?,
                Handles::Keep => {
                    // A row lock on Postgres, so a concurrent rename can't swap the handle read next.
                    diesel::update(profile)
                        .set(member_profiles::updated_at.eq(member_profiles::updated_at))
                        .execute(c)?;
                    let live: Option<String> = profile
                        .select(member_profiles::username_lc)
                        .first::<Option<String>>(c)
                        .optional()?
                        .flatten();
                    diesel::update(past)
                        .set(member_username_history::identity_id.eq(""))
                        .execute(c)?;
                    if let Some(username_lc) = live {
                        diesel::insert_into(member_username_history::table)
                            .values(&UsernameTombstone {
                                username_lc,
                                identity_id: String::new(),
                                released_at: now.clone(),
                            })
                            .on_conflict(member_username_history::username_lc)
                            .do_nothing()
                            .execute(c)?;
                    }
                    0
                }
            };
            Ok((diesel::delete(profile).execute(c)?, freed))
        })?;
    Ok((profiles > 0, history))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orgs::db::test_pool;

    fn capped_input<'a>(bio: &'a str, links: &'a [ProfileLink]) -> ProfileInput<'a> {
        ProfileInput {
            identity_id: "id-caps",
            bio,
            location: "",
            pronouns: "",
            website: "",
            avatar_url: "",
            links,
        }
    }

    /// C7 (round-3 review): the extended-profile fields had no size caps.
    #[tokio::test]
    async fn over_cap_fields_are_refused_even_at_the_db_layer() {
        let link = |i: usize| ProfileLink {
            label: format!("l{i}"),
            url: "https://example.com".into(),
        };
        let ten: Vec<_> = (0..LINKS_MAX).map(link).collect();
        let eleven: Vec<_> = (0..=LINKS_MAX).map(link).collect();
        let long_bio = "x".repeat(BIO_MAX + 1);
        let max_bio = "é".repeat(BIO_MAX);

        assert!(capped_input(&max_bio, &ten).within_limits());
        assert!(!capped_input(&long_bio, &[]).within_limits());
        assert!(!capped_input("", &eleven).within_limits());

        let db = test_pool().await;
        assert!(upsert(&db, capped_input(&long_bio, &[])).await.is_err());
        assert!(upsert(&db, capped_input("fine", &ten)).await.is_ok());
    }

    fn input(identity_id: &str) -> ProfileInput<'_> {
        ProfileInput {
            identity_id,
            bio: "",
            location: "",
            pronouns: "",
            website: "",
            avatar_url: "",
            links: &[],
        }
    }

    /// Backdate this identity's tombstones so the cooldown is out of the way.
    async fn expire_cooldown(db: &DbPool, id: &str) -> Result<()> {
        let old = crate::db::rfc3339(Utc::now() - chrono::Duration::days(60));
        let id = id.to_string();
        db_interact!(db, |conn| {
            diesel::update(
                member_username_history::table.filter(member_username_history::identity_id.eq(&id)),
            )
            .set(member_username_history::released_at.eq(&old))
            .execute(conn)
        })?;
        Ok(())
    }

    async fn tombstone_count(db: &DbPool) -> Result<i64> {
        let n = db_interact!(db, |conn| {
            member_username_history::table
                .count()
                .get_result::<i64>(conn)
        })?;
        Ok(n)
    }

    #[tokio::test]
    async fn username_round_trips_and_is_optional() {
        let db = test_pool().await;
        set_username(&db, "a", "").await.unwrap();
        assert_eq!(fetch(&db, "a").await.unwrap().username, None);

        set_username(&db, "a", "FranzG").await.unwrap();
        assert_eq!(
            fetch(&db, "a").await.unwrap().username.as_deref(),
            Some("FranzG")
        );
    }

    #[tokio::test]
    async fn second_identity_cannot_take_a_live_handle_in_any_casing() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        assert!(matches!(
            set_username(&db, "b", "FRANZ").await,
            Err(SaveError::UsernameTaken)
        ));
        // ... and the loser keeps no handle at all.
        assert_eq!(fetch(&db, "b").await.unwrap().username, None);
    }

    #[tokio::test]
    async fn resaving_the_same_handle_is_not_a_conflict() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        set_username(&db, "a", "franz").await.unwrap();
        // Unchanged handle means nothing was released.
        assert_eq!(tombstone_count(&db).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn released_handle_is_tombstoned_and_unavailable_to_others() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        set_username(&db, "a", "franz2").await.unwrap();

        assert!(matches!(
            set_username(&db, "b", "franz").await,
            Err(SaveError::UsernameTaken)
        ));
    }

    #[tokio::test]
    async fn previous_holder_can_reclaim_their_own_handle() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        set_username(&db, "a", "franz2").await.unwrap();
        expire_cooldown(&db, "a").await.unwrap();

        set_username(&db, "a", "franz").await.unwrap();
        assert_eq!(
            fetch(&db, "a").await.unwrap().username.as_deref(),
            Some("franz")
        );
    }

    #[tokio::test]
    async fn second_change_within_the_cooldown_is_refused() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        // First change is free; it's the one that starts the clock.
        set_username(&db, "a", "franz2").await.unwrap();
        assert!(matches!(
            set_username(&db, "a", "franz3").await,
            Err(SaveError::UsernameCooldown)
        ));
        assert_eq!(
            fetch(&db, "a").await.unwrap().username.as_deref(),
            Some("franz2")
        );

        expire_cooldown(&db, "a").await.unwrap();
        set_username(&db, "a", "franz3").await.unwrap();
    }

    #[tokio::test]
    async fn other_profile_fields_still_save_while_a_handle_is_held() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        upsert(
            &db,
            ProfileInput {
                bio: "hello",
                ..input("a")
            },
        )
        .await
        .unwrap();
        let p = fetch(&db, "a").await.unwrap();
        assert_eq!(p.bio.as_deref(), Some("hello"));
        assert_eq!(p.username.as_deref(), Some("franz"));
    }

    #[tokio::test]
    async fn setting_a_handle_keeps_the_extended_fields() {
        let db = test_pool().await;
        upsert(
            &db,
            ProfileInput {
                bio: "hello",
                ..input("a")
            },
        )
        .await
        .unwrap();
        set_username(&db, "a", "franz").await.unwrap();
        let p = fetch(&db, "a").await.unwrap();
        assert_eq!(p.bio.as_deref(), Some("hello"));
        assert_eq!(p.username.as_deref(), Some("franz"));
    }

    #[test]
    fn handle_only_drops_everything_but_the_handle() {
        let p = Profile {
            bio: Some("hello".into()),
            website: Some("https://example.com".into()),
            avatar_url: Some("https://example.com/me.png".into()),
            username: Some("franz".into()),
            updated_at: "2026-07-31T10:00:00+00:00".into(),
            ..Default::default()
        }
        .handle_only();
        assert_eq!(p.username.as_deref(), Some("franz"));
        assert_eq!(p.updated_at, "2026-07-31T10:00:00+00:00");
        assert!(p.bio.is_none() && p.website.is_none() && p.avatar_url.is_none());
    }

    async fn assert_taken(db: &DbPool, identity_id: &str, handles: &[&str]) {
        for handle in handles {
            for casing in [handle.to_lowercase(), handle.to_uppercase()] {
                assert!(
                    matches!(
                        set_username(db, identity_id, &casing).await,
                        Err(SaveError::UsernameTaken)
                    ),
                    "{casing}"
                );
            }
        }
    }

    async fn a_deleted_users_handles_stay_taken(db: DbPool) {
        let uid = uuid::Uuid::new_v4().simple().to_string();
        let [gone, gone2, other] = ["gone", "gone2", "other"].map(|n| format!("{n}-{uid}"));
        let [first, live, second_user, new] =
            ["First", "Live", "Second", "new"].map(|n| format!("{n}-{uid}"));
        set_username(&db, &gone, &first).await.unwrap();
        set_username(&db, &gone, &live).await.unwrap();
        set_username(&db, &gone2, &second_user).await.unwrap();

        for profile_existed in [true, false] {
            assert_eq!(
                delete_for_identity(&db, &gone, Handles::Keep)
                    .await
                    .unwrap(),
                (profile_existed, 0)
            );
            assert_taken(&db, &other, &[&first, &live]).await;
        }
        assert_eq!(
            delete_for_identity(&db, &gone, Handles::Free)
                .await
                .unwrap(),
            (false, 0)
        );
        delete_for_identity(&db, &gone2, Handles::Keep)
            .await
            .unwrap();
        assert_taken(&db, &other, &[&first, &live, &second_user]).await;
        assert!(fetch(&db, &gone).await.unwrap().username.is_none());
        assert!(username_history(&db, &gone).await.unwrap().is_empty());

        // The kept rows start no cooldown for anyone.
        for handle in [&new, &format!("{new}2")] {
            set_username(&db, &other, handle).await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_deleted_users_handles_stay_taken_on_sqlite() {
        a_deleted_users_handles_stay_taken(test_pool().await).await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn a_deleted_users_handles_stay_taken_on_postgres() {
        a_deleted_users_handles_stay_taken(crate::db::test_postgres_pool().await).await;
    }

    #[tokio::test]
    async fn a_reclaimed_live_handle_is_kept_once() {
        let db = test_pool().await;
        for handle in ["franz", "franz2", "franz"] {
            set_username(&db, "a", handle).await.unwrap();
            expire_cooldown(&db, "a").await.unwrap();
        }
        delete_for_identity(&db, "a", Handles::Keep).await.unwrap();
        assert_eq!(tombstone_count(&db).await.unwrap(), 2);
        assert_taken(&db, "b", &["franz", "franz2"]).await;
    }

    #[tokio::test]
    async fn freed_handles_can_be_taken_again() {
        let db = test_pool().await;
        set_username(&db, "a", "first").await.unwrap();
        set_username(&db, "a", "second").await.unwrap();
        assert_eq!(
            delete_for_identity(&db, "a", Handles::Free).await.unwrap(),
            (true, 1)
        );
        set_username(&db, "b", "first").await.unwrap();
        set_username(&db, "c", "second").await.unwrap();
    }

    #[tokio::test]
    async fn an_empty_identity_id_reaches_no_kept_handle() {
        let db = test_pool().await;
        set_username(&db, "a", "franz").await.unwrap();
        delete_for_identity(&db, "a", Handles::Keep).await.unwrap();
        assert!(matches!(
            set_username(&db, "", "franz").await,
            Err(SaveError::Other(_))
        ));
        assert!(username_history(&db, "").await.is_err());
        for handles in [Handles::Keep, Handles::Free] {
            assert!(delete_for_identity(&db, "", handles).await.is_err());
        }
        assert_taken(&db, "b", &["franz"]).await;
    }
}
