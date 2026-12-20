//! `oidc_links` queries: record when Forseti first observed each linked OIDC
//! provider for an identity, so the linked-providers page can show a
//! "Connected {date}" without intercepting the Kratos link flow.

use diesel::prelude::*;

use crate::db::DbPool;
use crate::db_interact;
use crate::schema::oidc_links;

#[derive(Insertable)]
#[diesel(table_name = oidc_links)]
struct NewLink {
    identity_id: String,
    provider: String,
    first_seen_at: String,
}

/// Record `(identity_id, provider)` as seen, keeping the earliest timestamp:
/// insert with the current time, ignore a duplicate, then read back the stored
/// `first_seen_at`. Idempotent.
#[cfg(test)]
pub(crate) async fn upsert_seen(
    db: &DbPool,
    identity_id: &str,
    provider: &str,
) -> anyhow::Result<String> {
    let ident = identity_id.to_string();
    let prov = provider.to_string();
    let now = crate::db::now_rfc3339();
    let stored: String = db_interact!(db, |conn| {
        diesel::insert_into(oidc_links::table)
            .values(NewLink {
                identity_id: ident.clone(),
                provider: prov.clone(),
                first_seen_at: now.clone(),
            })
            .on_conflict((oidc_links::identity_id, oidc_links::provider))
            .do_nothing()
            .execute(conn)?;
        oidc_links::table
            .filter(oidc_links::identity_id.eq(&ident))
            .filter(oidc_links::provider.eq(&prov))
            .select(oidc_links::first_seen_at)
            .first::<String>(conn)
    })?;
    Ok(stored)
}

/// Record each of `providers` as first seen at `now` in one insert; rows that
/// already exist keep their earlier date.
pub(crate) async fn record_missing(
    db: &DbPool,
    identity_id: &str,
    providers: &[String],
    now: &str,
) -> anyhow::Result<()> {
    if providers.is_empty() {
        return Ok(());
    }
    let rows: Vec<NewLink> = providers
        .iter()
        .map(|p| NewLink {
            identity_id: identity_id.to_string(),
            provider: p.clone(),
            first_seen_at: now.to_string(),
        })
        .collect();
    // diesel can't batch an ON CONFLICT insert on sqlite; OR IGNORE is its equivalent here.
    match db {
        DbPool::Sqlite(pool) => {
            let conn = pool
                .get()
                .await
                .map_err(|e| anyhow::anyhow!("sqlite pool: {e}"))?;
            conn.interact(move |c: &mut diesel::sqlite::SqliteConnection| {
                diesel::insert_or_ignore_into(oidc_links::table)
                    .values(&rows)
                    .execute(c)
            })
            .await
            .map_err(|e| anyhow::anyhow!("sqlite interact: {e}"))??;
        }
        DbPool::Postgres(pool) => {
            let conn = pool
                .get()
                .await
                .map_err(|e| anyhow::anyhow!("postgres pool: {e}"))?;
            conn.interact(move |c: &mut diesel::pg::PgConnection| {
                diesel::insert_into(oidc_links::table)
                    .values(&rows)
                    .on_conflict((oidc_links::identity_id, oidc_links::provider))
                    .do_nothing()
                    .execute(c)
            })
            .await
            .map_err(|e| anyhow::anyhow!("postgres interact: {e}"))??;
        }
    }
    Ok(())
}

/// All `(provider, first_seen_at)` rows for an identity.
pub(crate) async fn list_for_identity(
    db: &DbPool,
    identity_id: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    let ident = identity_id.to_string();
    let rows: Vec<(String, String)> = db_interact!(db, |conn| {
        oidc_links::table
            .filter(oidc_links::identity_id.eq(&ident))
            .select((oidc_links::provider, oidc_links::first_seen_at))
            .load(conn)
    })?;
    Ok(rows)
}

/// Drop every provider link of `identity_id`. Returns the rows removed;
/// idempotent.
pub(crate) async fn delete_for_identity(db: &DbPool, identity_id: &str) -> anyhow::Result<usize> {
    let ident = identity_id.to_string();
    let n: usize = db_interact!(db, |conn| {
        diesel::delete(oidc_links::table.filter(oidc_links::identity_id.eq(&ident))).execute(conn)
    })?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orgs::db::test_pool;

    #[tokio::test]
    async fn upsert_seen_is_idempotent_and_stable() {
        let db = test_pool().await;
        let first = upsert_seen(&db, "ident-1", "github").await.unwrap();
        // A second observation must not add a row nor move the timestamp.
        let second = upsert_seen(&db, "ident-1", "github").await.unwrap();
        assert_eq!(first, second);

        let rows = list_for_identity(&db, "ident-1").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0], ("github".to_string(), first));
    }

    async fn record_missing_keeps_the_earlier_date(db: &DbPool, ident: &str) {
        let earlier = upsert_seen(db, ident, "github").await.unwrap();
        let providers = vec!["github".to_string(), "google".to_string()];
        record_missing(db, ident, &providers, "2999-01-01T00:00:00Z")
            .await
            .unwrap();
        record_missing(db, ident, &providers, "3000-01-01T00:00:00Z")
            .await
            .unwrap();
        record_missing(db, ident, &[], "3000-01-01T00:00:00Z")
            .await
            .unwrap();

        let mut rows = list_for_identity(db, ident).await.unwrap();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                ("github".to_string(), earlier),
                ("google".to_string(), "2999-01-01T00:00:00Z".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn record_missing_is_idempotent_and_keeps_the_earlier_date() {
        record_missing_keeps_the_earlier_date(&test_pool().await, "ident-1").await;
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn record_missing_is_idempotent_on_postgres() {
        let db = crate::db::test_postgres_pool().await;
        let ident = format!("ident-{}", uuid::Uuid::new_v4());
        record_missing_keeps_the_earlier_date(&db, &ident).await;
        delete_for_identity(&db, &ident).await.unwrap();
    }

    #[tokio::test]
    async fn delete_for_identity_removes_only_that_identitys_links() {
        let db = test_pool().await;
        upsert_seen(&db, "ident-1", "github").await.unwrap();
        upsert_seen(&db, "ident-1", "google").await.unwrap();
        upsert_seen(&db, "ident-2", "github").await.unwrap();

        assert_eq!(delete_for_identity(&db, "ident-1").await.unwrap(), 2);
        assert!(list_for_identity(&db, "ident-1").await.unwrap().is_empty());
        assert_eq!(list_for_identity(&db, "ident-2").await.unwrap().len(), 1);
        assert_eq!(delete_for_identity(&db, "ident-1").await.unwrap(), 0);
    }
}
