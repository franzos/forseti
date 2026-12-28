//! The apps each user authorized and has not revoked. A row outlives its grant, so a deletion
//! still tells the app after a disable ended the grants.

use std::collections::{BTreeMap, HashSet};

use diesel::prelude::*;
use serde::Serialize;

use crate::backend::oauth::OAuthClient;
use crate::backend::{OAuthBackend, OAuthImpl};
use crate::db::DbPool;
use crate::db_interact;
use crate::schema::{app_authorizations, hydra_consent_grants};

/// Subjects whose grants are ended at once.
const REVOKE_CONCURRENCY: usize = 16;

#[derive(Queryable, Selectable, Debug, Clone, PartialEq, Eq, Serialize)]
#[diesel(table_name = app_authorizations)]
pub(crate) struct AppAuthorization {
    pub client_id: String,
    /// The first consent since the user last revoked the app.
    pub authorized_at: String,
}

pub(crate) async fn record(db: &DbPool, subject: &str, client_id: &str) -> anyhow::Result<()> {
    let app = (client_id.to_string(), crate::db::now_rfc3339());
    insert_missing(db, subject, vec![app]).await
}

async fn insert_missing(
    db: &DbPool,
    subject: &str,
    apps: Vec<(String, String)>,
) -> anyhow::Result<()> {
    if apps.is_empty() {
        return Ok(());
    }
    let subject = subject.to_string();
    db_interact!(db, |c| {
        for (client_id, authorized_at) in &apps {
            diesel::insert_into(app_authorizations::table)
                .values((
                    app_authorizations::subject.eq(&subject),
                    app_authorizations::client_id.eq(client_id),
                    app_authorizations::authorized_at.eq(authorized_at),
                ))
                .on_conflict((app_authorizations::subject, app_authorizations::client_id))
                .do_nothing()
                .execute(c)?;
        }
        diesel::QueryResult::Ok(())
    })?;
    Ok(())
}

/// Record the clients of the subject's live consents. Must run before those consents are ended for
/// any reason but the user revoking the app or a deletion.
pub(crate) async fn record_live(
    db: &DbPool,
    oauth: &OAuthImpl,
    subject: &str,
) -> anyhow::Result<()> {
    let mut apps: BTreeMap<String, String> = BTreeMap::new();
    for sess in oauth.list_consent_sessions_by_subject(subject).await? {
        let client = sess.consent_request.and_then(|r| r.client);
        let Some(client_id) = client.and_then(|c| c.client_id) else {
            continue;
        };
        let at = sess
            .handled_at
            .as_deref()
            .and_then(crate::oauth::reauth::parse_rfc3339)
            .unwrap_or_else(chrono::Utc::now);
        let at = crate::db::rfc3339(at);
        apps.entry(client_id)
            .and_modify(|first| *first = at.clone().min(first.clone()))
            .or_insert(at);
    }
    insert_missing(db, subject, apps.into_iter().collect()).await
}

/// End the grants of `subjects` to `client_id`, keeping the apps on record. Every subject is
/// attempted, whichever others fail.
pub(crate) async fn end_grants_per_subject(
    db: &DbPool,
    oauth: &OAuthImpl,
    client_id: &str,
    subjects: HashSet<String>,
) -> anyhow::Result<()> {
    use futures_util::stream::{self, StreamExt as _};
    let end = async |subject: &str| -> anyhow::Result<()> {
        record_live(db, oauth, subject).await?;
        oauth
            .revoke_consent_sessions_for_client(subject, client_id)
            .await
    };
    let failed: Vec<String> = stream::iter(subjects)
        .map(|subject| async {
            let ended = end(&subject).await;
            ended.is_err().then_some(subject)
        })
        .buffer_unordered(REVOKE_CONCURRENCY)
        .filter_map(async |failed| failed)
        .collect()
        .await;
    // One at a time: a Hydra on SQLite refuses some parallel revokes.
    for subject in &failed {
        end(subject).await?;
    }
    Ok(())
}

pub(crate) async fn for_subject(
    db: &DbPool,
    subject: &str,
) -> anyhow::Result<Vec<AppAuthorization>> {
    let subject = subject.to_string();
    Ok(db_interact!(db, |c| {
        app_authorizations::table
            .filter(app_authorizations::subject.eq(&subject))
            .order((
                app_authorizations::authorized_at.asc(),
                app_authorizations::client_id.asc(),
            ))
            .select(AppAuthorization::as_select())
            .load(c)
    })?)
}

/// The recorded clients of `subject` outside `listed`, each with its `authorized_at`. One that no
/// longer exists is left out; a failed lookup is an error.
pub(crate) async fn unlisted_clients(
    db: &DbPool,
    oauth: &OAuthImpl,
    subject: &str,
    listed: &HashSet<String>,
) -> anyhow::Result<Vec<(OAuthClient, String)>> {
    let mut out = Vec::new();
    for app in for_subject(db, subject).await? {
        if !listed.contains(&app.client_id)
            && let Some(client) = oauth.get_client_opt(&app.client_id).await?
        {
            out.push((client, app.authorized_at));
        }
    }
    Ok(out)
}

pub(crate) async fn forget(db: &DbPool, subject: &str, client_id: &str) -> anyhow::Result<()> {
    let key = (subject.to_string(), client_id.to_string());
    db_interact!(db, |c| {
        diesel::delete(app_authorizations::table.find(key)).execute(c)
    })?;
    Ok(())
}

pub(crate) async fn forget_client(db: &DbPool, client_id: &str) -> anyhow::Result<()> {
    let client_id = client_id.to_string();
    db_interact!(db, |c| {
        diesel::delete(
            app_authorizations::table.filter(app_authorizations::client_id.eq(&client_id)),
        )
        .execute(c)
    })?;
    Ok(())
}

pub(crate) async fn forget_subject(db: &DbPool, subject: &str) -> anyhow::Result<usize> {
    let subject = subject.to_string();
    Ok(db_interact!(db, |c| {
        diesel::delete(app_authorizations::table.filter(app_authorizations::subject.eq(&subject)))
            .execute(c)
    })?)
}

/// The subjects with a recorded consent to `client_id`, from both tables.
pub(crate) async fn subjects_of_client(
    db: &DbPool,
    client_id: &str,
) -> anyhow::Result<Vec<String>> {
    let client_id = client_id.to_string();
    Ok(db_interact!(db, |c| {
        app_authorizations::table
            .filter(app_authorizations::client_id.eq(&client_id))
            .select(app_authorizations::subject)
            .union(
                hydra_consent_grants::table
                    .filter(hydra_consent_grants::client_id.eq(&client_id))
                    .select(hydra_consent_grants::subject),
            )
            .load::<String>(c)
    })?)
}

#[cfg(test)]
mod tests;
