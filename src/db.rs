//! Forseti-owned database (separate from the Kratos/Hydra Postgres): pool init, backend selection, migrations.
//! Two first-class backends, sqlite (zero-ops self-host default) and Postgres (multi-instance). Sync `diesel`
//! runs on `deadpool-diesel`'s blocking worker so both backends share one query path.

use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use deadpool_diesel::{
    postgres::{Manager as PgManager, Pool as PgPool, Runtime as PgRuntime},
    sqlite::{
        Hook, HookError, Manager as SqliteManager, Pool as SqlitePool, Runtime as SqliteRuntime,
    },
};
use diesel::{RunQueryDsl, pg::PgConnection, sql_types::BigInt, sqlite::SqliteConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};

/// Stable int8 key for `pg_advisory_lock` so concurrent replicas booting
/// simultaneously serialise their migration runs instead of deadlocking or
/// partially applying schema.
const PG_MIGRATION_LOCK_KEY: i64 = fnv1a_64("forseti_migrations") as i64;

const fn fnv1a_64(s: &str) -> u64 {
    let bytes = s.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash
}

use crate::config::{DatabaseBackend, DatabaseConfig};

/// Current time in the one spelling used for every timestamp stored in or compared by the DB.
pub(crate) fn now_rfc3339() -> String {
    rfc3339(Utc::now())
}

/// Fixed-width `2026-01-01T00:00:00.000000+00:00`. `+00:00` sorts before `.` and digits under
/// byte order, so older rows with a shorter or no fraction sort at or before an equal instant.
pub(crate) fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, false)
}

diesel::define_sql_function! {
    /// SQL `LOWER()` over a nullable text column; `LOWER(NULL)` is `NULL`.
    fn lower(x: diesel::sql_types::Nullable<diesel::sql_types::Text>) -> diesel::sql_types::Nullable<diesel::sql_types::Text>
}

/// Migrations live in two parallel folders so each backend can carry its own
/// dialect-specific SQL (sqlite's `WITHOUT ROWID`, postgres's `JSONB` /
/// triggers, etc). The Rust API is identical via diesel's query DSL.
const SQLITE_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/sqlite");
const POSTGRES_MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/postgres");

/// SQLite has one writer at a time; more connections only deepen the write-lock queue and burn blocking workers.
const SQLITE_MAX_POOL: usize = 8;

const POOL_CREATE_TIMEOUT: Duration = Duration::from_secs(5);
const POOL_RECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Pool handle stored in `AppState`; both variants share one Rust query API via `interact`.
#[derive(Clone)]
pub enum DbPool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl DbPool {
    /// Initialise a pool from `[database]` config. Picks the backend from the
    /// URL scheme. Sqlite URLs may use a `sqlite://` prefix or a raw path; both work.
    /// A missing sqlite file is created, with its directory (server boot on a fresh deployment).
    pub fn init(cfg: &DatabaseConfig) -> anyhow::Result<Self> {
        Self::init_inner(cfg, true)
    }

    /// Like [`DbPool::init`], but a missing sqlite file is an error. Used by the
    /// maintenance subcommands, where a mis-resolved path would otherwise mean
    /// pruning a brand-new empty database and reporting success.
    pub fn init_existing(cfg: &DatabaseConfig) -> anyhow::Result<Self> {
        Self::init_inner(cfg, false)
    }

    fn init_inner(cfg: &DatabaseConfig, create_missing: bool) -> anyhow::Result<Self> {
        match cfg.backend() {
            DatabaseBackend::Sqlite => {
                let path = sqlite_path(&cfg.url);
                if create_missing {
                    #[cfg(unix)]
                    create_sqlite_dir(&path)?;
                } else {
                    require_existing_sqlite(&path)?;
                }
                #[cfg(unix)]
                restrict_sqlite_permissions(&path)?;
                let manager = SqliteManager::new(path, SqliteRuntime::Tokio1);
                let pool = SqlitePool::builder(manager)
                    .max_size(SQLITE_MAX_POOL)
                    .runtime(SqliteRuntime::Tokio1)
                    .create_timeout(Some(POOL_CREATE_TIMEOUT))
                    .recycle_timeout(Some(POOL_RECYCLE_TIMEOUT))
                    .wait_timeout(Some(Duration::from_secs(cfg.acquire_timeout_secs)))
                    .post_create(Hook::async_fn(|conn, _metrics| {
                        Box::pin(async move {
                            conn.interact(|c: &mut SqliteConnection| {
                                // WAL so readers/writers don't block; busy_timeout waits instead of SQLITE_BUSY; FKs off by default in sqlite.
                                diesel::sql_query("PRAGMA journal_mode = WAL").execute(c)?;
                                diesel::sql_query("PRAGMA busy_timeout = 5000").execute(c)?;
                                diesel::sql_query("PRAGMA foreign_keys = ON").execute(c)?;
                                Ok::<_, diesel::result::Error>(())
                            })
                            .await
                            .map_err(|e| {
                                HookError::message(format!("sqlite PRAGMA interact panic: {e:?}"))
                            })?
                            .map_err(|e| {
                                HookError::message(format!("sqlite PRAGMA failed: {e}"))
                            })?;
                            Ok(())
                        })
                    }))
                    .build()?;
                Ok(DbPool::Sqlite(pool))
            }
            DatabaseBackend::Postgres => {
                let mut builder = PgPool::builder(PgManager::new(&cfg.url, PgRuntime::Tokio1))
                    .runtime(PgRuntime::Tokio1)
                    .create_timeout(Some(POOL_CREATE_TIMEOUT))
                    .recycle_timeout(Some(POOL_RECYCLE_TIMEOUT))
                    .wait_timeout(Some(Duration::from_secs(cfg.acquire_timeout_secs)));
                if let Some(max) = cfg.max_connections {
                    builder = builder.max_size(max.max(1));
                }
                let pool = builder.build()?;
                Ok(DbPool::Postgres(pool))
            }
        }
    }

    /// Which backend this pool is talking to. Drives the production-shape
    /// banner on `/admin/status`.
    pub fn backend(&self) -> DatabaseBackend {
        match self {
            DbPool::Sqlite(_) => DatabaseBackend::Sqlite,
            DbPool::Postgres(_) => DatabaseBackend::Postgres,
        }
    }

    /// Run the embedded migrations for the active backend. Idempotent: diesel's harness skips applied ones.
    pub async fn run_migrations(&self) -> anyhow::Result<()> {
        match self {
            DbPool::Sqlite(pool) => {
                let conn = pool.get().await?;
                conn.interact(|c: &mut SqliteConnection| {
                    c.run_pending_migrations(SQLITE_MIGRATIONS)
                        .map(|_| ())
                        .map_err(|e| anyhow::anyhow!("sqlite migrations: {e}"))
                })
                .await
                .map_err(|e| anyhow::anyhow!("sqlite interact: {e}"))??;
            }
            DbPool::Postgres(pool) => {
                let conn = pool.get().await?;
                conn.interact(|c: &mut PgConnection| {
                    diesel::sql_query("SELECT pg_advisory_lock($1)")
                        .bind::<BigInt, _>(PG_MIGRATION_LOCK_KEY)
                        .execute(c)
                        .map_err(|e| anyhow::anyhow!("postgres advisory lock: {e}"))?;
                    let result = c
                        .run_pending_migrations(POSTGRES_MIGRATIONS)
                        .map(|_| ())
                        .map_err(|e| anyhow::anyhow!("postgres migrations: {e}"));
                    let unlock = diesel::sql_query("SELECT pg_advisory_unlock($1)")
                        .bind::<BigInt, _>(PG_MIGRATION_LOCK_KEY)
                        .execute(c)
                        .map(|_| ())
                        .map_err(|e| anyhow::anyhow!("postgres advisory unlock: {e}"));
                    match (result, unlock) {
                        (Err(e), _) => Err(e),
                        (Ok(()), Err(e)) => Err(e),
                        (Ok(()), Ok(())) => Ok(()),
                    }
                })
                .await
                .map_err(|e| anyhow::anyhow!("postgres interact: {e}"))??;
            }
        }
        Ok(())
    }

    /// Open a connection and run a smoke probe (`SELECT 1`). Called once at
    /// boot so we surface bad URLs / unreachable Postgres before the first
    /// request hits a handler.
    pub async fn ping(&self) -> anyhow::Result<()> {
        use diesel::prelude::*;
        match self {
            DbPool::Sqlite(pool) => {
                let conn = pool.get().await?;
                conn.interact(|c: &mut SqliteConnection| {
                    diesel::sql_query("SELECT 1").execute(c).map(|_| ())
                })
                .await
                .map_err(|e| anyhow::anyhow!("sqlite ping interact: {e}"))??;
            }
            DbPool::Postgres(pool) => {
                let conn = pool.get().await?;
                conn.interact(|c: &mut PgConnection| {
                    diesel::sql_query("SELECT 1").execute(c).map(|_| ())
                })
                .await
                .map_err(|e| anyhow::anyhow!("postgres ping interact: {e}"))??;
            }
        }
        Ok(())
    }
}

/// Dispatch a sync diesel closure over whichever backend `DbPool` holds. The body expands once per backend,
/// so any DSL expression compiling against both `SqliteConnection` and `PgConnection` works. Deadpool/interact
/// errors collapse into `anyhow`.
///
/// ```ignore
/// db_interact!(db, |conn| {
///     diesel::insert_into(t::table).values(&rows).execute(conn)
/// }).await?
/// ```
#[macro_export]
macro_rules! db_interact {
    ($db:expr, |$conn:ident| $body:block) => {{
        match &$db {
            $crate::db::DbPool::Sqlite(pool) => {
                let conn = pool
                    .get()
                    .await
                    .map_err(|e| anyhow::anyhow!("sqlite pool: {e}"))?;
                conn.interact(move |$conn: &mut diesel::sqlite::SqliteConnection| $body)
                    .await
                    .map_err(|e| anyhow::anyhow!("sqlite interact: {e}"))?
            }
            $crate::db::DbPool::Postgres(pool) => {
                let conn = pool
                    .get()
                    .await
                    .map_err(|e| anyhow::anyhow!("postgres pool: {e}"))?;
                conn.interact(move |$conn: &mut diesel::pg::PgConnection| $body)
                    .await
                    .map_err(|e| anyhow::anyhow!("postgres interact: {e}"))?
            }
        }
    }};
}

/// [`db_interact`] for a transaction that reads before it writes.
///
/// sqlite's default `BEGIN` is deferred, so such a transaction takes a read
/// lock and only later tries to upgrade to a write lock. sqlite refuses that
/// upgrade outright — returning `SQLITE_BUSY` and deliberately ignoring
/// `busy_timeout`, since blocking mid-upgrade could deadlock two transactions
/// against each other. `BEGIN IMMEDIATE` claims the write lock up front
/// instead, which is what `immediate_transaction` issues. Postgres gets a plain
/// `READ COMMITTED` transaction, which locks nothing it reads: there a call that
/// reads before it writes needs its own row lock.
///
/// Write-first transactions don't need this and can use [`db_interact`] with a
/// plain `conn.transaction`. The failure it prevents is easy to miss: the
/// transaction returns an error that has nothing to do with the data, and any
/// caller folding errors into a business outcome reports it as one.
///
/// ```ignore
/// let prior: String = serialized_txn!(db, String, diesel::result::Error, |c| {
///     let prior = read_something(c)?;
///     diesel::update(t::table).set(...).execute(c)?;
///     Ok(prior)
/// })?;
/// ```
#[macro_export]
macro_rules! serialized_txn {
    ($db:expr, $ok:ty, $err:ty, |$c:ident| $body:block) => {{
        match &$db {
            $crate::db::DbPool::Sqlite(pool) => {
                let conn = pool
                    .get()
                    .await
                    .map_err(|e| anyhow::anyhow!("sqlite pool: {e}"))?;
                conn.interact(move |$c: &mut diesel::sqlite::SqliteConnection| {
                    $c.immediate_transaction::<$ok, $err, _>(|$c| $body)
                })
                .await
                .map_err(|e| anyhow::anyhow!("sqlite interact: {e}"))?
            }
            $crate::db::DbPool::Postgres(pool) => {
                let conn = pool
                    .get()
                    .await
                    .map_err(|e| anyhow::anyhow!("postgres pool: {e}"))?;
                conn.interact(move |$c: &mut diesel::pg::PgConnection| {
                    $c.transaction::<$ok, $err, _>(|$c| $body)
                })
                .await
                .map_err(|e| anyhow::anyhow!("postgres interact: {e}"))?
            }
        }
    }};
}

/// Create the missing directories above the db file, `0700`.
#[cfg(unix)]
fn create_sqlite_dir(path: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    // In a `file:` URI the text before the last slash is no directory name.
    if path.starts_with("file:") {
        return Ok(());
    }
    let Some(parent) = std::path::Path::new(path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    else {
        return Ok(());
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(|e| anyhow::anyhow!("create directory {parent:?} for the sqlite db: {e}"))
}

/// The sqlite file holds secrets (transient secret_reveals payloads, invite
/// tokens, audit log), so it must not be world-readable. Pre-create the db
/// file `0600` when missing — sqlite gives `-wal`/`-shm` the same mode as the
/// main file — and tighten the main file plus any existing siblings on
/// pre-existing deployments. A zero-length file is a valid empty sqlite db.
#[cfg(unix)]
fn restrict_sqlite_permissions(path: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if path == ":memory:" {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("create sqlite db {path:?}: {e}"))?;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms.clone())
        .map_err(|e| anyhow::anyhow!("chmod sqlite db {path:?}: {e}"))?;
    for suffix in ["-wal", "-shm"] {
        let sibling = format!("{path}{suffix}");
        match std::fs::set_permissions(&sibling, perms.clone()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("chmod {sibling:?}: {e}")),
        }
    }
    Ok(())
}

fn require_existing_sqlite(path: &str) -> anyhow::Result<()> {
    if path == ":memory:" || std::path::Path::new(path).exists() {
        return Ok(());
    }
    let resolved = std::path::absolute(path).unwrap_or_else(|_| std::path::PathBuf::from(path));
    anyhow::bail!(
        "database not found at {}; run from the deployment directory or set [database].url",
        resolved.display()
    )
}

/// Diesel's sqlite manager wants a filesystem path, not a URL. Accept both
/// `sqlite://./forseti.db` (config-friendly) and a bare `./forseti.db`
/// (operator-friendly) and produce a path.
fn sqlite_path(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("sqlite://") {
        rest.to_string()
    } else if let Some(rest) = url.strip_prefix("sqlite:") {
        rest.to_string()
    } else {
        url.to_string()
    }
}

/// Single-connection `:memory:` pool: sqlite's `:memory:` database lives
/// only on the connection that created it, so the pool must never hand out
/// a second connection or the migrated schema disappears. Foreign keys are
/// enforced, as on the production pool.
#[cfg(test)]
pub(crate) async fn test_pool() -> DbPool {
    let manager = SqliteManager::new(":memory:", SqliteRuntime::Tokio1);
    let pool = SqlitePool::builder(manager)
        .max_size(1)
        .build()
        .expect("build test sqlite pool");
    let conn = pool.get().await.expect("get test conn");
    conn.interact(|c: &mut SqliteConnection| {
        diesel::sql_query("PRAGMA foreign_keys = ON")
            .execute(c)
            .expect("enable foreign keys");
        c.run_pending_migrations(SQLITE_MIGRATIONS).map(|_| ())
    })
    .await
    .expect("interact panic")
    .expect("run test migrations");
    DbPool::Sqlite(pool)
}

/// Migrated pool on the Postgres at `FORSETI_TEST_POSTGRES_URL`, for `#[ignore]` tests.
#[cfg(test)]
pub(crate) async fn test_postgres_pool() -> DbPool {
    let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL is set");
    let pool = PgPool::builder(PgManager::new(&url, PgRuntime::Tokio1))
        .max_size(1)
        .build()
        .expect("build test postgres pool");
    let db = DbPool::Postgres(pool);
    db.run_migrations().await.expect("run test migrations");
    db
}

/// A row lock on a third connection that stops one transaction halfway, so two overlap.
#[cfg(test)]
pub(crate) struct PostgresGate(PgConnection);

#[cfg(test)]
impl PostgresGate {
    pub(crate) fn hold(statement: &str) -> Self {
        use diesel::connection::{Connection as _, SimpleConnection as _};
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("test database URL");
        let mut conn = PgConnection::establish(&url).unwrap();
        conn.batch_execute(&format!("BEGIN; {statement}")).unwrap();
        Self(conn)
    }

    fn blocked(&mut self) -> i64 {
        diesel::select(diesel::dsl::sql::<BigInt>(
            "(SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock')",
        ))
        .get_result(&mut self.0)
        .unwrap()
    }

    /// `done` ends the wait early when the second transaction never blocks.
    pub(crate) async fn until_blocked(&mut self, n: i64, done: impl Fn() -> bool) {
        for _ in 0..500 {
            if self.blocked() >= n || done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{n} connections never blocked");
    }

    pub(crate) fn release(mut self) {
        use diesel::connection::SimpleConnection as _;
        self.0.batch_execute("ROLLBACK").unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Timelike};
    use diesel::Connection;
    use diesel::migration::{Migration, MigrationSource};

    const SQLITE_OUTBOX_INDEXES: &str = "SELECT COALESCE(group_concat(name, ','), '') FROM \
        (SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'webhook_outbox' \
        AND name LIKE 'idx%' ORDER BY name)";
    const POSTGRES_OUTBOX_INDEXES: &str = "SELECT COALESCE(string_agg(indexname, ',' ORDER BY \
        indexname), '') FROM pg_indexes WHERE tablename = 'webhook_outbox' AND indexname LIKE 'idx%'";

    /// Runs `20261218000000_webhook_hooks` down and up again on `$conn` with a SET and a hook row;
    /// `$expect` holds the outbox index names after all migrations, the revert and the redo.
    macro_rules! webhook_hooks_round_trip {
        ($conn:ty, $c:expr, $migrations:expr, $indexes:expr, $expect:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261218000000"))
                .expect("webhook_hooks migration");
            let count = |c: &mut $conn, sql: String| -> i64 {
                diesel::select(diesel::dsl::sql::<BigInt>(&format!("({sql})")))
                    .get_result(c)
                    .unwrap()
            };
            let rows = |c: &mut $conn, filter: &str| {
                count(c, format!("SELECT COUNT(*) FROM webhook_outbox WHERE {filter}"))
            };
            let names = |c: &mut $conn| -> String {
                diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                    "({})",
                    $indexes
                )))
                .get_result(c)
                .unwrap()
            };
            let (all_up, reverted, redone): (&str, &str, &str) = $expect;
            let suffix = uuid::Uuid::new_v4();
            let (set, hook) = (format!("set-{suffix}"), format!("hook-{suffix}"));
            let now = now_rfc3339();
            let insert_set = format!(
                "INSERT INTO webhook_outbox (id, event_id, client_id, url, payload, state, \
                 next_attempt_at, created_at) VALUES ('{set}', 'e', 'rp', 'https://rp.test/h', \
                 'x.y.z', 'CONFIRMED', '{now}', '{now}')"
            );
            let insert_hook = format!(
                "INSERT INTO webhook_outbox (id, event_id, url, payload, state, next_attempt_at, \
                 created_at, kind, method, hook_ref) VALUES ('{hook}', 'e', \
                 'https://hooks.test/h', '{{}}', 'CONFIRMED', '{now}', '{now}', 'hook', 'POST', \
                 'ref')"
            );
            diesel::sql_query(insert_set).execute(c).unwrap();
            diesel::sql_query(&insert_hook).execute(c).unwrap();
            assert_eq!(rows(c, &format!("id = '{set}' AND kind = 'set'")), 1);
            assert_eq!(names(c), all_up);

            c.revert_migration(&**m).unwrap();
            assert_eq!(rows(c, &format!("id = '{set}' AND client_id = 'rp'")), 1);
            assert_eq!(rows(c, &format!("id = '{hook}'")), 0);
            assert_eq!(names(c), reverted);
            let null_client = format!(
                "INSERT INTO webhook_outbox (id, event_id, url, payload, state, next_attempt_at, \
                 created_at) VALUES ('{hook}', 'e', 'https://hooks.test/h', '{{}}', 'CONFIRMED', \
                 '{now}', '{now}')"
            );
            assert!(diesel::sql_query(null_client).execute(c).is_err());

            c.run_migration(&**m).unwrap();
            assert_eq!(rows(c, &format!("id = '{set}' AND kind = 'set'")), 1);
            assert_eq!(names(c), redone);
            diesel::sql_query(format!("DELETE FROM webhook_outbox WHERE id = '{set}'"))
                .execute(c)
                .unwrap();
        }};
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn only_the_server_creates_a_missing_sqlite_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("forseti-db-dir-{}", uuid::Uuid::new_v4()));
        let cfg = |path: &str| DatabaseConfig {
            url: format!("sqlite://{path}"),
            ..Default::default()
        };
        let file = cfg(dir.join("a/data/forseti.db").to_str().unwrap());

        let err = DbPool::init_existing(&file).err().expect("refused");
        assert!(err.to_string().contains("database not found"), "{err}");
        assert!(!dir.exists());

        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        DbPool::init(&file).unwrap().ping().await.unwrap();
        let mode = |rel: &str| {
            let meta = std::fs::metadata(dir.join(rel)).unwrap();
            meta.permissions().mode() & 0o777
        };
        assert_eq!(mode(""), 0o755);
        assert_eq!(mode("a"), 0o700);
        assert_eq!(mode("a/data"), 0o700);
        assert_eq!(mode("a/data/forseti.db"), 0o600);
        DbPool::init_existing(&file).unwrap().ping().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        DbPool::init(&cfg(":memory:"))
            .unwrap()
            .ping()
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_paths_without_a_directory_create_none() {
        for path in [":memory:", "forseti.db", "", "file:no-such-dir/x.db"] {
            create_sqlite_dir(path).unwrap();
        }
        assert!(!std::path::Path::new("file:no-such-dir").exists());
    }

    #[test]
    fn the_webhook_hooks_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        webhook_hooks_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            SQLITE_OUTBOX_INDEXES,
            // The sqlite down and up rebuild the table with the indexes the initial schema made.
            (
                "idx_webhook_outbox_drain,idx_webhook_outbox_event",
                "idx_webhook_outbox_event,idx_webhook_outbox_state_next",
                "idx_webhook_outbox_event,idx_webhook_outbox_state_next"
            )
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_webhook_hooks_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        webhook_hooks_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            POSTGRES_OUTBOX_INDEXES,
            (
                "idx_webhook_outbox_drain,idx_webhook_outbox_event",
                "idx_webhook_outbox_drain,idx_webhook_outbox_event",
                "idx_webhook_outbox_drain,idx_webhook_outbox_event"
            )
        );
    }

    /// Runs `20261220000000_webhook_outbox_drain_index` down and up again on `$conn`; `$drain`
    /// selects the drain index's definition.
    macro_rules! drain_index_round_trip {
        ($conn:ty, $c:expr, $migrations:expr, $indexes:expr, $drain:literal, $predicate:literal) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261220000000"))
                .expect("webhook_outbox_drain_index migration");
            let text = |c: &mut $conn, sql: &str| -> String {
                diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                    "({sql})"
                )))
                .get_result(c)
                .unwrap()
            };
            let (up, down) = (
                "idx_webhook_outbox_drain,idx_webhook_outbox_event",
                "idx_webhook_outbox_event,idx_webhook_outbox_state_next",
            );
            assert_eq!(text(c, $indexes), up);
            assert!(text(c, $drain).ends_with($predicate));
            c.revert_migration(&**m).unwrap();
            assert_eq!(text(c, $indexes), down);
            c.run_migration(&**m).unwrap();
            assert_eq!(text(c, $indexes), up);
            assert!(text(c, $drain).ends_with($predicate));
        }};
    }

    #[test]
    fn the_drain_index_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        drain_index_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            SQLITE_OUTBOX_INDEXES,
            "SELECT sql FROM sqlite_master WHERE name = 'idx_webhook_outbox_drain'",
            "(state, next_attempt_at) WHERE delivered_at IS NULL"
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_drain_index_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        drain_index_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            POSTGRES_OUTBOX_INDEXES,
            "SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_webhook_outbox_drain'",
            "(state, next_attempt_at) WHERE (delivered_at IS NULL)"
        );
    }

    fn sqlite_indexes_among(names: &str) -> String {
        format!(
            "SELECT COALESCE(group_concat(name, ','), '') FROM (SELECT name FROM sqlite_master \
             WHERE type = 'index' AND name IN ({names}) ORDER BY name)"
        )
    }

    fn postgres_indexes_among(names: &str) -> String {
        format!(
            "SELECT COALESCE(string_agg(indexname, ',' ORDER BY indexname), '') FROM pg_indexes \
             WHERE indexname IN ({names})"
        )
    }

    /// Runs the migration whose name starts with `$version` down and up again on `$conn`;
    /// `$indexes` selects the index names it leaves behind, `$up` and `$down` are those names.
    macro_rules! index_migration_round_trip {
        ($conn:ty, $c:expr, $migrations:expr, $version:literal, $indexes:expr, $up:expr, $down:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with($version))
                .expect("the migration");
            let names = |c: &mut $conn| -> String {
                diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                    "({})",
                    $indexes
                )))
                .get_result(c)
                .unwrap()
            };
            assert_eq!(names(c), $up);
            c.revert_migration(&**m).unwrap();
            assert_eq!(names(c), $down);
            c.run_migration(&**m).unwrap();
            assert_eq!(names(c), $up);
        }};
    }

    #[test]
    fn the_audit_indexes_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        index_migration_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            "20261219000000",
            sqlite_indexes_among("'idx_audit_org', 'idx_audit_target_id'"),
            "idx_audit_org,idx_audit_target_id",
            ""
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_audit_indexes_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        index_migration_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            "20261219000000",
            postgres_indexes_among("'idx_audit_org', 'idx_audit_target_id'"),
            "idx_audit_org,idx_audit_target_id",
            ""
        );
    }

    const LOGIN_CREATED_INDEXES: &str = "'idx_audit_target', 'idx_hydra_consent_grants_created_at', \
        'idx_hydra_login_sessions_created_at'";

    #[test]
    fn the_login_indexes_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        index_migration_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            "20261223000000",
            sqlite_indexes_among(LOGIN_CREATED_INDEXES),
            "idx_hydra_consent_grants_created_at,idx_hydra_login_sessions_created_at",
            "idx_audit_target"
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_login_indexes_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        index_migration_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            "20261223000000",
            postgres_indexes_among(LOGIN_CREATED_INDEXES),
            "idx_hydra_consent_grants_created_at,idx_hydra_login_sessions_created_at",
            "idx_audit_target"
        );
    }

    #[test]
    fn the_claim_org_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        index_migration_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            "20261228000000",
            "SELECT COALESCE(group_concat(name, ','), '') FROM \
             pragma_table_info('oauth_client_metadata') WHERE name = 'claim_org'",
            "claim_org",
            ""
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_claim_org_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        index_migration_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            "20261228000000",
            "SELECT COALESCE(string_agg(column_name, ','), '') FROM information_schema.columns \
             WHERE table_name = 'oauth_client_metadata' AND column_name = 'claim_org'",
            "claim_org",
            ""
        );
    }

    #[test]
    fn the_slug_tombstones_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        index_migration_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            "20261228000001",
            "SELECT COALESCE(group_concat(name, ','), '') FROM sqlite_master \
             WHERE type = 'table' AND name = 'org_slug_tombstones'",
            "org_slug_tombstones",
            ""
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_slug_tombstones_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        index_migration_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            "20261228000001",
            "SELECT COALESCE(string_agg(tablename, ','), '') FROM pg_tables \
             WHERE tablename = 'org_slug_tombstones'",
            "org_slug_tombstones",
            ""
        );
    }

    const APP_AUTHORIZATION_INDEXES: &str =
        "'idx_app_authorizations_client_id', 'idx_hydra_consent_grants_client_id'";

    #[test]
    fn the_app_authorizations_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        index_migration_round_trip!(
            SqliteConnection,
            &mut c,
            SQLITE_MIGRATIONS,
            "20261228000002",
            format!(
                "SELECT ({}) || (SELECT COALESCE(group_concat(name, ','), '') FROM \
                 pragma_table_info('oauth_client_metadata') WHERE name = 'grants_outdated')",
                sqlite_indexes_among(APP_AUTHORIZATION_INDEXES)
            ),
            "idx_app_authorizations_client_id,idx_hydra_consent_grants_client_idgrants_outdated",
            ""
        );
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_app_authorizations_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        index_migration_round_trip!(
            PgConnection,
            &mut c,
            POSTGRES_MIGRATIONS,
            "20261228000002",
            format!(
                "SELECT ({}) || (SELECT COALESCE(string_agg(column_name, ','), '') FROM \
                 information_schema.columns WHERE table_name = 'oauth_client_metadata' \
                 AND column_name = 'grants_outdated')",
                postgres_indexes_among(APP_AUTHORIZATION_INDEXES)
            ),
            "idx_app_authorizations_client_id,idx_hydra_consent_grants_client_idgrants_outdated",
            ""
        );
    }

    /// Runs `20261228000003_logout_request_hinted` down and up again on `$conn` with requests
    /// written before it.
    macro_rules! logout_request_hinted_backfill {
        ($conn:ty, $c:expr, $migrations:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261228000003"))
                .expect("logout_request_hinted migration");
            c.revert_migration(&**m).unwrap();
            let hinted = "SELECT hinted FROM oauth_logout_requests";
            assert!(diesel::sql_query(hinted).execute(c).is_err());
            let suffix = uuid::Uuid::new_v4();
            for (id, client_id) in [("app", "'app'"), ("own", "NULL")] {
                diesel::sql_query(format!(
                    "INSERT INTO oauth_logout_requests (id, challenge_hash, client_id, sid, \
                     subject, created_at, expires_at) VALUES ('{id}-{suffix}', '{id}-{suffix}', \
                     {client_id}, 's', 'ann', 't', 't')"
                ))
                .execute(c)
                .unwrap();
            }
            c.run_migration(&**m).unwrap();
            for (id, expected) in [("app", 1), ("own", 0)] {
                let got: i32 =
                    diesel::select(diesel::dsl::sql::<diesel::sql_types::Integer>(&format!(
                        "(SELECT hinted FROM oauth_logout_requests WHERE id = '{id}-{suffix}')"
                    )))
                    .get_result(c)
                    .unwrap();
                assert_eq!(got, expected, "{id}");
            }
            diesel::sql_query(format!(
                "DELETE FROM oauth_logout_requests WHERE id LIKE '%-{suffix}'"
            ))
            .execute(c)
            .unwrap();
        }};
    }

    #[test]
    fn the_logout_request_hinted_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        logout_request_hinted_backfill!(SqliteConnection, &mut c, SQLITE_MIGRATIONS);
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_logout_request_hinted_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        logout_request_hinted_backfill!(PgConnection, &mut c, POSTGRES_MIGRATIONS);
    }

    /// Runs `20261228000004_sortello_template_slug` down and up again on `$conn` with clients
    /// written before it.
    macro_rules! sortello_template_slug_round_trip {
        ($conn:ty, $c:expr, $migrations:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261228000004"))
                .expect("sortello_template_slug migration");
            c.revert_migration(&**m).unwrap();
            let suffix = uuid::Uuid::new_v4();
            for slug in ["kenning", "stackpit"] {
                diesel::sql_query(format!(
                    "INSERT INTO oauth_client_metadata (client_id, verification, source, \
                     created_at, org_id, template_slug) VALUES ('{slug}-{suffix}', 'verified', \
                     'admin', 't', 'default', '{slug}')"
                ))
                .execute(c)
                .unwrap();
            }
            let slug = |c: &mut $conn, client: &str| -> String {
                diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                    "(SELECT template_slug FROM oauth_client_metadata \
                     WHERE client_id = '{client}-{suffix}')"
                )))
                .get_result(c)
                .unwrap()
            };
            c.run_migration(&**m).unwrap();
            assert_eq!(slug(c, "kenning"), "sortello");
            assert_eq!(slug(c, "stackpit"), "stackpit");
            c.revert_migration(&**m).unwrap();
            assert_eq!(slug(c, "kenning"), "kenning");
            assert_eq!(slug(c, "stackpit"), "stackpit");
            c.run_migration(&**m).unwrap();
            diesel::sql_query(format!(
                "DELETE FROM oauth_client_metadata WHERE client_id LIKE '%-{suffix}'"
            ))
            .execute(c)
            .unwrap();
        }};
    }

    #[test]
    fn the_sortello_slug_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        sortello_template_slug_round_trip!(SqliteConnection, &mut c, SQLITE_MIGRATIONS);
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_sortello_slug_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        sortello_template_slug_round_trip!(PgConnection, &mut c, POSTGRES_MIGRATIONS);
    }

    /// Runs `20261228000002_app_authorizations` down and up again on `$conn` with grants written
    /// before it.
    macro_rules! app_authorizations_backfill {
        ($conn:ty, $c:expr, $migrations:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261228000002"))
                .expect("app_authorizations migration");
            c.revert_migration(&**m).unwrap();
            let client = format!("c-{}", uuid::Uuid::new_v4());
            let mut statements = vec![format!(
                "INSERT INTO oauth_clients (client_id, token_endpoint_auth_method, extra, \
                 created_at, updated_at) VALUES ('{client}', 'none', '{{}}', 't', 't')"
            )];
            for (n, subject, at) in [(1, "ann", "t2"), (2, "ann", "t1"), (3, "bob", "t3")] {
                statements.push(format!(
                    "INSERT INTO oauth_consent_grants (id, client_id, subject, session_id, \
                     scope, audience, id_token_claims, access_token_claims, remember, skipped, \
                     handled_at) VALUES ('{client}-{n}', '{client}', '{subject}', 'sid', '[]', \
                     '[]', '{{}}', '{{}}', 0, 0, '{at}')"
                ));
            }
            for statement in statements {
                diesel::sql_query(statement).execute(c).unwrap();
            }
            c.run_migration(&**m).unwrap();
            for (subject, first) in [("ann", "t1"), ("bob", "t3")] {
                let at: String =
                    diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                        "(SELECT authorized_at FROM app_authorizations \
                         WHERE client_id = '{client}' AND subject = '{subject}')"
                    )))
                    .get_result(c)
                    .unwrap();
                assert_eq!(at, first, "{subject}");
            }
            for table in ["app_authorizations", "oauth_clients"] {
                diesel::sql_query(format!("DELETE FROM {table} WHERE client_id = '{client}'"))
                    .execute(c)
                    .unwrap();
            }
        }};
    }

    #[test]
    fn the_app_authorizations_migration_copies_the_grants_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        app_authorizations_backfill!(SqliteConnection, &mut c, SQLITE_MIGRATIONS);
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_app_authorizations_migration_copies_the_grants_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        app_authorizations_backfill!(PgConnection, &mut c, POSTGRES_MIGRATIONS);
    }

    #[tokio::test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    async fn a_terminated_postgres_connection_is_replaced_before_use() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let db = DbPool::init(&DatabaseConfig {
            url: url.clone(),
            max_connections: Some(1),
            ..Default::default()
        })
        .unwrap();
        let DbPool::Postgres(pool) = &db else {
            panic!("a postgres url");
        };
        let backend = diesel::dsl::sql::<diesel::sql_types::Integer>("pg_backend_pid()");
        let conn = pool.get().await.unwrap();
        let pid: i32 = conn
            .interact(move |c| diesel::select(backend).get_result(c))
            .await
            .unwrap()
            .unwrap();
        drop(conn);

        let mut other = PgConnection::establish(&url).unwrap();
        let ended: bool = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(&format!(
            "pg_terminate_backend({pid}, 5000)"
        )))
        .get_result(&mut other)
        .unwrap();
        assert!(ended);
        db.ping().await.unwrap();
    }

    /// Runs `20261219000001_oauth_signing_key_activation` down and up again on `$conn` with an
    /// active and a pending key.
    macro_rules! signing_key_activation_round_trip {
        ($conn:ty, $c:expr, $migrations:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261219000001"))
                .expect("oauth_signing_key_activation migration");
            let count = |c: &mut $conn, filter: String| -> i64 {
                diesel::select(diesel::dsl::sql::<BigInt>(&format!(
                    "(SELECT COUNT(*) FROM oauth_signing_keys WHERE {filter})"
                )))
                .get_result(c)
                .unwrap()
            };
            let suffix = uuid::Uuid::new_v4();
            let (active, pending) = (format!("a-{suffix}"), format!("p-{suffix}"));
            let alg = format!("T{suffix}");
            let now = now_rfc3339();
            let insert = |kid: &str, status: &str, activate_at: &str| {
                format!(
                    "INSERT INTO oauth_signing_keys (kid, alg, public_jwk, private_sealed, status, \
                     created_at, retired_at, activate_at) VALUES ('{kid}', '{alg}', '{{}}', 'x', \
                     '{status}', '{now}', NULL, {activate_at})"
                )
            };
            diesel::sql_query(insert(&active, "active", "NULL"))
                .execute(c)
                .unwrap();
            diesel::sql_query(insert(&pending, "pending", &format!("'{now}'")))
                .execute(c)
                .unwrap();
            let second = insert(&format!("q-{suffix}"), "pending", &format!("'{now}'"));
            assert!(diesel::sql_query(&second).execute(c).is_err());

            c.revert_migration(&**m).unwrap();
            assert_eq!(
                count(
                    c,
                    format!(
                        "kid = '{pending}' AND status = 'retired' AND retired_at LIKE '____-__-__T__:__:__.000000+00:00'"
                    )
                ),
                1
            );
            assert_eq!(count(c, format!("kid = '{active}' AND status = 'active'")), 1);

            c.run_migration(&**m).unwrap();
            assert_eq!(count(c, format!("alg = '{alg}' AND activate_at IS NULL")), 2);
            diesel::sql_query(format!("DELETE FROM oauth_signing_keys WHERE alg = '{alg}'"))
                .execute(c)
                .unwrap();
        }};
    }

    #[test]
    fn the_signing_key_activation_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        signing_key_activation_round_trip!(SqliteConnection, &mut c, SQLITE_MIGRATIONS);
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_signing_key_activation_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        signing_key_activation_round_trip!(PgConnection, &mut c, POSTGRES_MIGRATIONS);
    }

    /// Runs `20261221000000_oauth_grant_claims` down and up again on `$conn` with a grant written
    /// before it.
    macro_rules! grant_claims_round_trip {
        ($conn:ty, $c:expr, $migrations:expr) => {{
            let c: &mut $conn = $c;
            c.run_pending_migrations($migrations).unwrap();
            let all = MigrationSource::<<$conn as Connection>::Backend>::migrations(&$migrations)
                .unwrap();
            let m = all
                .iter()
                .find(|m| m.name().to_string().starts_with("20261221000000"))
                .expect("oauth_grant_claims migration");
            let suffix = uuid::Uuid::new_v4();
            let (client, grant) = (format!("c-{suffix}"), format!("g-{suffix}"));
            let now = now_rfc3339();
            let column = |c: &mut $conn, name: &str| -> String {
                diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
                    "(SELECT {name} FROM oauth_consent_grants WHERE id = '{grant}')"
                )))
                .get_result(c)
                .unwrap()
            };

            c.revert_migration(&**m).unwrap();
            diesel::sql_query(format!(
                "INSERT INTO oauth_clients (client_id, token_endpoint_auth_method, extra, \
                 created_at, updated_at) VALUES ('{client}', 'none', '{{}}', '{now}', '{now}')"
            ))
            .execute(c)
            .unwrap();
            diesel::sql_query(format!(
                "INSERT INTO oauth_consent_grants (id, client_id, subject, session_id, scope, \
                 audience, id_token_claims, access_token_claims, remember, skipped, handled_at) \
                 VALUES ('{grant}', '{client}', 'alice', 'sid', '[]', '[]', '{{}}', '{{}}', 1, 0, \
                 '{now}')"
            ))
            .execute(c)
            .unwrap();

            c.run_migration(&**m).unwrap();
            let names = column(c, "granted_claims");
            let values = column(c, "userinfo_claims");
            assert_eq!(
                serde_json::from_str::<crate::oauth::claims_request::ClaimNames>(&names).unwrap(),
                crate::oauth::claims_request::ClaimNames::default()
            );
            assert_eq!(values, "{}");

            c.revert_migration(&**m).unwrap();
            assert!(
                diesel::sql_query("SELECT granted_claims FROM oauth_consent_grants")
                    .execute(c)
                    .is_err()
            );
            c.run_migration(&**m).unwrap();
            diesel::sql_query(format!(
                "DELETE FROM oauth_clients WHERE client_id = '{client}'"
            ))
            .execute(c)
            .unwrap();
        }};
    }

    #[test]
    fn the_grant_claims_migration_goes_down_and_up_on_sqlite() {
        let mut c = SqliteConnection::establish(":memory:").unwrap();
        grant_claims_round_trip!(SqliteConnection, &mut c, SQLITE_MIGRATIONS);
    }

    #[test]
    #[ignore = "needs FORSETI_TEST_POSTGRES_URL"]
    fn the_grant_claims_migration_goes_down_and_up_on_postgres() {
        let url = std::env::var("FORSETI_TEST_POSTGRES_URL").expect("FORSETI_TEST_POSTGRES_URL");
        let mut c = PgConnection::establish(&url).unwrap();
        grant_claims_round_trip!(PgConnection, &mut c, POSTGRES_MIGRATIONS);
    }

    fn at(nanos: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
            .unwrap()
            .with_nanosecond(nanos)
            .unwrap()
    }

    #[test]
    fn rfc3339_is_fixed_width_with_offset() {
        let s = rfc3339(at(0));
        assert_eq!(s, "2026-01-01T00:00:00.000000+00:00");
        assert_eq!(s.len(), 32);
        assert!(now_rfc3339().ends_with("+00:00"));
        assert_eq!(now_rfc3339().len(), 32);
    }

    #[test]
    fn rfc3339_truncates_nanos_to_micros() {
        assert_eq!(rfc3339(at(123_456_789)), "2026-01-01T00:00:00.123456+00:00");
    }

    #[test]
    fn rfc3339_one_microsecond_apart_sorts_in_order() {
        assert!(rfc3339(at(999_000)) < rfc3339(at(1_000_000)));
        assert!(rfc3339(at(1_000)) < rfc3339(at(2_000)));
    }

    #[test]
    fn legacy_spellings_sort_at_or_before_same_instant() {
        let no_fraction = "2026-01-01T00:00:00+00:00";
        let short_fraction = "2026-01-01T00:00:00.123+00:00";
        let micros = "2026-01-01T00:00:00.123000+00:00";
        assert!(no_fraction < short_fraction);
        assert!(short_fraction < micros);
        assert_eq!(rfc3339(at(123_000_000)), micros);
        let legacy_nanos = "2026-01-01T00:00:00.123456789+00:00";
        assert!(rfc3339(at(123_456_789)).as_str() < legacy_nanos);
        assert!(legacy_nanos < rfc3339(at(123_457_000)).as_str());
    }
}
