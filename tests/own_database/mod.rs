//! A database of a test's own, next to the one at `DATABASE_URL`, for requests that run each on a connection of its
//! own, as the application runs them. The other tests run each on one connection of its own, in a transaction that
//! never commits, where two requests can't meet. What the requests commit stays out of the database at `DATABASE_URL`
//! and out of the tests' copies of it, as the test drops its database before it checks anything. The database is named
//! for the test and the process, so that runs on the same server at once don't share it.

use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;

use crate::common;

/// The application at `DATABASE_URL`, which only makes and drops the test's database.
pub fn beside_the_test_database() -> Application {
    common::on_its_own_connections(common::provider()).create()
}

/// The test's own database: its name begins with the test's prefix and ends in the process id.
pub struct OwnDatabase {
    name: String,
}

impl OwnDatabase {
    /// Makes the database, after dropping those that runs which panicked left behind; on SQLite, which keeps each
    /// database in a file of its own, none.
    #[expect(clippy::print_stderr, reason = "a test that runs nothing on this database says so")]
    pub async fn make(prefix: &str) -> laravel::Result<Option<Self>> {
        if db::default_connection()?.driver() == Driver::Sqlite {
            eprintln!("skipped on SQLite: one transaction writes at a time there, so nothing waits for a row");
            return Ok(None);
        }
        drop_the_databases_runs_left(prefix).await?;
        let name = format!("{prefix}{}", std::process::id());
        run(&format!("CREATE DATABASE {name}")).await?;

        Ok(Some(Self { name }))
    }

    /// The application on this database, each request on a connection of its own. What the limits count stays in
    /// the memory of this run: a database keeps what it stores, and the requests of runs one after another would add
    /// up from one address.
    pub fn application(&self) -> Application {
        self.application_with(|application| application)
    }

    /// [`application`](Self::application), changed by `change`.
    pub fn application_with(&self, change: impl FnOnce(ApplicationBuilder) -> ApplicationBuilder) -> Application {
        let url = std::env::var("DATABASE_URL").unwrap_or_default();
        let application = common::on_its_own_connections(common::provider())
            .with_env("DATABASE_URL", database_url_named(&url, &self.name))
            .with_env("CACHE_STORE", "memory");

        change(application).create()
    }

    pub async fn drop(self) -> laravel::Result<()> {
        drop_database(&self.name).await
    }
}

/// `url` with the database `name` in place of its own; what follows the path, such as `?ssl-mode=…`, stays.
pub fn database_url_named(url: &str, name: &str) -> String {
    let (address, parameters) = url.split_at(url.find('?').unwrap_or(url.len()));
    let server = address.rsplit_once('/').map_or(address, |(server, _)| server);

    format!("{server}/{name}{parameters}")
}

/// Whether `name` is a database a test with `prefix` made: its prefix and a process id, nothing a query could be made
/// of.
pub fn is_a_test_database(prefix: &str, name: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Drops the databases of earlier runs that panicked: those nobody is connected to, as a run at the same time on the
/// same server is to its own.
async fn drop_the_databases_runs_left(prefix: &str) -> laravel::Result<()> {
    let pattern = format!("{}%", prefix.replace('_', "\\_"));
    let left: Vec<(String,)> = if db::default_connection()?.driver() == Driver::Postgres {
        db::query!(
            "SELECT datname::text FROM pg_database WHERE datname LIKE {pattern}
             AND datname NOT IN (SELECT datname FROM pg_stat_activity WHERE datname IS NOT NULL)"
        )
        .select_as()
        .await?
    } else {
        db::query!(
            "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE {pattern}
             AND SCHEMA_NAME NOT IN (SELECT DB FROM information_schema.PROCESSLIST WHERE DB IS NOT NULL)"
        )
        .select_as()
        .await?
    };
    for (database,) in left.iter().filter(|(name,)| is_a_test_database(prefix, name)) {
        drop_database(database).await?;
    }

    Ok(())
}

/// Drops `name`; Postgres ends the connections the application's pool may still hold to it.
async fn drop_database(name: &str) -> laravel::Result<()> {
    if db::default_connection()?.driver() == Driver::Postgres {
        run(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")).await
    } else {
        run(&format!("DROP DATABASE IF EXISTS {name}")).await
    }
}

/// Runs `sql`, a statement on a database's name, which no query can bind.
async fn run(sql: &str) -> laravel::Result<()> {
    db::default_connection()?
        .query(AssertSqlSafe(sql.to_owned()))
        .statement()
        .await?;

    Ok(())
}
