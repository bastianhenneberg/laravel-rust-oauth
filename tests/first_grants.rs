//! The first agents of one person, exchanged at the same moment on connections of their own, as the application runs
//! them. MySQL and MariaDB count a person's grants under a lock on the gap where their first one goes, which two
//! exchanges can both take and then wait on each other: the database ends one of them, and it starts again.
//!
//! Its own binary on a database of its own: the other tests run each on one connection of its own, in a transaction
//! that never commits, where two exchanges can't meet. What the exchanges commit stays out of the database at
//! `DATABASE_URL` and out of the tests' copies of it, as the test drops its database before it checks anything. The
//! database is named for the process, so that runs on the same server at once don't share it.

mod common;

use common::{User, agent, consent, exchange};
use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_oauth::connections_of;

/// The beginning of the name of the test's own database, next to the one at `DATABASE_URL`.
const PREFIX: &str = "oauth_first_grants_";

/// The test's own database in this process.
fn test_database() -> String {
    format!("{PREFIX}{}", std::process::id())
}

/// `url` with the database `name` in place of its own; what follows the path, such as `?ssl-mode=…`, stays.
fn database_url_named(url: &str, name: &str) -> String {
    let (address, parameters) = url.split_at(url.find('?').unwrap_or(url.len()));
    let server = address.rsplit_once('/').map_or(address, |(server, _)| server);

    format!("{server}/{name}{parameters}")
}

/// The application at `DATABASE_URL`, which only makes and drops the test's database.
fn beside_the_test_database() -> Application {
    common::on_its_own_connections(common::provider()).create()
}

/// The application on the test's database, each request on a connection of its own. What the limits count stays in
/// the memory of this run: a database keeps what it stores, and the requests of runs one after another would add up
/// from one address.
fn on_the_test_database() -> Application {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    common::on_its_own_connections(common::provider())
        .with_env("DATABASE_URL", database_url_named(&url, &test_database()))
        .with_env("CACHE_STORE", "memory")
        .create()
}

#[laravel::test(app = beside_the_test_database)]
async fn the_first_agents_of_a_person_exchanged_at_once_are_both_connected(_app: Application) -> laravel::Result<()> {
    if !matches!(db::default_connection()?.driver(), Driver::MySql | Driver::MariaDb) {
        return Ok(());
    }
    drop_the_databases_runs_left().await?;
    let database = test_database();
    run(&format!("CREATE DATABASE {database}")).await?;

    let app = on_the_test_database();
    let exchanged = app.scope(async || exchange_the_first_two_codes(&app).await).await;
    drop(app);
    run(&format!("DROP DATABASE {database}")).await?;

    for (statuses, connected) in exchanged? {
        assert_eq!(statuses, [200, 200]);
        assert_eq!(connected, 2);
    }

    Ok(())
}

/// Drops the databases of earlier runs that panicked: those nobody is connected to, as a run at the same time on the
/// same server is to its own.
async fn drop_the_databases_runs_left() -> laravel::Result<()> {
    let pattern = format!("{}%", PREFIX.replace('_', "\\_"));
    let left: Vec<(String,)> = db::query!(
        "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE {pattern}
         AND SCHEMA_NAME NOT IN (SELECT DB FROM information_schema.PROCESSLIST WHERE DB IS NOT NULL)"
    )
    .select_as()
    .await?;
    for (database,) in left.iter().filter(|(name,)| is_a_test_database(name)) {
        run(&format!("DROP DATABASE IF EXISTS {database}")).await?;
    }

    Ok(())
}

/// Whether `name` is a database this test made: its prefix and a process id, nothing a query could be made of.
fn is_a_test_database(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Runs `sql`, a statement on a database's name, which no query can bind.
async fn run(sql: &str) -> laravel::Result<()> {
    db::default_connection()?
        .query(AssertSqlSafe(sql.to_owned()))
        .statement()
        .await?;

    Ok(())
}

#[test]
fn the_database_is_named_in_the_url_without_losing_its_parameters() {
    assert_eq!(
        database_url_named("mysql://root:secret@db:3306/laravel?ssl-mode=disabled&a=b/c", "other"),
        "mysql://root:secret@db:3306/other?ssl-mode=disabled&a=b/c"
    );
    assert_eq!(
        database_url_named("mariadb://root@db/laravel", "other"),
        "mariadb://root@db/other"
    );
}

#[test]
fn only_a_prefix_and_a_process_id_name_a_test_database() {
    assert!(is_a_test_database("oauth_first_grants_4242"));
    assert!(!is_a_test_database("oauth_first_grants_"));
    assert!(!is_a_test_database("oauth_first_grants_1; DROP DATABASE laravel"));
    assert!(!is_a_test_database("oauth_first_grants"));
}

/// Ten people, each with two codes exchanged at once: the answers, and how many agents each has connected after.
async fn exchange_the_first_two_codes(app: &Application) -> laravel::Result<Vec<(Vec<u16>, usize)>> {
    app.command("migrate --force").await.assert_successful();
    let client = agent().await?;

    let mut exchanged = Vec::new();
    for _ in 0..10 {
        let person = User::named("Twin").await?;
        let codes = vec![
            consent(app, &person, &client, "notes", &["notes"]).await,
            consent(app, &person, &client, "notes", &["notes"]).await,
        ];

        let statuses = task::map(codes, 2, async |code: String| {
            Ok::<_, laravel::Error>(exchange(app, &client, &code).await.status().as_u16())
        })
        .await?;
        exchanged.push((statuses, connections_of(&person).await?.len()));
    }

    Ok(exchanged)
}
