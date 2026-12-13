//! The first agents of one person, exchanged at the same moment on connections of their own, as the application runs
//! them. MySQL and MariaDB count a person's grants under a lock on the gap where their first one goes, which two
//! exchanges can both take and then wait on each other: the database ends one of them, and it starts again.
//!
//! Its own binary on a database of its own: the other tests run each on one connection of its own, in a transaction
//! that never commits, where two exchanges can't meet. What the exchanges commit stays out of the database at
//! `DATABASE_URL` and out of the tests' copies of it, as the test drops its database before it checks anything.

mod common;

use common::{User, agent, consent, exchange};
use laravel::db::{self, Driver};
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_oauth::connections_of;

/// The test's own database, next to the one at `DATABASE_URL`. A run that panicked leaves it, and the next run drops it
/// before it starts.
const DATABASE: &str = "oauth_first_grants";

/// The application at `DATABASE_URL`, which only makes and drops the test's database.
fn beside_the_test_database() -> Application {
    common::on_its_own_connections(common::provider()).create()
}

/// The application on the test's database, each request on a connection of its own. What the limits count stays in
/// the memory of this run: a database keeps what it stores, and the requests of runs one after another would add up
/// from one address.
fn on_the_test_database() -> Application {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let (server, _) = url.rsplit_once('/').unwrap_or((url.as_str(), ""));
    common::on_its_own_connections(common::provider())
        .with_env("DATABASE_URL", format!("{server}/{DATABASE}"))
        .with_env("CACHE_STORE", "memory")
        .create()
}

#[laravel::test(app = beside_the_test_database)]
async fn the_first_agents_of_a_person_exchanged_at_once_are_both_connected(_app: Application) -> laravel::Result<()> {
    if !matches!(db::default_connection()?.driver(), Driver::MySql | Driver::MariaDb) {
        return Ok(());
    }
    db::query!("DROP DATABASE IF EXISTS oauth_first_grants")
        .statement()
        .await?;
    db::query!("CREATE DATABASE oauth_first_grants").statement().await?;

    let app = on_the_test_database();
    let exchanged = app.scope(async || exchange_the_first_two_codes(&app).await).await;
    drop(app);
    db::query!("DROP DATABASE oauth_first_grants").statement().await?;

    for (statuses, connected) in exchanged? {
        assert_eq!(statuses, [200, 200]);
        assert_eq!(connected, 2);
    }

    Ok(())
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
