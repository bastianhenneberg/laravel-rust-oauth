//! The first agents of one person, exchanged at the same moment on connections of their own, as the application runs
//! them. MySQL and MariaDB count a person's grants under a lock on the gap where their first one goes, which two
//! exchanges can both take and then wait on each other: the database ends one of them, and it starts again.
//!
//! Its own binary on the database at `DATABASE_URL` itself: the other tests run each on one connection of its own, in a
//! transaction that never commits, where two exchanges can't meet.

mod common;

use common::{User, agent, consent, exchange};
use laravel::db::{self, Driver};
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_oauth::connections_of;

// What the limits count stays in the memory of this run: the database keeps what it stores, and the requests of
// runs one after another would add up from one address.
fn on_its_own_connections() -> Application {
    common::on_its_own_connections(common::provider())
        .with_env("CACHE_STORE", "memory")
        .create()
}

#[laravel::test(app = on_its_own_connections)]
async fn the_first_agents_of_a_person_exchanged_at_once_are_both_connected(app: Application) -> laravel::Result<()> {
    if !matches!(db::default_connection()?.driver(), Driver::MySql | Driver::MariaDb) {
        return Ok(());
    }
    app.command("migrate --force").await.assert_successful();
    let client = agent().await?;

    for _ in 0..10 {
        let person = User::named("Twin").await?;
        let codes = vec![
            consent(&app, &person, &client, "notes", &["notes"]).await,
            consent(&app, &person, &client, "notes", &["notes"]).await,
        ];

        let statuses = task::map(codes, 2, async |code: String| {
            Ok::<_, laravel::Error>(exchange(&app, &client, &code).await.status().as_u16())
        })
        .await?;

        assert_eq!(statuses, [200, 200]);
        assert_eq!(connections_of(&person).await?.len(), 2);
    }

    Ok(())
}
