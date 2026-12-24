//! The first agents of one person, exchanged at the same moment on connections of their own, as the application runs
//! them. MySQL and MariaDB count a person's grants under a lock on the gap where their first one goes, which two
//! exchanges can both take and then wait on each other: the database ends one of them, and it starts again.

mod common;
mod own_database;

use common::{User, agent, consent, exchange};
use laravel::db::{self, Driver};
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_oauth::connections_of;
use own_database::{OwnDatabase, beside_the_test_database, database_url_named, is_a_test_database};

/// The beginning of the name of the test's own database, next to the one at `DATABASE_URL`.
const PREFIX: &str = "oauth_first_grants_";

#[laravel::test(app = beside_the_test_database)]
#[expect(clippy::print_stderr, reason = "a test that runs nothing on this database says so")]
async fn the_first_agents_of_a_person_exchanged_at_once_are_both_connected(_app: Application) -> laravel::Result<()> {
    if !matches!(db::default_connection()?.driver(), Driver::MySql | Driver::MariaDb) {
        eprintln!("skipped: only MySQL and MariaDB lock the gap where a first grant goes");
        return Ok(());
    }
    let Some(database) = OwnDatabase::make(PREFIX).await? else {
        return Ok(());
    };

    let app = database.application();
    let exchanged = app.scope(async || exchange_the_first_two_codes(&app).await).await;
    drop(app);
    database.drop().await?;

    for (statuses, connected) in exchanged? {
        assert_eq!(statuses, [200, 200]);
        assert_eq!(connected, 2);
    }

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
    assert!(is_a_test_database(PREFIX, "oauth_first_grants_4242"));
    assert!(!is_a_test_database(PREFIX, "oauth_first_grants_"));
    assert!(!is_a_test_database(
        PREFIX,
        "oauth_first_grants_1; DROP DATABASE laravel"
    ));
    assert!(!is_a_test_database(PREFIX, "oauth_first_grants"));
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
