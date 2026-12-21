//! The queries the package's work costs, with few and with many of what it reads. Its own binary, as `db::listen` hears
//! every query of the process.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::{User, agent, consent, exchange};
use laravel::testing::prelude::*;
use laravel_rust_oauth::Client;

/// Counts the queries while `counting` is set.
fn count_queries() -> (Arc<AtomicUsize>, Arc<AtomicBool>) {
    let queries = Arc::new(AtomicUsize::new(0));
    let counting = Arc::new(AtomicBool::new(false));
    let (counter, listening) = (Arc::clone(&queries), Arc::clone(&counting));
    laravel::db::listen(move |_| {
        if listening.load(Ordering::SeqCst) {
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });

    (queries, counting)
}

/// The queries of the page of connected agents for `ada`, as JSON and, with the pages, as a page; each counted on a
/// second visit.
async fn connections_cost(app: &Application, ada: &User) -> Vec<(&'static str, usize)> {
    let (queries, counting) = count_queries();
    let mut costs = Vec::new();
    for (answer, accept) in [("json", "application/json"), ("page", "text/html")] {
        if answer == "page" && !cfg!(feature = "ui") {
            continue;
        }
        let visit = async || {
            app.get("/oauth/connections")
                .acting_as(ada)
                .header("accept", accept)
                .await
                .assert_ok();
        };
        visit().await;
        queries.store(0, Ordering::SeqCst);
        counting.store(true, Ordering::SeqCst);
        visit().await;
        counting.store(false, Ordering::SeqCst);
        costs.push((answer, queries.load(Ordering::SeqCst)));
    }

    costs
}

#[laravel::test(app = common::create)]
async fn the_connected_agents_cost_the_same_queries_however_many_agents_there_are(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let connect = async |client: &Client| {
        let code = consent(&app, &ada, client, "notes", &["notes"]).await;
        exchange(&app, client, &code).await.assert_ok();
    };
    connect(&agent().await?).await;
    let one = connections_cost(&app, &ada).await;

    for _ in 0..2 {
        connect(&agent().await?).await;
    }
    let three = connections_cost(&app, &ada).await;

    assert_eq!(three, one);
    // The grants and their clients.
    assert!(one.iter().all(|(_, used)| *used == 2), "{one:?}");

    Ok(())
}
