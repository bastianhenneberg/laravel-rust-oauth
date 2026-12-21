//! The queries removing a holder's clients costs, with one client and with many. Its own binary, with this one test:
//! `db::listen` hears every query of the process, also those of another test running at the same time.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::{ServiceAccount, service_with_clients};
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

#[laravel::test(app = common::create)]
async fn removing_the_clients_of_a_holder_costs_the_same_queries_for_one_as_for_many(
    app: Application,
) -> laravel::Result<()> {
    let (queries, counting) = count_queries();
    let cost = async |account: ServiceAccount, removed: u64| -> laravel::Result<usize> {
        queries.store(0, Ordering::SeqCst);
        counting.store(true, Ordering::SeqCst);
        assert_eq!(Client::remove_acting_for_holder(&account).await?, removed);
        counting.store(false, Ordering::SeqCst);

        Ok(queries.load(Ordering::SeqCst))
    };

    let one = cost(service_with_clients(&app, "One", 1, 0).await?, 1).await?;
    let four = cost(service_with_clients(&app, "Four", 4, 0).await?, 4).await?;
    // A savepoint, the clients, their grants, deleting the clients, the release.
    assert_eq!((one, four), (5, 5));

    // Each grant still ends on its own, as `Grant::revoke` ends it.
    let one_grant = cost(service_with_clients(&app, "Granted once", 3, 1).await?, 3).await?;
    let three_grants = cost(service_with_clients(&app, "Granted thrice", 3, 3).await?, 3).await?;
    let per_grant = one_grant - one;
    assert_eq!(three_grants, one + 3 * per_grant, "{one_grant} with one grant");

    // The counter sees what it should: removed one by one, every client costs queries of its own.
    let clients = Client::acting_for_holder(&service_with_clients(&app, "One by one", 4, 0).await?).await?;
    queries.store(0, Ordering::SeqCst);
    counting.store(true, Ordering::SeqCst);
    for client in clients {
        client.remove().await?;
    }
    counting.store(false, Ordering::SeqCst);
    assert_eq!(queries.load(Ordering::SeqCst), 4 * 4);

    Ok(())
}
