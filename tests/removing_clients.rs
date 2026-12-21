//! The queries removing a holder's clients costs, with one client and with many, and the row it locks first. Its own
//! binary, with this one test: `db::listen` hears every query of the process, also those of another test running at
//! the same time.

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use common::{ServiceAccount, service_with_clients};
use laravel::db::{self, Driver};
use laravel::testing::prelude::*;
use laravel_rust_oauth::Client;

/// The queries while `counting` is set: how many, and the statements.
struct Heard {
    queries: Arc<AtomicUsize>,
    statements: Arc<Mutex<Vec<String>>>,
    counting: Arc<AtomicBool>,
}

impl Heard {
    fn listen() -> Self {
        let heard = Self {
            queries: Arc::new(AtomicUsize::new(0)),
            statements: Arc::new(Mutex::new(Vec::new())),
            counting: Arc::new(AtomicBool::new(false)),
        };
        let (queries, statements, listening) = (
            Arc::clone(&heard.queries),
            Arc::clone(&heard.statements),
            Arc::clone(&heard.counting),
        );
        db::listen(move |query| {
            // The framework's own cache work, from elsewhere in the process, is heard here too: at times a lock of
            // its cache on MariaDB, in the middle of a removal.
            let cache = ["`cache`", "`cache_locks`", r#""cache""#, r#""cache_locks""#];
            if listening.load(Ordering::SeqCst) && !cache.iter().any(|table| query.sql.contains(table)) {
                queries.fetch_add(1, Ordering::SeqCst);
                statements
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(query.sql.to_lowercase());
            }
        });

        heard
    }

    fn start(&self) {
        self.queries.store(0, Ordering::SeqCst);
        self.statements.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.counting.store(true, Ordering::SeqCst);
    }

    fn stop(&self) -> usize {
        self.counting.store(false, Ordering::SeqCst);
        self.queries.load(Ordering::SeqCst)
    }

    /// The first statement after the savepoint.
    fn first(&self) -> String {
        let statements = self.statements.lock().unwrap_or_else(PoisonError::into_inner);
        statements
            .iter()
            .find(|sql| !sql.starts_with("savepoint"))
            .cloned()
            .unwrap_or_default()
    }
}

/// Whether `sql` reads the clients and, where the database locks rows, locks them.
fn locks_the_clients(sql: &str, driver: Driver) -> bool {
    let clients =
        sql.starts_with("select") && (sql.contains(r#"from "oauth_clients""#) || sql.contains("from `oauth_clients`"));
    clients && (driver == Driver::Sqlite || sql.ends_with("for update"))
}

#[laravel::test(app = common::create)]
async fn removing_the_clients_of_a_holder_costs_the_same_queries_for_one_as_for_many(
    app: Application,
) -> laravel::Result<()> {
    let heard = Heard::listen();
    let driver = db::default_connection()?.driver();
    let cost = async |account: ServiceAccount, removed: u64| -> laravel::Result<usize> {
        heard.start();
        assert_eq!(Client::remove_acting_for_holder(&account).await?, removed);
        let cost = heard.stop();
        // A token request and a new secret lock the client's row before its grant; so does removing it, or the two
        // wait for each other, and a token asked for meanwhile outlives its client.
        let first = heard.first();
        assert!(locks_the_clients(&first, driver), "on {driver:?}: {first}");

        Ok(cost)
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
    heard.start();
    for client in clients {
        client.remove().await?;
    }
    let one_by_one = heard.stop();
    assert_eq!(one_by_one, 4 * 5);
    let first = heard.first();
    assert!(locks_the_clients(&first, driver), "on {driver:?}: {first}");

    Ok(())
}
