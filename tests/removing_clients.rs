//! The queries removing a holder's clients costs, with one client and with many, and the order it locks rows in. Its own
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

    /// Whether the statements lock in the order every change of a grant takes: the grants' access tokens, then the
    /// grants, then the clients; the grants read again under the clients come after them. Where the database locks no
    /// rows, there is no order to keep.
    fn lock_in_order(&self, driver: Driver) -> bool {
        let statements = self.statements.lock().unwrap_or_else(PoisonError::into_inner);
        let first_lock_of = |table: &str| {
            statements.iter().position(|sql| {
                sql.starts_with("select")
                    && sql.ends_with("for update")
                    && (sql.contains(&format!(r#"from "{table}""#)) || sql.contains(&format!("from `{table}`")))
            })
        };

        match (
            first_lock_of("api_tokens"),
            first_lock_of("oauth_grants"),
            first_lock_of("oauth_clients"),
        ) {
            _ if driver == Driver::Sqlite => true,
            (Some(tokens), Some(grants), Some(clients)) => tokens < grants && grants < clients,
            // Nothing granted: there are only the clients to lock.
            (None, _, Some(_)) => true,
            _ => false,
        }
    }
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
        // Revoking a token locks it before its grant, and deleting its holder goes on to the clients: removing
        // them takes the same order, or the two wait for each other.
        assert!(heard.lock_in_order(driver), "on {driver:?}");

        Ok(cost)
    };

    let one = cost(service_with_clients(&app, "One", 1, 0).await?, 1).await?;
    let four = cost(service_with_clients(&app, "Four", 4, 0).await?, 4).await?;
    // The clients and their grants, a savepoint, the clients locked, their grants read again under them, deleting the
    // clients, the release.
    assert_eq!((one, four), (7, 7));

    // The grants' tokens, refresh tokens and rows are locked together, and each grant still ends on its own, as
    // `Grant::revoke` ends it.
    let one_grant = cost(service_with_clients(&app, "Granted once", 3, 1).await?, 3).await?;
    let two_grants = cost(service_with_clients(&app, "Granted twice", 3, 2).await?, 3).await?;
    let three_grants = cost(service_with_clients(&app, "Granted thrice", 3, 3).await?, 3).await?;
    assert_eq!(
        three_grants - two_grants,
        two_grants - one_grant,
        "{one_grant} with one grant"
    );

    // The counter sees what it should: removed one by one, every client costs queries of its own.
    let clients = Client::acting_for_holder(&service_with_clients(&app, "One by one", 4, 0).await?).await?;
    heard.start();
    for client in clients {
        client.remove().await?;
    }
    let one_by_one = heard.stop();
    assert_eq!(one_by_one, 4 * 6);
    assert!(heard.lock_in_order(driver), "on {driver:?}");

    Ok(())
}
