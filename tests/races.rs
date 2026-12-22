//! A token asked for while the token before it is revoked, its holder deleted or its client removed, each request on a
//! connection of its own, as the application runs them. A gate holds whoever deletes an access token first until the
//! other side has come as far as it can: nothing answers a server error, and nothing outlives what it belonged to.
//! Removing a client, its new secret and its holder's deletion meet two token requests as well, the second of which
//! holds the token the first one replaced.

mod common;
mod own_database;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{RESOURCE, ServiceAccount, User, agent, consent, exchange, token};
use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
use laravel_rust_oauth::{Client, Grant};
use own_database::{OwnDatabase, beside_the_test_database};

#[laravel::test(app = beside_the_test_database)]
async fn a_token_fetched_while_its_holder_goes_finds_the_client_gone(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_holder_first_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;

        let (deleted, fetched) = Box::pin(race(delete_account(&import), fetch(app, &nightly, &secret))).await?;

        deleted?;
        assert_eq!(fetched.status(), 401, "{}", fetched.text());
        assert_nothing_left_of(&import).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_holder_deleted_while_its_client_fetches_a_token_takes_the_new_one_along(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_fetch_first_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;

        let (fetched, deleted) = Box::pin(race(fetch(app, &nightly, &secret), delete_account(&import))).await?;

        fetched.assert_ok();
        // On MySQL and MariaDB the deletion locks the token through its holder while the request holds it by its
        // key, half a row each: the database may end the deletion, as the application's next attempt then goes
        // through.
        match deleted {
            Err(conflict) if driver()? != Driver::Postgres && is_a_conflict(&conflict) => {
                delete_account(&import).await?;
            }
            deleted => deleted?,
        }
        assert_nothing_left_of(&import).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_token_fetched_while_the_one_before_is_revoked_starts_anew(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_fetch_revoked_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;
        let before = token_of(&nightly).await?;

        let (revoked, fetched) = Box::pin(race(before.revoke(), fetch(app, &nightly, &secret))).await?;

        revoked?;
        fetched.assert_ok();
        assert_eq!(tokens_of(import.holder_kind(), import.id).await?, 1);
        assert_eq!(grants_of(&nightly).await?, 1);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_refresh_while_its_access_token_is_revoked_finds_the_grant_ended(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_refresh_revoked_", async |app| {
        let (ada, agent, refresh_token) = a_person_with_an_agent(app).await?;
        let access = token_of(&agent).await?;

        let (revoked, refreshed) = Box::pin(race(access.revoke(), refresh(app, &agent, &refresh_token))).await?;

        revoked?;
        assert_eq!(refreshed.status(), 400, "{}", refreshed.text());
        assert_eq!(refreshed.json()["error"], "invalid_grant");
        assert_eq!(tokens_of(ada.holder_kind(), ada.id).await?, 0);
        assert_eq!(grants_of(&agent).await?, 0);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_refresh_while_its_holder_goes_finds_the_grant_ended(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_refresh_holder_", async |app| {
        let (ada, agent, refresh_token) = a_person_with_an_agent(app).await?;

        let (deleted, refreshed) = Box::pin(race(delete_person(&ada), refresh(app, &agent, &refresh_token))).await?;

        deleted?;
        assert_eq!(refreshed.status(), 400, "{}", refreshed.text());
        assert_eq!(tokens_of(ada.holder_kind(), ada.id).await?, 0);
        assert_eq!(grants_of(&agent).await?, 0);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_client_removed_while_its_token_is_revoked_goes_with_its_grant(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_remove_revoked_", async |app| {
        let (import, nightly, _secret) = a_script_with_a_token(app).await?;
        let before = token_of(&nightly).await?;

        let (revoked, removed) = Box::pin(race(before.revoke(), nightly.clone().remove())).await?;

        revoked?;
        removed?;
        assert_nothing_left_of_the_client(&import, &nightly).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_secret_made_anew_while_the_token_is_revoked_ends_the_grant(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_secret_revoked_", async |app| {
        let (import, mut nightly, _secret) = a_script_with_a_token(app).await?;
        let before = token_of(&nightly).await?;

        let (revoked, rotated) = Box::pin(race(before.revoke(), nightly.rotate_secret())).await?;

        revoked?;
        rotated?;
        assert_eq!(tokens_of(import.holder_kind(), import.id).await?, 0);
        assert_eq!(grants_of(&nightly).await?, 0);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_client_removed_while_one_request_replaces_its_token_and_another_holds_the_new_one_goes(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_remove_three_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;

        let (fetched, removed, second) = Box::pin(race_three(app, &nightly, &secret, nightly.clone().remove())).await?;

        fetched.assert_ok();
        removed?;
        second?;
        assert_nothing_left_of_the_client(&import, &nightly).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_secret_made_anew_while_one_request_replaces_the_token_and_another_holds_the_new_one_ends_the_grant(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_secret_three_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;
        let mut rotating = nightly.clone();

        let (fetched, rotated, second) = Box::pin(race_three(app, &nightly, &secret, rotating.rotate_secret())).await?;

        fetched.assert_ok();
        rotated?;
        second?;
        assert_eq!(tokens_of(import.holder_kind(), import.id).await?, 0);
        assert_eq!(grants_of(&nightly).await?, 0);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn the_clients_of_a_holder_removed_while_one_request_replaces_a_token_and_another_holds_the_new_one_go(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_holder_three_", async |app| {
        let (import, nightly, secret) = a_script_with_a_token(app).await?;

        let (fetched, removed, second) = Box::pin(race_three(
            app,
            &nightly,
            &secret,
            Client::remove_acting_for_holder(&import),
        ))
        .await?;

        fetched.assert_ok();
        assert_eq!(removed?, 1);
        second?;
        assert_nothing_left_of_the_client(&import, &nightly).await
    })
    .await
}

/// Runs `race` with the application on a database of its own and drops the database afterwards, whatever the race
/// did. On SQLite, where one transaction writes at a time and nothing waits for a row, there is no race to run.
async fn on_own_database(
    prefix: &str,
    race: impl AsyncFnOnce(&Application) -> laravel::Result<()>,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make(prefix).await? else {
        return Ok(());
    };

    let app = database.application();
    let raced = Box::pin(app.scope(async || {
        app.command("migrate --force").await.assert_successful();
        Box::pin(race(&app)).await
    }))
    .await;
    drop(app);
    database.drop().await?;

    raced
}

/// A service account with a client that fetched a token for itself, and the client's secret.
async fn a_script_with_a_token(app: &Application) -> laravel::Result<(ServiceAccount, Client, String)> {
    let import = ServiceAccount::named("Import").await?;
    let new = Client::acting_for(&import, "Nightly")?.await?;
    let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    fetch(app, &new.client, &secret).await.assert_ok();

    Ok((import, new.client, secret))
}

/// A person who connected an agent, the agent, and its refresh token.
async fn a_person_with_an_agent(app: &Application) -> laravel::Result<(User, Client, String)> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(app, &ada, &client, "notes", &["notes"]).await;
    let tokens = exchange(app, &client, &code).await.json();
    let refresh_token = tokens["refresh_token"].as_str().unwrap_or_default().to_owned();

    Ok((ada, client, refresh_token))
}

async fn fetch(app: &Application, client: &Client, secret: &str) -> TestResponse {
    token(
        app,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", &client.client_id),
            ("client_secret", secret),
            ("resource", RESOURCE),
        ],
    )
    .await
}

async fn refresh(app: &Application, client: &Client, refresh_token: &str) -> TestResponse {
    token(
        app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", &client.client_id),
        ],
    )
    .await
}

/// Deletes the service account as an application does: what was kept for it goes in the same transaction.
async fn delete_account(import: &ServiceAccount) -> laravel::Result<()> {
    db::transaction(async |_| {
        import.forget_token_holder().await?;
        import.clone().delete().await
    })
    .await
}

/// Deletes the person as an application does.
async fn delete_person(ada: &User) -> laravel::Result<()> {
    db::transaction(async |_| {
        ada.forget_token_holder().await?;
        ada.clone().delete().await
    })
    .await
}

/// The access token `client`'s grant holds now.
async fn token_of(client: &Client) -> laravel::Result<ApiToken> {
    let grant = Grant::query()
        .filter(Grant::oauth_client_id.eq(client.id))
        .first()
        .await?
        .ok_or_else(|| laravel::Error::msg("the client holds no grant"))?;
    ApiToken::query()
        .find(grant.api_token_id.unwrap_or_default())
        .await?
        .ok_or_else(|| laravel::Error::msg("the grant holds no token"))
}

async fn tokens_of(kind: &str, id: i64) -> laravel::Result<u64> {
    ApiToken::query()
        .filter(ApiToken::holder_type.eq(kind))
        .filter(ApiToken::holder_id.eq(id))
        .count()
        .await
}

async fn grants_of(client: &Client) -> laravel::Result<u64> {
    Grant::query()
        .filter(Grant::oauth_client_id.eq(client.id))
        .count()
        .await
}

async fn assert_nothing_left_of(import: &ServiceAccount) -> laravel::Result<()> {
    assert!(ServiceAccount::query().find(import.id).await?.is_none());
    assert_eq!(Client::query().count().await?, 0);
    assert_eq!(Grant::query().count().await?, 0);
    assert_eq!(ApiToken::query().count().await?, 0);
    Ok(())
}

async fn assert_nothing_left_of_the_client(import: &ServiceAccount, nightly: &Client) -> laravel::Result<()> {
    assert!(Client::query().find(nightly.id).await?.is_none());
    assert_eq!(grants_of(nightly).await?, 0);
    assert_eq!(tokens_of(import.holder_kind(), import.id).await?, 0);
    Ok(())
}

/// Runs `first` until it waits, at the gate before deleting an access token or for a row, then `second` until it
/// waits or answers, and only then opens the gate. Both answers, whatever they are.
async fn race<A, B>(first: impl Future<Output = A>, second: impl Future<Output = B>) -> laravel::Result<(A, B)> {
    close_the_gate().await?;
    let steps = Steps::default();
    let (first, second) = (Box::pin(first), Box::pin(second));

    let held = hold_the_gate(&steps);
    let first = async {
        steps.holding.wait().await?;
        Ok::<_, laravel::Error>(first.await)
    };
    let second = async {
        steps.first_waits.wait().await?;
        let answered = second.await;
        steps.second_answered.set();
        Ok::<_, laravel::Error>(answered)
    };
    let (held, first, second) = laravel::task::join!(held, first, second);
    held?;

    Ok((first?, second?))
}

/// Three sides of a change of `client`'s grants: a token request stops at the gate while it replaces the client's
/// token, and `change`, which read the grant with the token before, waits for that token. Once the request answered,
/// `change` takes the grant and waits for the client's row, which is held until a second side has taken the new token,
/// as a token request or a revocation locks it first, and waits for the grant. The first request's answer, `change`'s,
/// and whether the second side came through.
async fn race_three<C>(
    app: &Application,
    client: &Client,
    secret: &str,
    change: impl Future<Output = C>,
) -> laravel::Result<(TestResponse, C, laravel::Result<()>)> {
    close_the_gate().await?;
    let steps = Steps::default();
    let change = Box::pin(change);

    let client_row = db::transaction(async |_| {
        Client::query().lock_for_update().find(client.id).await?;
        steps.client_held.set();
        steps.grant_asked.wait().await?;
        // The second side waits for the grant and `change` for this row.
        until_waiting(2).await
    });
    let gate = async {
        steps.client_held.wait().await?;
        db::transaction(async |_| {
            run("SELECT * FROM race_gate FOR UPDATE").await?;
            steps.holding.set();
            until_waiting(1).await?;
            steps.first_waits.set();
            // The first request at the gate, and `change` for the token it is deleting.
            until_waiting(2).await
        })
        .await
    };
    let first = async {
        steps.holding.wait().await?;
        let answered = fetch(app, client, secret).await;
        steps.first_answered.set();
        Ok::<_, laravel::Error>(answered)
    };
    let change = async {
        steps.first_waits.wait().await?;
        Ok::<_, laravel::Error>(change.await)
    };
    let second = async {
        steps.first_answered.wait().await?;
        // `change` waits for the client's row by now.
        until_waiting(1).await?;
        let grant = Grant::query()
            .filter(Grant::oauth_client_id.eq(client.id))
            .first()
            .await?
            .ok_or_else(|| laravel::Error::msg("the client holds no grant"))?;
        Ok::<_, laravel::Error>(
            db::transaction(async |_| {
                ApiToken::query()
                    .lock_for_update()
                    .find(grant.api_token_id.unwrap_or_default())
                    .await?;
                steps.grant_asked.set();
                Grant::query().lock_for_update().find(grant.id).await?;
                Ok(())
            })
            .await,
        )
    };
    let (client_row, gate, first, change, second) = laravel::task::join!(client_row, gate, first, change, second);
    client_row?;
    gate?;

    Ok((first?, change?, second?))
}

#[derive(Default)]
struct Steps {
    holding: Step,
    first_waits: Step,
    second_answered: Step,
    client_held: Step,
    first_answered: Step,
    grant_asked: Step,
}

#[derive(Default)]
struct Step(AtomicBool);

impl Step {
    fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn is_done(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Fails when the step isn't done within ten seconds, rather than waiting for a race that went another way.
    async fn wait(&self) -> laravel::Result<()> {
        for _ in 0..500 {
            if self.is_done() {
                return Ok(());
            }
            laravel::task::sleep(20.milliseconds()).await;
        }

        Err(laravel::Error::msg(
            "the other side of the race didn't come within ten seconds",
        ))
    }
}

/// A trigger that makes every deletion of an access token wait for the gate's row.
async fn close_the_gate() -> laravel::Result<()> {
    run("CREATE TABLE race_gate (id integer PRIMARY KEY)").await?;
    run("INSERT INTO race_gate (id) VALUES (1)").await?;
    if driver()? == Driver::Postgres {
        run(
            "CREATE FUNCTION wait_at_the_gate() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM 1 FROM race_gate FOR UPDATE; RETURN OLD; END $$",
        )
        .await?;
        run("CREATE TRIGGER gate BEFORE DELETE ON api_tokens FOR EACH ROW EXECUTE FUNCTION wait_at_the_gate()").await
    } else {
        run("CREATE TRIGGER gate BEFORE DELETE ON api_tokens FOR EACH ROW \
             SELECT id INTO @gate FROM race_gate WHERE id = 1 FOR UPDATE")
        .await
    }
}

/// Holds the gate's row until the first side waits and the second waits as well or has answered; checks every 20
/// milliseconds and fails when the race doesn't come that far within ten seconds.
async fn hold_the_gate(steps: &Steps) -> laravel::Result<()> {
    db::transaction(async |_| {
        run("SELECT * FROM race_gate FOR UPDATE").await?;
        steps.holding.set();
        for _ in 0..500 {
            let waiting = statements_waiting_for_a_lock().await?;
            if waiting > 0 {
                steps.first_waits.set();
            }
            // The first side waits, and the second too unless it has answered.
            let second_waits = i64::from(!steps.second_answered.is_done());
            if steps.first_waits.is_done() && waiting > second_waits {
                return Ok(());
            }
            laravel::task::sleep(20.milliseconds()).await;
        }

        Err(laravel::Error::msg("the race didn't come that far within ten seconds"))
    })
    .await
}

/// Returns once at least `statements` statements on this database wait for a lock; checks every 20 milliseconds and
/// fails when they don't within ten seconds.
async fn until_waiting(statements: i64) -> laravel::Result<()> {
    for _ in 0..500 {
        if statements_waiting_for_a_lock().await? >= statements {
            return Ok(());
        }
        laravel::task::sleep(20.milliseconds()).await;
    }

    Err(laravel::Error::msg(format!(
        "{statements} statements didn't wait for a lock within ten seconds"
    )))
}

/// How many statements on this database wait for a lock now.
async fn statements_waiting_for_a_lock() -> laravel::Result<i64> {
    let waiting = match driver()? {
        Driver::Postgres => {
            db::query!("SELECT pg_stat_clear_snapshot()").statement().await?;
            db::query!(
                "SELECT COUNT(*) FROM pg_stat_activity \
                 WHERE datname = current_database() AND wait_event_type = 'Lock'"
            )
            .scalar::<i64>()
            .await?
        }
        // Neither lists a transaction that waits inside a trigger among its lock waits, but InnoDB's report does.
        Driver::MySql | Driver::MariaDb => {
            let database = db::query!("SELECT DATABASE()")
                .scalar::<String>()
                .await?
                .unwrap_or_default();
            let report: Vec<(String, String, String)> = db::default_connection()?
                .query(AssertSqlSafe("SHOW ENGINE INNODB STATUS"))
                .select_as()
                .await?;
            let table = format!("`{database}`.");
            let waiting = report
                .iter()
                .flat_map(|(_, _, status)| status.split("---TRANSACTION"))
                .filter(|transaction| {
                    transaction.contains("FOR THIS LOCK TO BE GRANTED") && transaction.contains(&table)
                })
                .count();
            Some(i64::try_from(waiting)?)
        }
        Driver::Sqlite => Some(0),
    };

    Ok(waiting.unwrap_or_default())
}

/// Whether MySQL or MariaDB ended the transaction for a deadlock or a row changed since it was read.
fn is_a_conflict(error: &laravel::Error) -> bool {
    error
        .downcast_ref::<db::DatabaseError>()
        .and_then(db::DatabaseError::as_server_error)
        .is_some_and(|server| matches!(server.mysql_errno, Some(1020 | 1213)))
}

fn driver() -> laravel::Result<Driver> {
    Ok(db::default_connection()?.driver())
}

/// Runs `sql`, which takes no values.
async fn run(sql: &str) -> laravel::Result<()> {
    db::default_connection()?
        .query(AssertSqlSafe(sql.to_owned()))
        .unprepared()
        .await?;

    Ok(())
}
