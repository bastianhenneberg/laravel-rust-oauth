//! A token asked for while the token before it is revoked, its holder deleted or its client removed, each request on a
//! connection of its own, as the application runs them. A gate holds whoever deletes an access token first until the
//! other side has come as far as it can: nothing answers a server error, and nothing outlives what it belonged to.
//! Removing a client, its new secret and its holder's deletion meet two token requests as well, the second of which
//! holds the token the first one replaced.

mod common;
mod own_database;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{REDIRECT_URI, RESOURCE, ServiceAccount, User, agent, consent, exchange, token};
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

#[laravel::test(app = beside_the_test_database)]
async fn a_client_removed_while_its_code_is_exchanged_takes_the_new_grant_along(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_exchange_first_", async |app| {
        let ada = User::named("Ada").await?;
        let agent = agent().await?;
        let code = consent(app, &ada, &agent, "notes", &["notes"]).await;

        let (exchanged, removed) = Box::pin(race_at(
            Gate::Issuing,
            exchange(app, &agent, &code),
            agent.clone().remove(),
        ))
        .await?;

        exchanged.assert_ok();
        assert!(removed?);
        assert_nothing_left_of_the_agent(&ada, &agent).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_code_exchanged_while_its_client_is_removed_is_gone(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_remove_first_", async |app| {
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        let code = consent(app, &ada, &agent, "notes", &["notes"]).await;

        let (removed, exchanged) = Box::pin(race(agent.clone().remove(), exchange(app, &agent, &code))).await?;

        assert!(removed?);
        assert_eq!(exchanged.status(), 400, "{}", exchanged.text());
        assert_eq!(exchanged.json()["error"], "invalid_grant");
        assert_nothing_left_of_the_agent(&ada, &agent).await
    })
    .await
}

/// The removal locked the codes there were and waits for a token when another person allows the agent and exchanges
/// their code. MySQL and MariaDB lock the gap where a new code would go, so there it waits for the removal.
#[laravel::test(app = beside_the_test_database)]
#[expect(clippy::print_stderr, reason = "a test that runs nothing on this database says so")]
async fn a_client_removed_while_a_new_code_comes_and_is_exchanged_goes_with_its_grant(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_new_code_", async |app| {
        if driver()? != Driver::Postgres {
            eprintln!(
                "skipped except on Postgres: MySQL and MariaDB let no new code come while a removal holds the codes"
            );
            return Ok(());
        }
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        let bob = User::named("Bob").await?;
        let token = token_of(&agent).await?;
        close(Gate::Issuing).await?;
        let steps = Steps::default();

        let gate = db::transaction(async |_| {
            run("SELECT * FROM race_gate FOR UPDATE").await?;
            steps.holding.set();
            // The removal and the exchange, each for what the other side of this test holds.
            until_waiting(2).await?;
            steps.first_waits.set();
            steps.token_released.wait().await?;
            until_waiting(2).await
        });
        let token = async {
            db::transaction(async |_| {
                ApiToken::query().lock_for_update().find(token.id).await?;
                steps.token_held.set();
                steps.first_waits.wait().await
            })
            .await?;
            steps.token_released.set();
            Ok::<_, laravel::Error>(())
        };
        let removal = async {
            steps.holding.wait().await?;
            steps.token_held.wait().await?;
            agent.clone().remove().await
        };
        let exchanged = async {
            steps.token_held.wait().await?;
            until_waiting(1).await?;
            let code = consent(app, &bob, &agent, "notes", &["notes"]).await;
            Ok::<_, laravel::Error>(exchange(app, &agent, &code).await)
        };
        let (gate, token, removed, exchanged) =
            Box::pin(async { laravel::task::join!(gate, token, removal, exchanged) }).await;

        gate?;
        token?;
        assert!(removed?);
        exchanged?.assert_ok();
        assert_nothing_left_of_the_agent(&ada, &agent).await?;
        assert_nothing_left_of_the_agent(&bob, &agent).await
    })
    .await
}

/// The first token request starts the client's first grant while the removal, which saw none, waits for the client's
/// row. A second side then locks that grant's token, as a revocation does, and asks for the grant once the removal
/// waits for the token.
#[laravel::test(app = beside_the_test_database)]
async fn a_client_removed_while_its_first_grant_starts_and_another_holds_the_token_goes(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_first_grant_", async |app| {
        let import = ServiceAccount::named("Import").await?;
        let new = Client::acting_for(&import, "Nightly")?.await?;
        let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
        let nightly = new.client;
        close(Gate::Issuing).await?;
        let steps = Steps::default();

        let gate = db::transaction(async |_| {
            run("SELECT * FROM race_gate FOR UPDATE").await?;
            steps.holding.set();
            until_waiting(1).await?;
            steps.first_waits.set();
            // The request at the gate, and the client's row asked for twice.
            until_waiting(3).await
        });
        let fetched = async {
            steps.holding.wait().await?;
            Ok::<_, laravel::Error>(fetch(app, &nightly, &secret).await)
        };
        // Gets the client's row before the removal does, and leaves it when the token is taken.
        let client_row = async {
            steps.first_waits.wait().await?;
            db::transaction(async |_| {
                Client::query().lock_for_update().find(nightly.id).await?;
                steps.client_held.set();
                steps.token_held.wait().await
            })
            .await?;
            steps.client_released.set();
            Ok::<_, laravel::Error>(())
        };
        let removal = async {
            steps.first_waits.wait().await?;
            until_waiting(2).await?;
            nightly.clone().remove().await
        };
        let second = async {
            steps.client_held.wait().await?;
            db::transaction(async |_| {
                let grant = Grant::query()
                    .filter(Grant::oauth_client_id.eq(nightly.id))
                    .first()
                    .await?
                    .ok_or_else(|| laravel::Error::msg("the client holds no grant"))?;
                ApiToken::query()
                    .lock_for_update()
                    .find(grant.api_token_id.unwrap_or_default())
                    .await?;
                steps.token_held.set();
                // The removal gets the client's row now, and then waits for the token.
                steps.client_released.wait().await?;
                until_waiting(1).await?;
                Grant::query().lock_for_update().find(grant.id).await?;
                Ok(())
            })
            .await
        };
        let (gate, fetched, client_row, removed, second) =
            Box::pin(async { laravel::task::join!(gate, fetched, client_row, removal, second) }).await;

        gate?;
        client_row?;
        fetched?.assert_ok();
        assert!(removed?);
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
    on_own_database_as(prefix, OwnDatabase::application, race).await
}

/// [`on_own_database`] with the application `create` makes of the database.
async fn on_own_database_as(
    prefix: &str,
    create: impl FnOnce(&OwnDatabase) -> Application,
    race: impl AsyncFnOnce(&Application) -> laravel::Result<()>,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make(prefix).await? else {
        return Ok(());
    };

    let app = create(&database);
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

async fn assert_nothing_left_of_the_agent(person: &User, agent: &Client) -> laravel::Result<()> {
    assert!(Client::query().find(agent.id).await?.is_none());
    assert_eq!(grants_of(agent).await?, 0);
    assert_eq!(tokens_of(person.holder_kind(), person.id).await?, 0);
    Ok(())
}

/// Runs `first` and `second` as [`race_at`] does, at the gate before an access token is deleted.
async fn race<A, B>(first: impl Future<Output = A>, second: impl Future<Output = B>) -> laravel::Result<(A, B)> {
    race_at(Gate::Deleting, first, second).await
}

/// Runs `first` until it waits, at the gate or for a row, then `second` until it
/// waits or answers, and only then opens the gate. Both answers, whatever they are.
async fn race_at<A, B>(
    gate: Gate,
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> laravel::Result<(A, B)> {
    close(gate).await?;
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
    close(Gate::Deleting).await?;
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
    token_held: Step,
    client_released: Step,
    token_released: Step,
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

/// What waits at the gate.
#[derive(Clone, Copy)]
enum Gate {
    /// Whoever issues an access token.
    Issuing,
    /// Whoever deletes one.
    Deleting,
}

/// A trigger that makes every access token issued or deleted wait for the gate's row.
async fn close(gate: Gate) -> laravel::Result<()> {
    let change = match gate {
        Gate::Issuing => "INSERT",
        Gate::Deleting => "DELETE",
    };
    run("CREATE TABLE race_gate (id integer PRIMARY KEY)").await?;
    run("INSERT INTO race_gate (id) VALUES (1)").await?;
    if driver()? == Driver::Postgres {
        run(
            "CREATE FUNCTION wait_at_the_gate() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM 1 FROM race_gate FOR UPDATE; RETURN COALESCE(NEW, OLD); END $$",
        )
        .await?;
        run(&format!(
            "CREATE TRIGGER gate BEFORE {change} ON api_tokens FOR EACH ROW EXECUTE FUNCTION wait_at_the_gate()"
        ))
        .await
    } else {
        run(&format!(
            "CREATE TRIGGER gate BEFORE {change} ON api_tokens FOR EACH ROW \
             SELECT id INTO @gate FROM race_gate WHERE id = 1 FOR UPDATE"
        ))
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

/// `deleted`, the deletion of `person`, or its next attempt: MariaDB ends a transaction that locks a row changed since
/// it read it, which is the application's to try again. Not after a deadlock, which there must be none of.
async fn deleted_at_last(person: &User, deleted: laravel::Result<()>) -> laravel::Result<()> {
    match deleted {
        Err(changed) if mysql_errno(&changed) == Some(1020) => delete_person(person).await,
        deleted => deleted,
    }
}

/// Whether MySQL or MariaDB ended the transaction for a deadlock or a row changed since it was read.
fn is_a_conflict(error: &laravel::Error) -> bool {
    matches!(mysql_errno(error), Some(1020 | 1213))
}

/// The number MySQL or MariaDB gave the error.
fn mysql_errno(error: &laravel::Error) -> Option<u16> {
    error
        .downcast_ref::<db::DatabaseError>()
        .and_then(db::DatabaseError::as_server_error)
        .and_then(|server| server.mysql_errno)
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

/// Disconnecting holds the grant's token and waits for its refresh tokens when the agent's used code comes again. The
/// grant's end clears the code's reference to it, so whoever waits for the token must not hold the code.
#[laravel::test(app = beside_the_test_database)]
async fn a_used_code_sent_again_while_the_person_disconnects_finds_the_grant_ended(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_used_code_", async |app| {
        let ada = User::named("Ada").await?;
        let agent = agent().await?;
        let code = consent(app, &ada, &agent, "notes", &["notes"]).await;
        exchange(app, &agent, &code).await.assert_ok();
        let grant = Grant::query().first_or_fail().await?;
        let steps = Steps::default();

        let held = db::transaction(async |_| {
            run("SELECT * FROM oauth_refresh_tokens FOR UPDATE").await?;
            steps.holding.set();
            until_waiting(1).await?;
            steps.first_waits.set();
            until_waiting(2).await?;
            // Past PostgreSQL's deadlock_timeout of one second, so the replay has looked for a deadlock already.
            laravel::task::sleep(1500.milliseconds()).await;
            Ok(())
        });
        let disconnected = async {
            steps.holding.wait().await?;
            Ok::<_, laravel::Error>(laravel_rust_oauth::disconnect(&ada, grant.id).await)
        };
        let again = async {
            steps.first_waits.wait().await?;
            Ok::<_, laravel::Error>(exchange(app, &agent, &code).await)
        };
        let (held, disconnected, again) = Box::pin(async { laravel::task::join!(held, disconnected, again) }).await;
        held?;
        let (disconnected, again) = (disconnected?, again?);

        assert!(disconnected?);
        assert_eq!(again.status(), 400, "{}", again.text());
        assert_eq!(again.json()["error"], "invalid_grant");
        assert_eq!(grants_of(&agent).await?, 0);
        Ok(())
    })
    .await
}

/// Disconnecting holds the grant's token and waits for its refresh tokens when the client is removed. The removal must
/// not hold the used code, which the grant's end clears last.
#[laravel::test(app = beside_the_test_database)]
async fn a_client_removed_while_the_person_disconnects_goes_with_its_grant(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_disconnect_", async |app| {
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        let grant = Grant::query().first_or_fail().await?;
        let steps = Steps::default();

        let held = db::transaction(async |_| {
            run("SELECT * FROM oauth_refresh_tokens FOR UPDATE").await?;
            steps.holding.set();
            until_waiting(1).await?;
            steps.first_waits.set();
            until_waiting(2).await?;
            // Past PostgreSQL's deadlock_timeout of one second, so the removal has looked for a deadlock already.
            laravel::task::sleep(1500.milliseconds()).await;
            Ok(())
        });
        let disconnected = async {
            steps.holding.wait().await?;
            Ok::<_, laravel::Error>(laravel_rust_oauth::disconnect(&ada, grant.id).await)
        };
        let removed = async {
            steps.first_waits.wait().await?;
            Ok::<_, laravel::Error>(agent.clone().remove().await)
        };
        let (held, disconnected, removed) = Box::pin(async { laravel::task::join!(held, disconnected, removed) }).await;
        held?;
        let (disconnected, removed) = (disconnected?, removed?);

        assert!(disconnected?);
        assert!(removed?);
        assert_nothing_left_of_the_agent(&ada, &agent).await
    })
    .await
}

/// Once the access token is cleaned up, nothing but the refresh tokens and the grant is left to lock before the used
/// code.
#[laravel::test(app = beside_the_test_database)]
async fn a_person_deleted_while_they_disconnect_takes_the_grant_along(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_person_goes_", async |app| {
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        run("DELETE FROM api_tokens").await?;
        let grant = Grant::query().first_or_fail().await?;
        let steps = Steps::default();

        let held = db::transaction(async |_| {
            run("SELECT * FROM oauth_refresh_tokens FOR UPDATE").await?;
            steps.holding.set();
            until_waiting(1).await?;
            steps.first_waits.set();
            until_waiting(2).await?;
            // Past PostgreSQL's deadlock_timeout of one second, so the deletion has looked for a deadlock already.
            laravel::task::sleep(1500.milliseconds()).await;
            Ok(())
        });
        let disconnected = async {
            steps.holding.wait().await?;
            Ok::<_, laravel::Error>(laravel_rust_oauth::disconnect(&ada, grant.id).await)
        };
        let deleted = async {
            steps.first_waits.wait().await?;
            Ok::<_, laravel::Error>(delete_person(&ada).await)
        };
        let (held, disconnected, deleted) = Box::pin(async { laravel::task::join!(held, disconnected, deleted) }).await;
        held?;
        let (disconnected, deleted) = (disconnected?, deleted?);

        assert!(disconnected?);
        deleted_at_last(&ada, deleted).await?;
        assert_eq!(grants_of(&agent).await?, 0);
        assert!(User::query().find(ada.id).await?.is_none());
        Ok(())
    })
    .await
}

/// The application's transaction read something before it deletes the person, so on MySQL and MariaDB its plain reads
/// see nothing of the code that was given and exchanged since.
#[laravel::test(app = beside_the_test_database)]
async fn a_person_deleted_after_a_later_exchange_takes_the_new_grant_along(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_snapshot_", async |app| {
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        let steps = Steps::default();

        let deleted = async {
            Ok::<_, laravel::Error>(
                db::transaction(async |_| {
                    assert_eq!(grants_of(&agent).await?, 1);
                    steps.holding.set();
                    steps.first_answered.wait().await?;
                    ada.forget_token_holder().await?;
                    ada.clone().delete().await
                })
                .await,
            )
        };
        let connected = async {
            steps.holding.wait().await?;
            let code = consent(app, &ada, &agent, "notes", &["notes"]).await;
            let tokens = exchange(app, &agent, &code).await;
            steps.first_answered.set();
            Ok::<_, laravel::Error>(tokens)
        };
        let (deleted, connected) = Box::pin(async { laravel::task::join!(deleted, connected) }).await;
        let (deleted, connected) = (deleted?, connected?);
        connected.assert_ok();
        deleted_at_last(&ada, deleted).await?;

        assert_eq!(grants_of(&agent).await?, 0);
        assert_eq!(tokens_of(ada.holder_kind(), ada.id).await?, 0);
        assert_eq!(db::table("oauth_authorization_codes").count().await?, 0);
        Ok(())
    })
    .await
}

/// Bob's code is in use, as while it is exchanged, when Ada is deleted: her codes go without waiting for his.
#[laravel::test(app = beside_the_test_database)]
async fn a_person_is_deleted_without_waiting_for_the_code_of_another(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_other_code_", async |app| {
        let (ada, agent, _refresh_token) = a_person_with_an_agent(app).await?;
        laravel::cache::flush().await?;
        a_person_with_an_agent(app).await?;
        // By its key, as MySQL and MariaDB lock every row an update looks at.
        let bobs_code = db::table("oauth_authorization_codes")
            .filter(db::col("holder_id").ne(ada.id))
            .value::<i64>("id")
            .await?;
        let (held, deleted) = (AtomicBool::new(false), AtomicBool::new(false));

        let holding = db::transaction(async |_| {
            db::query!("UPDATE oauth_authorization_codes SET used_at = NULL WHERE id = {bobs_code}")
                .statement()
                .await?;
            held.store(true, Ordering::SeqCst);
            for _ in 0..100 {
                if deleted.load(Ordering::SeqCst) {
                    return Ok(true);
                }
                laravel::task::sleep(20.milliseconds()).await;
            }

            Ok(false)
        });
        let deleting = async {
            while !held.load(Ordering::SeqCst) {
                laravel::task::sleep(20.milliseconds()).await;
            }
            let gone = delete_person(&ada).await;
            deleted.store(true, Ordering::SeqCst);
            gone
        };
        let (went_meanwhile, gone) = Box::pin(async { laravel::task::join!(holding, deleting) }).await;

        gone?;
        assert!(went_meanwhile?, "the deletion waited for another person's code");
        assert_eq!(grants_of(&agent).await?, 0);
        assert_eq!(db::table("oauth_authorization_codes").count().await?, 1);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_new_code_waits_for_a_grant_that_ends_without_holding_what_its_end_takes(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_new_code_waits_", async |app| {
        let (ada, _connected, _refresh_token) = a_person_with_an_agent(app).await?;

        a_new_code_waits_for_the_end_of_the_grant_of(app, &ada).await
    })
    .await
}

/// As an agent's that nobody used for a while: `api-tokens:prune` took its access token, the grant lasts.
#[laravel::test(app = beside_the_test_database)]
async fn a_new_code_waits_for_the_end_of_a_grant_without_an_access_token(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_races_pruned_", async |app| {
        let (ada, connected, _refresh_token) = a_person_with_an_agent(app).await?;
        run(&format!(
            "DELETE FROM api_tokens WHERE id = {}",
            token_of(&connected).await?.id
        ))
        .await?;
        // Somebody's newer token: MySQL would lock the end of the table, where the exchange stores its own.
        a_person_with_an_agent(app).await?;

        a_new_code_waits_for_the_end_of_the_grant_of(app, &ada).await
    })
    .await
}

/// The newest token of all was cleaned up, so MySQL and MariaDB lock the end of the table where the grant's end looks
/// for it. The exchange holds the grant and stores its token right there: the database ends one of the two.
#[laravel::test(app = beside_the_test_database)]
async fn a_grant_that_ends_while_a_new_code_is_exchanged_ends_at_another_attempt(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_races_end_again_", async |app| {
        let (ada, connected, _refresh_token) = a_person_with_an_agent(app).await?;
        let grant = Grant::query().first_or_fail().await?;
        run("DELETE FROM api_tokens").await?;
        let next = agent().await?;
        let code = consent(app, &ada, &next, "notes", &["notes"]).await;

        let (exchanged, disconnected) = Box::pin(race_at(
            Gate::Issuing,
            exchange(app, &next, &code),
            laravel_rust_oauth::disconnect(&ada, grant.id),
        ))
        .await?;

        exchanged.assert_ok();
        assert!(disconnected?);
        assert_eq!(grants_of(&connected).await?, 0);
        assert_eq!(grants_of(&next).await?, 1);
        Ok(())
    })
    .await
}

/// Locks `person`'s only grant as its end does, by keys: its access token, its refresh tokens, then its row. Its end
/// then deletes them, which takes their entries in the holder's index too: the exchange of the person's next code,
/// which waits meanwhile, must not hold one of those. On PostgreSQL the exchange waits for none of it.
async fn a_new_code_waits_for_the_end_of_the_grant_of(app: &Application, person: &User) -> laravel::Result<()> {
    let grant = Grant::query()
        .filter(Grant::holder_id.eq(person.id))
        .first_or_fail()
        .await?;
    let next = agent().await?;
    let code = consent(app, person, &next, "notes", &["notes"]).await;
    let steps = Steps::default();

    let ended = db::transaction(async |_| {
        let of_the_person = format!(
            "WHERE holder_type = 'user' AND holder_id = {} FOR UPDATE NOWAIT",
            person.id
        );
        ApiToken::query()
            .filter(ApiToken::id.is_in(grant.api_token_id))
            .lock_for_update()
            .get()
            .await?;
        run(&format!(
            "SELECT id FROM oauth_refresh_tokens WHERE oauth_grant_id = {} FOR UPDATE",
            grant.id
        ))
        .await?;
        Grant::query().lock_for_update().find(grant.id).await?;
        steps.holding.set();
        for _ in 0..500 {
            if steps.second_answered.is_done() || statements_waiting_for_a_lock().await? > 0 {
                break;
            }
            laravel::task::sleep(20.milliseconds()).await;
        }
        run(&format!("SELECT id FROM api_tokens {of_the_person}")).await?;
        run(&format!("SELECT id FROM oauth_grants {of_the_person}")).await
    });
    let exchanged = async {
        steps.holding.wait().await?;
        let answered = exchange(app, &next, &code).await;
        steps.second_answered.set();
        Ok::<_, laravel::Error>(answered)
    };
    let (ended, exchanged) = Box::pin(async { laravel::task::join!(ended, exchanged) }).await;

    ended?;
    exchanged?.assert_ok();
    assert_eq!(grants_of(&next).await?, 1);
    Ok(())
}

/// The application with a single connection, which its requests take in turns.
fn on_one_connection(database: &OwnDatabase) -> Application {
    database.application_with(|application| application.with_env("DB_MAX_CONNECTIONS", "1"))
}

/// The two requests share one connection, which each gives back between its queries and the other then takes: the right
/// exchange runs whole as soon as the wrong one's transaction ended, before that request does anything else.
#[laravel::test(app = beside_the_test_database)]
async fn a_code_exchanged_right_after_a_wrong_verifier_keeps_its_grant(_app: Application) -> laravel::Result<()> {
    on_own_database_as("oauth_races_wrong_first_", on_one_connection, async |app| {
        let ada = User::named("Ada").await?;
        let agent = agent().await?;
        let code = consent(app, &ada, &agent, "notes", &["notes"]).await;

        let held = db::transaction(async |_| {
            laravel::task::sleep(200.milliseconds()).await;
            Ok(())
        });
        let wrong = async {
            let form = [
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", REDIRECT_URI),
                ("code_verifier", "a-verifier-of-somebody-else-that-is-long-enough"),
                ("client_id", &agent.client_id),
                ("resource", RESOURCE),
            ];
            token(app, &form).await
        };
        let right = exchange(app, &agent, &code);
        let (held, wrong, right) = Box::pin(async { laravel::task::join!(held, wrong, right) }).await;
        held?;

        assert_eq!(wrong.status(), 400, "{}", wrong.text());
        right.assert_ok();
        assert_eq!(grants_of(&agent).await?, 1);
        Ok(())
    })
    .await
}
