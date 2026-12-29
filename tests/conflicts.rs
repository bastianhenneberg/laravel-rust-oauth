//! Requests that meet others in the database, each on a connection of its own as the application runs them: two
//! first requests for one agent that names itself by its metadata document, and an exchange, a script's token request
//! and a refresh the database keeps ending for a conflict, ends for one twice, or refuses for something else. So are a
//! change of clients and the end of an expired grant.

mod common;
mod own_database;

use common::{REDIRECT_URI, RESOURCE, ServiceAccount, User, VERIFIER, agent, challenge, consent, exchange, token};
use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::http::client;
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::ApiToken;
use laravel_rust_oauth::{Client, Grant};
use own_database::{OwnDatabase, beside_the_test_database};
use serde_json::json;

#[laravel::test(app = beside_the_test_database)]
async fn two_first_requests_for_one_document_agent_at_once_both_get_the_page(_app: Application) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_documents_").await? else {
        return Ok(());
    };

    let app = database.application();
    let asked = app.scope(async || ask_for_new_agents_twice_at_once(&app).await).await;
    drop(app);
    database.drop().await?;

    for (statuses, clients) in asked? {
        assert_eq!(statuses, [200, 200]);
        assert_eq!(clients, 1);
    }

    Ok(())
}

/// Fifteen agents, each asked for by two requests at once: the answers, and how many clients each became.
async fn ask_for_new_agents_twice_at_once(app: &Application) -> laravel::Result<Vec<(Vec<u16>, u64)>> {
    app.command("migrate --force").await.assert_successful();
    let _http = client::fake().with("agent.example.com/*", |request: &client::Request| {
        client::response().json(json!({
            "client_id": request.url(),
            "client_name": "Example Agent",
            "redirect_uris": ["http://localhost/callback"],
            "token_endpoint_auth_method": "none",
        }))
    });
    let ada = User::named("Ada").await?;

    let mut asked = Vec::new();
    for agent in 0..15 {
        let client_id = format!("https://agent.example.com/{agent}/client.json");
        let statuses = task::map(vec![(); 2], 2, async |()| {
            Ok::<_, laravel::Error>(
                app.get(format!("/oauth/authorize?{}", request(&client_id)))
                    .acting_as(&ada)
                    .header("accept", "application/json")
                    .await
                    .status()
                    .as_u16(),
            )
        })
        .await?;
        let clients = Client::query().filter(Client::client_id.eq(client_id)).count().await?;
        asked.push((statuses, clients));
    }

    Ok(asked)
}

fn request(client_id: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", "http://localhost/callback")
        .append_pair("code_challenge", &challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "notes")
        .append_pair("state", "xyz")
        .finish()
}

#[laravel::test(app = beside_the_test_database)]
async fn an_exchange_that_keeps_meeting_a_conflict_is_temporarily_unavailable(
    _app: Application,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_exchange_").await? else {
        return Ok(());
    };

    let app = database.application();
    let answered = app.scope(async || exchange_against_each_conflict(&app).await).await;
    drop(app);
    database.drop().await?;

    for (conflict, status, retry_after, error) in answered? {
        assert_eq!(
            (status, retry_after.as_deref(), error.as_str()),
            (503, Some("1"), "temporarily_unavailable"),
            "{conflict}"
        );
    }

    Ok(())
}

/// An exchange whose grant the database refuses for each conflict it can end a transaction with, raised by a trigger:
/// the conflict, the answer's status, its `Retry-After` and its error.
async fn exchange_against_each_conflict(
    app: &Application,
) -> laravel::Result<Vec<(&'static str, u16, Option<String>, String)>> {
    app.command("migrate --force").await.assert_successful();
    let ada = User::named("Ada").await?;
    let client = agent().await?;

    let mut answered = Vec::new();
    for (conflict, raised) in conflicts("oauth_grants")? {
        run(&raised).await?;
        let code = consent(app, &ada, &client, "notes", &["notes"]).await;
        let answer = exchange(app, &client, &code).await;
        run(&drop_trigger("oauth_grants")?).await?;
        answered.push((
            conflict,
            answer.status().as_u16(),
            answer.header("retry-after").map(ToString::to_string),
            answer.json()["error"].as_str().unwrap_or_default().to_owned(),
        ));
    }

    Ok(answered)
}

#[laravel::test(app = beside_the_test_database)]
async fn a_token_request_or_refresh_that_keeps_meeting_a_conflict_is_temporarily_unavailable(
    _app: Application,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_requests_").await? else {
        return Ok(());
    };

    let app = database.application();
    let answered = app.scope(async || requests_against_each_conflict(&app).await).await;
    drop(app);
    database.drop().await?;

    for (request, conflict, status, retry_after, error) in answered? {
        assert_eq!(
            (status, retry_after.as_deref(), error.as_str()),
            (503, Some("1"), "temporarily_unavailable"),
            "{request}, {conflict}"
        );
    }

    Ok(())
}

/// A script's first token request, whose grant the database refuses, and a refresh, whose new refresh token it
/// refuses, for each conflict: the request, the conflict, the answer's status, its `Retry-After` and its error.
async fn requests_against_each_conflict(
    app: &Application,
) -> laravel::Result<Vec<(&'static str, &'static str, u16, Option<String>, String)>> {
    app.command("migrate --force").await.assert_successful();
    let ada = User::named("Ada").await?;
    let agent = agent().await?;
    let code = consent(app, &ada, &agent, "notes", &["notes"]).await;
    let refresh_token = exchange(app, &agent, &code).await.json()["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let import = ServiceAccount::named("Import").await?;
    let nightly = Client::acting_for(&import, "Nightly")?.await?;
    let secret = nightly
        .secret
        .as_ref()
        .map_or_default(|secret| secret.expose().to_owned());

    let requests = [
        (
            "client_credentials",
            "oauth_grants",
            vec![
                ("grant_type", "client_credentials"),
                ("client_id", nightly.client.client_id.as_str()),
                ("client_secret", secret.as_str()),
                ("resource", RESOURCE),
            ],
        ),
        (
            "refresh_token",
            "oauth_refresh_tokens",
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token.as_str()),
                ("client_id", agent.client_id.as_str()),
            ],
        ),
    ];
    let mut answered = Vec::new();
    for (request, refused, form) in &requests {
        for (conflict, raised) in conflicts(refused)? {
            run(&raised).await?;
            let answer = token(app, form).await;
            run(&drop_trigger(refused)?).await?;
            answered.push((
                *request,
                conflict,
                answer.status().as_u16(),
                answer.header("retry-after").map(ToString::to_string),
                answer.json()["error"].as_str().unwrap_or_default().to_owned(),
            ));
        }
    }

    Ok(answered)
}

#[laravel::test(app = beside_the_test_database)]
async fn a_request_is_tried_three_times_when_the_database_ends_it_for_a_conflict(
    _app: Application,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_attempts_").await? else {
        return Ok(());
    };

    let app = database.application();
    let answered = app
        .scope(async || {
            app.command("migrate --force").await.assert_successful();
            let mut answered = Vec::new();
            for (refusals, status) in [(2, 200), (3, 503)] {
                for (request, answer, tried) in each_request_refused(&app, refusals, CONFLICT).await? {
                    answered.push((request, refusals, answer, tried, status));
                }
            }
            Ok::<_, laravel::Error>(answered)
        })
        .await;
    drop(app);
    database.drop().await?;

    for (request, refusals, answer, tried, status) in answered? {
        assert_eq!(
            (answer.0, tried),
            (status, 3),
            "{request} refused {refusals} times: {}",
            answer.1
        );
    }

    Ok(())
}

#[laravel::test(app = beside_the_test_database)]
async fn a_request_the_database_refuses_for_anything_but_a_conflict_is_a_server_error(
    _app: Application,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_other_").await? else {
        return Ok(());
    };

    let app = database.application();
    let answered = app
        .scope(async || {
            app.command("migrate --force").await.assert_successful();
            each_request_refused(&app, 1, DUPLICATE).await
        })
        .await;
    drop(app);
    database.drop().await?;

    for (request, answer, tried) in answered? {
        assert_eq!((answer.0, tried), (500, 1), "{request}: {}", answer.1);
    }

    Ok(())
}

#[laravel::test(app = beside_the_test_database)]
async fn a_change_of_clients_is_tried_three_times_when_the_database_ends_it_for_a_conflict(
    _app: Application,
) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_clients_").await? else {
        return Ok(());
    };

    let app = database.application();
    let changed = app
        .scope(async || {
            app.command("migrate --force").await.assert_successful();
            let mut changed = Vec::new();
            for change in ClientChange::ALL {
                for (refusals, error, expected) in [
                    (2, CONFLICT, (true, 3)),
                    (3, CONFLICT, (false, 3)),
                    (1, DUPLICATE, (false, 1)),
                ] {
                    changed.push((change, refusals, change.refused(&app, refusals, error).await?, expected));
                }
            }
            Ok::<_, laravel::Error>(changed)
        })
        .await;
    drop(app);
    database.drop().await?;

    for (change, refusals, (succeeded, tried, grants), (succeeds, tries)) in changed? {
        assert_eq!(
            (succeeded, tried),
            (succeeds, tries),
            "{change:?} refused {refusals} times"
        );
        assert_eq!(
            grants,
            u64::from(!succeeds),
            "{change:?} refused {refusals} times ends the grant or leaves it"
        );
    }

    Ok(())
}

/// A change of a script's client that ends its grant.
#[derive(Debug, Clone, Copy)]
enum ClientChange {
    RotateSecret,
    Remove,
    RemoveAllOfTheHolder,
}

impl ClientChange {
    const ALL: [Self; 3] = [Self::RotateSecret, Self::Remove, Self::RemoveAllOfTheHolder];

    /// Makes the change on a new client with a token, whose row the database refuses to change with `error` the first
    /// `refusals` times: whether it succeeded, how often it was tried, and the grants the client has afterwards.
    async fn refused(
        self,
        app: &Application,
        refusals: i64,
        error: (&str, &str, u16),
    ) -> laravel::Result<(bool, i64, u64)> {
        let import = ServiceAccount::named("Import").await?;
        let mut nightly = Client::acting_for(&import, "Nightly")?.await?;
        let secret = nightly
            .secret
            .as_ref()
            .map_or_default(|secret| secret.expose().to_owned());
        let form = [
            ("grant_type", "client_credentials"),
            ("client_id", nightly.client.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("resource", RESOURCE),
        ];
        token(app, &form).await.assert_ok();
        let granted = Grant::query().filter(Grant::oauth_client_id.eq(nightly.client.id));

        let statement = match self {
            Self::RotateSecret => "UPDATE",
            Self::Remove | Self::RemoveAllOfTheHolder => "DELETE",
        };
        for statement in counted_refusals(statement, "oauth_clients", refusals, error)? {
            run(&statement).await?;
        }
        let succeeded = match self {
            Self::RotateSecret => nightly.client.rotate_secret().await.is_ok(),
            Self::Remove => nightly.client.remove().await.is_ok_and(|removed| removed),
            Self::RemoveAllOfTheHolder => Client::remove_acting_for_holder(&import)
                .await
                .is_ok_and(|removed| removed == 1),
        };

        Ok((
            succeeded,
            tried_and_dropped("oauth_clients").await?,
            granted.count().await?,
        ))
    }
}

#[laravel::test(app = beside_the_test_database)]
async fn cleaning_up_ends_an_expired_grant_with_its_token_or_not_at_all(_app: Application) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_pruning_").await? else {
        return Ok(());
    };

    let app = database.application();
    let pruned = app
        .scope(async || {
            app.command("migrate --force").await.assert_successful();
            let ada = User::named("Ada").await?;
            let client = agent().await?;
            let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
            exchange(&app, &client, &code).await.assert_ok();
            app.travel(91.days());

            let mut pruned = Vec::new();
            for refusals in [3, 2] {
                for statement in counted_refusals("DELETE", "api_tokens", refusals, CONFLICT)? {
                    run(&statement).await?;
                }
                let succeeded = laravel_rust_oauth::prune().await.is_ok();
                let tried = tried_and_dropped("api_tokens").await?;
                pruned.push((
                    succeeded,
                    tried,
                    Grant::query().count().await?,
                    ApiToken::query().count().await?,
                ));
            }
            Ok::<_, laravel::Error>(pruned)
        })
        .await;
    drop(app);
    database.drop().await?;

    assert_eq!(pruned?, [(false, 3, 1, 1), (true, 3, 0, 0)]);

    Ok(())
}

#[laravel::test(app = beside_the_test_database)]
async fn cleaning_up_codes_and_refresh_tokens_starts_again_after_a_conflict(_app: Application) -> laravel::Result<()> {
    let Some(database) = OwnDatabase::make("oauth_conflicts_expired_").await? else {
        return Ok(());
    };

    let app = database.application();
    let pruned = app
        .scope(async || {
            app.command("migrate --force").await.assert_successful();
            let ada = User::named("Ada").await?;
            let client = agent().await?;

            let mut pruned = Vec::new();
            for table in ["oauth_authorization_codes", "oauth_refresh_tokens"] {
                let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
                exchange(&app, &client, &code).await.assert_ok();
                app.travel(91.days());
                for statement in counted_refusals("DELETE", table, 2, CONFLICT)? {
                    run(&statement).await?;
                }
                let succeeded = laravel_rust_oauth::prune().await.is_ok();
                pruned.push((
                    succeeded,
                    tried_and_dropped(table).await?,
                    db::table(table).count().await?,
                ));
            }
            Ok::<_, laravel::Error>(pruned)
        })
        .await;
    drop(app);
    database.drop().await?;

    assert_eq!(pruned?, [(true, 3, 0), (true, 3, 0)]);

    Ok(())
}

/// A deadlock, which a request is tried again for: the SQLSTATE on Postgres, and the SQLSTATE and error number on MySQL
/// and MariaDB.
const CONFLICT: (&str, &str, u16) = ("40P01", "40001", 1213);
/// A duplicate key, which it isn't.
const DUPLICATE: (&str, &str, u16) = ("23505", "23000", 1062);

/// An exchange, a script's first token request and a refresh, each new, whose row the database refuses with `error` the
/// first `refusals` times it is inserted: the request, the answer's status and body, and how often it was tried.
async fn each_request_refused(
    app: &Application,
    refusals: i64,
    error: (&str, &str, u16),
) -> laravel::Result<Vec<(&'static str, (u16, String), i64)>> {
    let mut answered = Vec::new();
    for (request, refused, form) in fresh_requests(app).await? {
        let form: Vec<(&str, &str)> = form.iter().map(|(name, value)| (*name, value.as_str())).collect();
        for statement in counted_refusals("INSERT", refused, refusals, error)? {
            run(&statement).await?;
        }
        let answer = token(app, &form).await;
        answered.push((
            request,
            (answer.status().as_u16(), answer.text()),
            tried_and_dropped(refused).await?,
        ));
    }

    Ok(answered)
}

/// A request of each kind that inserts a row: what it is, the table it inserts into, and its form.
async fn fresh_requests(
    app: &Application,
) -> laravel::Result<Vec<(&'static str, &'static str, Vec<(&'static str, String)>)>> {
    let ada = User::named("Ada").await?;
    let agent = agent().await?;
    let code = consent(app, &ada, &agent, "notes", &["notes"]).await;
    let refreshed = consent(app, &ada, &agent, "notes", &["notes"]).await;
    let refresh_token = exchange(app, &agent, &refreshed).await.json()["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let import = ServiceAccount::named("Import").await?;
    let nightly = Client::acting_for(&import, "Nightly")?.await?;
    let secret = nightly
        .secret
        .as_ref()
        .map_or_default(|secret| secret.expose().to_owned());

    Ok(vec![
        (
            "authorization_code",
            "oauth_grants",
            vec![
                ("grant_type", "authorization_code".to_owned()),
                ("code", code),
                ("redirect_uri", REDIRECT_URI.to_owned()),
                ("code_verifier", VERIFIER.to_owned()),
                ("client_id", agent.client_id.clone()),
                ("resource", RESOURCE.to_owned()),
            ],
        ),
        (
            "client_credentials",
            "oauth_grants",
            vec![
                ("grant_type", "client_credentials".to_owned()),
                ("client_id", nightly.client.client_id.clone()),
                ("client_secret", secret),
                ("resource", RESOURCE.to_owned()),
            ],
        ),
        (
            "refresh_token",
            "oauth_refresh_tokens",
            vec![
                ("grant_type", "refresh_token".to_owned()),
                ("refresh_token", refresh_token),
                ("client_id", agent.client_id),
            ],
        ),
    ])
}

/// The statements that make a trigger refuse the first `refusals` rows each `change` of `table`, such as an `INSERT`,
/// touches, with the error whose codes are given, and count each try in `refusals` outside the transaction that rolls
/// back: a sequence on Postgres, a `MyISAM` table on MySQL and MariaDB.
fn counted_refusals(
    change: &str,
    table: &str,
    refusals: i64,
    (state, mysql_state, errno): (&str, &str, u16),
) -> laravel::Result<Vec<String>> {
    Ok(match db::default_connection()?.driver() {
        Driver::Postgres => vec![
            "CREATE SEQUENCE refusals".to_owned(),
            format!(
                "CREATE OR REPLACE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN IF nextval('refusals') <= {refusals} THEN \
                 RAISE EXCEPTION 'refused' USING ERRCODE = '{state}'; END IF; RETURN COALESCE(NEW, OLD); END $$"
            ),
            format!("CREATE TRIGGER refused BEFORE {change} ON {table} FOR EACH ROW EXECUTE FUNCTION refused()"),
        ],
        _ => vec![
            "CREATE TABLE refusals (tried bigint NOT NULL) ENGINE = MyISAM".to_owned(),
            "INSERT INTO refusals (tried) VALUES (0)".to_owned(),
            format!(
                "CREATE TRIGGER refused BEFORE {change} ON {table} FOR EACH ROW BEGIN \
                 UPDATE refusals SET tried = tried + 1; \
                 IF (SELECT tried FROM refusals) <= {refusals} THEN \
                 SIGNAL SQLSTATE '{mysql_state}' SET MYSQL_ERRNO = {errno}; END IF; END"
            ),
        ],
    })
}

/// How often a row was tried since [`counted_refusals`], which it drops with its trigger on `table`.
async fn tried_and_dropped(table: &str) -> laravel::Result<i64> {
    let postgres = db::default_connection()?.driver() == Driver::Postgres;
    let tried = if postgres {
        db::query!("SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM refusals")
            .scalar::<i64>()
            .await?
    } else {
        db::query!("SELECT tried FROM refusals").scalar::<i64>().await?
    };
    run(&drop_trigger(table)?).await?;
    run(if postgres {
        "DROP SEQUENCE refusals"
    } else {
        "DROP TABLE refusals"
    })
    .await?;

    Ok(tried.unwrap_or_default())
}

/// For each conflict, the statement that makes a trigger raise it on every new row of `table`.
fn conflicts(table: &str) -> laravel::Result<Vec<(&'static str, String)>> {
    let signal = |state: &str, errno: u16| {
        format!(
            "CREATE TRIGGER refused BEFORE INSERT ON {table} FOR EACH ROW \
             SIGNAL SQLSTATE '{state}' SET MYSQL_ERRNO = {errno}"
        )
    };
    let raise = |state: &str| {
        format!(
            "CREATE OR REPLACE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'conflict' USING ERRCODE = '{state}'; END $$; \
             CREATE TRIGGER refused BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION refused()"
        )
    };

    Ok(match db::default_connection()?.driver() {
        Driver::Postgres => vec![("deadlock", raise("40P01")), ("serialization failure", raise("40001"))],
        _ => vec![
            ("deadlock", signal("40001", 1213)),
            ("lock wait timeout", signal("HY000", 1205)),
            ("record changed", signal("HY000", 1020)),
        ],
    })
}

/// The statement that drops the trigger on `table`: Postgres names the table, MySQL and MariaDB don't.
fn drop_trigger(table: &str) -> laravel::Result<String> {
    Ok(if db::default_connection()?.driver() == Driver::Postgres {
        format!("DROP TRIGGER refused ON {table}")
    } else {
        "DROP TRIGGER refused".to_owned()
    })
}

/// Runs `sql`, a trigger's statements, which take no values.
async fn run(sql: &str) -> laravel::Result<()> {
    db::default_connection()?
        .query(AssertSqlSafe(sql.to_owned()))
        .unprepared()
        .await?;

    Ok(())
}
