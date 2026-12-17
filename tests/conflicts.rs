//! Requests that meet others in the database, each on a connection of its own as the application runs them: two
//! first requests for one agent that names itself by its metadata document, and an exchange the database keeps
//! ending for a conflict.

mod common;
mod own_database;

use common::{User, VERIFIER, agent, challenge, consent, exchange};
use laravel::db::{self, AssertSqlSafe, Driver};
use laravel::http::client;
use laravel::task;
use laravel::testing::prelude::*;
use laravel_rust_oauth::Client;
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
    for (conflict, raised) in conflicts()? {
        run(&raised).await?;
        let code = consent(app, &ada, &client, "notes", &["notes"]).await;
        let answer = exchange(app, &client, &code).await;
        run(&format!("DROP TRIGGER refused{}", on_grants()?)).await?;
        answered.push((
            conflict,
            answer.status().as_u16(),
            answer.header("retry-after").map(ToString::to_string),
            answer.json()["error"].as_str().unwrap_or_default().to_owned(),
        ));
    }

    Ok(answered)
}

/// For each conflict, the statement that makes a trigger raise it on every new grant.
fn conflicts() -> laravel::Result<Vec<(&'static str, String)>> {
    let signal = |state: &str, errno: u16| {
        format!(
            "CREATE TRIGGER refused BEFORE INSERT ON oauth_grants FOR EACH ROW \
             SIGNAL SQLSTATE '{state}' SET MYSQL_ERRNO = {errno}"
        )
    };
    let raise = |state: &str| {
        format!(
            "CREATE OR REPLACE FUNCTION refused() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'conflict' USING ERRCODE = '{state}'; END $$; \
             CREATE TRIGGER refused BEFORE INSERT ON oauth_grants FOR EACH ROW EXECUTE FUNCTION refused()"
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

/// What follows `DROP TRIGGER refused`: Postgres names the table, MySQL and MariaDB don't.
fn on_grants() -> laravel::Result<&'static str> {
    Ok(if db::default_connection()?.driver() == Driver::Postgres {
        " ON oauth_grants"
    } else {
        ""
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
