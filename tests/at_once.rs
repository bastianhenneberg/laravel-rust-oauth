//! Requests that arrive at once: guesses at the token endpoint, approvals of one page, and codes of one person.

mod common;

use std::pin::Pin;
use std::task::Poll;

use common::{User, agent, authorization, exchange};
use laravel::db::{self, Driver};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;

type Sent<'a> = Pin<Box<dyn Future<Output = TestResponse> + 'a>>;

/// Every request in `sent`, polled side by side on the test's one thread, as they would arrive together.
async fn all_at_once(mut sent: Vec<Sent<'_>>) -> Vec<TestResponse> {
    let mut answers: Vec<Option<TestResponse>> = sent.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut waiting = false;
        for (request, answer) in sent.iter_mut().zip(answers.iter_mut()) {
            if answer.is_none() {
                match request.as_mut().poll(context) {
                    Poll::Ready(response) => *answer = Some(response),
                    Poll::Pending => waiting = true,
                }
            }
        }
        if waiting { Poll::Pending } else { Poll::Ready(()) }
    })
    .await;

    answers.into_iter().flatten().collect()
}

#[laravel::test(app = common::create)]
async fn guesses_that_arrive_together_are_looked_up_at_most_thirty_times(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let client = agent().await?;

    let sent: Vec<Sent<'_>> = (0..60)
        .map(|guess| {
            let request = app
                .post("/oauth/token")
                .form([
                    ("grant_type", "authorization_code".to_owned()),
                    ("code", format!("oauth_ac_guess{guess}")),
                    ("client_id", client.client_id.clone()),
                    ("redirect_uri", common::REDIRECT_URI.to_owned()),
                    ("code_verifier", common::VERIFIER.to_owned()),
                ])
                .with_ip([203, 0, 113, 7]);
            Box::pin(async move { request.await }) as Sent<'_>
        })
        .collect();
    let answers = all_at_once(sent).await;

    let looked_up = answers.iter().filter(|answer| answer.status() == 400).count();
    let refused = answers.iter().filter(|answer| answer.status() == 429).count();
    assert_eq!((looked_up, refused), (30, 30));

    Ok(())
}

// Both approvals read the page's request from the session before either writes it back: one of them gets a code.
#[laravel::test(app = common::create)]
async fn a_page_approved_twice_at_once_gives_one_code(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = app
        .get(format!("/oauth/authorize?{}", authorization(&client, "notes")))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    let approval = json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] });

    let sent: Vec<Sent<'_>> = (0..2)
        .map(|_| {
            let request = app
                .post("/oauth/authorize")
                .acting_as(&ada)
                .with_cookies_from(&page)
                .json(approval.clone());
            Box::pin(async move { request.await }) as Sent<'_>
        })
        .collect();
    let answers = all_at_once(sent).await;

    let with_code = answers
        .iter()
        .filter(|answer| {
            answer.json()["redirect_to"]
                .as_str()
                .is_some_and(|to| to.contains("code="))
        })
        .count();
    assert_eq!(with_code, 1);
    assert_eq!(db::table("oauth_authorization_codes").count().await?, 1);

    Ok(())
}

// Two exchanges at once would each count the grants before either stored its own; the count waits for the holder's
// lock instead. All queries of a test share one connection, so exchanges sent "at once" here run one after the other:
// the test checks the lock itself, which the test's own transaction still holds. Only Postgres locks a key of the
// package's choosing; MySQL and MariaDB lock the rows the count reads.
#[laravel::test(app = common::create)]
#[expect(clippy::print_stderr, reason = "a test that runs nothing on this database says so")]
async fn an_exchange_counts_the_grants_under_the_holders_lock(app: Application) -> laravel::Result<()> {
    if db::default_connection()?.driver() != Driver::Postgres {
        eprintln!("skipped except on Postgres: only there the lock is a key of the package's choosing");
        return Ok(());
    }
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = common::consent(&app, &ada, &client, "notes", &["notes"]).await;

    exchange(&app, &client, &code).await.assert_ok();

    let held = db::query!(
        "SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid() AND granted \
         AND ((classid::bigint << 32) | objid::bigint) = hashtextextended('oauth_grants:user:' || {ada.id}, 0)"
    )
    .scalar::<i64>()
    .await?;
    assert_eq!(held, Some(1));

    Ok(())
}

fn two_requests_a_minute() -> Application {
    common::configure(common::provider().client_requests_per_minute(2)).create()
}

// Agents on a provider's servers share a few addresses: the limit is the application's to choose, and every request
// counts towards it, a working one as well.
#[laravel::test(app = two_requests_a_minute)]
async fn the_application_chooses_how_many_requests_an_address_sends_a_minute(app: Application) -> laravel::Result<()> {
    app.freeze_time();
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = common::consent(&app, &ada, &client, "notes", &["notes"]).await;

    exchange(&app, &client, &code).await.assert_ok();
    exchange(&app, &client, "oauth_ac_guess").await.assert_status(400);
    exchange(&app, &client, "oauth_ac_guess").await.assert_status(429);

    app.travel(61.seconds());
    exchange(&app, &client, "oauth_ac_guess").await.assert_status(400);

    Ok(())
}
