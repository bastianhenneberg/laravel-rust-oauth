//! A consent, a code exchanged, a refresh or a client's own token asked for while its holder changes, each request on
//! a connection of its own, as the application runs them: a new password, or the holder switched off. Each stops after
//! it read what its holder may give, the change runs meanwhile, and then it goes on. Every way of issuing holds the
//! holder first, so nothing issued at that moment outlives the change: the change waits for it and then ends it, or
//! it finds the holder changed. On a database of the test's own, on SQLite a file of its own.

mod common;
mod own_database;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{ServiceAccount, User, agent, authorization, exchange, parameter, stop, token};
use laravel::db::{self, Driver};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
use laravel_rust_oauth::Client;
use own_database::{OwnDatabase, beside_the_test_database};

/// Tests of this binary take turns, as they share the stop.
static TURN: AtomicBool = AtomicBool::new(false);

struct Turn;

impl Turn {
    async fn take() -> Self {
        while TURN.swap(true, Ordering::SeqCst) {
            laravel::task::sleep(10.milliseconds()).await;
        }
        Self
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        TURN.store(false, Ordering::SeqCst);
    }
}

#[laravel::test(app = beside_the_test_database)]
async fn a_consent_given_while_the_password_changes_gives_no_code(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_changes_consent_", async |app| {
        let ada = User::named("Ada").await?;
        let client = agent().await?;
        let (page, authorization) = consent_page(app, &ada, &client).await;

        let (approved, changed, _) =
            Box::pin(race(approve(app, &ada, &page, &authorization), new_password(ada.id))).await?;

        changed?;
        approved.assert_status(400);
        assert_eq!(approved.json()["error"], "expired");
        assert_nothing_works_for(app, &client, &ada, &approved).await
    })
    .await
}

/// The deletion holds the person's codes and waits for the person, and the consent holds the person and waits to store
/// its code: MySQL and MariaDB end the consent, which starts again and finds nobody.
#[laravel::test(app = beside_the_test_database)]
async fn a_consent_given_while_its_person_is_deleted_gives_nothing_that_works(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_changes_deleted_", async |app| {
        let ada = User::named("Ada").await?;
        let client = agent().await?;
        let (page, authorization) = consent_page(app, &ada, &client).await;

        let (approved, deleted, _) = Box::pin(race_from(
            stop::ahead_once_held,
            approve(app, &ada, &page, &authorization),
            delete(&ada),
        ))
        .await?;

        deleted?;
        if !approved.status().is_success() {
            approved.assert_status(400);
            assert_eq!(approved.json()["error"], "expired");
        }
        assert_nothing_works_for(app, &client, &ada, &approved).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_code_exchanged_while_the_password_changes_leaves_nothing_that_works(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_changes_exchange_", async |app| {
        let ada = User::named("Ada").await?;
        let client = agent().await?;
        let code = code_for(app, &ada, &client).await;

        let (exchanged, changed, waited) = Box::pin(race(exchange(app, &client, &code), new_password(ada.id))).await?;

        changed?;
        // SQLite has one writer: the new password waits for the exchange there too.
        if exchanged.status().is_success() {
            assert!(waited);
        }
        assert_nothing_works_for(app, &client, &ada, &exchanged).await
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_refresh_while_the_password_changes_leaves_nothing_that_works(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_changes_refresh_", async |app| {
        let ada = User::named("Ada").await?;
        let client = agent().await?;
        let first = exchange(app, &client, &code_for(app, &ada, &client).await).await;
        first.assert_ok();
        let refresh_token = first.json()["refresh_token"].as_str().unwrap_or_default().to_owned();

        let (refreshed, changed, waited) =
            Box::pin(race(refresh(app, &client, &refresh_token), new_password(ada.id))).await?;

        changed?;
        if refreshed.status().is_success() {
            assert!(waited);
        }
        assert_nothing_works_for(app, &client, &ada, &refreshed).await?;
        refresh(app, &client, &refresh_token).await.assert_status(400);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_token_fetched_while_its_service_account_is_switched_off_goes_with_it(
    _app: Application,
) -> laravel::Result<()> {
    on_own_database("oauth_changes_service_", async |app| {
        let import = ServiceAccount::named("Import").await?;
        let new = Client::acting_for(&import, "Nightly")?.await?;
        let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());

        let (fetched, switched, waited) =
            Box::pin(race(fetch(app, &new.client, &secret), switch_off(import.id))).await?;

        switched?;
        if fetched.status().is_success() {
            assert!(waited);
        }
        // Switched on again: what was fetched at that moment would work again, had it stayed.
        let mut import = ServiceAccount::query()
            .find(import.id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the service account is gone"))?;
        update!(import { is_active: true }).await?;
        assert_eq!(tokens_of(import.holder_kind(), import.id).await?, 0);
        assert_eq!(on_the_resource(app, &access_token_of(&fetched)).await, 401);
        Ok(())
    })
    .await
}

#[laravel::test(app = beside_the_test_database)]
async fn a_code_exchanged_while_nothing_changes_works(_app: Application) -> laravel::Result<()> {
    on_own_database("oauth_changes_none_", async |app| {
        let ada = User::named("Ada").await?;
        let client = agent().await?;
        let code = code_for(app, &ada, &client).await;

        let (exchanged, _, waited) = race(exchange(app, &client, &code), async { Ok(()) }).await?;

        assert!(!waited);
        exchanged.assert_ok();
        assert_eq!(on_the_resource(app, &access_token_of(&exchanged)).await, 200);
        let refresh_token = exchanged.json()["refresh_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        refresh(app, &client, &refresh_token).await.assert_ok();
        Ok(())
    })
    .await
}

/// A new password as `laravel-rust-authentication` sets it and the application's listeners follow, in one
/// transaction: the account's row written first, then its mark, from the moment after that write, then its tokens
/// revoked, which ends their grants.
async fn new_password(id: i64) -> laravel::Result<()> {
    db::transaction(async |_| {
        db::query!("UPDATE users SET password = 'another secret' WHERE id = {id}")
            .statement()
            .await?;
        let now = laravel::now().timestamp();
        db::query!("UPDATE users SET credentials_changed_at = {now} WHERE id = {id}")
            .statement()
            .await?;
        User::query()
            .find(id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the person is gone"))?
            .revoke_tokens()
            .await?;

        Ok(())
    })
    .await
}

/// A service account switched off as an application does it: its row held, switched off, its tokens revoked.
async fn switch_off(id: i64) -> laravel::Result<()> {
    db::transaction(async |_| {
        let Some(mut held) = ServiceAccount::query()
            .filter(ServiceAccount::id.eq(id))
            .lock_for_update()
            .first()
            .await?
        else {
            return Err(laravel::Error::msg("the service account is gone"));
        };
        update!(held { is_active: false }).await?;
        held.revoke_tokens().await?;

        Ok(())
    })
    .await
}

/// A person deleted by an application that takes their tokens before it holds them, and tries again.
async fn delete(person: &User) -> laravel::Result<()> {
    db::transaction_with_attempts(3, async |_| {
        person.forget_token_holder().await?;
        person.clone().delete().await?;

        Ok(())
    })
    .await
}

/// [`race_from`] the stop after `issue` read what its holder may give.
async fn race<B>(
    issue: impl Future<Output = TestResponse>,
    change: impl Future<Output = laravel::Result<B>>,
) -> laravel::Result<(TestResponse, laravel::Result<B>, bool)> {
    race_from(stop::ahead, issue, change).await
}

/// Runs `issue` until the stop that `ahead` sets, then `change` until it is done or has waited
/// a second for a row, then lets `issue` go on. Both answers, and whether `change` waited.
async fn race_from<B>(
    ahead: fn(),
    issue: impl Future<Output = TestResponse>,
    change: impl Future<Output = laravel::Result<B>>,
) -> laravel::Result<(TestResponse, laravel::Result<B>, bool)> {
    ahead();
    let changed = AtomicBool::new(false);

    let changing = async {
        for _ in 0..500 {
            if stop::stopped() {
                break;
            }
            laravel::task::sleep(10.milliseconds()).await;
        }
        if !stop::stopped() {
            stop::go_on();
            return Err(laravel::Error::msg("the request never stopped"));
        }
        let change = async {
            let answer = change.await;
            changed.store(true, Ordering::SeqCst);
            answer
        };
        let watch = async {
            for _ in 0..100 {
                if changed.load(Ordering::SeqCst) {
                    break;
                }
                laravel::task::sleep(10.milliseconds()).await;
            }
            let waited = !changed.load(Ordering::SeqCst);
            stop::go_on();
            waited
        };
        let (answer, waited) = laravel::task::join!(change, watch);

        Ok((answer, waited))
    };
    let (issued, changing) = laravel::task::join!(issue, changing);
    let (changed, waited) = changing?;

    Ok((issued, changed, waited))
}

/// That nothing `answer` gave works: no token of `person` is left, the access token is refused, and so is the refresh
/// token, and a code is exchanged for nothing.
async fn assert_nothing_works_for(
    app: &Application,
    client: &Client,
    person: &User,
    answer: &TestResponse,
) -> laravel::Result<()> {
    assert_eq!(tokens_of(person.holder_kind(), person.id).await?, 0);
    if !answer.status().is_success() {
        return Ok(());
    }
    let body = answer.json();
    assert_eq!(on_the_resource(app, &access_token_of(answer)).await, 401);
    if let Some(refresh_token) = body["refresh_token"].as_str() {
        refresh(app, client, refresh_token).await.assert_status(400);
    }
    if let Some(code) = body["redirect_to"]
        .as_str()
        .and_then(|location| parameter(location, "code"))
    {
        exchange(app, client, &code).await.assert_status(400);
    }

    Ok(())
}

async fn consent_page(app: &Application, user: &User, client: &Client) -> (TestResponse, String) {
    let page = app
        .get(format!("/oauth/authorize?{}", authorization(client, "notes")))
        .acting_as(user)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let authorization = page.json()["authorization"].as_str().unwrap_or_default().to_owned();

    (page, authorization)
}

async fn approve(app: &Application, user: &User, page: &TestResponse, authorization: &str) -> TestResponse {
    app.post("/oauth/authorize")
        .acting_as(user)
        .with_cookies_from(page)
        .json(serde_json::json!({ "authorization": authorization, "scopes": ["notes"] }))
        .await
}

/// A code `user` gave `client`, before anything races.
async fn code_for(app: &Application, user: &User, client: &Client) -> String {
    let (page, authorization) = consent_page(app, user, client).await;
    let approved = approve(app, user, &page, &authorization).await;
    approved.assert_ok();
    let location = approved.json()["redirect_to"].as_str().unwrap_or_default().to_owned();

    parameter(&location, "code").unwrap_or_default()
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

async fn fetch(app: &Application, client: &Client, secret: &str) -> TestResponse {
    token(
        app,
        &[
            ("grant_type", "client_credentials"),
            ("client_id", &client.client_id),
            ("client_secret", secret),
            ("resource", common::RESOURCE),
        ],
    )
    .await
}

fn access_token_of(answer: &TestResponse) -> String {
    if !answer.status().is_success() {
        return String::new();
    }
    answer.json()["access_token"].as_str().unwrap_or_default().to_owned()
}

/// The resource's answer to `access_token`; `401` for none.
async fn on_the_resource(app: &Application, access_token: &str) -> u16 {
    if access_token.is_empty() {
        return 401;
    }
    app.get("/mcp")
        .header("authorization", format!("Bearer {access_token}"))
        .await
        .status()
        .as_u16()
}

async fn tokens_of(kind: &str, id: i64) -> laravel::Result<u64> {
    ApiToken::query()
        .filter(ApiToken::holder_type.eq(kind))
        .filter(ApiToken::holder_id.eq(id))
        .count()
        .await
}

/// Runs `race` on a database of its own, as the other races of the package do; on SQLite, which keeps a database in
/// a file, a file of its own, as one writer at a time still lets a request and a change meet there.
async fn on_own_database(
    prefix: &str,
    race: impl AsyncFnOnce(&Application) -> laravel::Result<()>,
) -> laravel::Result<()> {
    let _turn = Turn::take().await;
    if db::default_connection()?.driver() == Driver::Sqlite {
        let file = std::env::temp_dir().join(format!("{prefix}{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let app = common::on_its_own_connections(common::provider())
            .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", file.display()))
            .with_env("CACHE_STORE", "memory")
            .create();
        let raced = Box::pin(app.scope(async || {
            app.command("migrate --force").await.assert_successful();
            Box::pin(race(&app)).await
        }))
        .await;
        drop(app);
        let _ = std::fs::remove_file(&file);
        return raced;
    }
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
