mod common;

use common::{ServiceAccount, User, agent, consent, exchange};
use laravel::testing::prelude::*;
use laravel_rust_oauth::{Client, ClientKind, Grant};

#[laravel::test(app = common::create)]
async fn the_operator_registers_lists_and_removes_clients(app: Application) -> laravel::Result<()> {
    app.command("oauth:client Inspector --redirect-uri http://localhost/callback")
        .await
        .assert_successful()
        .assert_error_output_contains("Client Inspector registered.");
    let client = Client::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("registered"));
    assert_eq!(client.kind, ClientKind::Public);
    assert_eq!(client.redirect_uris.0, ["http://localhost/callback"]);

    app.command("oauth:client Evil --redirect-uri http://evil.example.com/callback")
        .await
        .assert_failed();
    app.command("oauth:clients")
        .await
        .assert_successful()
        .assert_output_contains(&client.client_id)
        .assert_output_contains("public");

    let ada = User::named("Ada").await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    app.command(&format!("oauth:delete-client {}", client.client_id))
        .await
        .assert_successful();
    assert_eq!(Client::query().count().await?, 0);
    assert_eq!(Grant::query().count().await?, 0);
    app.command("oauth:delete-client oauth_nobody").await.assert_failed();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_operator_gives_a_confidential_client_a_new_secret(app: Application) -> laravel::Result<()> {
    let account = ServiceAccount::named("Import").await?;
    let new = Client::acting_for(&account, "Import")?.await?;
    let public = agent().await?;

    app.command(&format!("oauth:rotate-secret {}", new.client.client_id))
        .await
        .assert_successful()
        .assert_output_contains("oauth_cs_");
    app.command(&format!("oauth:rotate-secret {}", public.client_id))
        .await
        .assert_failed();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_operator_registers_a_client_acting_for_a_service_account(app: Application) -> laravel::Result<()> {
    let account = ServiceAccount::named("Import").await?;
    let ada = User::named("Ada").await?;
    assert_eq!(
        account.id, ada.id,
        "a person with the account's key, who still isn't its holder"
    );

    app.command(&format!(
        "oauth:client Nightly --acting-for service_account:{}",
        account.id
    ))
    .await
    .assert_successful()
    .assert_output_contains("oauth_cs_");
    let client = Client::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("registered"));
    assert_eq!(client.kind, ClientKind::Confidential);
    assert!(client.is_acting_for(&account));
    assert!(!client.is_acting_for(&ada));
    app.command("oauth:clients")
        .await
        .assert_successful()
        .assert_output_contains(&format!("service_account:{}", account.id));

    // A person isn't a holder a client acts for, and neither is an account that isn't there, nor a key without kind.
    for named in [
        format!("user:{}", ada.id),
        format!("service_account:{}", account.id + 1),
        "service_account:x".to_owned(),
        "Import".to_owned(),
    ] {
        app.command(&format!("oauth:client Other --acting-for {named}"))
            .await
            .assert_failed();
    }
    app.command(&format!(
        "oauth:client Other --acting-for service_account:{} --redirect-uri http://localhost/callback",
        account.id
    ))
    .await
    .assert_failed();
    app.command("oauth:client Other").await.assert_failed();
    assert_eq!(Client::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_deletes_what_cant_be_used_any_more(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    consent(&app, &ada, &client, "notes", &["notes"]).await;

    app.command("oauth:prune").await.assert_successful();
    assert_eq!(Grant::query().count().await?, 1);
    app.travel(91.days());
    app.command("oauth:prune")
        .await
        .assert_successful()
        .assert_error_output_contains("4 rows");
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

// The scheduler runs a task deep in its own frames, which in a debug build take most of a test thread's 2 MiB: pruning
// runs in a task of its own to get through.
#[laravel::test(app = common::create)]
async fn the_scheduler_prunes_at_its_time(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    consent(&app, &ada, &client, "notes", &["notes"]).await;
    let day = (laravel::now() + 91.days()).in_tz("UTC")?.start_of_day()?;
    app.travel_to(day + 3.hours() + 29.minutes());

    app.command("schedule:run").await.assert_successful();

    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}
