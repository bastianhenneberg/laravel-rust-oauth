//! What the package tells the application's listeners when clients come and go and people give or lose access.

mod common;

use common::{ServiceAccount, User, agent, consent, exchange, token};
use laravel::event::{self, EventFake};
use laravel::testing::prelude::*;
use laravel_rust_oauth::events::{
    AccessGranted, ClientDeleted, ClientRegistered, ClientSecretRotated, GrantRevoked, RevokedBecause,
};
use laravel_rust_oauth::{Client, ClientKind, Grant};

fn fake() -> EventFake {
    event::fake()
        .only::<ClientRegistered>()
        .only::<ClientSecretRotated>()
        .only::<ClientDeleted>()
        .only::<AccessGranted>()
        .only::<GrantRevoked>()
}

fn reasons(events: &EventFake) -> Vec<RevokedBecause> {
    events
        .dispatched::<GrantRevoked>()
        .iter()
        .map(|event| event.reason)
        .collect()
}

#[laravel::test(app = common::create)]
async fn registering_rotating_and_removing_a_client_is_told(_app: Application) -> laravel::Result<()> {
    let events = fake();
    let account = ServiceAccount::named("Import").await?;

    let mut new = Client::acting_for(&account, "Import")?.await?;
    events.assert_dispatched_where::<ClientRegistered>(|event| {
        event.client_id == new.client.client_id
            && event.kind == ClientKind::Confidential
            && event.holder_type.as_deref() == Some("service_account")
            && event.holder_id == Some(account.id)
    });
    new.client.rotate_secret().await?;
    events.assert_dispatched_where::<ClientSecretRotated>(|event| {
        event.client_id == new.client.client_id && event.holder_id == Some(account.id)
    });
    new.client.remove().await?;
    events.assert_dispatched_where::<ClientDeleted>(|event| {
        event.name == "Import"
            && event.holder_type.as_deref() == Some("service_account")
            && event.holder_id == Some(account.id)
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn giving_and_ending_access_is_told_with_the_reason(app: Application) -> laravel::Result<()> {
    let events = fake();
    let ada = User::named("Ada").await?;
    let client = agent().await?;

    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let tokens = exchange(&app, &client, &code).await.json();
    events.assert_dispatched_where::<AccessGranted>(|event| {
        event.client_id == client.client_id
            && event.holder_id == ada.id
            && event.scopes == ["notes"]
            && event.resource == common::RESOURCE
    });

    exchange(&app, &client, &code).await.assert_status(400);
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let tokens_again = exchange(&app, &client, &code).await.json();
    let refreshed = token(
        &app,
        &[
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                tokens_again["refresh_token"].as_str().unwrap_or_default(),
            ),
            ("client_id", &client.client_id),
        ],
    )
    .await;
    refreshed.assert_ok();
    token(
        &app,
        &[
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                tokens_again["refresh_token"].as_str().unwrap_or_default(),
            ),
            ("client_id", &client.client_id),
        ],
    )
    .await
    .assert_status(400);
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let third = exchange(&app, &client, &code).await.json();
    app.post("/oauth/revoke")
        .form([
            ("token", third["access_token"].as_str().unwrap_or_default()),
            ("client_id", client.client_id.as_str()),
        ])
        .await
        .assert_ok();

    assert_eq!(
        reasons(&events),
        [
            RevokedBecause::CodeReused,
            RevokedBecause::RefreshTokenReused,
            RevokedBecause::ClientAsked
        ]
    );
    assert_eq!(tokens["scope"], "notes");
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}
