//! What the package tells the application's listeners when clients come and go and people give or lose access.

mod common;

use common::{ServiceAccount, User, agent, consent, exchange, service_with_clients, token};
use laravel::event::{self, EventFake};
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::events::TokensRevoked;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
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

/// What `holder` was told: the clients deleted by name, the grants ended by reason, and how many tokens were revoked.
fn told(events: &EventFake, holder: &ServiceAccount) -> (Vec<String>, Vec<RevokedBecause>, usize) {
    let id = Some(holder.id);
    let deleted = events
        .dispatched::<ClientDeleted>()
        .iter()
        .filter(|event| event.holder_id == id)
        .map(|event| event.name.clone())
        .collect();
    let revoked = events
        .dispatched::<GrantRevoked>()
        .iter()
        .filter(|event| event.holder_id == holder.id)
        .map(|event| event.reason)
        .collect();
    let tokens = events
        .dispatched::<TokensRevoked>()
        .iter()
        .filter(|event| event.holder_id == holder.id)
        .map(|event| event.tokens.len())
        .sum();

    (deleted, revoked, tokens)
}

/// What is left of `holder`'s clients, grants and tokens.
async fn left_of(holder: &ServiceAccount) -> laravel::Result<(usize, u64, usize)> {
    Ok((
        Client::acting_for_holder(holder).await?.len(),
        Grant::query()
            .filter(Grant::holder_type.eq(holder.holder_kind()))
            .filter(Grant::holder_id.eq(holder.id))
            .count()
            .await?,
        holder.tokens().await?.len(),
    ))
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
async fn removing_every_client_of_a_holder_at_once_does_what_removing_each_does(
    app: Application,
) -> laravel::Result<()> {
    let one_by_one = service_with_clients(&app, "Import", 3, 2).await?;
    let at_once = service_with_clients(&app, "Import", 3, 2).await?;
    let other = service_with_clients(&app, "Backup", 2, 1).await?;
    let kept = left_of(&other).await?;
    assert_eq!(left_of(&at_once).await?, (3, 2, 2));
    let events = fake().only::<TokensRevoked>();

    for client in Client::acting_for_holder(&one_by_one).await? {
        client.remove().await?;
    }
    assert_eq!(Client::remove_acting_for_holder(&at_once).await?, 3);

    let removed = (
        vec!["Import 0".to_owned(), "Import 1".to_owned(), "Import 2".to_owned()],
        vec![RevokedBecause::ClientRemoved; 2],
        2,
    );
    let mut each = told(&events, &one_by_one);
    each.0.sort();
    assert_eq!(each, removed);
    assert_eq!(told(&events, &at_once), removed);
    for holder in [&one_by_one, &at_once] {
        assert_eq!(left_of(holder).await?, (0, 0, 0));
    }
    assert_eq!(left_of(&other).await?, kept, "another holder's clients stay");
    assert_eq!(Client::remove_acting_for_holder(&at_once).await?, 0);
    assert_eq!(ApiToken::query().count().await?, 1);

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
