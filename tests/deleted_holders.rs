//! What the package keeps for a holder goes when the holder is deleted and forgotten.

mod common;

use common::{ServiceAccount, User, agent, consent, exchange};
use laravel::db;
use laravel::event::{self, EventFake};
use laravel::model::create;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::HasApiTokens;
use laravel_rust_oauth::events::{ClientDeleted, GrantRevoked, RevokedBecause};
use laravel_rust_oauth::{Client, Grant};

fn reasons(events: &EventFake) -> Vec<RevokedBecause> {
    events
        .dispatched::<GrantRevoked>()
        .iter()
        .map(|event| event.reason)
        .collect()
}

async fn grants_of(user: &User) -> laravel::Result<u64> {
    Grant::query()
        .filter(Grant::holder_type.eq(user.holder_kind()))
        .filter(Grant::holder_id.eq(user.id))
        .count()
        .await
}

async fn codes_of(user: &User) -> laravel::Result<u64> {
    db::table("oauth_authorization_codes")
        .filter(db::col("holder_type").eq(user.holder_kind()))
        .filter(db::col("holder_id").eq(user.id))
        .count()
        .await
}

#[laravel::test(app = common::create)]
async fn a_deleted_person_leaves_no_access_and_no_code_behind(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let pruned = exchange(&app, &client, &code).await.json();
    db::table("api_tokens")
        .filter(db::col("id").eq(pruned["access_token"].as_str().map_or(0, token_id)))
        .delete()
        .await?;
    consent(&app, &ada, &client, "notes", &["notes"]).await;
    let code = consent(&app, &bob, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    consent(&app, &bob, &client, "notes", &["notes"]).await;
    let bobs = (grants_of(&bob).await?, codes_of(&bob).await?);
    let events = event::fake().only::<GrantRevoked>();

    ada.forget_token_holder().await?;

    assert_eq!((grants_of(&ada).await?, codes_of(&ada).await?), (0, 0));
    assert_eq!(
        reasons(&events),
        [RevokedBecause::TokenRevoked, RevokedBecause::HolderDeleted],
        "the grant whose token was revoked ends with it, the one whose token was pruned because its holder is gone"
    );
    assert_eq!(
        (grants_of(&bob).await?, codes_of(&bob).await?),
        bobs,
        "another person's access stays"
    );
    assert!(
        Client::query().find(client.id).await?.is_some(),
        "the client others use stays"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_deleted_account_takes_the_clients_acting_for_it_along(_app: Application) -> laravel::Result<()> {
    let import = ServiceAccount::named("Import").await?;
    let backup = ServiceAccount::named("Backup").await?;
    let nightly = Client::acting_for(&import, "Nightly")?.await?.client;
    let kept = Client::acting_for(&backup, "Weekly")?.await?.client;
    let events = event::fake().only::<ClientDeleted>();

    import.forget_token_holder().await?;

    assert!(Client::query().find(nightly.id).await?.is_none());
    assert!(Client::query().find(kept.id).await?.is_some());
    events.assert_dispatched_where::<ClientDeleted>(|event| {
        event.name == "Nightly" && event.holder_id == Some(import.id)
    });

    Ok(())
}

#[laravel::test(app = common::create)]
async fn deleting_another_kind_of_holder_with_the_same_key_leaves_a_persons_access_alone(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let import = create!(ServiceAccount {
        id: ada.id,
        name: "Import",
        is_active: true
    })
    .await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    consent(&app, &ada, &client, "notes", &["notes"]).await;
    let adas = Client::acting_for(&ada, "Laptop")?.await?.client;
    let nightly = Client::acting_for(&import, "Nightly")?.await?.client;
    let adas_access = (grants_of(&ada).await?, codes_of(&ada).await?);
    assert!(adas_access.0 > 0 && adas_access.1 > 0);

    import.forget_token_holder().await?;

    assert!(Client::query().find(nightly.id).await?.is_none());
    assert!(Client::query().find(adas.id).await?.is_some());
    assert_eq!((grants_of(&ada).await?, codes_of(&ada).await?), adas_access);

    Ok(())
}

/// The key of an access token, from its plain text `<prefix>_<id>_<secret>`.
fn token_id(plain: &str) -> i64 {
    plain
        .split('_')
        .rev()
        .nth(1)
        .and_then(|id| id.parse().ok())
        .unwrap_or_default()
}
