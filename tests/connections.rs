mod common;

use common::{SERVICE, User, agent, consent, exchange};
use laravel::model::update;
use laravel::testing::prelude::*;
use laravel_rust_oauth::Grant;
use serde_json::json;

#[laravel::test(app = common::create)]
async fn a_person_sees_the_agents_they_connected_and_no_one_elses(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let client = agent().await?;
    for person in [&ada, &bob] {
        let code = consent(&app, person, &client, "notes mcp:write", &["notes", "mcp:write"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }

    let listed = app
        .get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    listed.assert_ok();
    let listed = listed.json();
    let grant = Grant::query().filter(Grant::holder_id.eq(ada.id)).first().await?;
    let grant = grant.unwrap_or_else(|| unreachable!("Ada connected"));
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert_eq!(listed[0]["id"], grant.id);
    assert_eq!(listed[0]["client"], "Agent");
    assert_eq!(
        listed[0]["scopes"],
        json!([{ "name": "notes", "label": "Notes" }, { "name": "mcp:write", "label": "Change things" }])
    );
    assert_eq!(
        listed[0]["disconnect"],
        format!("http://localhost/oauth/connections/{}", grant.id)
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_person_disconnects_an_agent_and_its_tokens_end_at_once(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let tokens = exchange(&app, &client, &code).await.json();
    let grant = Grant::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected"));
    let path = format!("/oauth/connections/{}", grant.id);

    app.delete(&path)
        .header("accept", "application/json")
        .await
        .assert_unauthorized();
    app.delete(&path)
        .acting_as(&bob)
        .header("accept", "application/json")
        .await
        .assert_not_found();
    app.delete("/oauth/connections/99999")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_not_found();
    assert_eq!(Grant::query().count().await?, 1);

    app.delete(&path)
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_no_content();
    assert_eq!(Grant::query().count().await?, 0);
    app.get("/mcp")
        .token(tokens["access_token"].as_str().unwrap_or_default())
        .await
        .assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_application_lists_and_ends_a_holders_connections(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();

    let connections = laravel_rust_oauth::connections_of(&ada).await?;
    assert_eq!(connections.len(), 1);
    assert_eq!(connections[0].client, client.name);
    assert!(laravel_rust_oauth::connections_of(&bob).await?.is_empty());

    assert!(!laravel_rust_oauth::disconnect(&bob, connections[0].id).await?);
    assert_eq!(Grant::query().count().await?, 1);
    assert!(laravel_rust_oauth::disconnect(&ada, connections[0].id).await?);
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_grant_of_another_kind_of_holder_with_the_same_key_is_neither_listed_nor_ended(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    for _ in 0..2 {
        let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }
    let mut services = Grant::query()
        .order_by(Grant::id.desc())
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected twice"));
    update!(services {
        holder_type: SERVICE.to_owned()
    })
    .await?;

    let connections = laravel_rust_oauth::connections_of(&ada).await?;
    assert_eq!(connections.len(), 1);
    assert_ne!(connections[0].id, services.id);
    assert!(!laravel_rust_oauth::disconnect(&ada, services.id).await?);
    assert!(Grant::query().find(services.id).await?.is_some());

    Ok(())
}

// A grant from before the credentials changed gives no token any more: the first refresh would end it.
#[laravel::test(app = common::create)]
async fn an_agent_connected_before_the_credentials_changed_is_no_longer_listed(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    update!(ada {
        credentials_changed_at: Some(laravel::now().timestamp())
    })
    .await?;

    app.get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_ok()
        .assert_exact_json(json!([]));
    assert!(laravel_rust_oauth::connections_of(&ada).await?.is_empty());
    assert_eq!(Grant::query().count().await?, 1);

    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    let newest = Grant::query()
        .order_by(Grant::id.desc())
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected again"));
    let listed = app
        .get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .json();
    assert_eq!(listed.as_array().map(Vec::len), Some(1));
    assert_eq!(listed[0]["id"], newest.id);
    assert_eq!(laravel_rust_oauth::connections_of(&ada).await?.len(), 1);

    Ok(())
}

// The columns keep microseconds, the clock nanoseconds: an agent connected at the moment of the change still refreshes,
// so it stays listed.
#[laravel::test(app = common::create)]
async fn an_agent_connected_at_the_moment_the_credentials_changed_stays_listed(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    let given = Grant::query().first().await?.map(|grant| grant.created_at);
    update!(ada {
        credentials_changed_at: given
    })
    .await?;

    assert_eq!(laravel_rust_oauth::connections_of(&ada).await?.len(), 1);

    Ok(())
}

// The application allows three agents. Grants past their 90 days give no token, so they leave the list and make room.
#[laravel::test(app = common::create)]
async fn expired_agents_are_no_longer_listed_and_leave_room_for_new_ones(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    for _ in 0..3 {
        let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }

    app.travel(91.days());
    app.get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_ok()
        .assert_exact_json(json!([]));
    assert!(laravel_rust_oauth::connections_of(&ada).await?.is_empty());
    assert_eq!(Grant::query().count().await?, 3);

    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    assert_eq!(Grant::query().count().await?, 4);
    assert_eq!(laravel_rust_oauth::connections_of(&ada).await?.len(), 1);

    Ok(())
}
