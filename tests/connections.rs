mod common;

use common::{User, agent, consent, exchange};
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
