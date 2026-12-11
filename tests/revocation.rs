mod common;

use common::{User, agent, consent, exchange, token};
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
use laravel_rust_oauth::{Client, Grant};
use serde_json::Value;

async fn connected(app: &Application, client: &Client) -> laravel::Result<Value> {
    let ada = User::named(&format!("Ada {}", client.id)).await?;
    let code = consent(app, &ada, client, "notes", &["notes"]).await;

    Ok(exchange(app, client, &code).await.json())
}

#[laravel::test(app = common::create)]
async fn a_client_ends_its_grant_with_its_refresh_token_or_its_access_token(app: Application) -> laravel::Result<()> {
    let client = agent().await?;
    for kind in ["refresh_token", "access_token"] {
        let tokens = connected(&app, &client).await?;
        let answer = token_revoke(&app, &client, tokens[kind].as_str().unwrap_or_default()).await;
        answer.assert_ok().assert_header("cache-control", "no-store");

        app.get("/mcp")
            .token(tokens["access_token"].as_str().unwrap_or_default())
            .await
            .assert_unauthorized();
        assert_eq!(Grant::query().count().await?, 0, "{kind}");
    }

    Ok(())
}

async fn token_revoke(app: &Application, client: &Client, token: &str) -> laravel::testing::TestResponse {
    app.post("/oauth/revoke")
        .form([("token", token), ("client_id", client.client_id.as_str())])
        .await
}

#[laravel::test(app = common::create)]
async fn a_client_ends_only_its_own_grants_and_learns_nothing_of_others(app: Application) -> laravel::Result<()> {
    let client = agent().await?;
    let other = Client::public("Other", ["http://localhost/callback"]).await?.client;
    let tokens = connected(&app, &client).await?;

    token_revoke(&app, &other, tokens["refresh_token"].as_str().unwrap_or_default())
        .await
        .assert_ok();
    token_revoke(&app, &other, "oauth_rt_unknown").await.assert_ok();
    assert_eq!(Grant::query().count().await?, 1);
    app.get("/mcp")
        .token(tokens["access_token"].as_str().unwrap_or_default())
        .await
        .assert_ok();

    let unknown_client = app
        .post("/oauth/revoke")
        .form([
            ("token", tokens["refresh_token"].as_str().unwrap_or_default()),
            ("client_id", "oauth_nobody"),
        ])
        .await;
    unknown_client.assert_status(401);
    let without_token = app
        .post("/oauth/revoke")
        .form([("client_id", client.client_id.as_str())])
        .await;
    without_token.assert_status(400);
    assert_eq!(without_token.json()["error"], "invalid_request");
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn revoking_the_access_token_elsewhere_ends_the_grant_so_no_refresh_brings_it_back(
    app: Application,
) -> laravel::Result<()> {
    let client = agent().await?;
    let tokens = connected(&app, &client).await?;
    let held = Grant::query().get().await?[0].api_token_id.unwrap_or_default();

    let holder = User::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected"));
    assert_eq!(holder.revoke_tokens().await?, 1);
    assert_eq!(Grant::query().count().await?, 0);
    assert_eq!(ApiToken::query().find(held).await?.map(|token| token.id), None);
    let refreshed = token(
        &app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap_or_default()),
            ("client_id", &client.client_id),
        ],
    )
    .await;
    assert_eq!(refreshed.json()["error"], "invalid_grant");

    Ok(())
}

// A public client authenticates by its id alone; one that sends an assertion anyway, or either half of one, is
// refused, not served.
#[laravel::test(app = common::create)]
async fn a_public_client_that_sends_an_assertion_is_refused(app: Application) -> laravel::Result<()> {
    let client = agent().await?;
    let tokens = connected(&app, &client).await?;
    let assertion_type = (
        "client_assertion_type",
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    let assertion = ("client_assertion", "eyJhbGciOiJSUzI1NiJ9.e30.c2lnbmVk");
    let revocation = [
        ("token", tokens["refresh_token"].as_str().unwrap_or_default()),
        ("client_id", client.client_id.as_str()),
    ];

    for sent in [&[assertion_type, assertion][..], &[assertion_type], &[assertion]] {
        let refused = app.post("/oauth/revoke").form([&revocation[..], sent].concat()).await;
        refused.assert_status(401);
        assert_eq!(refused.json()["error"], "invalid_client");
    }
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}
