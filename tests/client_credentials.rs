mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{RESOURCE, ServiceAccount, agent, token};
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::ApiToken;
use laravel_rust_oauth::events::{GrantRevoked, RevokedBecause};
use laravel_rust_oauth::{Client, Grant, NewClient};
use serde_json::{Value, json};

async fn service() -> laravel::Result<(ServiceAccount, NewClient)> {
    let account = ServiceAccount::named("Nightly import").await?;
    let new = Client::acting_for(&account, "Import")?.await?;

    Ok((account, new))
}

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

#[laravel::test(app = common::create)]
async fn a_service_account_gets_a_token_with_its_secret_and_no_browser(app: Application) -> laravel::Result<()> {
    let (account, new) = service().await?;
    let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    assert!(secret.starts_with("oauth_cs_"));

    let answer = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([("grant_type", "client_credentials"), ("resource", RESOURCE)])
        .await;
    answer.assert_ok().assert_header("cache-control", "no-store");
    let tokens = answer.json();
    assert_eq!(tokens["refresh_token"], Value::Null);
    // Without a scope, what its holder may give: everything but administration.
    assert_eq!(tokens["scope"], "notes mcp:write");
    let issued = ApiToken::find_token(tokens["access_token"].as_str().unwrap_or_default())
        .await?
        .map(|token| (token.holder_type, token.holder_id, token.resource));
    assert_eq!(
        issued,
        Some(("service_account".to_owned(), account.id, Some(RESOURCE.to_owned())))
    );

    // In the form, a second token ends the first: a confidential client holds one at a time.
    let second = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", new.client.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("scope", "notes"),
        ])
        .await;
    second.assert_ok();
    assert_eq!(second.json()["scope"], "notes");
    assert_eq!(
        ApiToken::find_token(tokens["access_token"].as_str().unwrap_or_default())
            .await?
            .map(|token| token.id),
        None
    );
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_wrong_secret_is_refused_as_basic_asks(app: Application) -> laravel::Result<()> {
    let (_, new) = service().await?;

    let wrong = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, "oauth_cs_wrong"))
        .form([("grant_type", "client_credentials")])
        .await;
    wrong
        .assert_status(401)
        .assert_header("www-authenticate", r#"Basic realm="oauth""#)
        .assert_json(json!({ "error": "invalid_client" }));
    let in_form = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", new.client.client_id.as_str()),
            ("client_secret", "oauth_cs_wrong"),
        ])
        .await;
    in_form.assert_status(401);
    assert_eq!(in_form.header("www-authenticate"), None);
    let without = app
        .post("/oauth/token")
        .form([
            ("grant_type", "client_credentials"),
            ("client_id", new.client.client_id.as_str()),
        ])
        .await;
    without.assert_status(401);
    assert_eq!(ApiToken::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn each_kind_of_client_uses_its_own_grant_and_scopes_its_holder_may_give(
    app: Application,
) -> laravel::Result<()> {
    let (_, new) = service().await?;
    let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    let public = agent().await?;

    let public_credentials = token(
        &app,
        &[("grant_type", "client_credentials"), ("client_id", &public.client_id)],
    )
    .await;
    assert_eq!(public_credentials.json()["error"], "unauthorized_client");
    let confidential_code = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([("grant_type", "authorization_code"), ("code", "oauth_ac_x")])
        .await;
    assert_eq!(confidential_code.json()["error"], "unauthorized_client");
    let admin = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([("grant_type", "client_credentials"), ("scope", "admin")])
        .await;
    assert_eq!(admin.json()["error"], "invalid_scope");
    let elsewhere = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([
            ("grant_type", "client_credentials"),
            ("resource", "https://other.example.com/mcp"),
        ])
        .await;
    assert_eq!(elsewhere.json()["error"], "invalid_target");
    let both = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([("grant_type", "client_credentials"), ("client_secret", secret.as_str())])
        .await;
    assert_eq!(both.json()["error"], "invalid_request");
    assert_eq!(ApiToken::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_new_secret_ends_the_old_one_and_its_token(app: Application) -> laravel::Result<()> {
    let (_, mut new) = service().await?;
    let old = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    let tokens = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &old))
        .form([("grant_type", "client_credentials")])
        .await
        .json();

    let events = laravel::event::fake().only::<GrantRevoked>();
    let rotated = new.client.rotate_secret().await?;
    events.assert_dispatched_where::<GrantRevoked>(|event| event.reason == RevokedBecause::SecretRotated);
    app.get("/mcp")
        .token(tokens["access_token"].as_str().unwrap_or_default())
        .await
        .assert_unauthorized();
    app.post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &old))
        .form([("grant_type", "client_credentials")])
        .await
        .assert_status(401);
    app.post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, rotated.expose()))
        .form([("grant_type", "client_credentials")])
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_service_account_that_may_no_longer_use_tokens_gets_none(app: Application) -> laravel::Result<()> {
    let (mut account, new) = service().await?;
    let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    laravel::model::update!(account { is_active: false }).await?;

    let refused = app
        .post("/oauth/token")
        .header("authorization", basic(&new.client.client_id, &secret))
        .form([("grant_type", "client_credentials")])
        .await;
    refused.assert_status(400);
    assert_eq!(refused.json()["error"], "unauthorized_client");
    assert_eq!(ApiToken::query().count().await?, 0);

    Ok(())
}

// A grant whose time ran out this very moment gives no more tokens: the client's next request starts a new one.
#[laravel::test(app = common::create)]
async fn a_service_account_gets_a_new_grant_at_the_moment_the_old_one_runs_out(
    app: Application,
) -> laravel::Result<()> {
    app.freeze_second();
    let (_account, new) = service().await?;
    let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
    let ask = || {
        app.post("/oauth/token")
            .header("authorization", basic(&new.client.client_id, &secret))
            .form([("grant_type", "client_credentials"), ("resource", RESOURCE)])
    };
    ask().await.assert_ok();
    let first = Grant::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("a grant was started"));

    app.travel_to(first.expires_at);
    ask().await.assert_ok();
    let grants: Vec<i64> = Grant::query().get().await?.into_iter().map(|grant| grant.id).collect();
    assert_eq!(grants.len(), 1);
    assert_ne!(grants[0], first.id);

    Ok(())
}
