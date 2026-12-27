mod common;

use common::{NOTES, User, agent, consent, exchange, token};
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
use laravel_rust_oauth::events::{GrantRevoked, RevokedBecause};
use laravel_rust_oauth::{Client, Grant};
use serde_json::{Value, json};

async fn connected(app: &Application, scope: &str, kept: &[&str]) -> laravel::Result<(User, Client, Value)> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(app, &ada, &client, scope, kept).await;
    let tokens = exchange(app, &client, &code).await.json();

    Ok((ada, client, tokens))
}

async fn refresh(app: &Application, client: &Client, refresh_token: &Value, scope: Option<&str>) -> TestResponse {
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.as_str().unwrap_or_default()),
        ("client_id", client.client_id.as_str()),
    ];
    if let Some(scope) = scope {
        form.push(("scope", scope));
    }
    token(app, &form).await
}

use laravel::testing::TestResponse;

#[laravel::test(app = common::create)]
async fn a_refresh_rotates_both_tokens_and_ends_the_old_access_token(app: Application) -> laravel::Result<()> {
    let (ada, client, first) = connected(&app, "notes mcp:write", &["notes", "mcp:write"]).await?;

    let second = refresh(&app, &client, &first["refresh_token"], None).await;
    second.assert_ok().assert_header("cache-control", "no-store");
    let second = second.json();
    assert_ne!(second["refresh_token"], first["refresh_token"]);
    assert_ne!(second["access_token"], first["access_token"]);
    assert_eq!(second["scope"], "notes mcp:write");

    app.get("/mcp")
        .token(first["access_token"].as_str().unwrap_or_default())
        .await
        .assert_unauthorized();
    app.get("/mcp")
        .token(second["access_token"].as_str().unwrap_or_default())
        .await
        .assert_ok()
        .assert_json(json!({ "holder": "Ada", "abilities": ["notes", "mcp:write"] }));
    let grants = Grant::query().get().await?;
    assert_eq!(grants.len(), 1);
    assert_eq!(
        ada.tokens()
            .await?
            .into_iter()
            .filter(|token| !token.is_expired())
            .count(),
        1
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refresh_token_that_comes_back_ends_the_grant(app: Application) -> laravel::Result<()> {
    let (_, client, first) = connected(&app, "notes", &["notes"]).await?;
    let second = refresh(&app, &client, &first["refresh_token"], None).await.json();

    let replayed = refresh(&app, &client, &first["refresh_token"], None).await;
    replayed.assert_status(400);
    assert_eq!(replayed.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 0);
    app.get("/mcp")
        .token(second["access_token"].as_str().unwrap_or_default())
        .await
        .assert_unauthorized();
    assert_eq!(
        refresh(&app, &client, &second["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refresh_may_narrow_the_scopes_but_never_widen_them(app: Application) -> laravel::Result<()> {
    let (_, client, first) = connected(&app, "notes mcp:write", &["notes"]).await?;

    let widened = refresh(&app, &client, &first["refresh_token"], Some("notes mcp:write")).await;
    widened.assert_status(400);
    assert_eq!(widened.json()["error"], "invalid_scope");
    let unknown = refresh(&app, &client, &first["refresh_token"], Some("posts:delete")).await;
    assert_eq!(unknown.json()["error"], "invalid_scope");

    let same = refresh(&app, &client, &first["refresh_token"], Some("notes")).await;
    same.assert_ok();
    assert_eq!(same.json()["scope"], "notes");
    assert_eq!(Grant::query().get().await?[0].scopes.0, ["notes"]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refresh_compares_the_resource_as_a_url(app: Application) -> laravel::Result<()> {
    let (_, client, tokens) = connected(&app, "notes", &["notes"]).await?;
    let with_resource = |refresh_token: &Value, resource: &'static str| {
        let refresh_token = refresh_token.as_str().unwrap_or_default().to_owned();
        let client_id = client.client_id.clone();
        let app = &app;
        async move {
            token(
                app,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", &refresh_token),
                    ("client_id", &client_id),
                    ("resource", resource),
                ],
            )
            .await
        }
    };

    let elsewhere = with_resource(&tokens["refresh_token"], "http://localhost/other").await;
    assert_eq!(elsewhere.json()["error"], "invalid_target");
    let written_otherwise = with_resource(&tokens["refresh_token"], "HTTP://LOCALHOST:80/mcp/").await;
    written_otherwise.assert_ok();
    assert!(written_otherwise.json()["access_token"].is_string());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refresh_token_belongs_to_its_client(app: Application) -> laravel::Result<()> {
    let (_, _, first) = connected(&app, "notes", &["notes"]).await?;
    let other = Client::public("Other", ["http://localhost/callback"]).await?.client;

    let stolen = refresh(&app, &other, &first["refresh_token"], None).await;
    assert_eq!(stolen.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_refresh_token_unused_for_30_days_or_a_grant_past_90_days_works_no_more(
    app: Application,
) -> laravel::Result<()> {
    let (_, client, first) = connected(&app, "notes", &["notes"]).await?;
    app.travel(29.days());
    let mut current = refresh(&app, &client, &first["refresh_token"], None).await.json();
    app.travel(31.days());
    assert_eq!(
        refresh(&app, &client, &current["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );

    let (_, client, first) = {
        let bob = User::named("Bob").await?;
        let code = consent(&app, &bob, &client, "notes", &["notes"]).await;
        (bob, client.clone(), exchange(&app, &client, &code).await.json())
    };
    current = first;
    for _ in 0..3 {
        app.travel(29.days());
        let next = refresh(&app, &client, &current["refresh_token"], None).await;
        next.assert_ok();
        current = next.json();
    }
    app.travel(4.days());
    assert_eq!(
        refresh(&app, &client, &current["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_person_who_may_no_longer_use_tokens_gets_none_by_refresh(app: Application) -> laravel::Result<()> {
    let (mut ada, client, first) = connected(&app, "notes", &["notes"]).await?;
    laravel::model::update!(ada { is_active: false }).await?;

    assert_eq!(
        refresh(&app, &client, &first["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(ApiToken::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn ending_a_grant_loaded_before_a_refresh_ends_the_token_the_refresh_issued(
    app: Application,
) -> laravel::Result<()> {
    let (_ada, client, first) = connected(&app, "notes", &["notes"]).await?;
    let loaded_before = Grant::query().first().await?.unwrap_or_else(|| unreachable!());

    let second = refresh(&app, &client, &first["refresh_token"], None).await.json();
    loaded_before
        .revoke(laravel_rust_oauth::events::RevokedBecause::Revoked)
        .await?;

    assert_eq!(Grant::query().count().await?, 0);
    app.get("/mcp")
        .token(second["access_token"].as_str().unwrap_or_default())
        .await
        .assert_status(401);

    Ok(())
}

// RFC 9700 §4.14.2: a new password, or whatever else the application counts, ends what was given before it.
#[laravel::test(app = common::create)]
async fn a_grant_given_before_the_credentials_changed_gives_no_new_token(app: Application) -> laravel::Result<()> {
    let (mut ada, client, first) = connected(&app, "notes", &["notes"]).await?;
    laravel::model::update!(ada {
        credentials_changed_at: Some(laravel::now().timestamp())
    })
    .await?;
    let events = laravel::event::fake().only::<GrantRevoked>();

    let refused = refresh(&app, &client, &first["refresh_token"], None).await;
    refused.assert_status(400);
    assert_eq!(refused.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 0);
    events.assert_dispatched_where::<GrantRevoked>(|event| event.reason == RevokedBecause::CredentialsChanged);
    app.get("/mcp")
        .token(first["access_token"].as_str().unwrap_or_default())
        .await
        .assert_unauthorized();

    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let again = exchange(&app, &client, &code).await.json();
    app.get("/mcp")
        .token(again["access_token"].as_str().unwrap_or_default())
        .await
        .assert_ok();

    Ok(())
}

// The columns keep microseconds, the clock nanoseconds: a grant given at the moment of the change still refreshes.
#[laravel::test(app = common::create)]
async fn a_grant_given_at_the_moment_the_credentials_changed_still_refreshes(app: Application) -> laravel::Result<()> {
    let (mut ada, client, first) = connected(&app, "notes", &["notes"]).await?;
    let given = Grant::query().first().await?.map(|grant| grant.created_at);
    laravel::model::update!(ada {
        credentials_changed_at: given
    })
    .await?;

    refresh(&app, &client, &first["refresh_token"], None).await.assert_ok();

    Ok(())
}

// A grant's `expires_at` is its first moment without tokens: from then on it is neither listed nor refreshed.
#[laravel::test(app = common::create)]
async fn a_grant_ends_at_the_moment_its_time_runs_out(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let (ada, client, first) = connected(&app, "notes", &["notes"]).await?;
    let mut grant = Grant::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected"));
    let ends_at = laravel::now().checked_add(1.hours())?.timestamp();
    laravel::model::update!(grant { expires_at: ends_at }).await?;

    app.travel_to(ends_at);
    assert!(laravel_rust_oauth::connections_of(&ada).await?.is_empty());
    assert_eq!(
        refresh(&app, &client, &first["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );

    Ok(())
}

// A refresh token unused for 30 days ends at that moment, though its grant would last longer.
#[laravel::test(app = common::create)]
async fn a_refresh_token_ends_at_the_moment_it_was_unused_too_long(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let (_ada, client, first) = connected(&app, "notes", &["notes"]).await?;

    app.travel(30.days());
    assert_eq!(
        refresh(&app, &client, &first["refresh_token"], None).await.json()["error"],
        "invalid_grant"
    );

    Ok(())
}

/// The framework's `token_can` answers for the tokens of the application's own API, and an agent's token, which is for
/// the resource alone, never gets as far as being asked.
#[laravel::test(app = common::create)]
async fn an_agents_token_opens_the_resource_and_not_the_applications_own_api(app: Application) -> laravel::Result<()> {
    let (ada, _, tokens) = connected(&app, "notes mcp:write", &["notes", "mcp:write"]).await?;
    let agents = tokens["access_token"].as_str().unwrap_or_default();

    app.get("/mcp").token(agents).await.assert_ok();
    app.get("/api/me").token(agents).await.assert_unauthorized();

    let own = ada.create_token("Script").abilities([NOTES]).await?;
    app.get("/api/me")
        .token(own.plain_text_token.expose())
        .await
        .assert_ok()
        .assert_json(json!([true, false]));

    Ok(())
}
