mod common;

use common::{
    ADMIN, NOTES, REDIRECT_URI, RESOURCE, User, VERIFIER, agent, authorization, challenge, consent, exchange,
    parameter, token,
};
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::{ApiToken, HasApiTokens};
use laravel_rust_oauth::{Client, Grant, SCOPES_REQUIRED, TOO_MANY_GRANTS};
use serde_json::json;

/// The consent page's answer to an authorization request, as a JSON client sees it.
async fn ask(app: &Application, user: &User, query: &str) -> TestResponse {
    app.get(format!("/oauth/authorize?{query}"))
        .acting_as(user)
        .header("accept", "application/json")
        .await
}

#[laravel::test(app = common::create)]
async fn a_person_consents_and_the_agent_gets_tokens_for_the_resource_with_what_they_kept(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;

    let page = ask(&app, &ada, &authorization(&client, "notes mcp:write")).await;
    page.assert_ok()
        .assert_header("cache-control", "no-store")
        .assert_header("x-frame-options", "DENY");
    let shown = page.json();
    assert_eq!(shown["client"]["name"], "Agent");
    assert_eq!(shown["redirect_host"], "localhost");
    assert_eq!(shown["redirects_to_this_device"], true);
    let offered: Vec<(&str, bool, bool)> = shown["scopes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|scope| {
            (
                scope["name"].as_str().unwrap_or_default(),
                scope["checked"].as_bool().unwrap_or_default(),
                scope["available"].as_bool().unwrap_or_default(),
            )
        })
        .collect();
    assert_eq!(offered, [("notes", true, true), ("mcp:write", false, true)]);

    let answer = app
        .post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": shown["authorization"], "scopes": ["notes"] }))
        .await;
    answer.assert_ok();
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert!(
        location.starts_with("http://localhost:4567/callback?code=oauth_ac_"),
        "{location}"
    );
    assert_eq!(parameter(&location, "state").as_deref(), Some("xyz"));
    assert_eq!(parameter(&location, "iss").as_deref(), Some("http://localhost"));
    let code = parameter(&location, "code").unwrap_or_default();

    let tokens = exchange(&app, &client, &code).await;
    tokens.assert_ok().assert_header("cache-control", "no-store");
    let tokens = tokens.json();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 3600);
    assert_eq!(tokens["scope"], "notes");
    assert!(
        tokens["refresh_token"]
            .as_str()
            .is_some_and(|token| token.starts_with("oauth_rt_"))
    );
    let access_token = tokens["access_token"].as_str().unwrap_or_default();

    app.get("/mcp")
        .token(access_token)
        .await
        .assert_ok()
        .assert_json(json!({ "holder": "Ada", "abilities": ["notes"] }));

    let grants = Grant::query().get().await?;
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].holder_id, ada.id);
    assert_eq!(grants[0].oauth_client_id, client.id);
    assert_eq!(grants[0].resource, RESOURCE);
    assert_eq!(grants[0].scopes.0, ["notes"]);
    let held = ApiToken::query()
        .find(grants[0].api_token_id.unwrap_or_default())
        .await?;
    assert_eq!(held.and_then(|token| token.resource).as_deref(), Some(RESOURCE));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_guest_signs_in_first_and_comes_back_to_the_request(app: Application) -> laravel::Result<()> {
    let client = agent().await?;

    app.get(format!("/oauth/authorize?{}", authorization(&client, "notes")))
        .await
        .assert_redirect_to("/login");
    app.get("/oauth/connections").await.assert_redirect_to("/login");
    app.post("/oauth/authorize")
        .header("accept", "application/json")
        .json(json!({ "authorization": "anything", "scopes": ["notes"] }))
        .await
        .assert_unauthorized();
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unknown_client_or_a_foreign_redirect_uri_is_answered_here_and_sent_nowhere(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let elsewhere = authorization(&client, "notes").replace("localhost%3A4567", "evil.example.com");
    let unknown = authorization(&client, "notes").replace(&client.client_id, "oauth_nobody");
    let twice = format!("{}&state=again", authorization(&client, "notes"));

    for (query, reason) in [
        (elsewhere.as_str(), "redirect_uri"),
        (unknown.as_str(), "unknown_client"),
        (twice.as_str(), "malformed"),
    ] {
        let answer = ask(&app, &ada, query).await;
        answer.assert_status(400).assert_json(json!({ "error": reason }));
        assert_eq!(answer.header("location"), None);
    }

    // A confidential client never gets a person's consent: it acts for its own holder.
    let account = common::ServiceAccount::named("Import").await?;
    let confidential = Client::acting_for(&account, "Import")?.await?.client;
    ask(&app, &ada, &authorization(&confidential, "notes"))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "unknown_client" }));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_request_without_pkce_for_another_resource_or_an_unknown_scope_goes_back_with_the_error(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let request = authorization(&client, "notes");
    let plain = request.replace("code_challenge_method=S256", "code_challenge_method=plain");
    let without = request.replace(&format!("code_challenge={}", challenge(VERIFIER)), "code_challenge=");
    let elsewhere = request.replace(
        "resource=http%3A%2F%2Flocalhost%2Fmcp",
        "resource=https%3A%2F%2Fother.example.com",
    );
    let unknown = authorization(&client, "notes posts:delete");
    let token_flow = request.replace("response_type=code", "response_type=token");

    for (query, error) in [
        (plain.as_str(), "invalid_request"),
        (without.as_str(), "invalid_request"),
        (elsewhere.as_str(), "invalid_target"),
        (unknown.as_str(), "invalid_scope"),
        (token_flow.as_str(), "unsupported_response_type"),
    ] {
        let answer = ask(&app, &ada, query).await;
        answer.assert_ok();
        let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
        assert!(location.starts_with(REDIRECT_URI), "{location}");
        assert_eq!(parameter(&location, "error").as_deref(), Some(error), "{query}");
        assert_eq!(parameter(&location, "state").as_deref(), Some("xyz"));
        assert_eq!(parameter(&location, "iss").as_deref(), Some("http://localhost"));
        assert_eq!(parameter(&location, "code"), None);
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn someone_who_may_not_use_tokens_sends_a_registered_agent_back_with_access_denied(
    app: Application,
) -> laravel::Result<()> {
    let mut locked = User::named("Locked").await?;
    update!(locked { is_active: false }).await?;
    let client = agent().await?;

    let answer = ask(&app, &locked, &authorization(&client, "notes")).await;

    answer.assert_ok();
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert!(location.starts_with(REDIRECT_URI), "{location}");
    assert_eq!(parameter(&location, "error").as_deref(), Some("access_denied"));
    assert_eq!(parameter(&location, "state").as_deref(), Some("xyz"));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_person_who_refuses_sends_the_agent_back_with_access_denied(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = ask(&app, &ada, &authorization(&client, "notes")).await;

    let answer = app
        .delete("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"] }))
        .await;
    answer.assert_ok();
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert_eq!(parameter(&location, "error").as_deref(), Some("access_denied"));
    assert_eq!(parameter(&location, "state").as_deref(), Some("xyz"));

    // The request is answered: allowing it now finds nothing.
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_person_gives_only_what_they_may_and_at_least_something(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = ask(&app, &ada, &authorization(&client, "notes admin")).await;
    let shown = page.json();
    assert_eq!(shown["scopes"][1]["name"], ADMIN.name());
    assert_eq!(shown["scopes"][1]["available"], false);
    assert_eq!(shown["scopes"][1]["checked"], false);

    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": shown["authorization"], "scopes": ["admin"] }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.scopes.0", SCOPES_REQUIRED);
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": shown["authorization"], "scopes": [] }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.scopes.0", SCOPES_REQUIRED);
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .json(json!({ "scopes": ["notes"] }))
        .await
        .assert_unprocessable()
        .assert_invalid(&["authorization"]);

    let code = consent(&app, &ada, &client, "notes admin", &["notes", "admin"]).await;
    let tokens = exchange(&app, &client, &code).await;
    assert_eq!(tokens.json()["scope"], NOTES.name());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_request_belongs_to_the_person_it_was_shown_to(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let bob = User::named("Bob").await?;
    let client = agent().await?;
    let page = ask(&app, &ada, &authorization(&client, "notes")).await;

    app.post("/oauth/authorize")
        .acting_as(&bob)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_person_connects_as_many_agents_as_allowed_beside_their_own_tokens(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    // The application allows one personal token, which Ada has: agents don't count towards it.
    ada.create_token("laptop").await?;
    let client = agent().await?;
    for _ in 0..3 {
        let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }

    let page = ask(&app, &ada, &authorization(&client, "notes")).await;
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.scopes.0", TOO_MANY_GRANTS);
    assert_eq!(Grant::query().count().await?, 3);
    assert_eq!(ada.tokens().await?.len(), 4);

    Ok(())
}

// What was given before the credentials changed gives no token, so it takes no place of a new agent.
#[laravel::test(app = common::create)]
async fn agents_connected_before_the_credentials_changed_leave_room_for_new_ones(
    app: Application,
) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let client = agent().await?;
    for _ in 0..3 {
        let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }
    update!(ada {
        credentials_changed_at: Some(laravel::now().timestamp())
    })
    .await?;

    for _ in 0..3 {
        let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
        exchange(&app, &client, &code).await.assert_ok();
    }
    assert_eq!(Grant::query().count().await?, 6);
    let page = ask(&app, &ada, &authorization(&client, "notes")).await;
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_unprocessable()
        .assert_json_path("errors.scopes.0", TOO_MANY_GRANTS);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_request_waits_half_an_hour_for_the_persons_answer(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = ask(&app, &ada, &authorization(&client, "notes")).await;

    app.travel(31.minutes());
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_eleventh_open_request_replaces_the_oldest(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let query = format!("/oauth/authorize?{}", authorization(&client, "notes"));
    let first = ask(&app, &ada, &authorization(&client, "notes")).await;
    let mut pages = vec![first];
    for _ in 0..10 {
        let next = app
            .get(&query)
            .acting_as(&ada)
            .with_cookies_from(pages.last().unwrap_or_else(|| unreachable!()))
            .header("accept", "application/json")
            .await;
        pages.push(next);
    }
    let (first, last) = (&pages[0], &pages[10]);

    let answer = |page: &TestResponse| {
        app.delete("/oauth/authorize")
            .acting_as(&ada)
            .with_cookies_from(last)
            .json(json!({ "authorization": page.json()["authorization"] }))
    };
    answer(first)
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    answer(last).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn pages_answered_at_once_give_no_more_agents_than_allowed(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let mut codes = Vec::new();
    for _ in 0..4 {
        codes.push(consent(&app, &ada, &client, "notes", &["notes"]).await);
    }

    for code in &codes[..3] {
        exchange(&app, &client, code).await.assert_ok();
    }
    exchange(&app, &client, &codes[3])
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    assert_eq!(Grant::query().count().await?, 3);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_works_once_with_its_verifier_redirect_uri_and_client_within_a_minute(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let other = Client::public("Other", ["http://localhost/callback"]).await?.client;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let with = |changes: &[(&'static str, &'static str)]| {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.clone()),
            ("redirect_uri", REDIRECT_URI.to_owned()),
            ("code_verifier", VERIFIER.to_owned()),
            ("client_id", client.client_id.clone()),
        ];
        for (name, value) in changes {
            form.retain(|(key, _)| key != name);
            if !value.is_empty() {
                form.push((name, (*value).to_owned()));
            }
        }
        form
    };

    for (changes, error) in [
        (vec![("code_verifier", "")], "invalid_grant"),
        (
            vec![("code_verifier", "wrong-verifier-wrong-verifier-wrong-verifier")],
            "invalid_grant",
        ),
        (
            vec![("redirect_uri", "http://localhost:9999/elsewhere")],
            "invalid_grant",
        ),
        (vec![("redirect_uri", "")], "invalid_grant"),
        (vec![("resource", "https://other.example.com")], "invalid_target"),
        (vec![("code", "oauth_ac_unknown")], "invalid_grant"),
        (vec![("grant_type", "password")], "unsupported_grant_type"),
        (vec![("code", "")], "invalid_request"),
    ] {
        let form = with(&changes);
        let form: Vec<(&str, &str)> = form.iter().map(|(name, value)| (*name, value.as_str())).collect();
        let answer = token(&app, &form).await;
        answer.assert_status(400).assert_header("cache-control", "no-store");
        assert_eq!(answer.json()["error"], error, "{changes:?}");
    }
    let form = with(&[]);
    let mut form: Vec<(&str, &str)> = form.iter().map(|(name, value)| (*name, value.as_str())).collect();
    form.retain(|(name, _)| *name != "client_id");
    form.push(("client_id", &other.client_id));
    assert_eq!(token(&app, &form).await.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 0);

    app.travel(61.seconds());
    assert_eq!(exchange(&app, &client, &code).await.json()["error"], "invalid_grant");

    Ok(())
}

// A code's `expires_at` is its first moment without worth, as a token's `exp` is (RFC 7519 §4.1.4).
#[laravel::test(app = common::create)]
async fn a_code_is_worth_nothing_at_the_moment_its_minute_runs_out(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;

    app.travel(60.seconds());
    assert_eq!(exchange(&app, &client, &code).await.json()["error"], "invalid_grant");

    Ok(())
}

// An access token ends at the moment its `expires_in` runs out, as a token's `exp` does (RFC 7519 §4.1.4).
#[laravel::test(app = common::create)]
async fn an_access_token_ends_at_the_moment_its_lifetime_runs_out(app: Application) -> laravel::Result<()> {
    app.freeze_second();
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let tokens = exchange(&app, &client, &code).await.json();
    let access_token = tokens["access_token"].as_str().unwrap_or_default();

    app.travel(59.minutes().seconds(59));
    app.get("/mcp").token(access_token).await.assert_ok();
    app.travel(1.seconds());
    app.get("/mcp").token(access_token).await.assert_unauthorized();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_consent_page_compares_the_resource_as_a_url(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let request = authorization(&client, "notes");
    let written_otherwise = request.replace(
        "resource=http%3A%2F%2Flocalhost%2Fmcp",
        "resource=HTTP%3A%2F%2FLOCALHOST%3A80%2Fmcp%2F",
    );
    assert_ne!(written_otherwise, request);

    let page = ask(&app, &ada, &written_otherwise).await;

    page.assert_ok();
    assert_eq!(page.json()["client"]["name"], "Agent");
    assert!(page.json()["redirect_to"].is_null(), "{}", page.json());

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_resource_is_compared_as_a_url(app: Application) -> laravel::Result<()> {
    let client = agent().await?;
    let code = consent(&app, &User::named("Ada").await?, &client, "notes", &["notes"]).await;

    let answer = token(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
            ("client_id", client.client_id.as_str()),
            ("resource", "HTTP://LOCALHOST:80/mcp/"),
        ],
    )
    .await;

    answer.assert_ok();
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_that_comes_back_ends_what_it_gave(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    let first = exchange(&app, &client, &code).await.json();
    let access_token = first["access_token"].as_str().unwrap_or_default();

    let again = exchange(&app, &client, &code).await;
    again.assert_status(400);
    assert_eq!(again.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 0);
    app.get("/mcp").token(access_token).await.assert_unauthorized();
    let refreshed = token(
        &app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", first["refresh_token"].as_str().unwrap_or_default()),
            ("client_id", &client.client_id),
        ],
    )
    .await;
    assert_eq!(refreshed.json()["error"], "invalid_grant");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_unknown_client_at_the_token_endpoint_is_refused_and_counted(app: Application) -> laravel::Result<()> {
    // The budget refills as time goes by: a slow run would get a try back before the last one.
    app.freeze_time();
    for _ in 0..30 {
        let answer = token(
            &app,
            &[
                ("grant_type", "authorization_code"),
                ("code", "x"),
                ("client_id", "oauth_nobody"),
            ],
        )
        .await;
        answer.assert_status(401);
        assert_eq!(answer.json()["error"], "invalid_client");
    }
    token(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("code", "x"),
            ("client_id", "oauth_nobody"),
        ],
    )
    .await
    .assert_status(429);

    Ok(())
}

/// One IPv6 client: a provider hands it a whole /64, so the addresses in it count together, at the revocation endpoint
/// as at the token endpoint.
#[laravel::test(app = common::create)]
async fn an_ipv6_client_at_the_revocation_endpoint_counts_by_its_64(app: Application) -> laravel::Result<()> {
    // The budget refills as time goes by: a slow run would get a try back before the last one.
    app.freeze_time();
    let unknown = [("token", "oauth_rt_x"), ("client_id", "oauth_nobody")];
    for host in 0..30 {
        app.post("/oauth/revoke")
            .form(unknown)
            .with_ip([0x2001, 0xdb8, 0, 1, 0, 0, 0, host])
            .await
            .assert_status(401);
    }

    app.post("/oauth/revoke")
        .form(unknown)
        .with_ip([0x2001, 0xdb8, 0, 1, 0xffff, 0, 0, 1])
        .await
        .assert_status(429);
    app.post("/oauth/revoke")
        .form(unknown)
        .with_ip([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1])
        .await
        .assert_status(401);

    Ok(())
}

/// One IPv6 client: a provider hands it a whole /64, so the addresses in it count together.
#[laravel::test(app = common::create)]
async fn an_ipv6_client_at_the_token_endpoint_counts_by_its_64(app: Application) -> laravel::Result<()> {
    // The budget refills as time goes by: a slow run would get a try back before the last one.
    app.freeze_time();
    let unknown = [
        ("grant_type", "authorization_code"),
        ("code", "x"),
        ("client_id", "oauth_nobody"),
    ];
    for host in 0..30 {
        app.post("/oauth/token")
            .form(unknown)
            .with_ip([0x2001, 0xdb8, 0, 1, 0, 0, 0, host])
            .await
            .assert_status(401);
    }

    app.post("/oauth/token")
        .form(unknown)
        .with_ip([0x2001, 0xdb8, 0, 1, 0xffff, 0, 0, 1])
        .await
        .assert_status(429);
    app.post("/oauth/token")
        .form(unknown)
        .with_ip([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1])
        .await
        .assert_status(401);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_token_endpoint_takes_a_form_with_each_parameter_once(app: Application) -> laravel::Result<()> {
    let client = agent().await?;

    let json = app
        .post("/oauth/token")
        .json(json!({ "grant_type": "authorization_code", "client_id": client.client_id }))
        .await;
    json.assert_status(400);
    assert_eq!(json.json()["error"], "invalid_request");
    let twice = app
        .post("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&client_id={0}&client_id={0}",
            client.client_id
        ))
        .await;
    assert_eq!(twice.json()["error"], "invalid_request");
    let without_grant_type = token(&app, &[("client_id", &client.client_id)]).await;
    assert_eq!(without_grant_type.json()["error"], "invalid_request");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn one_client_opens_the_consent_page_sixty_times_an_hour(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let query = authorization(&client, "notes");
    // The budget refills as time goes by: a slow run would get a page back before the last one.
    app.freeze_second();
    let open = |ip: [u16; 8]| {
        app.get(format!("/oauth/authorize?{query}"))
            .acting_as(&ada)
            .with_ip(ip)
            .header("accept", "application/json")
    };

    for host in 0..60 {
        open([0x2001, 0xdb8, 0, 1, 0, 0, 0, host]).await.assert_ok();
    }
    let held = open([0x2001, 0xdb8, 0, 1, 0xffff, 0, 0, 1]).await;
    held.assert_status(429);
    assert!(held.header("retry-after").is_some());
    open([0x2001, 0xdb8, 0, 2, 0, 0, 0, 1]).await.assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn one_person_allows_ten_requests_an_hour(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let grace = User::named("Grace").await?;
    let client = agent().await?;
    // The budget refills as time goes by: a slow run would get an approval back before the last one.
    app.freeze_second();
    for _ in 0..10 {
        consent(&app, &ada, &client, "notes", &["notes"]).await;
    }

    let page = ask(&app, &ada, &authorization(&client, "notes")).await;
    app.post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await
        .assert_status(429);
    consent(&app, &grace, &client, "notes", &["notes"]).await;

    Ok(())
}

// A code is a grant on its way: one given before the credentials changed is worth no token after it.
#[laravel::test(app = common::create)]
async fn a_code_given_before_the_credentials_changed_gives_no_token(app: Application) -> laravel::Result<()> {
    let mut ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    update!(ada {
        credentials_changed_at: Some(laravel::now().timestamp())
    })
    .await?;

    let refused = exchange(&app, &client, &code).await;
    refused.assert_status(400);
    assert_eq!(refused.json()["error"], "invalid_grant");
    assert_eq!(Grant::query().count().await?, 0);

    Ok(())
}
