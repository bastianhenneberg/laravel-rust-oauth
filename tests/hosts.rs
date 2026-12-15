// The server is an issuer of its own under each host the application trusts, such as a tenant's, and under every
// other host the one of APP_URL: a host only becomes part of an issuer once the application said it is its own.
mod common;

use common::{REDIRECT_URI, User, VERIFIER, agent, challenge, parameter};
use laravel::testing::prelude::*;
use laravel_rust_api_tokens::ApiToken;
use laravel_rust_oauth::{Client, Grant};
use serde_json::json;

const TENANT: &str = "a.tenants.localhost";

fn with_tenants() -> Application {
    common::configure(common::provider().trust_hosts(["*.tenants.localhost"])).create()
}

fn with_tenants_behind_a_proxy() -> Application {
    common::configure(common::provider().trust_hosts(["*.tenants.localhost"]))
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["*"]);
        })
        .create()
}

/// The issuer the metadata name for a request with `headers`.
async fn issuer_for(app: &Application, headers: &[(&str, &str)]) -> String {
    let mut request = app.get("/.well-known/oauth-authorization-server");
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    let metadata = request.await.assert_ok().json();

    metadata["issuer"].as_str().unwrap_or_default().to_owned()
}

#[laravel::test(app = with_tenants)]
async fn a_trusted_host_describes_a_server_of_its_own(app: Application) -> laravel::Result<()> {
    app.get("/.well-known/oauth-authorization-server")
        .header("host", TENANT)
        .await
        .assert_ok()
        .assert_header("vary", "X-Forwarded-Host")
        .assert_json(json!({
            "issuer": "http://a.tenants.localhost",
            "authorization_endpoint": "http://a.tenants.localhost/oauth/authorize",
            "token_endpoint": "http://a.tenants.localhost/oauth/token",
            "revocation_endpoint": "http://a.tenants.localhost/oauth/revoke",
        }));

    Ok(())
}

#[laravel::test(app = with_tenants)]
async fn a_trusted_host_has_one_issuer_however_it_is_written(app: Application) -> laravel::Result<()> {
    for written in ["A.Tenants.Localhost", "a.tenants.localhost.", "a.tenants.localhost:80"] {
        assert_eq!(
            issuer_for(&app, &[("host", written)]).await,
            "http://a.tenants.localhost",
            "{written}"
        );
    }
    assert_eq!(
        issuer_for(&app, &[("host", "a.tenants.localhost:8080")]).await,
        "http://a.tenants.localhost:8080"
    );

    Ok(())
}

#[laravel::test(app = with_tenants)]
async fn any_other_host_gets_app_urls_issuer(app: Application) -> laravel::Result<()> {
    for host in [
        "evil.localhost",
        "tenants.localhost",
        "eviltenants.localhost",
        "a.tenants.localhost.evil.localhost",
        ".tenants.localhost",
        "LOCALHOST.",
    ] {
        assert_eq!(issuer_for(&app, &[("host", host)]).await, "http://localhost", "{host}");
    }
    assert_eq!(
        issuer_for(&app, &[("x-forwarded-host", TENANT)]).await,
        "http://localhost",
        "a forwarded host counts only from a trusted proxy"
    );

    Ok(())
}

#[laravel::test(app = with_tenants_behind_a_proxy)]
async fn behind_a_trusted_proxy_its_forwarded_host_is_checked_the_same_way(app: Application) -> laravel::Result<()> {
    assert_eq!(
        issuer_for(&app, &[("x-forwarded-host", TENANT)]).await,
        "http://a.tenants.localhost"
    );
    assert_eq!(
        issuer_for(&app, &[("host", TENANT), ("x-forwarded-host", "evil.localhost")]).await,
        "http://localhost"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn without_trusted_hosts_every_host_gets_app_urls_issuer(app: Application) -> laravel::Result<()> {
    for host in [TENANT, "evil.localhost"] {
        assert_eq!(issuer_for(&app, &[("host", host)]).await, "http://localhost", "{host}");
    }

    Ok(())
}

/// The query of an authorization request of `client` for the resource under `host`.
fn authorization_for(client: &Client, host: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_challenge", &challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "notes")
        .append_pair("resource", &format!("http://{host}/mcp"))
        .finish()
}

#[laravel::test(app = with_tenants)]
async fn at_a_trusted_host_the_answer_names_its_issuer_and_the_token_its_resource(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;

    let refused = app
        .get(format!("/oauth/authorize?{}", authorization_for(&client, "localhost")))
        .header("host", TENANT)
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    let location = refused.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert_eq!(parameter(&location, "error").as_deref(), Some("invalid_target"));
    assert_eq!(
        parameter(&location, "iss").as_deref(),
        Some("http://a.tenants.localhost")
    );

    let page = app
        .get(format!("/oauth/authorize?{}", authorization_for(&client, TENANT)))
        .header("host", TENANT)
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let answer = app
        .post("/oauth/authorize")
        .header("host", TENANT)
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await;
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert_eq!(
        parameter(&location, "iss").as_deref(),
        Some("http://a.tenants.localhost")
    );

    let exchanged = app
        .post("/oauth/token")
        .header("host", TENANT)
        .form([
            ("grant_type", "authorization_code"),
            ("code", &parameter(&location, "code").unwrap_or_default()),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", &client.client_id),
            ("code_verifier", VERIFIER),
        ])
        .await;
    exchanged.assert_ok();
    let token = exchanged.json()["access_token"].as_str().unwrap_or_default().to_owned();
    let grants = Grant::query().get().await?;
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].resource, "http://a.tenants.localhost/mcp");
    let held = ApiToken::query()
        .find(grants[0].api_token_id.unwrap_or_default())
        .await?;
    assert_eq!(
        held.and_then(|token| token.resource).as_deref(),
        Some("http://a.tenants.localhost/mcp")
    );
    app.get("/mcp").token(&token).await.assert_status(401);

    Ok(())
}

#[laravel::test(app = with_tenants)]
async fn a_request_is_answered_only_under_the_host_it_was_made_to(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = app
        .get(format!("/oauth/authorize?{}", authorization_for(&client, TENANT)))
        .header("host", TENANT)
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let authorization = page.json()["authorization"].clone();

    // Another tenant's host, whose session the person shares, neither approves nor refuses it.
    app.post("/oauth/authorize")
        .header("host", "b.tenants.localhost")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": authorization, "scopes": ["notes"] }))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    app.delete("/oauth/authorize")
        .header("host", "b.tenants.localhost")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": authorization }))
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "expired" }));
    assert_eq!(Grant::query().count().await?, 0);

    // Under its own host it still waits for its answer.
    let answer = app
        .post("/oauth/authorize")
        .header("host", TENANT)
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": authorization, "scopes": ["notes"] }))
        .await;
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert!(parameter(&location, "code").is_some(), "{location}");
    assert_eq!(
        parameter(&location, "iss").as_deref(),
        Some("http://a.tenants.localhost")
    );

    Ok(())
}
