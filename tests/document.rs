mod common;

use common::{REDIRECT_URI, RESOURCE, User, VERIFIER, challenge, parameter, token};
use laravel::http::client;
use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_rust_oauth::{Client, ClientKind};
use serde_json::{Value, json};

const CLIENT_ID: &str = "https://agent.example.com/oauth/client.json";

fn document() -> Value {
    json!({
        "client_id": CLIENT_ID,
        "client_name": "Example Agent",
        "redirect_uris": ["http://localhost/callback"],
        "token_endpoint_auth_method": "none",
    })
}

const CHATGPT: &str = "https://chatgpt.com/oauth/client.json";
const CHATGPT_REDIRECT_URI: &str = "https://chatgpt.com/connector_platform_oauth_redirect";

// The document chatgpt.com publishes for ChatGPT: it prefers `private_key_jwt` and offers `none` as well.
fn chatgpt_document() -> Value {
    json!({
        "client_id": CHATGPT,
        "client_uri": "https://chatgpt.com/",
        "redirect_uris": [CHATGPT_REDIRECT_URI],
        "client_name": "ChatGPT",
        "logo_uri": "https://persistent.oaistatic.com/sonic/misc/openai-logo.png",
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"],
        "response_types": ["code"],
        "token_endpoint_auth_signing_alg": "RS256",
        "jwks_uri": "https://chatgpt.com/oauth/jwks.json",
    })
}

/// The document, with the method it prefers and the list of those it offers as given; `None` leaves a field out.
fn offering(preferred: Option<&str>, offered: Option<Value>) -> Value {
    let mut document = document();
    document["token_endpoint_auth_method"] = preferred.map_or(Value::Null, |method| json!(method));
    if let Some(offered) = offered {
        document["token_endpoint_auth_methods_supported"] = offered;
    }
    document
}

fn request(client_id: &str) -> String {
    request_to(client_id, REDIRECT_URI)
}

fn request_to(client_id: &str, redirect_uri: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_challenge", &challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", "notes")
        .append_pair("state", "xyz")
        .finish()
}

async fn ask(app: &Application, user: &User, client_id: &str) -> TestResponse {
    app.get(format!("/oauth/authorize?{}", request(client_id)))
        .acting_as(user)
        .header("accept", "application/json")
        .await
}

#[laravel::test(app = common::create)]
async fn an_agent_named_by_its_metadata_document_signs_in_without_registering(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("agent.example.com/*", document());
    let ada = User::named("Ada").await?;

    let page = ask(&app, &ada, CLIENT_ID).await;
    page.assert_ok();
    let shown = page.json();
    assert_eq!(
        shown["client"],
        json!({ "name": "Example Agent", "host": "agent.example.com", "kind": "document" })
    );
    http.assert_sent(|sent| sent.url() == CLIENT_ID);
    let stored = Client::query().filter(Client::client_id.eq(CLIENT_ID)).first().await?;
    assert_eq!(
        stored.map(|client| (client.kind, client.name)),
        Some((ClientKind::Document, "Example Agent".to_owned()))
    );

    let answer = app
        .post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": shown["authorization"], "scopes": ["notes"] }))
        .await;
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    let code = parameter(&location, "code").unwrap_or_default();
    let tokens = token(
        &app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
            ("client_id", CLIENT_ID),
        ],
    )
    .await;
    tokens.assert_ok();
    app.get("/mcp")
        .token(tokens.json()["access_token"].as_str().unwrap_or_default())
        .await
        .assert_ok();

    Ok(())
}

// ChatGPT offers `none` besides `private_key_jwt`, so it may sign in without an assertion; one it sends must hold.
#[laravel::test(app = common::create)]
async fn an_agent_that_also_offers_no_client_authentication_signs_in_as_a_public_client(
    app: Application,
) -> laravel::Result<()> {
    let _http = client::fake().with("chatgpt.com/*", chatgpt_document());
    let ada = User::named("Ada").await?;
    let resource = form_urlencoded::Serializer::new(String::new())
        .append_pair("resource", RESOURCE)
        .finish();
    let query = format!("{}&{resource}", request_to(CHATGPT, CHATGPT_REDIRECT_URI));

    let page = app
        .get(format!("/oauth/authorize?{query}"))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let shown = page.json();
    assert_eq!(
        shown["client"],
        json!({ "name": "ChatGPT", "host": "chatgpt.com", "kind": "document" })
    );
    let answer = app
        .post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .json(json!({ "authorization": shown["authorization"], "scopes": ["notes"] }))
        .await;
    let location = answer.json()["redirect_to"].as_str().unwrap_or_default().to_owned();
    assert!(location.starts_with(CHATGPT_REDIRECT_URI), "{location}");
    let code = parameter(&location, "code").unwrap_or_default();
    let exchange = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CHATGPT_REDIRECT_URI),
        ("code_verifier", VERIFIER),
        ("client_id", CHATGPT),
        ("resource", RESOURCE),
    ];
    // An assertion that doesn't hold is refused, not served as if none had been sent.
    let asserted = [
        &exchange[..],
        &[
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", "eyJhbGciOiJSUzI1NiJ9.e30.c2lnbmVk"),
        ],
    ]
    .concat();
    let refused = token(&app, &asserted).await;
    refused.assert_status(401);
    assert_eq!(refused.json()["error"], "invalid_client");
    let tokens = token(&app, &exchange).await;
    tokens.assert_ok();
    app.get("/mcp")
        .token(tokens.json()["access_token"].as_str().unwrap_or_default())
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_wrong_request_of_an_agent_that_describes_itself_keeps_the_browser_here(
    app: Application,
) -> laravel::Result<()> {
    let _http = client::fake().with("agent.example.com/*", document());
    let ada = User::named("Ada").await?;
    let request = request(CLIENT_ID);

    for query in [
        request.replace("response_type=code", "response_type=token"),
        request.replace("code_challenge_method=S256", "code_challenge_method=plain"),
        request.replace("scope=notes", "scope=posts%3Adelete"),
        format!("{request}&resource=https%3A%2F%2Fother.example.com"),
    ] {
        let answer = app
            .get(format!("/oauth/authorize?{query}"))
            .acting_as(&ada)
            .header("accept", "application/json")
            .await;
        answer.assert_status(400).assert_json(json!({ "error": "refused" }));
        assert_eq!(answer.header("location"), None, "{query}");
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_document_is_fetched_again_after_an_hour(app: Application) -> laravel::Result<()> {
    let http = client::fake().with(
        "agent.example.com/*",
        client::sequence().push(document()).push(json!({
            "client_id": CLIENT_ID,
            "client_name": "Renamed Agent",
            "redirect_uris": ["http://localhost/callback"],
        })),
    );
    let ada = User::named("Ada").await?;

    ask(&app, &ada, CLIENT_ID).await.assert_ok();
    ask(&app, &ada, CLIENT_ID).await.assert_ok();
    http.assert_sent_count(1);
    app.travel(61.minutes());
    assert_eq!(
        ask(&app, &ada, CLIENT_ID).await.json()["client"]["name"],
        "Renamed Agent"
    );
    http.assert_sent_count(2);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_document_that_doesnt_describe_a_safe_public_client_at_its_url_is_refused(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let mut other_id = document();
    other_id["client_id"] = json!("https://other.example.com/client.json");
    let mut with_secret = document();
    with_secret["token_endpoint_auth_method"] = json!("client_secret_basic");
    let mut secret_besides_none = document();
    secret_besides_none["token_endpoint_auth_methods_supported"] = json!(["none"]);
    secret_besides_none["client_secret"] = json!("shared");
    let mut unsafe_redirect = document();
    unsafe_redirect["redirect_uris"] = json!(["http://evil.example.com/callback"]);
    let large = client::response()
        .header("content-type", "application/json")
        .body(format!(
            r#"{{"client_id":"{CLIENT_ID}","redirect_uris":["http://localhost/callback"],"x":"{}"}}"#,
            "a".repeat(6000)
        ));
    let html = client::response()
        .header("content-type", "text/html")
        .body(document().to_string());

    for refused in [
        client::response().json(other_id),
        client::response().json(with_secret),
        client::response().json(secret_besides_none),
        // The list of methods counts before the one preferred, which counts only without a list: a client that
        // offers no `none` is a confidential one, and no shared secret may be offered at all.
        client::response().json(offering(Some("private_key_jwt"), Some(json!(["private_key_jwt"])))),
        client::response().json(offering(None, Some(json!(["private_key_jwt"])))),
        client::response().json(offering(None, Some(json!(["client_secret_basic"])))),
        client::response().json(offering(Some("none"), Some(json!(["private_key_jwt"])))),
        client::response().json(offering(None, Some(json!([])))),
        client::response().json(offering(
            Some("private_key_jwt"),
            Some(json!(["client_secret_basic", "none"])),
        )),
        client::response().json(offering(None, Some(json!(["none", "client_secret_post"])))),
        client::response().json(offering(None, Some(json!(["none", "client_secret_jwt"])))),
        client::response().json(offering(Some("client_secret_jwt"), Some(json!(["none"])))),
        client::response().json(offering(Some("private_key_jwt"), None)),
        client::response().json(offering(Some("client_secret_post"), None)),
        client::response().json(unsafe_redirect),
        large,
        html,
        client::response().status(404),
    ] {
        let _http = client::fake().with("agent.example.com/*", refused);
        ask(&app, &ada, CLIENT_ID)
            .await
            .assert_status(400)
            .assert_json(json!({ "error": "unknown_client" }));
    }
    let _http = client::fake().with("agent.example.com/*", client::failed_connection());
    ask(&app, &ada, CLIENT_ID).await.assert_status(400);
    assert_eq!(Client::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_client_id_url_that_isnt_https_with_a_host_name_is_never_fetched(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("*", document());
    let ada = User::named("Ada").await?;

    for client_id in [
        "http://agent.example.com/oauth/client.json",
        "https://127.0.0.1/oauth/client.json",
        "https://169.254.169.254/latest/meta-data",
        "https://agent.example.com:8443/client.json",
        "https://agent.example.com/a/../client.json",
    ] {
        ask(&app, &ada, client_id)
            .await
            .assert_status(400)
            .assert_json(json!({ "error": "unknown_client" }));
    }
    http.assert_nothing_sent();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_host_that_resolves_to_the_servers_own_network_is_never_fetched_from(
    app: Application,
) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;

    ask(&app, &ada, "https://localhost/oauth/client.json")
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "unknown_client" }));
    assert_eq!(Client::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_document_client_goes_back_only_to_its_own_redirect_uris(app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("agent.example.com/*", document());
    let ada = User::named("Ada").await?;
    let query = request(CLIENT_ID).replace("localhost%3A4567", "evil.example.com");

    app.get(format!("/oauth/authorize?{query}"))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "redirect_uri" }));

    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_document_is_fetched_only_for_someone_who_may_consent(app: Application) -> laravel::Result<()> {
    let http = client::fake().with("agent.example.com/*", document());
    let mut locked = User::named("Locked").await?;
    update!(locked { is_active: false }).await?;

    ask(&app, &locked, CLIENT_ID)
        .await
        .assert_status(400)
        .assert_json(json!({ "error": "refused" }));
    http.assert_nothing_sent();
    assert_eq!(Client::query().count().await?, 0);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_deletes_document_clients_nobody_connected_after_a_day(app: Application) -> laravel::Result<()> {
    const OTHER_ID: &str = "https://other.example.com/client.json";
    let mut other = document();
    other["client_id"] = json!(OTHER_ID);
    let _http = client::fake()
        .with("agent.example.com/*", document())
        .with("other.example.com/*", other);
    let ada = User::named("Ada").await?;
    let registered = common::agent().await?;
    ask(&app, &ada, CLIENT_ID).await.assert_ok();
    ask(&app, &ada, OTHER_ID).await.assert_ok();
    let connected = Client::query()
        .filter(Client::client_id.eq(CLIENT_ID))
        .first()
        .await?
        .expect("the document was stored");
    let code = common::consent(&app, &ada, &connected, "notes", &["notes"]).await;
    common::exchange(&app, &connected, &code).await.assert_ok();

    app.travel(23.hours());
    app.command("oauth:prune").await.assert_successful();
    assert_eq!(Client::query().count().await?, 3);

    app.travel(2.hours());
    app.command("oauth:prune").await.assert_successful();
    let mut kept: Vec<String> = Client::query().pluck(Client::client_id).await?;
    kept.sort();
    assert_eq!(kept, [CLIENT_ID.to_owned(), registered.client_id]);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn pruning_keeps_registered_clients_whenever_they_were_fetched(app: Application) -> laravel::Result<()> {
    let mut registered = common::agent().await?;
    let fetched_at = Some(laravel::now().timestamp());
    update!(registered { fetched_at }).await?;

    app.travel(2.days());
    app.command("oauth:prune").await.assert_successful();

    assert_eq!(Client::query().count().await?, 1);

    Ok(())
}

fn keeping_unused_clients_two_days() -> Application {
    common::configure(
        common::provider()
            .keep_unused_clients_for(2.days())
            .prune_daily_at("05:45"),
    )
    .create()
}

/// The package's pruning in the schedule, as `schedule:list --json` shows it.
async fn scheduled_pruning(app: &Application) -> laravel::Result<Option<Value>> {
    let listed = app.command("schedule:list --json").await;
    listed.assert_successful();
    let tasks: Vec<Value> = serde_json::from_str(listed.output().trim())?;

    Ok(tasks.into_iter().find(|task| {
        task["command"]
            .as_str()
            .is_some_and(|command| command.ends_with(" oauth:prune"))
    }))
}

#[laravel::test(app = common::create)]
async fn the_package_prunes_every_day_on_one_runner(app: Application) -> laravel::Result<()> {
    let pruning = scheduled_pruning(&app).await?.unwrap();

    assert_eq!(pruning["expression"], "29 3 * * *");
    assert_eq!(pruning["on_one_server"], true);

    Ok(())
}

#[laravel::test(app = keeping_unused_clients_two_days)]
async fn unused_document_clients_are_kept_as_long_as_the_application_set(app: Application) -> laravel::Result<()> {
    let _http = client::fake().with("agent.example.com/*", document());
    let ada = User::named("Ada").await?;
    ask(&app, &ada, CLIENT_ID).await.assert_ok();
    let stored = Client::query().count().await?;

    app.travel(47.hours());
    app.command("oauth:prune").await.assert_successful();
    assert_eq!(Client::query().count().await?, stored);

    app.travel(2.hours());
    app.command("oauth:prune").await.assert_successful();
    assert_eq!(Client::query().count().await?, stored - 1);
    assert_eq!(scheduled_pruning(&app).await?.unwrap()["expression"], "45 5 * * *");

    Ok(())
}
