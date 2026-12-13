mod common;

use laravel::axum::body::{Body, to_bytes};
use laravel::axum::http::Request;
use laravel::axum::http::header::ACCEPT;
use laravel::feature;
use laravel::testing::prelude::*;
use serde_json::json;
use tower::ServiceExt;

#[laravel::test(app = common::create)]
async fn the_server_describes_itself_as_rfc_8414_and_mcp_ask(app: Application) -> laravel::Result<()> {
    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_ok()
        .assert_header("cache-control", "public, max-age=3600")
        .assert_json(json!({
            "issuer": "http://localhost",
            "authorization_endpoint": "http://localhost/oauth/authorize",
            "token_endpoint": "http://localhost/oauth/token",
            "revocation_endpoint": "http://localhost/oauth/revoke",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["RS256", "PS256", "ES256", "EdDSA"],
            "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"],
            "revocation_endpoint_auth_signing_alg_values_supported": ["RS256", "PS256", "ES256", "EdDSA"],
            "scopes_supported": ["notes", "admin", "mcp:write"],
            "client_id_metadata_document_supported": true,
            "authorization_response_iss_parameter_supported": true,
        }));

    Ok(())
}

// The issuer and the endpoints are APP_URL's whatever host a request names: a client compares the issuer with the `iss`
// of its answer and names it as the `aud` of its assertion, and no request picks which server that is.
#[laravel::test(app = common::create)]
async fn the_issuer_is_app_urls_whatever_host_a_request_names(app: Application) -> laravel::Result<()> {
    app.get("/.well-known/oauth-authorization-server")
        .header("host", "tenant.localhost")
        .await
        .assert_ok()
        .assert_json(json!({
            "issuer": "http://localhost",
            "authorization_endpoint": "http://localhost/oauth/authorize",
            "token_endpoint": "http://localhost/oauth/token",
            "revocation_endpoint": "http://localhost/oauth/revoke",
        }));

    Ok(())
}

fn without_service_accounts() -> Application {
    let provider = laravel_rust_oauth::OAuthServiceProvider::new::<common::User>(|| common::RESOURCE.to_owned())
        .scopes([common::NOTES]);

    common::configure(provider).create()
}

#[laravel::test(app = without_service_accounts)]
async fn without_service_accounts_there_is_no_client_credentials_grant(app: Application) -> laravel::Result<()> {
    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();
    assert_eq!(
        metadata["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn switched_off_the_server_and_its_pages_are_gone_and_come_back_as_they_were(
    app: Application,
) -> laravel::Result<()> {
    let ada = common::User::named("Ada").await?;
    let client = common::agent().await?;
    feature::deactivate(laravel_rust_oauth::authorization_server).await?;

    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_not_found();
    app.post("/oauth/token")
        .form([("grant_type", "client_credentials")])
        .await
        .assert_not_found();
    app.post("/oauth/revoke")
        .form([("token", "x")])
        .await
        .assert_not_found();
    app.get(format!("/oauth/authorize?{}", common::authorization(&client, "notes")))
        .acting_as(&ada)
        .await
        .assert_not_found();
    app.get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_not_found();
    assert_eq!(laravel_rust_oauth::menu().await?, Vec::new());

    feature::activate(laravel_rust_oauth::authorization_server).await?;
    app.get("/oauth/connections")
        .acting_as(&ada)
        .header("accept", "application/json")
        .await
        .assert_ok();
    assert_eq!(laravel_rust_oauth::menu().await?.len(), 1);
    app.assert_model_exists(&client).await;

    Ok(())
}

// A router that boots at its first request answers it with the boot's error: the client gets no more than a server
// error, and the text, which names the application's settings, stays in the log.
#[laravel::test]
async fn a_misshapen_setting_shows_a_client_no_more_than_a_server_error() -> laravel::Result<()> {
    let app = common::configure(common::provider().access_token_minutes(0))
        .with_env("APP_DEBUG", "false")
        .create();
    let request = Request::get("/.well-known/oauth-authorization-server")
        .header(ACCEPT, "application/json")
        .body(Body::empty())?;

    let response = app.into_router().oneshot(request).await?;

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    assert_eq!(body, r#"{"message":"Server Error"}"#);

    Ok(())
}
