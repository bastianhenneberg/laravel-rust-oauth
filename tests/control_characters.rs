//! Control characters in what a client sends: no client id, code or token holds one, so the server answers as for
//! any other it doesn't know, and never with an error of its own.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{REDIRECT_URI, RESOURCE, User, VERIFIER, agent, authorization, consent, exchange, token};
use laravel::testing::prelude::*;
use laravel_rust_oauth::{Client, Grant};

#[laravel::test(app = common::create)]
async fn a_client_id_with_a_control_character_names_no_client(app: Application) -> laravel::Result<()> {
    let client = agent().await?;
    let code = consent(&app, &User::named("Ada").await?, &client, "notes", &["notes"]).await;
    let tokens = exchange(&app, &client, &code).await.json();
    let refresh_token = tokens["refresh_token"].as_str().unwrap_or_default();

    for client_id in ["oauth_a\0b", "oauth_a\u{7}b", "\0"] {
        let asked = token(
            &app,
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", client_id),
            ],
        )
        .await;
        asked.assert_status(401);
        assert_eq!(asked.json()["error"], "invalid_client");

        let revoked = app
            .post("/oauth/revoke")
            .form([("token", refresh_token), ("client_id", client_id)])
            .await;
        revoked.assert_status(401);
        assert_eq!(revoked.json()["error"], "invalid_client");

        let basic = STANDARD.encode(format!("{}:secret", client_id.replace('\0', "%00")));
        let with_header = app
            .post("/oauth/token")
            .header("authorization", format!("Basic {basic}"))
            .form([("grant_type", "client_credentials")])
            .await;
        with_header.assert_status(401);
        assert_eq!(with_header.json()["error"], "invalid_client");
    }
    assert_eq!(Grant::query().count().await?, 1);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn codes_tokens_and_their_parameters_with_a_control_character_are_refused_as_unknown(
    app: Application,
) -> laravel::Result<()> {
    let client = agent().await?;
    let code = consent(&app, &User::named("Ada").await?, &client, "notes", &["notes"]).await;

    for (name, value, error) in [
        ("code", "a\0b", "invalid_grant"),
        ("redirect_uri", "http://localhost:4567/call\0back", "invalid_grant"),
        ("code_verifier", "a\0b", "invalid_grant"),
        ("resource", "http://localhost/mcp\0", "invalid_target"),
        ("grant_type", "authorization_code\0", "unsupported_grant_type"),
    ] {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
            ("client_id", client.client_id.as_str()),
            ("resource", RESOURCE),
        ];
        for parameter in &mut form {
            if parameter.0 == name {
                parameter.1 = value;
            }
        }
        let asked = token(&app, &form).await;
        asked.assert_status(400);
        assert_eq!(asked.json()["error"], error, "{name}");
    }

    let tokens = exchange(&app, &client, &code).await;
    tokens.assert_ok();
    let refresh_token = tokens.json()["refresh_token"].as_str().unwrap_or_default().to_owned();
    for (refresh_token, scope, error) in [
        ("a\0b", None, "invalid_grant"),
        (refresh_token.as_str(), Some("notes\0"), "invalid_scope"),
    ] {
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client.client_id.as_str()),
        ];
        form.extend(scope.map(|scope| ("scope", scope)));
        let asked = token(&app, &form).await;
        asked.assert_status(400);
        assert_eq!(asked.json()["error"], error, "{refresh_token:?} {scope:?}");
    }

    app.post("/oauth/revoke")
        .form([("token", "a\0b"), ("client_id", client.client_id.as_str())])
        .await
        .assert_ok();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_authorization_request_with_a_control_character_is_answered_here_or_refused(
    app: Application,
) -> laravel::Result<()> {
    let client = agent().await?;
    let ada = User::named("Ada").await?;

    for query in ["client_id=%00", "client_id=oauth_a%00b", "client_id=%07"] {
        let answer = app
            .get(format!("/oauth/authorize?response_type=code&{query}"))
            .acting_as(&ada)
            .header("accept", "application/json")
            .await;
        answer.assert_status(400);
        assert_eq!(answer.json()["error"], "unknown_client");
    }

    let asked = authorization(&client, "notes");
    for (name, value) in [
        ("redirect_uri", "http%3A%2F%2Flocalhost%3A4567%2Fcall%00back"),
        ("code_challenge", "a%00b"),
        ("scope", "notes%00"),
        ("resource", "http%3A%2F%2Flocalhost%2Fmcp%00"),
        ("state", "a%00b"),
    ] {
        let query: Vec<String> = asked
            .split('&')
            .map(|pair| {
                if pair.starts_with(&format!("{name}=")) {
                    format!("{name}={value}")
                } else {
                    pair.to_owned()
                }
            })
            .collect();
        let answer = app
            .get(format!("/oauth/authorize?{}", query.join("&")))
            .acting_as(&ada)
            .header("accept", "application/json")
            .await;
        assert!(!answer.status().is_server_error(), "{name}: {}", answer.status());
    }
    assert_eq!(Client::query().count().await?, 1);

    Ok(())
}
