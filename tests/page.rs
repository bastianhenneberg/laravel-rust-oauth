//! The pages a browser gets with the `ui` feature, and the command that writes their files into the application.
#![cfg(feature = "ui")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{User, agent, authorization, consent, exchange};
use laravel::testing::prelude::*;
use laravel_rust_oauth::{Grant, assert_ui_current};
use serde_json::json;

/// The test application where the pages are, so the types are generated for them.
fn in_the_crates_directory() -> Application {
    common::configure(common::provider())
        .with_env("APP_BASE_PATH", env!("CARGO_MANIFEST_DIR"))
        .create()
}

/// The TypeScript the pages read their props from, as `wayfinder:generate` writes it into an application: checked in
/// at `resources/js/wayfinder`, so the pages are type-checked here. `OAUTH_BLESS=1` writes it anew.
#[laravel::test(app = in_the_crates_directory)]
async fn the_types_of_the_pages_are_current(app: Application) -> laravel::Result<()> {
    let command = if std::env::var_os("OAUTH_BLESS").is_some() {
        "wayfinder:generate"
    } else {
        "wayfinder:generate --check"
    };

    app.command(command).await.assert_successful();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_consent_page_shows_who_asks_where_the_browser_goes_and_for_what(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;

    app.get(format!("/oauth/authorize?{}", authorization(&client, "notes admin")))
        .acting_as(&ada)
        .await
        .assert_header("x-frame-options", "DENY")
        .assert_inertia()
        .component("vendor/oauth/authorize/Show")
        .equals(
            "consent.client",
            json!({ "name": "Agent", "host": null, "kind": "public" }),
        )
        .equals("consent.redirect_host", "localhost")
        .equals("consent.redirects_to_this_device", true)
        .equals(
            "consent.scopes.0",
            json!({ "name": "notes", "label": "Notes", "checked": true, "available": true }),
        )
        .equals(
            "consent.scopes.1",
            json!({ "name": "admin", "label": "Administration", "checked": false, "available": false }),
        )
        .equals("consent.approve", "http://localhost/oauth/authorize");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn an_untrusted_request_gets_the_error_page(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let elsewhere = authorization(&client, "notes").replace("localhost%3A4567", "evil.example.com");

    app.get(format!("/oauth/authorize?{elsewhere}"))
        .acting_as(&ada)
        .await
        .assert_status(400)
        .assert_inertia()
        .component("vendor/oauth/authorize/Error")
        .equals("reason", "redirect_uri");

    Ok(())
}

#[laravel::test(app = common::create)]
async fn allowing_in_the_browser_leaves_for_the_agents_address(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let page = app
        .get(format!("/oauth/authorize?{}", authorization(&client, "notes")))
        .acting_as(&ada)
        .header("accept", "application/json")
        .await;

    let answer = app
        .post("/oauth/authorize")
        .acting_as(&ada)
        .with_cookies_from(&page)
        .header("x-inertia", "true")
        .json(json!({ "authorization": page.json()["authorization"], "scopes": ["notes"] }))
        .await;
    answer.assert_status(409);
    let location = answer.header("x-inertia-location").unwrap_or_default();
    assert!(
        location.starts_with("http://localhost:4567/callback?code=oauth_ac_"),
        "{location}"
    );

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_page_of_connected_agents_lists_them_and_disconnects_with_a_toast(app: Application) -> laravel::Result<()> {
    let ada = User::named("Ada").await?;
    let client = agent().await?;
    let code = consent(&app, &ada, &client, "notes", &["notes"]).await;
    exchange(&app, &client, &code).await.assert_ok();
    let grant = Grant::query()
        .first()
        .await?
        .unwrap_or_else(|| unreachable!("Ada connected"));

    app.get("/oauth/connections")
        .acting_as(&ada)
        .await
        .assert_inertia()
        .component("vendor/oauth/connections/Index")
        .has_count("connections", 1)
        .equals("connections.0.client", "Agent")
        .equals("limit", 3);
    app.delete(format!("/oauth/connections/{}", grant.id))
        .acting_as(&ada)
        .follow_redirects()
        .await
        .assert_inertia()
        .flash("toast", json!({ "type": "success", "message": "oauth.disconnected" }))
        .has_count("connections", 0);

    Ok(())
}

/// The shadcn/ui components the pages use, as an application that has them keeps them.
const SHADCN: [&str; 6] = ["alert", "badge", "button", "checkbox", "dialog", "field"];

fn base_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

fn in_folder(name: &str) -> Application {
    let _ = fs::remove_dir_all(base_path(name));
    common::configure(common::provider())
        .with_envs([("APP_BASE_PATH", base_path(name).to_string_lossy().into_owned())])
        .create()
}

fn shadcn_components(js: &Path, names: &[&str]) -> std::io::Result<()> {
    fs::create_dir_all(js.join("components/ui"))?;
    for name in names {
        fs::write(js.join(format!("components/ui/{name}.tsx")), "export {};")?;
    }

    Ok(())
}

fn with_shadcn() -> Application {
    in_folder("oauth-ui")
}

#[laravel::test(app = with_shadcn)]
async fn the_command_writes_the_pages_and_the_check_sees_a_change(app: Application) -> laravel::Result<()> {
    let js = base_path("oauth-ui").join("resources/js");
    shadcn_components(&js, &SHADCN)?;

    app.command("oauth:ui").await.assert_successful();

    let show = fs::read_to_string(js.join("pages/vendor/oauth/authorize/Show.tsx"))?;
    assert!(show.starts_with("// Generated by laravel-rust-oauth "), "{show}");
    assert_ui_current(&js);
    fs::write(js.join("vendor/oauth/i18n.ts"), "// changed by hand")?;
    let outdated = std::panic::catch_unwind(|| assert_ui_current(&js)).expect_err("a changed file");
    let message = outdated.downcast_ref::<String>().expect("a message");
    assert!(message.contains("vendor/oauth/i18n.ts"), "{message}");

    Ok(())
}

fn without_alert() -> Application {
    in_folder("oauth-ui-without-alert")
}

#[laravel::test(app = without_alert)]
async fn the_command_names_the_missing_shadcn_components_and_writes_nothing(app: Application) -> laravel::Result<()> {
    let js = base_path("oauth-ui-without-alert").join("resources/js");
    shadcn_components(&js, &["badge", "button", "checkbox", "field"])?;

    app.command("oauth:ui")
        .await
        .assert_failed()
        .assert_error_output_contains("alert, dialog")
        .assert_error_output_contains("`npx shadcn@latest add alert dialog`");
    assert!(!js.join("pages/vendor/oauth").exists());

    Ok(())
}
