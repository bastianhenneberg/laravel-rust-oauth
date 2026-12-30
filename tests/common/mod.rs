// A test application with people and service accounts, the API tokens, and the authorization server for one
// resource at `/mcp`. Its helpers may `expect`: a failed setup should fail the test loudly.
#![cfg(test)]
#![allow(dead_code, reason = "each test file uses a part of the helpers")]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::{Authenticatable, Authenticate, RememberToken};
use laravel::foundation::ApplicationBuilder;
use laravel::hash::PasswordHash;
#[cfg(feature = "ui")]
use laravel::inertia;
use laravel::model::{self, create, model};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
#[cfg(feature = "ui")]
use laravel::view::Html;
use laravel_rust_api_tokens::{Abilities, Ability, ApiTokenGuard, ApiTokensServiceProvider, HasApiTokens, USER, text};
use laravel_rust_oauth::{Client, OAuthServiceProvider};
use serde_json::Value;
use sha2::{Digest, Sha256};

laravel::db::migrations!(fn migrations = "tests/migrations");

pub const NOTES: Ability = Ability::new("notes", text!("Notes")).preselected();
pub const ADMIN: Ability = Ability::new("admin", text!("Administration"));
pub const WRITE: Ability = Ability::new("mcp:write", text!("Change things"));

/// The one resource tokens are issued for, as the MCP endpoint is.
pub const RESOURCE: &str = "http://localhost/mcp";
pub const REDIRECT_URI: &str = "http://localhost:4567/callback";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const SERVICE: &str = "service_account";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    #[auth(username)]
    pub name: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    #[default]
    pub is_active: bool,
    #[default]
    pub is_admin: bool,
    #[default]
    pub credentials_changed_at: Option<Timestamp>,
}

impl HasApiTokens for User {
    type Key = i64;

    async fn find_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != USER {
            return Ok(None);
        }
        User::query().find(id).await
    }

    // The row locked, as the API tokens' guide tells an application: a new password waits for a token being issued.
    async fn hold_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != USER {
            return Ok(None);
        }
        let held = User::query().filter(User::id.eq(id)).lock_for_update().first().await;
        stop::holding().await;
        held
    }

    fn token_holder_id(&self) -> i64 {
        self.id
    }

    fn may_use_tokens(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self.is_active))
    }

    fn tokens_valid_since(&self) -> impl Future<Output = laravel::Result<Option<Timestamp>>> + Send {
        std::future::ready(Ok(self.credentials_changed_at))
    }

    async fn may_grant(&self, ability: &Ability) -> laravel::Result<bool> {
        stop::here().await;
        Ok(*ability != ADMIN || self.is_admin)
    }
}

/// A stop for tests of a change at the same moment as a token is issued: the first `may_grant` after
/// [`stop::ahead`], asked when a token is issued or a person consents, waits until [`stop::go_on`], at most ten
/// seconds, so a test that forgets to let it go on fails instead of hanging.
pub mod stop {
    use std::sync::atomic::{AtomicBool, Ordering};

    use laravel::testing::prelude::*;

    static AHEAD: AtomicBool = AtomicBool::new(false);
    static ONCE_HELD: AtomicBool = AtomicBool::new(false);
    static STOPPED: AtomicBool = AtomicBool::new(false);
    static GO_ON: AtomicBool = AtomicBool::new(false);

    pub fn ahead() {
        STOPPED.store(false, Ordering::SeqCst);
        GO_ON.store(false, Ordering::SeqCst);
        AHEAD.store(true, Ordering::SeqCst);
    }

    /// The stop of [`ahead`], but where the person's row is held.
    pub fn ahead_once_held() {
        ahead();
        AHEAD.store(false, Ordering::SeqCst);
        ONCE_HELD.store(true, Ordering::SeqCst);
    }

    pub fn stopped() -> bool {
        STOPPED.load(Ordering::SeqCst)
    }

    pub fn go_on() {
        AHEAD.store(false, Ordering::SeqCst);
        ONCE_HELD.store(false, Ordering::SeqCst);
        GO_ON.store(true, Ordering::SeqCst);
    }

    pub(super) async fn here() {
        if AHEAD.swap(false, Ordering::SeqCst) {
            stop().await;
        }
    }

    pub(super) async fn holding() {
        if ONCE_HELD.swap(false, Ordering::SeqCst) {
            stop().await;
        }
    }

    async fn stop() {
        STOPPED.store(true, Ordering::SeqCst);
        for _ in 0..1000 {
            if GO_ON.load(Ordering::SeqCst) {
                return;
            }
            laravel::task::sleep(10.milliseconds()).await;
        }
    }
}

impl User {
    pub async fn named(name: &str) -> laravel::Result<Self> {
        create!(User {
            name,
            password: "secret",
            is_active: true,
        })
        .await
    }
}

#[model(table = "service_accounts")]
pub struct ServiceAccount {
    pub id: i64,
    pub name: String,
    pub is_active: bool,
}

impl HasApiTokens for ServiceAccount {
    type Key = i64;

    async fn find_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != SERVICE {
            return Ok(None);
        }
        ServiceAccount::query().find(id).await
    }

    async fn hold_token_holder(kind: &str, id: i64) -> laravel::Result<Option<Self>> {
        if kind != SERVICE {
            return Ok(None);
        }
        ServiceAccount::query()
            .filter(ServiceAccount::id.eq(id))
            .lock_for_update()
            .first()
            .await
    }

    fn holder_kind(&self) -> &'static str {
        SERVICE
    }

    fn token_holder_id(&self) -> i64 {
        self.id
    }

    fn may_use_tokens(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        std::future::ready(Ok(self.is_active))
    }

    async fn may_grant(&self, ability: &Ability) -> laravel::Result<bool> {
        stop::here().await;
        Ok(*ability != ADMIN)
    }
}

impl ServiceAccount {
    pub async fn named(name: &str) -> laravel::Result<Self> {
        create!(ServiceAccount { name, is_active: true }).await
    }
}

#[cfg(feature = "ui")]
pub struct Pages;

#[cfg(feature = "ui")]
impl inertia::Middleware for Pages {
    fn root_view(&self, page: &inertia::RootPage<'_>) -> laravel::Result<Html> {
        Ok(Html::raw(format!(
            "<html><head>{}</head><body>{}</body></html>",
            page.head(),
            page.body()
        )))
    }
}

/// The endpoint under the issuer, as the MCP endpoint names itself: [`RESOURCE`] under `APP_URL`.
pub fn resource(issuer: &str) -> String {
    format!("{issuer}/mcp")
}

pub fn provider() -> OAuthServiceProvider {
    OAuthServiceProvider::new::<User>(resource)
        .scopes([NOTES, ADMIN, WRITE])
        .service_accounts::<ServiceAccount>()
        .max_grants_per_holder(3)
}

pub fn configure(oauth: OAuthServiceProvider) -> ApplicationBuilder {
    on_its_own_connections(oauth).refresh_database()
}

/// The test application on the database at `DATABASE_URL` itself, each request on a connection of its own from the
/// pool, as the application runs: without `refresh_database`, whose test runs every query on one connection.
pub fn on_its_own_connections(oauth: OAuthServiceProvider) -> ApplicationBuilder {
    Application::configure()
        // Not the crate's own directory, whose `lang` the application would read as its own: the German texts must come
        // from the package.
        .for_testing(concat!(env!("CARGO_MANIFEST_DIR"), "/tests"))
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
            auth.discover(env!("CARGO_CRATE_NAME"));
        })
        .with_providers(move |providers| {
            providers.add(
                ApiTokensServiceProvider::new::<User>()
                    .prefix("test")
                    .abilities(Abilities::new([NOTES, ADMIN, WRITE]))
                    .max_tokens_per_holder(1),
            );
            providers.add(oauth);
            #[cfg(feature = "ui")]
            providers.add(laravel_rust_wayfinder::WayfinderServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing
                .api(|route| {
                    route.group(laravel_rust_oauth::client_routes);
                    // The resource, as the MCP endpoint takes its tokens: the holder and the scopes it got.
                    route.get(
                        "/mcp",
                        async |request: Request| match laravel_rust_api_tokens::authenticate_for::<User>(
                            &request, RESOURCE,
                        )
                        .await?
                        {
                            Ok(authenticated) => Ok(Json(serde_json::json!({
                                "holder": authenticated.holder.name,
                                "abilities": authenticated.token.abilities.0,
                            }))),
                            Err(rejection) => Err(rejection.into_error()),
                        },
                    );
                    // The application's own API beside it, with what the framework says the token may do there.
                    route
                        .get("/api/me", async |user: Authenticated<User>| {
                            Json([NOTES, WRITE].map(|ability| user.token_can(ability.name())))
                        })
                        .middleware(Authenticate::via::<ApiTokenGuard<User>>());
                })
                .api_prefix("");
            routing.web(|route| {
                route.get("/login", login);
                route.group(laravel_rust_oauth::routes);
                route.prefix("/settings").group(laravel_rust_api_tokens::routes);
            });
        })
        .with_middleware(|middleware, _| {
            #[cfg(feature = "ui")]
            middleware.web(|web| {
                web.append(inertia::middleware(Pages));
            });
            #[cfg(not(feature = "ui"))]
            let _ = middleware;
        })
        .with_envs([
            ("DB_CONNECTION", "postgres"),
            ("APP_URL", "http://localhost"),
            ("MAIL_MAILER", "log"),
            ("SESSION_DRIVER", "memory"),
            ("CACHE_STORE", "database"),
        ])
}

/// Where `Authenticate` sends a guest's browser.
#[laravel::auth::page(login)]
async fn login() -> &'static str {
    "login"
}

pub fn create() -> Application {
    configure(provider()).create()
}

/// The S256 challenge of `verifier` (RFC 7636 §4.2).
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A public client that may come back to [`REDIRECT_URI`].
pub async fn agent() -> laravel::Result<Client> {
    Ok(Client::public("Agent", ["http://localhost/callback"]).await?.client)
}

/// A service account named `name` with `clients` clients acting for it, of which the first `granted` hold a token.
pub async fn service_with_clients(
    app: &Application,
    name: &str,
    clients: usize,
    granted: usize,
) -> laravel::Result<ServiceAccount> {
    let account = ServiceAccount::named(name).await?;
    for n in 0..clients {
        let new = Client::acting_for(&account, format!("{name} {n}"))?.await?;
        if n < granted {
            let secret = new.secret.as_ref().map_or_default(|secret| secret.expose().to_owned());
            app.post("/oauth/token")
                .form([
                    ("grant_type", "client_credentials"),
                    ("client_id", new.client.client_id.as_str()),
                    ("client_secret", secret.as_str()),
                    ("resource", RESOURCE),
                ])
                .await
                .assert_ok();
        }
    }

    Ok(account)
}

/// The query of an authorization request of `client` for `scope`.
pub fn authorization(client: &Client, scope: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", &client.client_id)
        .append_pair("redirect_uri", REDIRECT_URI)
        .append_pair("code_challenge", &challenge(VERIFIER))
        .append_pair("code_challenge_method", "S256")
        .append_pair("scope", scope)
        .append_pair("state", "xyz")
        .append_pair("resource", RESOURCE)
        .finish()
}

/// The parameters of the URL the browser is sent to.
pub fn query_of(location: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(location.split_once('?').map_or("", |(_, query)| query).as_bytes())
        .into_owned()
        .collect()
}

/// The value of `name` in the URL the browser is sent to.
pub fn parameter(location: &str, name: &str) -> Option<String> {
    query_of(location)
        .into_iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

/// Lets `user` consent to `client` asking for `scope`, keeping `kept`; the code the browser brings back.
pub async fn consent(app: &Application, user: &User, client: &Client, scope: &str, kept: &[&str]) -> String {
    let page = app
        .get(format!("/oauth/authorize?{}", authorization(client, scope)))
        .acting_as(user)
        .header("accept", "application/json")
        .await;
    page.assert_ok();
    let shown = page.json();
    let authorization = shown["authorization"]
        .as_str()
        .expect("the consent page names the request");
    let kept: Vec<Value> = kept.iter().map(|scope| Value::from(*scope)).collect();

    let answer = app
        .post("/oauth/authorize")
        .acting_as(user)
        .with_cookies_from(&page)
        .json(serde_json::json!({ "authorization": authorization, "scopes": kept }))
        .await;
    answer.assert_ok();
    let location = answer.json();
    let location = location["redirect_to"]
        .as_str()
        .expect("the browser goes back")
        .to_owned();

    parameter(&location, "code").expect("the browser brings a code")
}

/// The token endpoint's answer to `form`.
pub async fn token(app: &Application, form: &[(&str, &str)]) -> TestResponse {
    app.post("/oauth/token").form(form).await
}

/// Exchanges `code` for tokens as `client`.
pub async fn exchange(app: &Application, client: &Client, code: &str) -> TestResponse {
    token(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
            ("client_id", &client.client_id),
            ("resource", RESOURCE),
        ],
    )
    .await
}
